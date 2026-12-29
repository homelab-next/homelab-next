# SPDX-License-Identifier: Apache-2.0
"""What a memory-consolidation pass reads and is given (ADR-0050 plan step 6, part a)."""

import json
import os
import shutil
import sqlite3
import sys
from datetime import UTC, datetime, timedelta

import pytest
from agent_support import item, labelled_pack, library, spec, uid, verified
from memory_admin_support import operator

from homelabnext._sqlite import transaction
from homelabnext.agent import AgentError, compile_profile
from homelabnext.agent import consolidate as con
from homelabnext.agent import transcripts as tr
from homelabnext.agent.consolidation import CURSOR_KEY, Stuck, after_pass
from homelabnext.agent.digest import digest_of
from homelabnext.agent.memory import FileBackend, MemoryStore, denied
from homelabnext.memory_admin import MemoryAdmin
from homelabnext.status.agents.store import ActivityStore

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
LATER = NOW + timedelta(days=2)  # past the time a run is waited for
ROLES = {"main-reasoner": {"bindings": [{"backend": "svc:local"}]}}


def profile(*, platform=(), **block):
    s = spec()
    s["model_role"] = "mdl:main-reasoner"  # the role a pass's pack is built for
    s["memory_consolidation"] = {
        "model_role": "mdl:main-reasoner",
        "budgets": dict(s["budgets"]),
        **block,
    }
    if platform:
        s["memory_scopes"] = [*s["memory_scopes"], *platform]
        s["platform_scopes"] = list(platform)
    return verified(compile_profile(s, library(), roles=ROLES))


class World:
    """One profile's job rows, run directory, activity store and memory."""

    def __init__(self, tmp_path, prof=None):
        self.tmp = tmp_path
        self.profile = prof or profile()
        self.jobs, self.runs = tmp_path / "jobs.db", tmp_path / "runs"
        self.activity, self.spool = tmp_path / "activity.db", tmp_path / "spool"
        self.via = f"spool:{self.spool}"
        self.backend = FileBackend(
            tmp_path / "memory.json", deny_path=tmp_path / "memory-deny.json"
        )
        self.clock = NOW
        self.store = MemoryStore(self.backend, now=lambda: self.clock)
        self.events_added = 0
        self.events = ActivityStore(
            self.activity, clock=lambda: NOW.timestamp() - 3600 + self.events_added
        )
        with sqlite3.connect(self.jobs) as db:
            db.execute(
                "CREATE TABLE jobs(run_id TEXT, agent_key TEXT, session_id TEXT, state TEXT,"
                " shadow INTEGER, finished_at TEXT)"
            )

    def job(self, n, *, agent="reader", session=None, state="done", shadow=0, finished=None):
        finished = finished or f"2026-01-15T10:{n:02d}:00.5Z"
        with sqlite3.connect(self.jobs) as db:
            db.execute(
                "INSERT INTO jobs VALUES (?,?,?,?,?,?)",
                (f"run-{n}", agent, f"s-{n}" if session is None else session, state, shadow,
                 finished),
            )  # fmt: skip

    def record(self, n, *, via=None, session=None, owner=False, event=None, **detail):
        self.events_added += 1
        event = event or f"e-{self.events_added}"
        session = session or f"s-{n}"
        at = f"2026-01-15T10:{n:02d}:00Z"
        self.events.add(
            [{"event_id": event, "session_id": session, "runtime": "orchestrator",
              "time": at, "kind": "tool_end"}],
            [{"event_id": event, "session_id": session, "time": at, **detail}],
            via=via or self.via,
            owner=owner,
        )  # fmt: skip

    def files(self, n, *, pack_of=None, report=None, rendered=None):
        items = [item(rendered or 100 + n, "clear")]
        pack, h = labelled_pack(items, profile=pack_of or self.profile)
        where = self.runs / f"run-{n}"
        where.mkdir(parents=True)
        (where / "pack.json").write_text(json.dumps(pack))
        (where / "report.json").write_text(json.dumps(report or {"pack_id": h, "status": "ok"}))
        (where / "outcome.json").write_text(json.dumps({"state": "applied"}))

    def run(self, n, *, rendered=None, out=None, **job):
        """A whole finished run."""
        self.job(n, **job)
        self.record(n, tool_output=out or f"output {n}")
        self.files(n, rendered=rendered)

    def build(self, **kw):
        at = kw.pop("at", NOW)
        return con.build_pass(
            self.profile,
            self.store,
            deny=denied(self.backend),
            jobs=self.jobs,
            runs_dir=self.runs,
            activity=self.activity,
            via=kw.pop("via", self.via),
            retention_days=kw.pop("retention_days", 14),
            now=lambda: at,
            **kw,
        )

    def cursor(self):
        return self.store.pass_cursor(self.profile)

    def apply(self, built, *updates, status="ok"):
        cite = [built.transcripts[0].uid]
        return self.store.apply_updates(
            self.profile,
            [dict(u, sources=u.get("sources") or cite) for u in updates],
            pack=built.pack,
            pack_hash=built.pack_hash,
        )


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def add(key, value, scope="analyst"):
    return {"scope": scope, "op": "add", "key": key, "value": value,
            "consolidation_reason": "corrected"}  # fmt: skip


def shown(built):
    return [t.run_id for t in built.transcripts]


def test_transcript_session_is_joined_on_the_job_rows_session_id(world):
    world.job(1, session="runner-abc")
    world.record(1, session="runner-abc", tool_output="joined here")
    world.record(2, session="s-1", tool_output="another session")
    world.files(1)
    built = world.build()
    assert shown(built) == ["run-1"]
    assert "joined here" in built.pack["text"] and "another session" not in built.pack["text"]
    assert built.pack["purpose"] == "consolidate"
    [fact] = built.pack["transcripts"]
    assert fact["run_id"] == "run-1" and uid(101) in fact["rendered"]
    assert world.build().transcripts[0].uid == built.transcripts[0].uid  # the same every pass


def test_a_row_under_a_foreign_via_is_dropped_and_counted(world):
    world.run(1)
    world.record(1, via="push:other", tool_output="injected", event="e-foreign")
    built = world.build()
    assert built.dropped.foreign_rows == 1
    assert "injected" not in built.pack["text"] and "output 1" in built.pack["text"]


def test_a_session_stored_under_another_via_is_shown_without_its_records(world):
    world.job(1)
    world.record(1, via="push:sender", tool_output="from a push sender")  # first: it owns it
    world.record(1, tool_output="from the spool")
    world.files(1)
    world.run(2)
    built = world.build(at=LATER)
    assert shown(built) == ["run-1", "run-2"] and not built.dropped.runs
    text = built.pack["text"]
    assert "from a push sender" not in text and "from the spool" not in text
    unbound, bound = [json.loads(t.content) for t in built.transcripts]
    assert unbound["unbound"] is True and unbound["records"] == [] and unbound["report"]
    assert "unbound" not in bound and built.pack["transcripts"][0]["truncated"] is True


def test_a_run_of_no_session_is_shown_at_once_without_records(world):
    world.job(1, session="")
    world.record(1, session="", tool_output="no session's own")
    world.files(1)
    built = world.build()
    assert shown(built) == ["run-1"] and "no session's own" not in built.pack["text"]
    assert json.loads(built.transcripts[0].content)["unbound"] is True


@pytest.mark.parametrize("source", ["foreign", "none", "own"])
def test_an_unbound_run_never_confirms_a_hypothesis(world, source):
    bound = source == "own"
    world.clock = NOW - timedelta(hours=3)  # the hypothesis is older than the run that bears it out
    world.run(1, finished="2026-01-15T08:00:00Z")
    world.apply(world.build(), add("a", "A"))
    world.clock = NOW
    world.job(2)
    world.files(2)
    world.record(2, via="push:sender" if source == "foreign" else None, tool_output="it held")
    built = world.build(**({"via": None} if source == "none" else {}))
    assert shown(built) == ["run-2"]
    rev = world.store.read(world.profile, "analyst")
    confirm = {"scope": "analyst", "op": "verify", "key": "a",
               "consolidation_reason": "confirmed", "expect_rev": 1}  # fmt: skip
    if bound:
        world.apply(built, confirm)
    else:
        with pytest.raises(Exception, match="truncated or redacted"):
            world.apply(built, confirm)
        assert world.store.read(world.profile, "analyst") == rev


def test_the_approval_payload_never_reaches_the_pack(world):
    world.job(1)
    world.record(1, approval={"decision": "approved", "payload": "PAYLOAD-TEXT"})
    world.files(1)
    built = world.build()
    assert "PAYLOAD-TEXT" not in built.pack["text"]
    assert "PAYLOAD-TEXT" not in built.transcripts[0].content
    assert '"approval":{"decision":"approved"}' in built.transcripts[0].content


def test_a_transcript_whose_run_rendered_a_denied_source_is_dropped(world, tmp_path):
    for n in (1, 2, 3):
        world.run(n, rendered=200 + n, out=f"output {n}")
    admin = MemoryAdmin(world.backend, now=lambda: NOW)
    who = operator(tmp_path)
    plan = admin.dependents(uid(202), by=who)
    admin.retract(uid(202), "poisoned", by=who, confirm=plan["confirm"])
    built = world.build()
    assert shown(built) == ["run-1", "run-3"]
    assert built.dropped.runs == {"denied": 1}
    assert "output 2" not in built.pack["text"]


def test_dependents_reaches_a_record_through_the_exposure_join(world, tmp_path):
    world.run(1, rendered=207)
    built = world.build()
    world.apply(built, add("a", "A"))
    stored = world.backend.load(world.profile["id"])
    [rec] = [r for r in stored["log"] if r["key"] == "a"]
    assert rec["closure"] == [built.transcripts[0].uid]  # one identifier, not the run's list
    got = MemoryAdmin(world.backend, now=lambda: NOW).dependents(uid(207), by=operator(tmp_path))
    assert [r["key"] for r in got["cited"]] == ["a"]


def test_the_window_is_max_runs_oldest_first_and_the_cursor_waits_for_the_report(tmp_path):
    world = World(tmp_path, profile(max_runs=2))
    for n in (3, 1, 2):
        world.run(n)
    built = world.build()
    assert shown(built) == ["run-1", "run-2"] and built.later == 1
    assert world.cursor() is None and world.build().transcripts == built.transcripts
    with pytest.raises(Exception, match="not an identifier this pack rendered"):
        world.apply(built, {**add("a", "A"), "sources": [uid(9)]})
    assert world.cursor() is None
    world.apply(built, add("a", "A"))
    assert world.cursor() == "2026-01-15T10:02:00.500000Z"
    after = world.build()
    assert shown(after) == ["run-3"] and after.cursor == world.cursor()
    assert CURSOR_KEY not in after.pack["text"]


def test_runs_that_ended_at_one_instant_are_each_read_once(tmp_path):
    world = World(tmp_path, profile(max_runs=2))
    for n in (1, 2, 3, 4):  # a restart sweep stamps one time on every job it ends
        world.run(n, finished="2026-01-15T10:30:00Z")
    first = world.build()
    assert shown(first) == ["run-1", "run-2"]
    world.apply(first, add("a", "A"))
    assert shown(world.build()) == ["run-3", "run-4"]


@pytest.mark.parametrize(
    "missing, reason",
    [("records", "session-not-bound"), ("pack.json", "no-pack")],
)
def test_a_run_not_ready_yet_is_waited_for_and_then_left_out(world, missing, reason):
    world.run(1)
    world.job(2)
    world.files(2)
    if missing != "records":
        world.record(2, tool_output="output 2")
        (world.runs / "run-2" / missing).rename(world.tmp / "held")
    world.run(3)
    built = world.build()
    assert shown(built) == ["run-1"] and built.dropped.waiting == reason
    assert not built.dropped.runs and built.later == 2
    world.apply(built, add("a", "A"))
    assert shown(world.build()) == []
    late = world.build(at=LATER)  # waited long enough: passed over, or shown without records
    if missing == "records":
        assert shown(late) == ["run-2", "run-3"] and not late.dropped.runs
        assert json.loads(late.transcripts[0].content)["unbound"] is True
    else:
        assert shown(late) == ["run-3"] and late.dropped.runs == {reason: 1}
    if missing == "records":
        world.record(2, tool_output="output 2")
    else:
        (world.tmp / "held").rename(world.runs / "run-2" / missing)
    assert shown(world.build()) == ["run-2", "run-3"]


def test_the_job_rows_read_are_bounded_after_the_cursor(world, monkeypatch):
    for n in (1, 5, 6):
        world.job(n)
    monkeypatch.setattr(tr, "MAX_ROWS", 2)
    with pytest.raises(AgentError, match="more than 2"):
        tr.read_jobs(world.jobs, "reader", None)
    got = tr.read_jobs(world.jobs, "reader", "2026-01-15T10:05:00.500000Z")
    assert [r.run_id for r in got] == ["run-6"]


def test_a_run_folder_that_is_a_link_is_not_followed(world):
    world.run(1)
    (world.runs / "run-1").rename(world.tmp / "elsewhere")
    (world.runs / "run-1").symlink_to(world.tmp / "elsewhere")
    assert world.build(at=LATER).dropped.runs == {"no-pack": 1}


def test_a_knowledge_item_retracted_by_its_graph_id_is_not_shown(world, tmp_path):
    def knows(n, name):
        world.run(n)
        where = world.runs / f"run-{n}"
        pack = json.loads((where / "pack.json").read_text())
        pack["provenance"]["knowledge"] = [
            {"id": name, "digest": "sha256:" + f"{n}" * 64, "tlp": "clear"}
        ]
        (where / "pack.json").write_text(json.dumps(pack))
        (where / "report.json").write_text(json.dumps({"pack_id": digest_of(pack)}))

    knows(1, "technique:T0001")
    knows(2, "technique:T9999")
    first = world.build()
    assert shown(first) == ["run-1", "run-2"]
    world.apply(first, {**add("a", "A"), "sources": [first.transcripts[1].uid]})
    admin = MemoryAdmin(world.backend, now=lambda: NOW)
    who = operator(tmp_path)
    plan = admin.dependents("technique:T9999", by=who)
    assert [r["key"] for r in plan["cited"]] == ["a"]  # the exposure holds the graph id too
    admin.retract("technique:T9999", "poisoned", by=who, confirm=plan["confirm"])
    knows(3, "technique:T9999")  # a later run that rendered it
    built = world.build()
    assert shown(built) == [] and built.dropped.runs == {"denied": 1}


@pytest.mark.skipif(
    sys.version_info < (3, 12), reason="Connection.setconfig is not available before Python 3.12"
)
def test_a_query_only_reader_leaves_a_crashed_writers_log(tmp_path):
    live, crashed = tmp_path / "live.db", tmp_path / "crashed.db"
    with sqlite3.connect(live) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE t(x)")
        db.commit()
        db.execute("INSERT INTO t VALUES (1)")
        db.commit()
        for end in ("", "-wal"):
            shutil.copy(f"{live}{end}", f"{crashed}{end}")
    db.close()
    before = crashed.read_bytes(), (tmp_path / "crashed.db-wal").read_bytes()
    with transaction(crashed, query_only=True) as con_:
        assert con_.execute("SELECT x FROM t").fetchone() == (1,)
    assert (crashed.read_bytes(), (tmp_path / "crashed.db-wal").read_bytes()) == before


def test_a_run_that_is_left_out_does_not_count_against_max_runs(tmp_path):
    world = World(tmp_path, profile(max_runs=1))
    world.job(1, shadow=1)
    world.run(2)
    assert shown(world.build()) == ["run-2"]


def test_the_runs_stop_at_the_characters_a_pass_holds(world, monkeypatch):
    monkeypatch.setattr(con, "PASS_CHARS", 900)
    monkeypatch.setattr(con, "TRANSCRIPT_CHARS", 500)
    for n in (1, 2, 3):
        world.run(n, out=f"{n}" * 600)
    built = world.build()
    assert shown(built) == ["run-1"] and built.later == 2
    assert built.pack["transcripts"][0]["truncated"] is True  # cut: never the only cite
    assert built.pack["truncations"] == []


def test_three_refusals_of_one_window_page_once():
    state, said = Stuck(), []
    for _ in range(5):
        state, what = after_pass(state, "w1", applied=False)
        said.append(what)
    assert said == [None, None, "page", None, None]
    state, what = after_pass(state, "w1", applied=True)
    assert (state, what) == (Stuck(), "recover")
    assert after_pass(Stuck("w1", 3), "w2", applied=False) == (Stuck("w2", 1), "recover")
    state, what = after_pass(Stuck("w1", 2), "w2", applied=False)  # another window starts again
    assert (state, what) == (Stuck("w2", 1), None)
    assert after_pass(Stuck("w1", 2), "w1", applied=True) == (Stuck(), None)


def test_a_hypothesis_ttl_longer_than_retention_is_refused(world):
    world.run(1)
    with pytest.raises(AgentError, match="longer than the activity store keeps"):
        world.build(retention_days=13)
    assert world.build(retention_days=14).transcripts


def test_platform_scopes_are_never_in_a_pass_memory_block(tmp_path):
    world = World(tmp_path, profile(platform=("ledger-x",)))
    world.store.apply_updates(
        world.profile,
        [{"scope": "ledger-x", "op": "add", "key": "p", "value": "PLATFORM-VALUE"}],
        unchecked=True,
    )
    world.run(1)
    built = world.build()
    world.apply(built, add("a", "A-VALUE"))
    world.run(2)
    again = world.build()
    assert "A-VALUE" in again.pack["text"] and "PLATFORM-VALUE" not in again.pack["text"]
    assert [(e["scope"], e["key"]) for e in again.pack["memory"]] == [("analyst", "a")]


@pytest.mark.parametrize(
    "spoil, reason",
    [
        ("shadow", "shadow"),
        ("no pack", "no-pack"),
        ("linked pack", "no-pack"),
        ("no report", "no-report"),
        ("another report", "report-mismatch"),
        ("another profile", "other-profile"),
        ("own pass", "own-pass"),
    ],
)
def test_a_run_that_cannot_be_read_is_left_out_and_counted(world, spoil, reason):
    world.run(1, shadow=int(spoil == "shadow"))
    where = world.runs / "run-1"
    pack = json.loads((where / "pack.json").read_text())
    if spoil == "no pack":
        (where / "pack.json").unlink()
    elif spoil == "linked pack":
        (where / "pack.json").rename(where / "real.json")
        (where / "pack.json").symlink_to(where / "real.json")
    elif spoil == "no report":
        (where / "report.json").unlink()
    elif spoil == "another report":
        (where / "report.json").write_text(json.dumps({"pack_id": "sha256:" + "0" * 64}))
    elif spoil == "another profile":
        pack["profile"]["id"] = "profile:zulu"
        (where / "pack.json").write_text(json.dumps(pack))
    elif spoil == "own pass":
        pack["purpose"] = "consolidate"
        (where / "pack.json").write_text(json.dumps(pack))
    built = world.build(at=LATER)
    assert built.dropped.runs == {reason: 1}
    assert built.pack is None and not built.transcripts


def test_runs_that_share_a_session_are_left_out(world):
    world.run(1, session="s-1")
    world.run(2, session="s-1")
    world.run(3)
    built = world.build()
    assert shown(built) == ["run-3"] and built.dropped.runs == {"session-shared": 2}
    assert "output 1" not in built.pack["text"]


@pytest.mark.parametrize(
    "other",
    [{"state": "running"}, {"agent": "reader-shadow", "shadow": 1}, {"agent": "zulu"}],
    ids=["running", "shadow", "another agent"],
)
def test_a_session_any_other_job_row_names_is_shared(world, other):
    world.run(1, session="s-1")
    world.job(2, session="s-1", **other)
    built = world.build()
    assert built.dropped.runs == {"session-shared": 1} and built.pack is None


def test_only_the_profiles_own_finished_runs_after_the_cursor_are_read(world):
    world.run(1, agent="zulu")
    world.run(2, state="running")
    world.run(3)
    assert world.build().after_cursor == 1


def test_records_past_retention_are_not_read(world):
    world.run(1)
    with sqlite3.connect(world.activity) as db:  # not yet purged, but past retention
        db.execute("UPDATE detail SET received = ?", ((NOW - timedelta(days=15)).timestamp(),))
    built = world.build()
    assert "output 1" not in built.pack["text"]
    assert built.pack["transcripts"][0]["truncated"] is True


def cli(world, tmp_path, monkeypatch, *extra):
    agents = tmp_path / "agents.yml"
    agents.write_text("store: activity.db\n")
    monkeypatch.setattr(con, "load_verified_profile", lambda *a: world.profile)
    monkeypatch.setattr("homelabnext.agent.cli._policy", lambda p: None)
    monkeypatch.setattr("homelabnext.agent.cli._lock", lambda p: None)
    argv = ["agent", "memory", "consolidate", "p.json", "--policy", "x", "--lock", "x"]
    argv += ["--state", str(tmp_path / "memory.json")]
    argv += ["--deny", str(tmp_path / "memory-deny.json"), "--jobs", str(world.jobs)]
    argv += ["--runs", str(world.runs), "--agents", str(agents), "--spool", str(world.spool)]
    from homelabnext.cli import main

    return main([*argv, *extra])


def files_of(path):
    return {str(p): p.read_bytes() for p in path.rglob("*") if p.is_file()}


def test_the_dry_run_prints_counts_and_writes_nothing(world, tmp_path, monkeypatch, capsys):
    world.run(1, out="SECRET-LOOKING-NOTE")
    world.job(2, shadow=1)
    monkeypatch.setattr(con, "datetime", type("D", (), {"now": staticmethod(lambda tz: NOW)}))
    before = files_of(tmp_path)
    assert cli(world, tmp_path, monkeypatch, "--dry-run") == 0
    out = capsys.readouterr().out
    got = json.loads(out)
    assert got["runs_shown"] == 1 and got["runs_left_out"] == {"shadow": 1}
    assert got["through"] == "2026-01-15T10:01:00.500000Z" and got["dry_run"] is True
    assert "SECRET-LOOKING-NOTE" not in out
    after = files_of(tmp_path)
    after.pop(str(tmp_path / "agents.yml"))
    assert {k: v for k, v in after.items() if not k.endswith(("-wal", "-shm", ".lock"))} == {
        k: v for k, v in before.items() if not k.endswith(("-wal", "-shm", ".lock"))
    }


@pytest.mark.parametrize(
    "at, also_shown, said",
    [(LATER, False, True), (LATER, True, False), (NOW, False, True)],
    ids=["left out", "one shown", "waited for"],
)
def test_the_dry_run_says_when_every_run_has_no_pack(
    world, tmp_path, monkeypatch, capsys, at, also_shown, said
):
    world.run(1)
    (world.runs / "run-1" / "pack.json").unlink()
    if also_shown:
        world.run(2)
    monkeypatch.setattr(con, "datetime", type("D", (), {"now": staticmethod(lambda tz: at)}))
    assert cli(world, tmp_path, monkeypatch, "--dry-run") == 0
    got = capsys.readouterr()
    counted = json.loads(got.out)
    assert counted["waiting_for"] == ("no-pack" if at == NOW else None)
    assert ("every run was left out (no-pack)" in got.err) is said


def test_without_dry_run_a_pass_needs_the_controller_and_the_sources(
    world, tmp_path, monkeypatch, capsys
):
    assert cli(world, tmp_path, monkeypatch) == 2
    assert "--config and --sources" in capsys.readouterr().err


@pytest.mark.parametrize("changes", [1, 3], ids=["once", "every time"])
def test_a_store_that_changes_while_it_is_read_is_read_again_then_given_up(
    world, monkeypatch, changes
):
    world.run(1)
    world.job(2, shadow=1)
    real, reads = tr._absent, []

    def absent(con, via):  # asked once at the start of every read
        reads.append(via)
        if len(reads) <= changes:
            os.utime(world.activity, ns=(len(reads), len(reads)))
        return real(con, via)

    monkeypatch.setattr(tr, "_absent", absent)
    if changes < tr.READ_TRIES:
        built = world.build()
        assert shown(built) == ["run-1"] and built.dropped.runs == {"shadow": 1}
    else:
        with pytest.raises(AgentError, match="changed while it was read"):
            world.build()
    assert len(reads) == min(changes + 1, tr.READ_TRIES)
