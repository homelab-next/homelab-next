# SPDX-License-Identifier: Apache-2.0
"""What a memory pass did (ADR-0050 plan step 7): the store's counts, the size ratio, the event
``agent.memory.consolidated`` that ``hnx agent run report`` builds, keeps and sends, and that no
key or value of an entry is in it."""

import argparse
import json
from datetime import timedelta

import pytest
from agent_support import item, labelled_pack, library, spec, uid, verified
from test_agent_memory_consolidation import T0, World, up
from test_agent_memory_pass import NOW
from test_agent_run_pack import MARK, RUN, PassSite
from test_agent_run_report import Run as Ordinary
from test_agent_run_report import hand_in, marked, update

from homelabnext.agent import compile_profile, memory, memory_report, run_report
from homelabnext.agent.memory import InMemoryBackend
from homelabnext.events.envelope import event_problems
from homelabnext.events.forwarder import FakeForwarderServer

WORD = "zebrafish"
REPORT_AT = NOW + timedelta(minutes=5)


@pytest.fixture(autouse=True)
def _trusted(monkeypatch, tmp_path):
    from homelabnext.agent import memory_index

    monkeypatch.setattr(memory_index, "_TRUST_ABOVE", tmp_path.parent)
    monkeypatch.setattr(memory_index, "_ROOT_OWNERS", frozenset({0, __import__("os").geteuid()}))


@pytest.fixture
def world():
    return World(InMemoryBackend())


def counts(world, *, applied=True, pack_id=None, prof=None):
    return world.store.pass_counts(prof or world.profile, pack_id or world.pass_id, applied=applied)


def consolidate(world, *updates, **kw):
    """A pass, remembering its pack's hash and recording its time as a run report's pass does."""
    transcripts = kw.pop("transcripts", None) or [world.transcript()]
    cite = [transcripts[0][1]["uid"]]
    batch = [dict(u, sources=u.get("sources") or cite) for u in updates]
    pack, world.pass_id = world.pass_pack(
        transcripts, run={"run_id": "c" * 32, "lane": "real", "report_mark": MARK,
                          "purpose": "consolidate",
                          "grants": {"toolsets": [], "servers": []}}, **kw
    )  # fmt: skip
    world.clock.tick()
    return world.store.apply_updates(world.profile, batch, pack=pack, pack_hash=world.pass_id)


# ------------------------------------------------------------ the counts


def test_the_counts_per_reason_and_the_suggestions_and_pending(world):
    for key in ("a", "b", "c"):
        world.run(up("add", key, key.upper(), [uid(1)]))
    consolidate(
        world,
        up("verify", "a", reason="confirmed", expect=world.rev("a")),
        up("replace", "b", "B2", reason="corrected", expect=world.rev("b")),
        up("retire", "c", reason="duplicate", expect=world.rev("c")),
        up("add", "d", "D", reason="merged"),
    )
    got = counts(world)
    assert got["reasons"] == {"confirmed": 1, "corrected": 1, "duplicate": 1, "merged": 1}
    assert (got["suggested"], got["pending"], got["expired"]) == (2, 0, 0)
    consolidate(world, world.same("a", "promoted", kind="fact"))
    got = counts(world)
    assert (got["reasons"], got["suggested"], got["pending"]) == ({"promoted": 1}, 0, 1)


def test_an_operators_decision_is_not_counted_as_the_passes(world, tmp_path):
    world.run(up("add", "a", "A", [uid(1)]))
    consolidate(world, up("retire", "a", reason="contradicted", expect=world.rev("a")))
    before = counts(world)["reasons"]
    world.review(tmp_path, approve=world.review(tmp_path))
    assert counts(world)["reasons"] == before == {"contradicted": 1}


def test_a_refused_pass_has_no_updates_of_its_own(world):
    world.run(up("add", "a", "A", [uid(1)]))
    consolidate(world, up("verify", "a", reason="confirmed", expect=world.rev("a")))
    got = counts(world, applied=False)
    assert (got["reasons"], got["suggested"], got["expired"]) == ({}, 0, 0)
    assert got["headroom"] == counts(world)["headroom"]


def test_what_expired_with_the_pass_is_counted(world):
    world.run(up("add", "old", "v", [uid(1)]))
    world.clock.tick(days=15)
    world.later()
    consolidate(world, up("add", "new", "v", reason="corrected"))
    assert world.entry("old")["status"] == "retired"
    assert counts(world)["expired"] == 1


def test_headroom_is_the_records_left_under_each_scopes_cap(world):
    cap = memory.record_cap(world.profile, "analyst")
    world.run(up("add", "a", "A", [uid(1)]))
    world.run(up("replace", "a", "B", [uid(1)]))
    got = counts(world, applied=False, pack_id="none")["headroom"]
    assert got["analyst"] == cap - 2
    assert set(got) == set(world.profile["memory_scopes"])


def test_counts_and_ratio_leave_out_what_is_above_the_ceiling(world, tmp_path):
    world.index(tmp_path, "low", "L")
    pack, h = labelled_pack([item(2, "amber")], profile=world.profile)
    world.store.apply_updates(
        world.profile, [up("add", "high", "H", [uid(2)])], pack=pack, pack_hash=h
    )
    world.clock.tick()
    consolidate(world, up("replace", "high", "H2", reason="corrected", expect=world.rev("high")))
    assert counts(world)["reasons"] == {"corrected": 1}
    s = spec()
    s.update(
        memory_consolidation=dict(world.profile["memory_consolidation"]),
        tlp_ceiling="green",
        mcp=[],
    )
    low = verified(compile_profile(s, library(), roles={"main-reasoner": {"bindings": [
        {"backend": "svc:local"}]}}))  # fmt: skip
    got = counts(world, prof=low)
    assert (got["reasons"], got["suggested"]) == ({}, 0)
    assert got["size_ratio"] == {
        "index_bytes": 0, "source_bytes": 0, "partial": False, "unmeasured": 0
    }  # fmt: skip
    assert counts(world)["size_ratio"]["index_bytes"] == 1


def test_a_cited_note_and_transcript_are_measured_while_held(world, tmp_path, monkeypatch):
    blocks = memory._transcript_blocks
    monkeypatch.setattr(
        memory,
        "_transcript_blocks",
        lambda pack: {u: {**t, "bytes": 100} for u, t in blocks(pack).items()},
    )
    world.index(tmp_path, "a", "AB")
    size = counts(world, applied=False, pack_id="none")["size_ratio"]
    # the two passes' transcripts, 100 bytes each; the run's finding (its uid and its digest,
    # both cited) is of no known size
    assert size == {"index_bytes": 2, "source_bytes": 200, "partial": True, "unmeasured": 2}
    world.clock.tick(days=15)
    size = counts(world, applied=False, pack_id="none")["size_ratio"]
    assert size == {"index_bytes": 2, "source_bytes": 0, "partial": True, "unmeasured": 4}


# ------------------------------------------------------------ the ratio and the event


def test_the_ratio_counts_a_source_once_and_says_what_it_could_not_measure():
    sources = {"x": (30, None), "y": (10, T0 + timedelta(days=1)), "z": (99, T0)}
    got = memory_report.size_ratio([(4, ["x", "y"]), (6, ["x", "z", "w"])], sources, T0)
    assert got == {"index_bytes": 10, "source_bytes": 40, "partial": True, "unmeasured": 2}
    assert memory_report.ratio(got) == 0.25
    whole = memory_report.size_ratio([(4, ["x"])], sources, T0)
    assert (whole["partial"], whole["unmeasured"]) == (False, 0)


def test_there_is_no_ratio_where_nothing_was_measured():
    for rows in ([], [(5, ["gone"])]):
        assert memory_report.ratio(memory_report.size_ratio(rows, {}, T0)) is None


EMPTY = {"reasons": {}, "suggested": 0, "pending": 0, "expired": 0, "headroom": {},
         "size_ratio": {"index_bytes": 0, "source_bytes": 0, "partial": False, "unmeasured": 0}}  # fmt: skip


def built(kind=None, left_out=()):
    return memory_report.build(
        profile_id="profile:reader", run_id=RUN, trace_id=None, counts=EMPTY, left_out=left_out,
        refusal=kind, time="2026-01-15T10:00:00Z",
    )  # fmt: skip


@pytest.mark.parametrize("kind", memory_report.REFUSALS)
def test_each_refusal_class_counts_under_its_own_name(kind):
    event = built(memory_report.refusal_class(kind))
    assert {k: n for k, n in event["data"]["refusals"].items() if n} == {kind: 1}
    assert event["tlp"] == "red" and event_problems(event) == []


def test_the_classes_the_event_lacks_are_schema_or_nothing():
    for kind in ("unreadable", "ambiguous", "secret", "mismatch"):
        assert memory_report.refusal_class(kind) == "schema"
    for kind in ("duplicate", "profile", None):
        assert memory_report.refusal_class(kind) is None


def test_dropped_transcripts_and_foreign_rows_come_from_the_pack_result():
    data = built(
        left_out=[
            {"section": "runs", "class": "denied", "count": 2},
            {"section": "runs", "class": "no-pack", "count": 7},
            {"section": "records", "class": "foreign", "count": 3},
            {"section": "runs", "class": "waiting"},
        ]
    )["data"]
    assert (data["dropped_transcripts"], data["foreign_rows"]) == (2, 3)


# ------------------------------------------------------------ run report


class Pass:
    """A pass's stored pack, and the report call that applies or refuses it."""

    def __init__(self, tmp):
        self.site = PassSite(tmp)
        self.tmp = tmp
        self.site.world.run(1, out=f"output {WORD}")
        assert self.site.pack()["status"] == "ready"
        self.pack = self.site.stored()
        self.result = json.loads((self.site.world.runs / RUN / "result.json").read_text())
        self.passes = tmp / "passes"
        self.passes.mkdir()

    def report(self, *updates, url=None, **over):
        answer = self.tmp / "answer"
        doc = {"status": "partial", "summary": "looked", "memory_updates": list(updates)}
        answer.write_text(f"<<<report {MARK}>>>\n{json.dumps(doc)}\n<<<end report {MARK}>>>\n")
        a = self.site.args
        events = argparse.Namespace(
            passes_dir=str(self.passes), forwarder=url, auth=None, secrets_dir=None,
            events_state=str(self.tmp / "sent.json"), event_source="svc:agent-memory",
        )  # fmt: skip
        request = {
            "run_id": RUN, "state": "done", "finished_at": "2026-01-15T11:00:00Z",
            "pack_id": self.result["pack_id"], "prompt_sha256": self.result["prompt_sha256"],
            **over,
        }  # fmt: skip
        return run_report.report_run(
            request, records=a["records"], now=lambda: REPORT_AT, answer=str(answer),
            report_file=None, profiles=a["profiles"], policy=a["policy"], lock=a["lock"],
            state=a["state"], deny=a["deny"], index_dir=a["index_dir"], events=events,
        )  # fmt: skip

    def good(self):
        cite = [self.pack["transcripts"][0]["uid"]]
        return up("add", f"{WORD}-key", f"{WORD} value", cite, reason="corrected")

    def kept(self):
        files = list(self.passes.iterdir())
        return json.loads(files[0].read_text()) if files else None

    def memory(self):
        return self.site.world.backend.load(self.site.world.profile["id"])


def test_an_applied_pass_tells_what_it_did_and_nothing_of_an_entry(tmp_path):
    made = Pass(tmp_path)
    with FakeForwarderServer() as server:
        assert made.report(made.good(), url=server.url)["state"] == "applied"
        (event,) = server.fake.accepted.values()
    assert event == made.kept() and event_problems(event) == []
    data = event["data"]
    assert data["reasons"]["corrected"] == 1 and sum(data["reasons"].values()) == 1
    assert (data["profile"], data["run_id"]) == (made.site.world.profile["id"], RUN)
    assert data["trace_id"] == made.result["trace_id"]
    assert not any(data["refusals"].values())
    assert WORD not in json.dumps(event)
    uid_ = made.pack["transcripts"][0]["uid"]
    held = made.memory()["exposure"][f"transcript:{uid_}"]
    section = next(s for s in made.pack["sections"] if s["name"] == "run-0000")
    assert held["bytes"] == len(section["text"].encode())


def test_a_refused_pass_tells_its_class(tmp_path):
    made = Pass(tmp_path)
    update = {**made.good(), "expect_rev": 7}
    out = made.report(update)
    assert (out["state"], out["class"]) == ("refused", "expect-rev")
    data = made.kept()["data"]
    assert {k: n for k, n in data["refusals"].items() if n} == {"expect-rev": 1}
    assert not any(data["reasons"].values()) and WORD not in json.dumps(data)


def test_a_send_that_fails_leaves_the_pass_applied_once(tmp_path, capsys, monkeypatch):
    made = Pass(tmp_path)
    monkeypatch.setattr(memory_report, "keep", lambda *a: (_ for _ in ()).throw(OSError(WORD)))
    with FakeForwarderServer(require_auth="nobody-sends-this") as server:
        first = made.report(made.good(), url=server.url)
        assert first["state"] == "applied"
        said = capsys.readouterr().err
        assert "not kept: OSError" in said and "not sent" in said and WORD not in said
        before = made.memory()
        assert made.report(made.good(), url=server.url) == first
        assert made.memory() == before and len(server.headers_seen) == 1


def test_a_build_that_fails_leaves_the_outcome(tmp_path, capsys, monkeypatch):
    made = Pass(tmp_path)
    monkeypatch.setattr(
        memory.MemoryStore, "pass_counts", lambda *a, **k: (_ for _ in ()).throw(KeyError(WORD))
    )
    assert made.report(made.good())["state"] == "applied"
    assert "not built: KeyError" in capsys.readouterr().err and made.kept() is None


def test_a_cancelled_pass_tells_nothing(tmp_path):
    made = Pass(tmp_path)
    made.report(made.good(), state="cancelled")
    assert made.kept() is None


def test_an_ordinary_runs_report_tells_nothing(tmp_path):
    made = Ordinary(tmp_path)
    made.answer.write_text("nothing")
    passes = tmp_path / "passes"
    passes.mkdir()
    out = made.report(marked(hand_in(update())), "--passes-dir", str(passes))
    assert out["state"] == "applied" and not list(passes.iterdir())


def test_the_command_refuses_a_forwarder_without_a_state_file(capsys):
    argv = [RUN, "--request", "r", "--forwarder", "https://events.example.com/events"]
    for name in ("profile", "policy", "lock", "state", "deny", "index-dir", "records"):
        argv += [f"--{name}", "x"]
    with pytest.raises(SystemExit):
        run_report.main(argv)
    assert "--events-state" in capsys.readouterr().err
