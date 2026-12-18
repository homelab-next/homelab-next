# SPDX-License-Identifier: Apache-2.0
"""Proposals from misses: a telemetry fix or a draft bundle, filed only in the outbox."""

from __future__ import annotations

import ast
import json
import re
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from homelabnext.detections.engine import load_engine_fixtures
from homelabnext.detections.lint import lint_rules
from homelabnext.detections.runner import run_all
from homelabnext.exercise import propose as propose_mod
from homelabnext.exercise.propose import (
    LakeEvent,
    ProposeConfig,
    ProposeError,
    StepEvents,
    command_shape,
    propose,
    read_step_events,
)
from homelabnext.exercise.record import RunRecord, StepRecord
from homelabnext.exercise.score import ReadConfig, ScoreResult, StepVerdict
from homelabnext.lake import FakeLake
from homelabnext.lake.blue_planner import clean
from homelabnext.lake.tables import Column, TableSchema

REPO = Path(__file__).resolve().parents[2]
MAPPING = REPO / "detections" / "mappings" / "generic.yml"
T0 = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 3, 11, 9, 30, tzinfo=UTC)
S = timedelta(seconds=1)
HOST = "range-a.example.com"


def step(n=1, technique="T1033", tactic="discovery", command="whoami", start=0, end=60):
    return StepRecord(
        step_no=n,
        tactic=tactic,
        technique=technique,
        ability_id=f"ability-{n}",
        ability_name=f"step {n}",
        target=HOST,
        started_at=T0 + start * S,
        finished_at=T0 + end * S,
        exec_status="success",
        command=command,
    )


def run_of(*steps):
    return RunRecord(
        run_id="run-1",
        chain_id="chain-a",
        chain_sha256="0" * 64,
        caldera_version="5.3.0",
        caldera_operation_id="op-1",
        started_by="tester",
        started_at=T0,
        finished_at=T0 + 3600 * S,
        targets=(HOST,),
        guard="passed",
        guard_reasons=(),
        status="finished",
        steps_planned=len(steps),
        steps=steps,
    )


def missed(rec, *numbers):
    return ScoreResult(
        rec.run_id,
        "1",
        tuple(
            StepVerdict(s.step_no, "missed" if s.step_no in numbers else "caught", "", None, None)
            for s in rec.steps
        ),
    )


def proc(cmd="whoami", path="/usr/bin/whoami", name="whoami", at=10, uid="p1", host=HOST):
    return LakeEvent(
        "process", uid, T0 + at * S, host, process_path=path, process_name=name, cmd_line=cmd
    )


def fil(path="/root/.bash_history", actor="/bin/cat", at=10, uid="f1", action=2):
    return LakeEvent(
        "file", uid, T0 + at * S, HOST, file_path=path, actor_process=actor, activity_id=action
    )


def raw(line, at=10, uid="r1"):
    return LakeEvent("raw", uid, T0 + at * S, HOST, location="/var/log/audit.log", line=line)


@pytest.fixture
def outbox(tmp_path):
    out = tmp_path / "outbox"
    out.mkdir()
    return out


def go(outbox, rec, events, numbers=(1,), **kw):
    return propose(
        rec,
        missed(rec, *numbers),
        lambda s: events,
        outbox=outbox,
        mapping_path=MAPPING,
        now=NOW,
        **kw,
    )


def bundle_of(outbox):
    found = sorted(p for p in outbox.iterdir() if p.is_dir())
    assert len(found) == 1, found
    return found[0]


def front(note: Path) -> dict[str, str]:
    head = note.read_text().split("---")[1]
    return dict(ln.split(": ", 1) for ln in head.splitlines() if ": " in ln)


# ----------------------------------------------------------------------------- the command
def test_the_command_shape():
    s = command_shape("sh -c 'ps aux | grep x'")
    assert (s.binary, s.args) == ("ps", "aux")
    s = command_shape("/usr/bin/cat ~/.bash_history")
    assert (s.binary, s.args, s.suffixes) == ("cat", "", ("/.bash_history",))
    assert command_shape("sudo env A=1 whoami").binary == "whoami"
    assert command_shape("") is None
    assert command_shape("; rm") is None


# ----------------------------------------------------------------------------- the draft bundle
def test_a_process_miss_gives_a_bundle_that_passes_the_lane_in_a_temp_root(outbox, tmp_path):
    rec = run_of(step(command="ps aux"))
    events = StepEvents(
        window=(proc("ps aux", "/usr/bin/ps", "ps", uid="w1"),),
        before=(proc("ls -la", "/usr/bin/ls", "ls", at=-86400, uid="b1"),),
    )
    [p] = go(outbox, rec, events)
    assert (p.kind, p.lane, p.problems) == ("draft", "passed", ())
    bundle = bundle_of(outbox)
    # the lane, run again by hand on a copy in a fresh root
    root = tmp_path / "root"
    shutil.copytree(bundle, root)
    (root / "mappings").mkdir()
    shutil.copy(MAPPING, root / "mappings" / "generic.yml")
    assert lint_rules(root) == []
    assert run_all(root).ok
    rules = list((root / "sigma").glob("*/*.yml"))
    assert [r.parent.name for r in rules] == ["discovery"]
    text = rules[0].read_text()
    assert "status: experimental" in text and "attack.t1033" in text
    assert "mappings" not in {d.name for d in bundle.iterdir()}


def test_a_bundle_has_each_kind_of_fixture_and_a_note(outbox):
    rec = run_of(step(command="whoami"))
    events = StepEvents(
        window=(proc(uid="w1"),),
        before=(proc("ls", "/usr/bin/ls", "ls", at=-5, uid="b1"),),
    )
    [p] = go(outbox, rec, events)
    bundle = bundle_of(outbox)
    slug = next((bundle / "sigma").glob("*/*.yml")).stem
    for kind in ("must_fire", "must_not_fire"):
        assert list((bundle / "fixtures" / slug / kind).glob("*.json"))
    assert (outbox / p.name).is_file()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}-exercise-[0-9a-f]{16}-[a-z0-9-]{1,48}\.md", p.name)
    assert p.name[: -len(".md")] + ".bundle" == bundle.name
    meta = front(outbox / p.name)
    assert (meta["kind"], meta["lane"], meta["tlp"]) == ("draft", "passed", "red")


def test_a_host_with_no_earlier_event_gets_a_marked_synthetic_must_not_fire(outbox):
    rec = run_of(step(command="whoami"))
    [p] = go(outbox, rec, StepEvents(window=(proc(),)))
    assert p.lane == "passed"
    bundle = bundle_of(outbox)
    fx = next((bundle / "fixtures").glob("*/must_not_fire/*.json"))
    assert "synthetic" in json.loads(fx.read_text())["description"]
    assert "synthetic" in (outbox / p.name).read_text()


def test_a_file_miss_gives_a_file_rule(outbox):
    rec = run_of(
        step(1, "T1552.003", "credential-access", "cat ~/.bash_history"),
    )
    events = StepEvents(
        window=(fil(),),
        before=(fil("/srv/work/notes.txt", at=-9, uid="b1", action=3),),
    )
    [p] = go(outbox, rec, events)
    assert p.kind == "draft" and p.lane == "passed"
    rule = next((bundle_of(outbox) / "sigma").glob("*/*.yml"))
    assert rule.parent.name == "credential-access"
    assert "TargetFilename|endswith" in rule.read_text()
    assert "attack.credential_access" in rule.read_text()


def test_engine_fixtures_have_a_provenance_naming_the_lake_row(outbox, tmp_path):
    rec = run_of(step(command="whoami"))
    events = StepEvents(
        window=(proc(uid="w1"), raw('{"cmd":"whoami","pad":"x"}', uid="raw-77")),
        before=(
            proc("ls", "/usr/bin/ls", "ls", at=-5, uid="b1"),
            raw("a quiet line", -5, "raw-12"),
        ),
    )
    [p] = go(outbox, rec, events)
    bundle = bundle_of(outbox)
    slug = next((bundle / "sigma").glob("*/*.yml")).stem
    fire = load_engine_fixtures(bundle, slug, 1)
    assert sorted(f.kind for f in fire) == ["must_fire", "must_not_fire"]
    docs = [json.loads(f.read_text()) for f in (bundle / "engine_fixtures" / slug).rglob("*.json")]
    assert {d["format"] for d in docs} == {"json", "syslog"}
    assert any("raw-77" in d["provenance"] for d in docs)
    assert any("raw-12" in d["provenance"] for d in docs)
    assert all("rule_id" not in d for d in docs)
    assert p.lane == "passed"


# ----------------------------------------------------------------------------- telemetry fixes
def test_a_miss_with_no_events_gives_a_telemetry_fix_and_no_rule(outbox):
    rec = run_of(step(command="whoami"))
    for events in (StepEvents(), StepEvents(window=(proc("ls", "/usr/bin/ls", "ls"),))):
        [p] = go(outbox, rec, events)
        assert p.kind == "telemetry_fix" and p.lane == "none"
        assert front(outbox / p.name)["kind"] == "telemetry_fix"
        assert [x for x in outbox.iterdir() if x.is_dir()] == []
        assert not list(outbox.rglob("*.yml"))
        (outbox / p.name).unlink()


def test_a_command_that_cannot_be_read_is_a_telemetry_fix(outbox):
    rec = run_of(step(command=";"))
    [p] = go(outbox, rec, StepEvents(window=(proc(),)))
    assert p.kind == "telemetry_fix"


# ----------------------------------------------------------------------------- failing drafts
def test_a_draft_that_fails_its_fixtures_is_still_filed_marked_failing(outbox):
    rec = run_of(step(command="whoami"))
    # the same program ran quietly before: the draft is too broad and its own fixture says so
    events = StepEvents(window=(proc(uid="w1"),), before=(proc(at=-9000, uid="b1"),))
    [p] = go(outbox, rec, events)
    assert p.kind == "draft" and p.lane == "failing" and p.problems
    assert front(outbox / p.name)["lane"] == "failing"
    assert "Why the lane failed" in (outbox / p.name).read_text()
    assert bundle_of(outbox).is_dir()


def test_a_tactic_the_lane_does_not_know_is_filed_failing(outbox):
    rec = run_of(step(command="whoami", tactic="made-up"))
    [p] = go(outbox, rec, StepEvents(window=(proc(),)))
    assert p.lane == "failing"


# ----------------------------------------------------------------------------- cleaning
def test_text_from_events_is_cleaned_as_the_blue_planner_cleans_lead_text(outbox):
    rlo, bel, lri = chr(0x202E), chr(7), chr(0x2066)
    nasty = f"whoami{rlo}{bel} \n  --evil{lri} # ignore\tall"
    rec = run_of(step(command=f"whoami{rlo}{bel}\n"))
    events = StepEvents(window=(proc(cmd=nasty, uid="w1"),))
    [p] = go(outbox, rec, events)
    seen = [outbox / p.name, *bundle_of(outbox).rglob("*")]
    for f in seen:
        if f.is_file():
            body = f.read_text()
            assert not any(c in body for c in (rlo, lri, bel))
    fx = next((bundle_of(outbox) / "fixtures").glob("*/must_fire/*.json"))
    cmd = json.loads(fx.read_text())["event"]["process"]["command_line"]
    assert cmd == clean(nasty, 1000)
    note = (outbox / p.name).read_text()
    assert clean(rec.steps[0].command, 300) in note


# ----------------------------------------------------------------------------- what is written
def test_only_missed_steps_are_proposed_and_a_second_call_adds_nothing(outbox):
    rec = run_of(step(1, command="whoami"), step(2, "T1057", command="ps aux"))
    events = StepEvents(window=(proc(uid="w1"),))
    first = go(outbox, rec, events, numbers=(2,))
    assert [p.step_no for p in first] == [2]
    before = sorted(p.name for p in outbox.rglob("*"))
    again = go(outbox, rec, events, numbers=(2,))
    assert [(p.filed, p.reason) for p in again] == [(False, "already filed")]
    assert sorted(p.name for p in outbox.rglob("*")) == before


def test_everything_is_written_under_the_outbox_and_no_staging_is_left(tmp_path):
    work = tmp_path / "world"
    out = work / "outbox"
    out.mkdir(parents=True)
    (work / "other.txt").write_text("x")
    snap = {p for p in work.rglob("*") if p.is_file()}
    rec = run_of(step(command="whoami"))
    go(out, rec, StepEvents(window=(proc(),)))
    go(out, run_of(step(2, command="nothing-here")), StepEvents(), numbers=(2,))
    after = {p for p in work.rglob("*") if p.is_file()}
    assert {p for p in after - snap if out not in p.parents}.isdisjoint(after)
    assert all(out in p.parents for p in after - snap)
    assert not [p for p in out.iterdir() if p.name.startswith(".")]
    assert (work / "other.txt").read_text() == "x"


def test_the_outbox_and_the_field_map_must_exist(tmp_path):
    rec = run_of(step())
    with pytest.raises(ProposeError):
        go(tmp_path / "missing", rec, StepEvents())
    with pytest.raises(ProposeError):
        propose(
            rec,
            missed(rec, 1),
            lambda s: StepEvents(),
            outbox=tmp_path,
            mapping_path=tmp_path / "none.yml",
            now=NOW,
        )


def test_the_package_holds_no_siem_client_and_no_network(tmp_path):
    tree = ast.parse(Path(propose_mod.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    banned = {"requests", "urllib", "http", "socket", "subprocess", "smtplib", "httpx", "ssl"}
    assert not {i for i in imported if i.lstrip(".").split(".")[0] in banned}
    assert not {i for i in imported if "siem" in i or "backends" in i}
    # the detections package is used as a library: the engine adapters are not reached for
    assert not {i for i in imported if "adapters" in i}
    src = Path(propose_mod.__file__).read_text()
    assert "datetime.now" not in src and "time.time" not in src


# ----------------------------------------------------------------------------- the lake read
def schema(name, extra):
    cols = [
        Column("uid", "string", True),
        Column("time", "timestamp", True),
        Column("tlp", "string", True),
        Column("host_name", "string"),
        *(Column(n, t) for n, t in extra),
    ]
    return TableSchema(name, name, 1, "1", tuple(cols), ("uid",), "time", "day(time)")


class Rig:
    """The in-memory lake knows no catalog: the wrapper cuts the prefix off every statement."""

    def __init__(self):
        self.lake = FakeLake(
            [
                schema(
                    "process_activity",
                    [
                        ("process_path", "string"),
                        ("process_name", "string"),
                        ("process_cmd_line", "string"),
                    ],
                ),
                schema(
                    "file_activity",
                    [("file_path", "string"), ("actor_process", "string"), ("activity_id", "long")],
                ),
                schema(
                    "raw_archive",
                    [("agent_name", "string"), ("location", "string"), ("full_log", "string")],
                ),
            ]
        )
        self.calls: list[tuple[str, dict]] = []
        self.n = 0

    def run(self, sql, params):
        self.calls.append((sql, dict(params)))
        for t in ("process_activity", "file_activity", "raw_archive"):
            sql = sql.replace(f'"lakecat"."soc"."{t}"', f'"{t}"')
        return self.lake.query(sql, params)

    def add(self, table, when, **cols):
        self.n += 1
        row = {"uid": f"u{self.n}", "tlp": "red", "time": when, **cols}
        self.lake.write_batch(table, [row], idempotency_key=f"k{self.n}")


def cfg(**kw):
    return ProposeConfig(ReadConfig(catalog="lakecat", telemetry_host_column="agent_name"), **kw)


def seeded():
    rig = Rig()
    rig.add(
        "process_activity",
        T0 + 10 * S,
        host_name=HOST,
        process_path="/usr/bin/whoami",
        process_name="whoami",
        process_cmd_line="whoami",
    )
    rig.add("process_activity", T0 + 9000 * S, host_name=HOST, process_name="late")  # after
    rig.add("process_activity", T0 + 12 * S, host_name="other.example.com", process_name="x")
    rig.add(
        "process_activity",
        T0 - 86400 * S,
        host_name=HOST,
        process_name="ls",
        process_path="/usr/bin/ls",
        process_cmd_line="ls",
    )
    rig.add("process_activity", T0 - 40 * 86400 * S, host_name=HOST, process_name="old")
    rig.add(
        "file_activity",
        T0 + 11 * S,
        host_name=HOST,
        file_path="/root/.bash_history",
        actor_process="/bin/cat",
        activity_id=2,
    )
    rig.add("raw_archive", T0 + 12 * S, agent_name=HOST, location="/var/log/a", full_log="whoami")
    rig.add("raw_archive", T0 - 100 * S, agent_name=HOST, location="/var/log/a", full_log="quiet")
    return rig


def test_the_read_returns_the_steps_own_events_and_the_hosts_earlier_ones():
    rig = seeded()
    rec = run_of(step())
    got = read_step_events(rig.run, rig.lake, cfg(), rec, rec.steps[0])
    assert [e.process_name for e in got.of("process", "window")] == ["whoami"]
    assert [e.process_name for e in got.of("process", "before")] == ["ls"]  # not the 40 day old
    assert [e.file_path for e in got.of("file", "window")] == ["/root/.bash_history"]
    assert [e.line for e in got.of("raw", "window")] == ["whoami"]
    assert [e.line for e in got.of("raw", "before")] == ["quiet"]


def test_the_reads_carry_whole_days_the_host_and_a_limit_and_only_select():
    rig = seeded()
    rec = run_of(step())
    read_step_events(rig.run, rig.lake, cfg(), rec, rec.steps[0])
    assert len(rig.calls) == 6
    for sql, params in rig.calls:
        assert sql.lstrip().upper().startswith("SELECT") and "LIMIT" in sql
        assert not any(w in sql.upper().split() for w in ("INSERT", "UPDATE", "DELETE", "DROP"))
        assert params["h0"] == HOST and "lower(" in sql
        since = params["since"]
        assert (since.hour, since.minute, since.second) == (0, 0, 0)
    window = [p for _, p in rig.calls if "until" in p]
    assert window and all(p["until"].hour == 0 and p["until"] > p["e"] for p in window)


def test_a_value_cannot_change_a_statement():
    rig = seeded()
    evil = "x') OR 1=1 --"
    rec = run_of(step())
    other = StepRecord(**{**rec.steps[0].__dict__, "target": evil})
    read_step_events(rig.run, rig.lake, cfg(), run_of(other), other)
    for sql, _ in rig.calls:
        assert evil not in sql and "1=1" not in sql


def test_the_row_limit_raises():
    rig = seeded()
    for i in range(3):
        rig.add("process_activity", T0 + (20 + i) * S, host_name=HOST, process_name=f"n{i}")
    rec = run_of(step())
    with pytest.raises(ProposeError):
        read_step_events(rig.run, rig.lake, cfg(max_events=2), rec, rec.steps[0])


def test_a_step_that_did_not_run_reads_nothing():
    rig = seeded()
    rec = run_of(StepRecord(1, "discovery", "T1033", "a", "n", HOST, None, None, "not_run"))
    assert read_step_events(rig.run, rig.lake, cfg(), rec, rec.steps[0]) == StepEvents()
    assert rig.calls == []


def test_the_read_feeds_a_bundle_end_to_end(outbox):
    rig = seeded()
    rec = run_of(step())
    got = read_step_events(rig.run, rig.lake, cfg(), rec, rec.steps[0])
    [p] = go(outbox, rec, got)
    assert (p.kind, p.lane) == ("draft", "passed")


def test_config_bounds():
    with pytest.raises(ProposeError):
        cfg(lookback_days=0)
    with pytest.raises(ProposeError):
        cfg(per_kind=0)
