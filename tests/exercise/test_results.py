# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise score``, ``rule`` and ``propose`` from a record file, against an in-memory lake
and a SQLite stand-in for the engine the ``purple`` tables are written through."""

from __future__ import annotations

import fcntl
import json
import os
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext.detections.lint import lint_rules
from homelabnext.detections.runner import run_all
from homelabnext.exercise import cli as xcli
from homelabnext.exercise import propose, results
from homelabnext.exercise.record import RunRecord, StepRecord, write_record
from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.cli import fixture_schema
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
S = timedelta(seconds=1)
HOST = "range-a"
ROOT = Path(__file__).resolve().parents[2]
PROCESS = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas/process_activity.v1.json"


class Lake:
    sql_dialect = "json-text"

    def __init__(self):
        self.fake = FakeLake(
            [
                load_schemas()["detection_finding"],
                fixture_schema("raw_archive", ("agent_name", "decoder_name", "raw"), "time"),
                schema_from_json(json.loads(PROCESS.read_text())),
            ]
        )
        self.n = 0
        self.broken = False
        self.statements: list[str] = []

    def query(self, sql, params=None):
        self.statements.append(sql)
        if self.broken:
            raise LakeError("the engine said no")
        return self.fake.query(sql.replace('"lake"."soc".', ""), params)

    def _write(self, table, row):
        self.n += 1
        base = {"uid": f"u{self.n}"} | ({} if table == "raw_archive" else {"tlp": "green"})
        self.fake.write_batch(table, [base | row], idempotency_key=f"u{self.n}")

    def finding(self, at, techs=("T1033",), host=HOST, det="det:whoami"):
        self._write(
            "detection_finding",
            {
                "time": T0 + at * S, "class_uid": 2004, "category_uid": 2, "activity_id": 1,
                "severity_id": 3, "finding_uid": "r", "finding_title": "t", "detection_id": det,
                "attack_techniques": list(techs), "host_name": host,
                "metadata": {"version": "1.3.0", "product": "siem"},
            },
        )  # fmt: skip

    def raw(self, at, host=HOST):
        self._write("raw_archive", {"time": T0 + at * S, "agent_name": host, "raw": "x"})

    def process(self, at, cmd, host=HOST, path="/usr/bin/ps"):
        self._write(
            "process_activity",
            {
                "time": T0 + at * S, "class_uid": 1007, "category_uid": 1, "activity_id": 1,
                "severity_id": 1, "process_name": path.rsplit("/", 1)[-1], "process_path": path,
                "process_cmd_line": cmd, "host_name": host,
                "metadata": {"version": "1.3.0", "product": "siem"},
            },
        )  # fmt: skip


class Engine:
    """The ``purple`` tables in SQLite: the statements as written, with Trino's literals cut down."""

    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        for name, cols in results.TABLES.items():
            self.db.execute(f"CREATE TABLE {name} ({', '.join(c for c, _ in cols)})")

    def __call__(self, sql):
        if sql.startswith("CREATE "):
            return []
        sql = sql.replace('"lake"."purple".', "")
        sql = re.sub(r"CAST\(ARRAY\[(.*?)\] AS array\(varchar\)\)", r"json_array(\1)", sql)
        sql = re.sub(r"CAST\(NULL AS (timestamp\(6\) with time zone|\w+)\)", "NULL", sql)
        sql = sql.replace("TIMESTAMP '", "'").replace("BIGINT '", "0+'")
        return [dict(r) for r in self.db.execute(sql).fetchall()]

    def steps_of(self, run_id):
        return {
            r["step_no"]: r["verdict"] for r in self.rows("exercise_step") if r["run_id"] == run_id
        }

    def rows(self, table):
        return [dict(r) for r in self.db.execute(f"SELECT * FROM {table}").fetchall()]


def step(n, technique, start, command="ps", target=HOST):
    return StepRecord(
        n, "discovery", technique, f"a{n}", f"step {n}", target,
        T0 + start * S, T0 + (start + 30) * S, "success", command,
    )  # fmt: skip


@pytest.fixture
def world(tmp_path, monkeypatch):
    lake, engine = Lake(), Engine()
    monkeypatch.setattr(results, "getuser", lambda: "alice")
    monkeypatch.setattr(results, "open_lake", lambda settings: lake)
    monkeypatch.setattr(
        results,
        "open_store",
        lambda settings: results.ResultStore(engine, write="lake"),
    )
    config = tmp_path / "exercise.yml"
    config.write_text(
        yaml.safe_dump(
            {
                "lake": {
                    "domain": "example.com",
                    "warehouse": "lake",
                    "catalog": "lake",
                    "credential_file": str(tmp_path / "password"),
                }
            }
        )
    )
    steps = (
        step(1, "T1033", 0, "whoami"),
        step(2, "T1057", 1200, "ps"),
        step(3, "T1083", 2400, "ls", target="range-b"),
    )
    record = tmp_path / "run.json"
    write_record(
        RunRecord(
            "run-1", "range-basics", "0" * 64, "5.3.0", "op", "alice", T0, T0 + 3600 * S,
            (HOST, "range-b"), "passed", (), "finished", 3, steps,
        ),
        record,
    )  # fmt: skip
    lake.finding(10)
    lake.raw(1210)
    lake.raw(9000)  # the host is still sending after the windows
    args = ["--config", str(config)]

    class World:
        pass

    w = World()
    w.lake, w.engine, w.tmp, w.args, w.record = lake, engine, tmp_path, args, record
    w.score = lambda *more: xcli.main(["score", *args, "--record", str(record), *more])
    w.rule = lambda n, verdict, reason="seen in the console": xcli.main(
        ["rule", *args, "--run", "run-1", "--step", str(n), "--verdict", verdict,
         "--reason", reason]
    )  # fmt: skip
    w.propose = lambda: xcli.main(
        ["propose", *args, "--record", str(record), "--out", str(tmp_path / "out")]
    )
    return w


def verdicts(engine):
    return {r["step_no"]: r["verdict"] for r in engine.rows("exercise_step")}


def test_score_stores_one_verdict_per_step(world, capsys):
    assert world.score() == 0
    assert verdicts(world.engine) == {1: "caught", 2: "missed", 3: "blind"}
    (run,) = world.engine.rows("exercise_run")
    assert (run["kind"], run["tlp"], run["steps_missed"], run["steps_blind"]) == (
        "exercise", "red", 1, 1,
    )  # fmt: skip
    out = capsys.readouterr().out
    assert "det:whoami" in out and "1 caught, 0 seen_other, 1 missed, 1 blind" in out


def test_scoring_twice_replaces_the_rows_and_keeps_the_rulings(world, capsys):
    assert world.score() == 0
    assert world.rule(2, "caught") == 0
    world.lake.finding(1215, techs=("T1057",))  # a late finding
    other = results.ResultStore(world.engine, write="lake")
    other.insert("exercise_run", {"run_id": "run-2"})
    other.insert("exercise_step", {"run_id": "run-2", "step_no": 1, "verdict": "missed"})
    assert world.score() == 0
    assert [r["run_id"] for r in world.engine.rows("exercise_run")] == ["run-2", "run-1"]
    assert [r["run_id"] for r in world.engine.rows("exercise_step")].count("run-2") == 1
    assert len(world.engine.rows("exercise_step")) == 4
    assert world.engine.steps_of("run-1")[2] == "caught"
    assert len(world.engine.rows("exercise_ruling")) == 1
    assert "ruled caught by" in capsys.readouterr().out


def test_a_ruling_stands_beside_the_scorer_verdict(world, capsys):
    world.score()
    assert world.rule(2, "caught", "it's in the console'); DROP TABLE x; --") == 0
    capsys.readouterr()
    assert world.score("--json") == 0
    row = json.loads(capsys.readouterr().out)["steps"][1]
    assert row["verdict"] == "missed" and row["ruling"]["verdict"] == "caught"
    assert row["ruling"]["reason"] == "it's in the console'); DROP TABLE x; --"


def test_a_ruling_needs_a_scored_step(world):
    assert world.rule(1, "caught") == 2
    world.score()
    assert world.rule(9, "caught") == 2
    assert world.engine.rows("exercise_ruling") == []


def test_a_lake_that_cannot_be_read_gives_no_verdict_and_keeps_the_rows(world, capsys):
    world.score()
    before = world.engine.rows("exercise_step")
    world.lake.broken = True
    capsys.readouterr()
    assert world.score() == 100
    assert world.engine.rows("exercise_step") == before
    out = capsys.readouterr()
    assert out.out == "" and "nothing is judged" in out.err


def test_bad_input_is_exit_2(world):
    world.record.write_text("{}")
    assert world.score() == 2
    Path(world.args[1]).write_text("lake: {}")
    assert world.score() == 2


def test_control_characters_from_the_lake_are_not_stored(world):
    world.lake.finding(20, det="det:x\x1b[2J'quoted")
    world.score()
    (row,) = [r for r in world.engine.rows("exercise_step") if r["step_no"] == 1]
    assert "det:x[2J'quoted" in json.loads(row["detection_ids"])


def test_tables_are_made_in_their_own_namespace():
    ddl = results.ResultStore(lambda sql: [], write="lake").ddl()
    assert len(ddl) == 4 and all('"lake"."purple"' in s for s in ddl)


# ----------------------------------------------------------------------------- propose
def test_of_step_matches_the_command_and_not_a_longer_one():
    assert propose.of_step("/usr/bin/ps", "ps")
    assert propose.of_step("/bin/sh -c 'ps'", "ps")
    assert propose.of_step("date -u +%Y", 'date -u +"%Y"')
    assert not propose.of_step("ps aux", "ps")
    assert not propose.of_step("lsblk", "ls")
    assert not propose.of_step("x", "")


def test_a_miss_with_events_is_a_draft_rule_that_passes_the_runner(world, capsys):
    world.lake.process(1205, "ps")
    world.lake.process(-600, "systemctl status", path="/usr/bin/systemctl")
    world.score()
    capsys.readouterr()
    assert world.propose() == 0
    out = capsys.readouterr().out
    assert "lint and fixtures passed" in out and "step 3 T1083 blind: telemetry fix" in out
    assert "step 3 T1083 not measured, blind" in out and "before sharing" in out
    root = world.tmp / "out" / "run-1-step2"
    assert lint_rules(root) == [] and run_all(root).ok
    (rule,) = root.glob("sigma/discovery/*.yml")
    assert yaml.safe_load(rule.read_text())["status"] == "experimental"
    assert len(list(root.glob("fixtures/*/must_fire/*.json"))) == 1
    (quiet,) = root.glob("fixtures/*/must_not_fire/*.json")
    assert "systemctl" not in quiet.read_text() and "made-up" in quiet.read_text()
    assert world.propose() == 0  # a second time: nothing is overwritten
    assert "already there" in capsys.readouterr().out


def test_a_draft_that_also_fires_on_earlier_events_says_it_failed(world, capsys):
    world.lake.process(1205, "ps")
    world.lake.process(-600, "ps")
    world.score()
    assert world.propose() == 0
    assert "lint and fixtures FAILED" in capsys.readouterr().out
    assert "FALSE-POSITIVE" in (world.tmp / "out/run-1-step2/proposal.md").read_text()


def test_a_miss_with_no_event_of_the_step_is_a_telemetry_fix(world, capsys):
    world.lake.process(1205, "uptime", path="/usr/bin/uptime")
    world.score()
    assert world.propose() == 0
    root = world.tmp / "out/run-1-step2"
    assert "Telemetry fix" in (root / "proposal.md").read_text()
    assert not (root / "sigma").exists()


def test_a_ruling_decides_what_is_proposed(world, capsys):
    world.score()
    world.rule(2, "caught")
    world.rule(3, "not_run")
    capsys.readouterr()
    assert world.propose() == 0
    out = capsys.readouterr().out
    assert "not measured, not_run: ruled by alice" in out and "not every step" in out
    assert "nothing to propose" not in out
    assert not (world.tmp / "out").exists()


def test_propose_writes_nothing_to_the_lake(world):
    world.score()
    before = world.engine.db.total_changes
    world.propose()
    assert world.engine.db.total_changes == before


def test_all_measured_and_none_missed_says_nothing_to_propose(world, capsys):
    world.lake.raw(2410, host="range-b")
    world.lake.raw(9000, host="range-b")
    world.score()
    world.rule(2, "caught")
    world.rule(3, "caught")
    capsys.readouterr()
    assert world.propose() == 0
    assert "every step was measured" in capsys.readouterr().out


def test_a_rescore_after_the_events_are_gone_keeps_the_measurement(world, capsys):
    world.score()
    world.lake.fake = Lake().fake  # aged out: no finding, no event
    capsys.readouterr()
    assert world.score() == 0
    assert verdicts(world.engine) == {1: "caught", 2: "missed", 3: "blind"}
    assert "raw events are gone" in capsys.readouterr().out
    (first,) = [r for r in world.engine.rows("exercise_step") if r["step_no"] == 1]
    assert json.loads(first["detection_ids"]) == ["det:whoami"]
    assert world.score("--replace-measured") == 0
    assert verdicts(world.engine) == {1: "blind", 2: "blind", 3: "blind"}


def test_a_second_scorer_of_the_same_run_is_refused(world, capsys):
    lock = world.tmp / ".run-1.score.lock"
    with lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert world.score() == 1
    assert "another scorer" in capsys.readouterr().err
    assert world.engine.rows("exercise_step") == []


def test_step_rows_without_the_run_row_are_incomplete(world, capsys):
    world.score()
    world.engine.db.execute("DELETE FROM exercise_run")
    assert world.rule(1, "missed") == 2
    assert world.propose() == 100
    assert capsys.readouterr().err.count("incomplete") == 2
    assert world.score() == 0 and len(world.engine.rows("exercise_run")) == 1


def test_earlier_events_in_fixtures_only_when_the_rule_matches_and_redacted(world, capsys):
    world.lake.process(1205, "ps")
    world.lake.process(-700, "curl -u admin:hunter2 https://example.com")
    world.lake.process(-600, "ps")
    world.score()
    assert world.propose() == 0
    root = world.tmp / "out/run-1-step2"
    text = "".join(p.read_text() for p in root.rglob("*") if p.is_file())
    assert "hunter2" not in text and "matches 1 of 2 earlier" in text


@pytest.mark.parametrize(
    "line",
    [
        "tool --password Hunter2xyz run",
        "tool --api-key=Hunter2xyz",
        "curl -u admin:Hunter2xyz host",
        "git clone https://me:Hunter2xyz@example.com/r",
        "env DB_PASSWORD=Hunter2xyz ps",
        "tool " + "0123456789abcdef" * 2,
        "tool " + "aGVsbG8gd29ybGQ" + "Zm9vYmFyMTIz",
    ],
)
def test_redact(line):
    out = propose.redact(line)
    assert "REDACTED" in out
    for secret in ("Hunter2xyz", "0123456789abcdef", "aGVsbG8gd29ybGQ"):
        assert secret not in out


def test_redact_leaves_an_ordinary_line():
    for line in ("ps aux", "ls /usr/lib/x86_64-linux-gnu/security", "date -u +%Y-%m-%dT%H:%M:%SZ"):
        assert propose.redact(line) == line


@pytest.mark.parametrize(
    "command",
    ["printf 'a\\nb'\nps", "printf\ta", "printf \x07", "printf " + "a" * 1200],
    ids=["newline", "tab", "control", "long"],
)
def test_no_rule_is_drafted_that_would_not_match_the_real_event(world, capsys, command):
    rec = json.loads(world.record.read_text())
    rec["steps"][1]["command"] = command
    world.record.write_text(json.dumps(rec))
    world.lake.process(1205, command)
    world.score()
    assert world.propose() == 0
    assert "no rule drafted" in capsys.readouterr().out
    root = world.tmp / "out/run-1-step2"
    assert "No rule drafted" in (root / "proposal.md").read_text()
    assert not (root / "sigma").exists() and not (root / "fixtures").exists()


def test_a_proposal_is_owner_only_and_says_what_holds_the_command(world):
    world.lake.process(1205, "ps")
    world.score()
    old = os.umask(0o022)
    try:
        assert world.propose() == 0
    finally:
        os.umask(old)
    root = world.tmp / "out/run-1-step2"
    for path in [root, *root.rglob("*")]:
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600), path
    text = (root / "proposal.md").read_text()
    assert "Owner-only" in text and "must_fire" in text and "as it ran" in text


def test_the_proposal_of_a_ruled_step_quotes_the_ruling(world):
    world.score()
    world.rule(3, "blind", "the sensor was being replaced")
    assert world.propose() == 0
    text = (world.tmp / "out/run-1-step3/proposal.md").read_text()
    assert "the sensor was being replaced" in text and "sent no raw event" not in text


def test_a_process_just_before_the_start_is_part_of_the_step(world):
    world.lake.process(1197, "ps")  # inside clock_slack_s of the start at 1200
    world.score()
    assert world.propose() == 0
    assert list((world.tmp / "out/run-1-step2").glob("sigma/discovery/*.yml"))


@pytest.mark.parametrize(
    "line",
    [
        "tool --password 'Hunter2 xyz' run",
        'tool --token="Hunter2 xyz"',
        "mysql -u root -pHunter2 db",
        "mariadb -h db.example.com -pHunter2",
        "mysqldump -pHunter2 --all-databases",
        "sshpass -pHunter2 ssh host.example.com",
        "sshpass -p Hunter2 ssh host.example.com",
        "redis-cli -a Hunter2 ping",
        "curl -uadmin:Hunter2 host",
        "curl -Su admin:Hunter2 host",
        "curl -u 'admin:Hunter2 xyz' host",
        "git clone https://Hunter2@example.com/r",
        "smbclient -U alice%Hunter2 //host/share",
        "smbclient -U 'alice%Hunter2 xyz' //host/share",
    ],
)
def test_redact_finds_the_usual_password_forms(line):
    out = propose.redact(line)
    assert "REDACTED" in out and "Hunter2" not in out and "xyz" not in out
