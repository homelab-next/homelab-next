# SPDX-License-Identifier: Apache-2.0
"""File changes that the site's own rollout explains get no points, and every failure leaves the
score as it is without the feature."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.lake.errors import LakeError
from homelabnext.risk import expected as ex
from homelabnext.risk.expected import (
    Change,
    ExpectedChangeConfig,
    expected_keys,
    read_applies,
    read_changes_sql,
    read_findings_sql,
)
from homelabnext.risk.intake import IntakeConfig
from homelabnext.risk.ledger import Ledger
from homelabnext.risk.report import explain, render_explain, top
from homelabnext.risk.run import backfill, run_once
from homelabnext.risk.settings import SettingsError, settings_from
from tests.risk.rig import DAY0, H, Lake, expected, settings

NOW = DAY0
SEEN = NOW - timedelta(hours=1)  # when the changes are reported
SHA = "a" * 64


def apply_line(host, started=None, finished=None, ident="run-1"):
    started = started or NOW - timedelta(hours=3)
    finished = finished or started + timedelta(minutes=20)
    return json.dumps(
        {
            "host": host,
            "started": started.isoformat(),
            "finished": finished.isoformat(),
            "id": ident,
        }
    )


@pytest.fixture
def ledger(tmp_path):
    return Ledger(tmp_path / "l.db")


def applies_file(tmp_path, *lines):
    path = tmp_path / "applies.jsonl"
    path.write_text("\n".join(lines) + "\n")
    return path


def cfg_with(tmp_path, **section):
    return settings(
        tmp_path, expected_change={"applies_file": str(tmp_path / "applies.jsonl"), **section}
    )


def world(hosts=("host-a", "host-b", "host-c")):
    lake = Lake()
    for h in hosts:
        lake.archive(h, NOW - timedelta(minutes=5))
    return lake


def run(cfg, ledger, lake, hosts=("host-a", "host-b", "host-c")):
    return run_once(cfg, ledger, lake, expected(*hosts), now=NOW)


def value(ledger, host, window=24):
    return ledger.snapshots(host, window)[-1].value


def stored(ledger):
    return {(o.entity, o.rule): o for o in ledger.observations(since=NOW - 30 * H, until=NOW + H)}


# ----------------------------------------------------------------------------- the rule, end to end
def test_the_same_change_on_two_applied_hosts_gets_no_points(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    result = run(cfg_with(tmp_path), ledger, lake)
    assert result.ok
    assert value(ledger, "host-a") == 0 and value(ledger, "host-b") == 0
    obs = stored(ledger)
    assert obs[("host-a", "siem:fim-1")].expected and obs[("host-b", "siem:fim-1")].expected
    assert result.summary["expected_change"]["observations"] == 2
    assert result.summary["expected_change"]["problems"] == []
    assert result.summary["expected_change"]["applies"]["accepted"] == 2


def test_the_same_run_without_the_section_scores_the_change(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    result = run(settings(tmp_path), ledger, lake)
    assert value(ledger, "host-a") > 0
    assert "expected_change" not in result.summary
    assert not any("file_activity" in q for q in lake.statements)
    assert not any(o.expected for o in stored(ledger).values())


def test_a_change_on_one_host_only_keeps_its_points(tmp_path, ledger):
    lake = world()
    lake.change("host-a", SEEN)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") > 0
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected


def test_two_hosts_but_one_without_an_apply_keeps_the_points(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("host-a"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") > 0 and value(ledger, "host-b") > 0


def test_one_unexplained_finding_in_the_hour_keeps_the_whole_observation(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    # the same rule, the same hour, a different title: no file row explains it
    lake.finding("host-a", SEEN + timedelta(minutes=2), rule="fim-1", title="something else")
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") > 0
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected
    assert stored(ledger)[("host-b", "siem:fim-1")].expected  # the other host is still explained
    assert value(ledger, "host-b") == 0


def test_a_different_hash_is_not_the_same_change(tmp_path, ledger):
    lake = world()
    lake.change("host-a", SEEN, sha="a" * 64)
    lake.change("host-b", SEEN, sha="b" * 64)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") > 0 and value(ledger, "host-b") > 0


def test_a_deletion_matches_another_deletion(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN, act=4, sha=None)
    lake.change("host-c", SEEN, act=3, sha=None)  # a change with no hash is not a deletion
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"), apply_line("host-c"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") == 0 and value(ledger, "host-b") == 0
    assert value(ledger, "host-c") > 0


def test_host_names_match_ignoring_case(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("HOST-A"), apply_line("Host-B"))
    run(cfg_with(tmp_path), ledger, lake)
    assert value(ledger, "host-a") == 0


def test_two_file_rows_with_one_host_time_and_title_must_all_be_expected(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    lake.change("host-a", SEEN, path="/etc/only-here")  # a second file row, and a second finding
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg_with(tmp_path), ledger, lake)
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected
    assert value(ledger, "host-a") > 0


def test_a_failing_file_query_changes_nothing_and_is_said(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    plain = run(settings(tmp_path), Ledger(tmp_path / "plain.db"), lake)
    lake.fail_file_activity = True
    result = run(cfg_with(tmp_path), ledger, lake)
    assert result.ok and result.exit_code == 0
    assert value(ledger, "host-a") == pytest.approx(
        Ledger(tmp_path / "plain.db").snapshots("host-a", 24)[-1].value
    )
    assert plain.ok
    problems = result.summary["expected_change"]["problems"]
    assert problems and "the engine said no" in problems[0]
    assert result.summary["expected_change"]["observations"] == 0


def test_a_row_limit_means_nothing_is_expected(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
        lake.change(h, SEEN, path="/etc/other")
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    result = run(cfg_with(tmp_path, max_rows=1), ledger, lake)
    assert result.ok and value(ledger, "host-a") > 0
    assert "not used" in result.summary["expected_change"]["problems"][0]


def test_a_missing_applies_file_is_counted_not_fatal(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    result = run(cfg_with(tmp_path), ledger, lake)
    assert result.ok and value(ledger, "host-a") > 0
    assert result.summary["expected_change"]["problems"] == ["the applies file is missing"]
    assert not any("file_activity" in q for q in lake.statements)  # nothing to explain with


def test_reading_an_hour_again_recomputes_its_mark(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    cfg = cfg_with(tmp_path)
    run(cfg, ledger, lake)  # no applies file yet
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg, ledger, lake)
    assert stored(ledger)[("host-a", "siem:fim-1")].expected
    applies_file(tmp_path, apply_line("host-a"))  # the evidence went away
    run(cfg, ledger, lake)
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected


def test_a_backfill_applies_the_rule(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    result = backfill(
        cfg_with(tmp_path), ledger, lake, expected("host-a", "host-b"), hours=30, now=NOW
    )
    assert result.ok
    assert stored(ledger)[("host-a", "siem:fim-1")].expected
    assert all(s.value == 0 for s in ledger.snapshots("host-a", 24))
    assert result.summary["expected_change"]["observations"] == 2


# ----------------------------------------------------------------------------- explain
def test_explain_lists_expected_lines_and_equals_the_snapshot(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    lake.finding("host-a", SEEN, rule="other", techs=("T1110",), title="a different rule")
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    cfg = cfg_with(tmp_path)
    run(cfg, ledger, lake)
    x = explain(ledger, cfg.score, "host-a")
    assert x.stored is not None and not x.differs and x.score.value == pytest.approx(x.stored)
    assert x.score.value > 0  # the unrelated rule still scores
    assert [e.rule for e in x.expected] == ["siem:fim-1"]
    text = render_explain(x)
    assert "expected change (no points)" in text
    assert "siem:fim-1  x1 findings" in text and '"File integrity: changed"' in text
    assert "siem:fim-1  " not in text.split("expected change (no points)")[0]  # not in the tree
    quiet = render_explain(explain(ledger, cfg.score, "host-b"))
    assert "the score is 0" in quiet and "expected change (no points)" in quiet
    assert top(ledger, cfg.score)["scores"][0]["recomputed_differs"] is False


def test_explain_is_as_before_when_nothing_is_expected(tmp_path, ledger):
    lake = world()
    lake.change("host-a", SEEN)
    run(settings(tmp_path), ledger, lake)
    assert "expected change" not in render_explain(
        explain(ledger, settings(tmp_path).score, "host-a")
    )


# ----------------------------------------------------------------------------- the pure parts
T = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)


def change(host, when=T, path="/etc/x", act=3, sha=SHA, msg="m"):
    return Change(host, when, path, act, sha, msg)


def applies_of(tmp_path, *lines, now=NOW):
    return read_applies(applies_file(tmp_path, *lines), now)


def cfg(tmp_path, **kw):
    return ExpectedChangeConfig(tmp_path / "applies.jsonl", **kw)


def test_the_margin_and_the_lag_boundaries(tmp_path):
    cf = cfg(tmp_path)
    start = T - timedelta(hours=1)
    ap = applies_of(tmp_path, apply_line("a", start, start + timedelta(minutes=10)), now=T)
    margin, lag = cf.margin, cf.lag
    finished = start + timedelta(minutes=10)
    assert ex.covered(ap, "a", start - margin, cf)  # exactly the margin before the start
    assert not ex.covered(ap, "a", start - margin - timedelta(seconds=1), cf)
    assert ex.covered(ap, "a", finished + lag, cf)  # exactly the lag after the end
    assert not ex.covered(ap, "a", finished + lag + timedelta(seconds=1), cf)
    assert not ex.covered(ap, "other", start, cf)


def test_the_same_change_must_be_seen_within_the_lag(tmp_path):
    cf = cfg(tmp_path)
    ap = applies_of(
        tmp_path,
        apply_line("a", T - timedelta(hours=2), T - timedelta(hours=1, minutes=40)),
        apply_line("b", T - timedelta(hours=2), T - timedelta(hours=1, minutes=40)),
        now=T,
    )
    a = change("a", T)
    assert expected_keys([a, change("b", T + cf.lag)], ap, cf) == set()  # b is not covered then
    ap2 = applies_of(
        tmp_path,
        apply_line("a", T - timedelta(hours=2), T - timedelta(hours=1)),
        apply_line("b", T + timedelta(hours=10), T + timedelta(hours=11)),
        now=T + timedelta(days=1),
    )
    near = T + timedelta(hours=12, minutes=59)
    far = T + timedelta(hours=13, minutes=1)
    assert expected_keys([a, change("b", near)], ap2, cf)  # 12h59 apart: within the lag
    assert expected_keys([a, change("b", T + cf.lag)], ap2, cf)  # exactly the lag
    assert expected_keys([a, change("b", far)], ap2, cf) == set()


def test_min_hosts_counts_distinct_hosts_and_includes_the_host(tmp_path):
    cf3 = cfg(tmp_path, min_hosts=3)
    lines = [apply_line(h, T - timedelta(hours=2), T - timedelta(hours=1)) for h in "abc"]
    ap = applies_of(tmp_path, *lines, now=T)
    two = [change("a"), change("b", T + timedelta(minutes=1))]
    three = [*two, change("c", T + timedelta(minutes=2))]
    assert expected_keys(two, ap, cf3) == set()
    assert len(expected_keys(three, ap, cf3)) == 3
    # one host twice is still one host
    assert (
        expected_keys([change("a"), change("a", T + timedelta(minutes=1))], ap, cfg(tmp_path))
        == set()
    )


def test_min_hosts_below_two_is_refused(tmp_path):
    with pytest.raises(ValueError):
        cfg(tmp_path, min_hosts=1)
    with pytest.raises(ValueError):
        ExpectedChangeConfig("relative/path")


def test_bad_future_reversed_and_long_apply_lines_are_counted(tmp_path):
    ok = apply_line("a")
    start = NOW - timedelta(hours=4)
    lines = [
        ok,
        "not json",
        "[1, 2]",
        json.dumps(
            {"host": "a", "started": "2026-03-01T10:00:00", "finished": "2026-03-01T10:10:00"}
        ),
        json.dumps({"host": "", "started": start.isoformat(), "finished": NOW.isoformat()}),
        json.dumps({"started": start.isoformat(), "finished": NOW.isoformat()}),
        json.dumps({"host": "a", "started": 5, "finished": 6}),
        json.dumps(
            {"host": "a", "started": start.isoformat(), "finished": NOW.isoformat(), "id": 7}
        ),
        apply_line("a", start, start - timedelta(minutes=1)),  # ends before it starts
        apply_line("a", start, NOW + timedelta(seconds=1)),  # ends in the future
        apply_line("a", NOW - timedelta(hours=8), NOW - timedelta(hours=1, minutes=59)),  # 6h01
        "x" * 5000,
    ]
    ap = applies_of(tmp_path, *lines)
    assert ap.accepted == 1 and ap.lines == len(lines)
    assert ap.bad == 8 and ap.refused == 3
    assert (
        apply_line("a", NOW - timedelta(hours=6), NOW)
        and applies_of(tmp_path, apply_line("a", NOW - timedelta(hours=6), NOW)).accepted == 1
    )  # exactly six hours, ending now: accepted


def test_an_oversized_file_is_read_from_its_end(tmp_path, monkeypatch):
    monkeypatch.setattr(ex, "MAX_FILE_BYTES", 1000)
    lines = [apply_line(f"h{i}", ident=f"r{i}") for i in range(40)]
    ap = applies_of(tmp_path, *lines)
    assert ap.truncated and 0 < ap.accepted < 40 and ap.bad == 0
    assert "h39" in ap.by_host and "h0" not in ap.by_host


def test_an_unreadable_applies_path_is_a_problem_not_an_error(tmp_path):
    ap = read_applies(tmp_path, NOW)  # a directory
    assert ap.problem and ap.accepted == 0
    assert read_applies(tmp_path / "nothing", NOW).problem == "the applies file is missing"


# ----------------------------------------------------------------------------- settings
def doc(tmp_path, **section):
    return {
        "lake": {
            "domain": "lake.example.com",
            "warehouse": "w",
            "catalog": "c",
            "credential_file": "/x",
        },
        "state_dir": str(tmp_path),
        "expected": str(tmp_path / "e.yml"),
        **({"expected_change": section} if section is not None else {}),
    }


def test_the_section_is_optional_and_strict(tmp_path):
    base = doc(tmp_path)
    del base["expected_change"]
    assert settings_from(base).expected_change is None
    on = settings_from(doc(tmp_path, applies_file="/var/applies.jsonl", lag_hours=12, min_hosts=3))
    assert on.expected_change.lag_hours == 12 and on.expected_change.min_hosts == 3
    for bad in (
        {},
        {"applies_file": "relative"},
        {"applies_file": "/a", "min_hosts": 1},
        {"applies_file": "/a", "lag_hours": 0},
        {"applies_file": "/a", "max_rows": 0},
        {"applies_file": "/a", "colour": 1},
        {"applies_file": "/a", "min_hosts": 2.5},
    ):
        with pytest.raises(SettingsError):
            settings_from(doc(tmp_path, **bad))


def test_the_digest_follows_the_section_and_is_unchanged_without_it(tmp_path):
    base = doc(tmp_path)
    del base["expected_change"]
    absent = settings_from(base).score_digest
    # the value the digest had before the section existed: a stored run keeps its fingerprint
    assert absent == "18bb88b7df1224f2"
    a = settings_from(doc(tmp_path, applies_file="/a")).score_digest
    assert a != absent
    for change_ in (
        {"lag_hours": 12},
        {"min_hosts": 3},
        {"margin_minutes": 1},
        {"applies_file": "/b"},
    ):
        assert settings_from(doc(tmp_path, **{"applies_file": "/a", **change_})).score_digest != a


# ----------------------------------------------------------------------------- the ledger
OLD_SCHEMA = """
CREATE TABLE schema_version (version INTEGER NOT NULL);
CREATE TABLE observation (
    entity TEXT NOT NULL, rule TEXT NOT NULL, hour TEXT NOT NULL, source TEXT NOT NULL,
    count INTEGER NOT NULL, severity INTEGER NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL,
    techniques TEXT NOT NULL, title TEXT NOT NULL, PRIMARY KEY (entity, rule, hour)
);
CREATE TABLE cursor (source TEXT PRIMARY KEY, position TEXT, last_success TEXT,
    failures INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '');
CREATE TABLE run (id INTEGER PRIMARY KEY AUTOINCREMENT, started TEXT NOT NULL,
    finished TEXT NOT NULL, summary TEXT NOT NULL);
CREATE TABLE score_snapshot (entity TEXT NOT NULL, window_hours INTEGER NOT NULL, at TEXT NOT NULL,
    value REAL NOT NULL, breadth INTEGER NOT NULL, PRIMARY KEY (entity, window_hours, at));
CREATE TABLE coverage (run_id INTEGER NOT NULL, entity TEXT NOT NULL, sight TEXT NOT NULL,
    newest TEXT, reason TEXT NOT NULL, PRIMARY KEY (run_id, entity));
INSERT INTO schema_version VALUES (1);
INSERT INTO observation VALUES ('host-a', 'siem:r', '2026-03-01T09:00:00.000000Z', 'src', 2, 3,
    '2026-03-01T09:01:00.000000Z', '2026-03-01T09:30:00.000000Z', '["T1110"]', 'a title');
INSERT INTO run (started, finished, summary) VALUES
    ('2026-03-01T10:00:00.000000Z', '2026-03-01T10:01:00.000000Z', '{}');
"""


def old_ledger(path):
    db = sqlite3.connect(path)
    db.executescript(OLD_SCHEMA)
    db.commit()
    db.close()


def test_an_old_ledger_opens_keeps_its_data_and_is_brought_up(tmp_path):
    path = tmp_path / "old.db"
    old_ledger(path)
    ledger = Ledger(path)
    (o,) = ledger.observations(since=DAY0 - 3 * H, until=DAY0)
    assert (o.entity, o.rule, o.count, o.title, o.expected) == (
        "host-a",
        "siem:r",
        2,
        "a title",
        False,
    )
    assert len(ledger.runs()) == 1
    db = sqlite3.connect(path)
    assert db.execute("SELECT max(version) FROM schema_version").fetchone()[0] == 2
    db.close()
    Ledger(path)  # opening it again changes nothing
    # and it takes new rows with the new column
    from homelabnext.risk.model import Observation

    new = Observation("host-b", "siem:r", o.hour, 1, 3, o.first, o.last, expected=True)
    ledger.store_span("src", o.hour, o.hour + H, [new], o.hour + H, at=DAY0)
    assert [x.expected for x in ledger.observations(since=o.hour, until=o.hour + H)] == [True]


def test_backup_and_restore_work_across_the_versions(tmp_path):
    old = tmp_path / "old.db"
    old_ledger(old)
    # a copy of an old ledger restores into an empty one, which brings it up
    fresh = Ledger(tmp_path / "fresh.db")
    assert fresh.restore_from(old) == 1
    (o,) = fresh.observations(since=DAY0 - 3 * H, until=DAY0)
    assert o.expected is False
    # a backup of a current ledger restores too
    out = tmp_path / "out.db"
    assert Ledger(old).backup_to(out) == 1
    assert Ledger(tmp_path / "third.db").restore_from(out) == 1


def test_a_ledger_of_the_future_is_still_refused(tmp_path):
    path = tmp_path / "l.db"
    Ledger(path)
    db = sqlite3.connect(path)
    db.execute("UPDATE schema_version SET version = 3")
    db.commit()
    db.close()
    from homelabnext.risk.ledger import LedgerError

    with pytest.raises(LedgerError):
        Ledger(path)


# ----------------------------------------------------------------------------- the statements
class Struct:
    sql_dialect = "struct"


class Fake:
    sql_dialect = "json-text"


@pytest.mark.parametrize("lake", [Fake(), Struct()])
def test_the_statements_are_built_as_the_intake_builds_its_own(lake, tmp_path):
    cf = cfg(tmp_path, max_rows=77)
    intake = IntakeConfig(catalog="lakecat")
    changes = read_changes_sql(lake, "lakecat", cf)
    findings = read_findings_sql(lake, intake, cf)
    assert '"lakecat"."soc"."file_activity"' in changes
    assert '"lakecat"."soc"."detection_finding"' in findings
    for sql in (changes, findings):
        assert ":since" in sql and ":until" in sql and "LIMIT 78" in sql and "GROUP BY" in sql
        assert "2026" not in sql
    assert ":min_severity" in findings and ":min_severity" not in changes
    assert '"file_hash_sha256"' in changes and '"message"' in changes
    assert ("json_extract" in findings) == (lake.sql_dialect == "json-text")


def test_a_lake_with_no_dialect_is_refused(tmp_path):
    with pytest.raises(LakeError):
        read_changes_sql(object(), "lakecat", cfg(tmp_path))


def test_the_statements_run_on_duckdb_too(tmp_path):
    pytest.importorskip("duckdb")
    pa = pytest.importorskip("pyarrow")
    from homelabnext.lake import DuckDBLake, load_schemas
    from homelabnext.lake.ddl import to_pyarrow
    from homelabnext.lake.tables import schema_from_json
    from homelabnext.lake.validate import normalize_rows
    from tests.risk.rig import FILE_ACTIVITY

    fa = schema_from_json(json.loads(FILE_ACTIVITY.read_text()))
    df = load_schemas()["detection_finding"]
    rows = {
        "file_activity": [
            {
                "uid": "u1",
                "tlp": "green",
                "time": T,
                "class_uid": 1001,
                "category_uid": 1,
                "activity_id": 3,
                "severity_id": 3,
                "message": "m",
                "file_path": "/etc/x",
                "file_hash_sha256": SHA,
                "host_name": "Host-A",
            }
        ],
        "detection_finding": [
            {
                "uid": "f1",
                "tlp": "green",
                "time": T,
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": 1,
                "severity_id": 3,
                "finding_uid": "r",
                "finding_title": "m",
                "detection_id": "d",
                "host_name": "Host-A",
                "metadata": {"version": "1.3.0", "product": "siem"},
            }
        ],
    }
    schemas = {"file_activity": fa, "detection_finding": df}
    tabs = {
        n: pa.Table.from_pylist(normalize_rows(schemas[n], r), schema=to_pyarrow(schemas[n]))
        for n, r in rows.items()
    }
    lake = DuckDBLake(tabs, schemas)
    cf = cfg(tmp_path)
    span = {"since": T - H, "until": T + H}
    sql = read_changes_sql(lake, "lakecat", cf).replace('"lakecat"."soc".', "")
    (r,) = lake.query(sql, span)
    assert r["host"] == "Host-A" and r["sha"] == SHA and r["n"] == 1
    sql = read_findings_sql(lake, IntakeConfig(catalog="lakecat"), cf).replace(
        '"lakecat"."soc".', ""
    )
    (r,) = lake.query(sql, {**span, "min_severity": 2})
    assert r["title"] == "m" and r["product"] == "siem" and r["n"] == 1


# ----------------------------------------------------------------------------- the pass over the ledger
def at(hour, minute=0):
    return datetime(2026, 3, 1, hour, minute, tzinfo=UTC)


def seen_hosts(lake, now, *hosts):
    for h in hosts:
        lake.archive(h, now - timedelta(minutes=5))


def test_a_partner_seen_hours_later_explains_the_first_sighting(tmp_path, ledger):
    lake = Lake()
    cfg = cfg_with(tmp_path)
    ap = [apply_line(h, at(4), at(4, 20)) for h in ("host-a", "host-b")]  # both rolled out at 04:00
    applies_file(tmp_path, *ap)
    lake.change("host-a", at(6))
    seen_hosts(lake, at(7), "host-a", "host-b")
    run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(7))
    assert not stored(ledger)[("host-a", "siem:fim-1")].expected  # no partner yet
    lake.change("host-b", at(14))  # the second host's scan reports the same change 8 hours later
    seen_hosts(lake, at(14, 30), "host-a", "host-b")
    result = run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(14, 30))
    obs = ledger.observations(since=at(0), until=at(16))
    assert all(o.expected for o in obs) and len(obs) == 2
    assert result.summary["expected_change"]["observations"] == 2
    assert result.summary["expected_change"]["checked"] == 2


def test_a_later_unexplained_finding_in_a_read_hour_clears_the_mark(tmp_path, ledger):
    lake = Lake()
    cfg = cfg_with(tmp_path)
    applies_file(tmp_path, *[apply_line(h, at(4), at(4, 20)) for h in ("host-a", "host-b")])
    lake.change("host-a", at(6))
    lake.change("host-b", at(13, 30))
    seen_hosts(lake, at(14), "host-a", "host-b")
    run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(14))
    assert all(o.expected for o in ledger.observations(since=at(0), until=at(16)))
    lake.finding("host-b", at(13, 40), rule="fim-1", title="something else")  # same rule and hour
    seen_hosts(lake, at(14, 30), "host-a", "host-b")
    run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(14, 30))
    marks = {o.entity: o.expected for o in ledger.observations(since=at(0), until=at(16))}
    assert marks == {"host-a": True, "host-b": False}


def test_a_failed_pass_leaves_the_rows_as_they_are(tmp_path, ledger):
    lake = Lake()
    cfg = cfg_with(tmp_path)
    applies_file(tmp_path, *[apply_line(h, at(4), at(4, 20)) for h in ("host-a", "host-b")])
    for h in ("host-a", "host-b"):
        lake.change(h, at(6))
    for now in (at(7), at(13)):
        seen_hosts(lake, now, "host-a", "host-b")
        run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=now)
    assert all(o.expected for o in ledger.observations(since=at(0), until=at(16)))
    lake.fail_file_activity = True
    seen_hosts(lake, at(14), "host-a", "host-b")
    result = run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(14))
    assert result.ok and result.summary["expected_change"]["problems"]
    # the hour 06:00 was not read again, so its marks stayed; nothing was lowered or raised
    assert all(o.expected for o in ledger.observations(since=at(0), until=at(16)))


def test_a_failed_pass_on_a_reread_hour_keeps_the_points(tmp_path, ledger):
    lake = Lake()
    cfg = cfg_with(tmp_path)
    applies_file(tmp_path, *[apply_line(h, at(4), at(4, 20)) for h in ("host-a", "host-b")])
    for h in ("host-a", "host-b"):
        lake.change(h, at(10, 45))
    seen_hosts(lake, at(11), "host-a", "host-b")
    run_once(cfg, ledger, lake, expected("host-a", "host-b"), now=at(11))
    assert all(o.expected for o in ledger.observations(since=at(0), until=at(16)))
    lake.fail_file_activity = True
    seen_hosts(lake, at(11, 30), "host-a", "host-b")
    result = run_once(
        cfg, ledger, lake, expected("host-a", "host-b"), now=at(11, 30)
    )  # 10:00 is read again
    assert result.ok
    assert not any(o.expected for o in ledger.observations(since=at(0), until=at(16)))
    assert value(ledger, "host-a") > 0


def test_a_long_range_is_decided_in_pieces(tmp_path, ledger):
    lake = Lake()
    applies_file(tmp_path, *[apply_line(h, at(2), at(2, 20)) for h in ("host-a", "host-b")])
    for h in ("host-a", "host-b"):
        lake.change(h, at(3))
        lake.change(h, at(10), path="/etc/other")
    seen_hosts(lake, at(23), "host-a", "host-b")
    lake.statements.clear()
    backfill(cfg_with(tmp_path), ledger, lake, expected("host-a", "host-b"), hours=23, now=at(23))
    files = [
        q for q in lake.statements if "FROM" in q and "file_activity" in q and "EXISTS" not in q
    ]
    assert len(files) >= 2 and all(
        o.expected for o in ledger.observations(since=at(0), until=at(23))
    )


# ----------------------------------------------------------------------------- the row limit
def test_unrelated_findings_do_not_trip_the_row_limit(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN)
    lake.noise(
        "host-c", NOW - timedelta(hours=9), 30_000
    )  # a row each, with the default 20000 limit
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    result = run(cfg_with(tmp_path), ledger, lake)
    assert result.summary["expected_change"]["problems"] == []
    assert stored(ledger)[("host-a", "siem:fim-1")].expected
    assert not stored(ledger)[("host-c", "siem:noise")].expected


def test_two_file_rows_with_one_host_time_and_message_do_not_multiply_the_count(tmp_path, ledger):
    lake = world()
    for h in ("host-a", "host-b"):
        lake.change(h, SEEN, path="/etc/one.conf")
        lake.file_row(h, SEEN, path="/etc/two.conf")  # a second file row, same host, time, message
    applies_file(tmp_path, apply_line("host-a"), apply_line("host-b"))
    run(cfg_with(tmp_path), ledger, lake)
    assert stored(ledger)[("host-a", "siem:fim-1")].expected and value(ledger, "host-a") == 0
    sql = read_findings_sql(lake, IntakeConfig(catalog="lakecat"), cfg(tmp_path)).replace(
        '"lakecat"."soc".', ""
    )
    rows = lake.fake.query(sql, {"since": SEEN - H, "until": SEEN + H, "min_severity": 2})
    assert sorted(r["n"] for r in rows) == [1, 1]


# ----------------------------------------------------------------------------- the paths
def paths_world(tmp_path, ledger, path, *, hosts=("host-a", "host-b"), seen=None, **section):
    lake = world()
    for h in hosts:
        lake.change(h, seen or SEEN, path=path)
    applies_file(tmp_path, *[apply_line(h) for h in hosts])
    run(cfg_with(tmp_path, **section), ledger, lake)
    return stored(ledger)[(hosts[0], "siem:fim-1")].expected


@pytest.mark.parametrize(
    "path,want",
    [
        ("/etc/passwd", False),
        ("/etc/shadow", False),
        ("/etc/ssh/sshd_config", False),
        ("/etc/sudoers.d/x", False),
        ("/etc/pam.d/sshd", False),
        ("/etc//ssh/./sshd_config", False),  # normalised before it is matched
        ("/etc/sshd_config", True),  # whole components: /etc/ssh is not /etc/sshd_config
        ("/etc/passwd-backup", True),
        ("/root/.ssh/authorized_keys", False),
        ("/srv/u/.ssh/authorized_keys2", False),
        ("/srv/u/.ssh/authorized_keys.d/x", True),
        ("etc/app.conf", False),  # not absolute
        ("/etc/../etc/app.conf", False),  # has ..
        ("/etc/app.conf", True),
    ],
)
def test_never_paths_and_odd_paths(tmp_path, ledger, path, want):
    assert paths_world(tmp_path, ledger, path) is want


def test_never_paths_can_be_set_and_authorized_keys_stays_never(tmp_path, ledger):
    assert paths_world(tmp_path, ledger, "/etc/ssh/x", never_paths=[]) is True
    led2 = Ledger(tmp_path / "second.db")
    assert paths_world(tmp_path, led2, "/srv/u/.ssh/authorized_keys", never_paths=[]) is False


def test_the_prefix_matches_whole_components():
    c = ExpectedChangeConfig("/a", live_paths=("/etc/cron.d",))
    assert ex.under(ex.path_parts("/etc/cron.d/x"), c.live_prefixes)
    assert ex.under(ex.path_parts("/etc/cron.d"), c.live_prefixes)
    assert not ex.under(ex.path_parts("/etc/cron.daily/x"), c.live_prefixes)
    assert ex.path_parts("/a/../b") is None and ex.path_parts("a/b") is None
    for bad in ("relative", "/a/../b", "/"):
        with pytest.raises(ValueError):
            ExpectedChangeConfig("/a", live_paths=(bad,))
    with pytest.raises(ValueError):
        ExpectedChangeConfig("/a", live_lag_minutes=0)


def test_a_live_path_uses_the_short_lag_for_condition_one(tmp_path):
    cf = cfg(tmp_path, live_paths=("/etc/cron.d",))
    finished = T - timedelta(hours=2)
    lines = [apply_line(h, finished - timedelta(minutes=10), finished) for h in "ab"]
    ap = applies_of(tmp_path, *lines, now=T)
    live = "/etc/cron.d/job"
    inside = finished + timedelta(minutes=15)
    outside = finished + timedelta(minutes=15, seconds=1)
    both = lambda t, p: [change("a", t, path=p), change("b", t, path=p)]  # noqa: E731
    assert expected_keys(both(inside, live), ap, cf)
    assert expected_keys(both(outside, live), ap, cf) == set()
    # the same moments on a path that is not live use the long lag
    assert expected_keys(both(outside, "/etc/app.conf"), ap, cf)
    assert expected_keys(both(finished + cf.lag, "/etc/app.conf"), ap, cf)
    # a path that only starts like a live one is not live
    assert expected_keys(both(outside, "/etc/cron.daily/job"), ap, cf)
    # condition two is unchanged: a live change still needs a partner within the long lag
    assert expected_keys([change("a", inside, path=live)], ap, cf) == set()


def test_the_new_lists_are_read_checked_and_in_the_digest(tmp_path):
    base = settings_from(doc(tmp_path, applies_file="/a"))
    ec = base.expected_change
    assert (
        ec.live_paths == ()
        and ec.live_lag_minutes == 15
        and ec.never_paths == ex.DEFAULT_NEVER_PATHS
    )
    on = settings_from(
        doc(
            tmp_path,
            applies_file="/a",
            live_paths=["/etc/cron.d"],
            live_lag_minutes=5,
            never_paths=["/x"],
        )
    )
    assert on.expected_change.live_paths == ("/etc/cron.d",) and on.expected_change.never_paths == (
        "/x",
    )
    digests = {
        base.score_digest,
        on.score_digest,
        settings_from(doc(tmp_path, applies_file="/a", live_paths=["/etc/cron.d"])).score_digest,
        settings_from(doc(tmp_path, applies_file="/a", live_lag_minutes=5)).score_digest,
        settings_from(doc(tmp_path, applies_file="/a", never_paths=[])).score_digest,
    }
    assert len(digests) == 5
    for bad in (
        {"live_paths": "/etc"},
        {"live_paths": ["etc"]},
        {"never_paths": ["/a/../b"]},
        {"never_paths": [3]},
        {"live_lag_minutes": 0},
        {"live_lag_minutes": 99999},
    ):
        with pytest.raises(SettingsError):
            settings_from(doc(tmp_path, applies_file="/a", **bad))


def test_fields_the_scorer_does_not_know_change_nothing(tmp_path):
    """The deploy record grows for other readers (version, who asked): the scorer reads the same."""
    plain = apply_line("alpha")
    more = json.dumps(
        {**json.loads(plain), "hnx_rev": "ab" * 20, "approver": "seat", "later": {"x": [1]}}
    )
    a = read_applies(applies_file(tmp_path, plain), NOW)
    want = (a.by_host, a.summary())
    b = read_applies(applies_file(tmp_path, more), NOW)
    assert (b.by_host, b.summary()) == want
    assert b.bad == 0 and b.accepted == 1 and "alpha" in b.by_host
