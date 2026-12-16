# SPDX-License-Identifier: Apache-2.0
"""The coverage part of the risk scorer: which expected hosts can it see?  Invented names only."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.lake import FakeLake
from homelabnext.lake.cli import fixture_schema
from homelabnext.lake.errors import LakeError
from homelabnext.lake.sqlparams import to_dollar
from homelabnext.risk.coverage import (
    CoverageError,
    Expected,
    Sighting,
    judge,
    load_expected,
    read_sightings,
    read_source_newest,
    render,
    sightings_sql,
)
from homelabnext.risk.model import Sight

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
FRESH = NOW - timedelta(minutes=5)
H = timedelta(hours=1)


def ago(**kw: float) -> datetime:
    return NOW - timedelta(**kw)


def sight(name: str, newest: datetime, count: int = 10) -> Sighting:
    return Sighting(name, count, newest)


EXPECTED = (
    Expected("host-a", True),
    Expected("host-b", True),
    Expected("host-c", True),
    Expected("host-d", False, "runs no agent on purpose"),
)


def by_name(result):
    return {c.entity: c for c in (*result.hosts, *result.unlisted)}


# ------------------------------------------------------------------------------ every state
def test_every_state_from_one_fixture():
    r = judge(
        EXPECTED,
        [
            sight("host-a", ago(minutes=3)),
            sight("host-b", ago(hours=9)),
            sight("stray-host-7", FRESH),
        ],
        FRESH,
        NOW,
    )
    c = by_name(r)
    assert c["host-a"].sight is Sight.SEEN
    assert c["host-b"].sight is Sight.DARK
    assert c["host-c"].sight is Sight.NEVER_SEEN
    assert c["host-d"].sight is Sight.NO_SENSOR
    assert c["host-d"].reason == "runs no agent on purpose"
    assert c["stray-host-7"].sight is Sight.UNLISTED
    assert r.counts["expected"] == 4
    assert (r.seen, r.dark, r.never_seen, r.no_sensor, r.unknown) == (1, 1, 1, 1, 0)
    assert r.blind == ("host-b", "host-c")
    assert r.exit_code == 1


def test_nothing_blind_exits_zero():
    r = judge(EXPECTED[:1] + EXPECTED[3:], [sight("host-a", FRESH)], FRESH, NOW)
    assert r.blind == () and r.exit_code == 0


def test_silence_limit_edge_is_exact():
    exact = judge(EXPECTED[:1], [sight("host-a", ago(hours=6))], FRESH, NOW)
    assert exact.hosts[0].sight is Sight.SEEN
    over = judge(EXPECTED[:1], [sight("host-a", ago(hours=6, seconds=1))], FRESH, NOW)
    assert over.hosts[0].sight is Sight.DARK
    custom = judge(EXPECTED[:1], [sight("host-a", ago(hours=2))], FRESH, NOW, silence_hours=1)
    assert custom.hosts[0].sight is Sight.DARK


def test_dark_and_never_seen_are_never_scored():
    r = judge(EXPECTED, [sight("host-b", ago(hours=9))], FRESH, NOW)
    c = by_name(r)
    assert not c["host-b"].scored and not c["host-c"].scored
    assert not c["host-d"].scored
    assert c["host-b"].newest == ago(hours=9)
    assert c["host-c"].newest is None


def test_events_under_a_no_sensor_name_are_seen_and_the_list_is_wrong():
    r = judge(EXPECTED[3:], [sight("host-d", FRESH)], FRESH, NOW)
    c = r.hosts[0]
    assert c.sight is Sight.SEEN and c.scored
    assert "list is wrong" in c.reason
    assert (r.seen, r.no_sensor) == (1, 0)


def test_stale_events_under_a_no_sensor_name_stay_no_sensor():
    r = judge(EXPECTED[3:], [sight("host-d", ago(hours=20))], FRESH, NOW)
    assert r.hosts[0].sight is Sight.NO_SENSOR


@pytest.mark.parametrize("source", [None, ago(minutes=61), ago(hours=5)])
def test_stale_source_marks_every_host_unknown_even_if_events_are_fresh(source):
    r = judge(
        EXPECTED,
        [sight("host-a", FRESH), sight("host-d", FRESH), sight("host-x", FRESH)],
        source,
        NOW,
    )
    assert r.source_stale
    assert all(c.sight is Sight.UNKNOWN and c.reason == "source stale" for c in r.hosts)
    assert all(c.sight is Sight.UNKNOWN for c in r.unlisted)
    assert not any(c.scored for c in (*r.hosts, *r.unlisted))
    assert r.unknown == 4 and r.seen == 0
    assert set(r.blind) == {"host-a", "host-b", "host-c", "host-d", "host-x"}
    assert r.exit_code == 1


def test_source_exactly_at_the_stale_limit_is_fresh():
    assert not judge(EXPECTED, [], ago(minutes=60), NOW).source_stale
    assert judge(EXPECTED, [], ago(minutes=60, seconds=1), NOW).source_stale


def test_unlisted_cap_keeps_loudest_50_reports_10_and_alarms():
    names = [sight(f"extra-{i:02d}", FRESH, count=i + 1) for i in range(60)]
    r = judge(EXPECTED, names, FRESH, NOW)
    assert len(r.unlisted) == 50
    assert r.unlisted_dropped == 10 and r.unlisted_alarm
    assert r.unlisted[0].entity == "extra-59"
    kept = {c.entity for c in r.unlisted}
    assert "extra-10" in kept and "extra-09" not in kept
    assert all(c.scored for c in r.unlisted)
    assert "ALARM" in render(r)
    fifty = judge(EXPECTED, names[:50], FRESH, NOW)
    assert fifty.unlisted_dropped == 0 and not fifty.unlisted_alarm


def test_case_folding_matches_and_merges():
    r = judge(
        EXPECTED[:1],
        [sight("HOST-A", ago(hours=1), 4), sight("host-a", ago(minutes=2), 6)],
        FRESH,
        NOW,
    )
    assert r.hosts[0].sight is Sight.SEEN and r.hosts[0].newest == ago(minutes=2)
    assert r.unlisted == ()
    u = judge(
        (), [sight("Odd-One", ago(hours=1), 2), sight("odd-one", ago(minutes=9), 5)], FRESH, NOW
    )
    assert len(u.unlisted) == 1
    assert u.unlisted[0].newest == ago(minutes=9)
    assert "7 events" in u.unlisted[0].reason
    assert u.unlisted[0].entity == "odd-one"


def test_only_case_is_folded():
    r = judge(
        EXPECTED[:1], [sight("host-a.example.com", FRESH), sight("host_a", FRESH)], FRESH, NOW
    )
    assert r.hosts[0].sight is Sight.NEVER_SEEN
    assert len(r.unlisted) == 2


def test_future_newest_is_seen_with_a_clock_reason():
    ok = judge(EXPECTED[:1], [sight("host-a", NOW + timedelta(minutes=10))], FRESH, NOW)
    assert ok.hosts[0].reason == ""
    r = judge(EXPECTED[:1], [sight("host-a", NOW + timedelta(minutes=11))], FRESH, NOW)
    c = r.hosts[0]
    assert c.sight is Sight.SEEN and c.scored and "clock is wrong" in c.reason


def test_unnamed_count_is_kept_apart():
    r = judge(EXPECTED, [], FRESH, NOW, unnamed=12)
    assert r.unnamed == 12 and r.counts["unnamed-events"] == 12
    assert r.unlisted == ()


def test_judge_refuses_a_naive_clock():
    with pytest.raises(ValueError):
        judge(EXPECTED, [], FRESH, datetime(2026, 1, 15, 12, 0))


@pytest.mark.parametrize("seed", range(5))
def test_counts_always_add_up(seed):
    rng = random.Random(1000 + seed)
    for _ in range(200):
        expected = tuple(
            Expected(f"h{i}", s := rng.random() < 0.7, "" if s else "no agent")
            for i in range(rng.randint(1, 12))
        )
        pool = [f"h{i}" for i in range(16)] + [f"H{i}" for i in range(16)] + ["u1", "U1"]
        seen = [
            sight(
                rng.choice(pool),
                NOW + timedelta(minutes=rng.randint(-2000, 30)),
                rng.randint(1, 99),
            )
            for _ in range(rng.randint(0, 25))
        ]
        source = rng.choice([None, ago(minutes=rng.randint(0, 200))])
        r = judge(expected, seen, source, NOW, max_unlisted=rng.randint(0, 5))
        c = r.counts
        assert c["seen"] + c["dark"] + c["never-seen"] + c["no-sensor"] + c["unknown"] == len(
            expected
        )
        assert c["expected"] == len(expected) == len(r.hosts)
        assert len(r.unlisted) + r.unlisted_dropped == len(
            {s.name.casefold() for s in seen} - {e.name.casefold() for e in expected}
        )
        assert all(not x.scored for x in r.hosts if x.sight in (Sight.DARK, Sight.NEVER_SEEN))


# ------------------------------------------------------------------------------ the list
def write(tmp_path, text, name="expected.yml"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_load_yaml_and_json(tmp_path):
    y = write(
        tmp_path,
        "- name: host-a\n  sensor: true\n- {name: host-d, sensor: false, reason: no agent}\n",
    )
    got = load_expected(y)
    assert got == (Expected("host-a", True), Expected("host-d", False, "no agent"))
    j = write(tmp_path, json.dumps([{"name": "host-a", "sensor": True, "kind": "host"}]), "e.json")
    assert load_expected(j) == (Expected("host-a", True),)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[]", "empty"),
        ("", "list of hosts"),
        ("host-a: 1", "list of hosts"),
        ("- host-a", "not a mapping"),
        ("- {name: host-a, sensor: true, colour: red}", "unknown key.s. colour"),
        ("- {name: host-a, sensor: true}\n- {name: HOST-A, sensor: true}", "repeats entry 0"),
        ("- {name: host-d, sensor: false}", "needs a reason"),
        ("- {name: host-d, sensor: false, reason: '  '}", "needs a reason"),
        ("- {name: host-a}", "missing sensor"),
        ("- {sensor: true}", "missing name"),
        ("- {name: host-a, sensor: 'yes'}", "true or false"),
        ("- {name: 'bad name', sensor: true}", "not a plain host name"),
        ("- {name: host-a, sensor: true, kind: user}", "kind is one of"),
        ("- {name: host-a, sensor: [", "cannot read"),
    ],
)
def test_list_validation_errors(tmp_path, text, message):
    with pytest.raises(CoverageError, match=message):
        load_expected(write(tmp_path, text))


def test_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(CoverageError, match="cannot read"):
        load_expected(tmp_path / "absent.yml")


# ------------------------------------------------------------------------------ the table
def test_table_lists_blind_hosts_first_and_strips_control_characters():
    r = judge(
        EXPECTED,
        [sight("host-a", FRESH), sight("evil\x1b[31m\nname\x07", FRESH)],
        FRESH,
        NOW,
    )
    out = render(r)
    assert "\x1b" not in out and "\x07" not in out
    assert out.count("\n") == len(out.splitlines())
    assert "evil[31mname" in out
    body = [ln.split()[0] for ln in out.splitlines()[2:]][1:]
    assert body.index("host-b") < body.index("host-a")
    assert body.index("host-c") < body.index("host-a")
    assert out.startswith("coverage: expected 4, seen 1, dark 0, never-seen 2")


# ------------------------------------------------------------------------------ the SQL
CAT = "lakecat"


class StrippedFake:
    """The in-memory lake, which knows no catalog: the ``catalog.soc.`` prefix is cut."""

    sql_dialect = "json-text"

    def __init__(self, lake: FakeLake):
        self.lake, self.sql = lake, []

    def query(self, sql, params=None):
        self.sql.append(sql)
        return self.lake.query(sql.replace(f'"{CAT}"."soc".', ""), params)


def fake_lake(rows, finding_times=()):
    lake = FakeLake(
        [
            fixture_schema("raw_archive", ("agent_name",), "time"),
            fixture_schema("detection_finding", (), "time"),
        ]
    )
    if rows:
        lake.write_batch(
            "raw_archive",
            [{"uid": f"r{i}", "time": t, "agent_name": n} for i, (n, t) in enumerate(rows)],
            idempotency_key="a",
        )
    if finding_times:
        lake.write_batch(
            "detection_finding",
            [{"uid": f"f{i}", "time": t} for i, t in enumerate(finding_times)],
            idempotency_key="b",
        )
    return StrippedFake(lake)


def test_sql_has_a_time_filter_a_limit_and_validated_names():
    sql = sightings_sql(CAT, 10)
    assert '"time" >= :since' in sql and sql.rstrip().endswith("LIMIT 11")
    assert 'FROM "lakecat"."soc"."raw_archive"' in sql
    assert "GROUP BY" in sql and sql.count("SELECT") == 1
    for bad in ("x; DROP TABLE y", 'a"b', "", "a.b.c.d"):
        with pytest.raises(CoverageError):
            sightings_sql(bad, 10)


def test_read_sightings_on_the_in_memory_lake():
    lake = fake_lake(
        [
            ("host-a", ago(minutes=3)),
            ("host-a", ago(hours=2)),
            ("host-b", ago(hours=9)),
            ("host-old", ago(hours=30)),  # outside the window
            (None, ago(minutes=1)),
            ("  ", ago(minutes=1)),
        ]
    )
    got = read_sightings(lake, CAT, NOW)
    by = {s.name: s for s in got.hosts}
    assert set(by) == {"host-a", "host-b"}
    assert by["host-a"].count == 2 and by["host-a"].newest == ago(minutes=3)
    assert got.unnamed == 2
    assert len(lake.sql) == 1  # one statement
    wide = read_sightings(lake, CAT, NOW, hours=48)
    assert "host-old" in {s.name for s in wide.hosts}


def test_reaching_the_limit_is_an_error():
    lake = fake_lake([(f"host-{i}", FRESH) for i in range(6)])
    assert len(read_sightings(lake, CAT, NOW, max_names=6).hosts) == 6
    with pytest.raises(CoverageError, match="more than 5"):
        read_sightings(lake, CAT, NOW, max_names=5)


def test_a_failing_lake_is_a_coverage_error():
    class Broken:
        sql_dialect = "json-text"

        def query(self, sql, params=None):
            raise LakeError("boom")

    with pytest.raises(CoverageError, match="boom"):
        read_sightings(Broken(), CAT, NOW)
    with pytest.raises(CoverageError, match="boom"):
        read_source_newest(Broken(), CAT, NOW)


def test_read_source_newest():
    lake = fake_lake([], [ago(minutes=30), ago(minutes=20), ago(hours=5)])
    assert read_source_newest(lake, CAT, NOW) == ago(minutes=20)
    assert read_source_newest(fake_lake([], [ago(hours=5)]), CAT, NOW) is None
    assert read_source_newest(fake_lake([]), CAT, NOW) is None
    assert '"time" >= :since' in lake.sql[0]


def test_end_to_end_on_the_in_memory_lake():
    lake = fake_lake([("host-a", ago(minutes=3)), ("HOST-B", ago(hours=9))], [ago(minutes=10)])
    s = read_sightings(lake, CAT, NOW)
    r = judge(EXPECTED, s.hosts, read_source_newest(lake, CAT, NOW), NOW, unnamed=s.unnamed)
    assert (r.seen, r.dark, r.never_seen, r.no_sensor) == (1, 1, 1, 1)


duckdb = pytest.importorskip("duckdb")


class DuckCatalog:
    """A real DuckDB catalog ``lakecat`` with schema ``soc``, so the three-part names resolve."""

    sql_dialect = "struct"

    def __init__(self):
        self.con = duckdb.connect(":memory:")
        self.con.execute("SET TimeZone='UTC'")
        self.con.execute(f"ATTACH ':memory:' AS {CAT}")
        self.con.execute(f"CREATE SCHEMA {CAT}.soc")
        self.con.execute(f"CREATE TABLE {CAT}.soc.raw_archive (agent_name VARCHAR, time TIMESTAMP)")
        self.con.execute(f"CREATE TABLE {CAT}.soc.detection_finding (time TIMESTAMP)")

    def insert(self, table, *rows):
        marks = ", ".join("?" for _ in rows[0])
        for r in rows:
            r = tuple(x.replace(tzinfo=None) if isinstance(x, datetime) else x for x in r)
            self.con.execute(f"INSERT INTO {CAT}.soc.{table} VALUES ({marks})", r)

    def query(self, sql, params=None):
        bound = {k: v.replace(tzinfo=None) for k, v in (params or {}).items()}
        cur = self.con.execute(to_dollar(sql), bound)
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r, strict=True)) for r in cur.fetchall()]


def test_the_sql_really_runs_on_duckdb():
    db = DuckCatalog()
    db.insert(
        "raw_archive",
        ("host-a", ago(minutes=3)),
        ("host-a", ago(hours=1)),
        ("host-b", ago(hours=9)),
        ("host-gone", ago(hours=40)),
        (None, ago(minutes=2)),
    )
    db.insert("detection_finding", (ago(minutes=15),), (ago(hours=4),))
    got = read_sightings(db, CAT, NOW)
    by = {s.name: s for s in got.hosts}
    assert set(by) == {"host-a", "host-b"}
    assert by["host-a"].count == 2 and by["host-a"].newest == ago(minutes=3)
    assert got.unnamed == 1
    assert read_source_newest(db, CAT, NOW) == ago(minutes=15)
    with pytest.raises(CoverageError, match="more than 1"):
        read_sightings(db, CAT, NOW, max_names=1)
    r = judge(EXPECTED, got.hosts, read_source_newest(db, CAT, NOW), NOW, unnamed=got.unnamed)
    assert (r.seen, r.dark, r.never_seen, r.no_sensor) == (1, 1, 1, 1)
