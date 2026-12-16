# SPDX-License-Identifier: Apache-2.0
"""Intake: the lake's detection findings as hourly buckets in the ledger.

The statements run for real: on the in-memory lake (SQLite) and, where DuckDB is installed, on
DuckDB, which also checks the struct dialect that the live engines use.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.lake import FakeLake
from homelabnext.lake.errors import LakeError
from homelabnext.risk.intake import IntakeConfig, IntakeError, plan_spans, read_span_sql, run_intake
from homelabnext.risk.ledger import Ledger

H = timedelta(hours=1)
T0 = datetime(2026, 3, 1, 0, tzinfo=UTC)
FULL = '"lakecat"."soc"."detection_finding"'
BARE = '"detection_finding"'
SRC = "lake:detection_finding"


def cfg(**kw) -> IntakeConfig:
    return IntakeConfig(**{"catalog": "lakecat", **kw})


def finding(n, host, when, sev=1, uid="rule-1", techs=None, product="siem", title="a title"):
    return {
        "uid": f"f{n}",
        "tlp": "green",
        "time": when,
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": sev,
        "finding_uid": uid,
        "finding_title": title,
        "detection_id": "d",
        "attack_techniques": techs,
        "host_name": host,
        "metadata": {"version": "1.3.0", "product": product},
    }


class Rig:
    """A lake of one engine, the run function the intake gets (the catalog is not a database here,
    so the table name is shortened; the statement is otherwise unchanged) and a call log."""

    def __init__(self, lake, load):
        self.lake, self._load = lake, load
        self.calls: list[tuple[str, dict]] = []
        self.fail_on_call: int | None = None
        self.n = 0

    def add(self, rows):
        self._load(rows)

    def run(self, sql, params):
        self.calls.append((sql, dict(params)))
        if self.fail_on_call is not None and len(self.calls) == self.fail_on_call:
            raise LakeError("the engine said no")
        assert FULL in sql
        return self.lake.query(sql.replace(FULL, BARE), params)

    def rows(self, *items):
        out = []
        for host, when, kw in items:
            self.n += 1
            out.append(finding(self.n, host, when, **kw))
        self.add(out)


def fake_rig():
    lake = FakeLake()
    count = [0]

    def load(rows):
        count[0] += 1
        lake.write_batch("detection_finding", rows, idempotency_key=f"b{count[0]}")

    return Rig(lake, load)


def duck_rig():
    pytest.importorskip("duckdb")
    pa = pytest.importorskip("pyarrow")
    from homelabnext.lake import DuckDBLake, load_schemas
    from homelabnext.lake.ddl import to_pyarrow
    from homelabnext.lake.validate import normalize_rows

    schema = load_schemas()["detection_finding"]
    held: list[dict] = []
    box: dict = {}

    class Lake(DuckDBLake):
        def query(self, sql, params=None):
            tab = pa.Table.from_pylist(normalize_rows(schema, held), schema=to_pyarrow(schema))
            return DuckDBLake({"detection_finding": tab}, {"detection_finding": schema}).query(
                sql, params
            )

    box["lake"] = Lake({}, {"detection_finding": schema})
    return Rig(box["lake"], held.extend)


@pytest.fixture(params=["fake", "duck"])
def rig(request):
    return fake_rig() if request.param == "fake" else duck_rig()


@pytest.fixture
def ledger(tmp_path):
    return Ledger(tmp_path / "l.db")


def run(rig, ledger, now, config=None):
    return run_intake(rig.run, rig.lake, config or cfg(history_hours=24), ledger, now=now)


def stored(ledger, **kw):
    return ledger.observations(since=T0 - 1000 * H, until=T0 + 1000 * H, **kw)


def total(ledger):
    return sum(o.count for o in stored(ledger))


# ----------------------------------------------------------------------------- the text
def test_the_statement_names_validated_tables_and_binds_every_value():
    lake = FakeLake()
    read, left = read_span_sql(lake, cfg())
    for sql in (read, left):
        assert FULL in sql
        assert ":since" in sql and ":until" in sql and ":min_severity" in sql
        assert ">= 2" not in sql and "2026" not in sql  # values are parameters, not text
    assert "GROUP BY" in read and "count(*)" in read and "max(" in read and "min(" in read
    assert '"host_name"' in read and '"finding_uid"' in read
    assert read.rstrip().endswith("LIMIT 20001")
    assert "NOT coalesce(" in left
    for bad in ("cat; DROP", 'a"b', "a.b.c", "", "1x", "a b"):
        with pytest.raises(LakeError):
            cfg(catalog=bad)


def test_each_dialect_gets_its_own_field_and_array_forms():
    read, _ = read_span_sql(FakeLake(), cfg())
    assert 'json_extract("metadata", \'$."product"\')' in read
    assert "group_concat" in read

    class Struct:
        sql_dialect = "struct"

    read, left = read_span_sql(Struct(), cfg())
    assert '"metadata"."product"' in read
    assert "array_distinct(flatten(array_agg(" in read
    assert 'coalesce(cardinality("attack_techniques"), 0) > 0' in left


def test_a_lake_without_a_dialect_is_refused():
    with pytest.raises(LakeError):
        read_span_sql(object(), cfg())


def test_settings_are_checked():
    with pytest.raises(IntakeError):
        cfg(span_hours=7)
    with pytest.raises(IntakeError):
        cfg(max_spans=0)


# ----------------------------------------------------------------------------- what is read
def test_buckets_group_by_host_rule_and_hour(rig, ledger):
    rig.rows(
        ("host-a", T0 + 1 * H + timedelta(minutes=5), {"sev": 3, "techs": ["T1059"]}),
        ("host-a", T0 + 1 * H + timedelta(minutes=50), {"sev": 4, "techs": ["T1059", "T1003"]}),
        ("host-a", T0 + 2 * H + timedelta(minutes=1), {"sev": 3}),
        ("host-b", T0 + 1 * H + timedelta(minutes=1), {"sev": 3, "uid": "rule-2"}),
    )
    r = run(rig, ledger, T0 + 5 * H + timedelta(minutes=30), cfg(history_hours=6))
    assert r.ok
    got = {(o.entity, o.rule, (o.hour - T0) // H): o for o in stored(ledger)}
    assert set(got) == {
        ("host-a", "siem:rule-1", 1),
        ("host-a", "siem:rule-1", 2),
        ("host-b", "siem:rule-2", 1),
    }
    o = got[("host-a", "siem:rule-1", 1)]
    assert (o.count, o.severity, o.techniques, o.title) == (2, 4, ("T1003", "T1059"), "a title")
    assert o.first == T0 + 1 * H + timedelta(minutes=5)
    assert o.last == T0 + 1 * H + timedelta(minutes=50)
    assert got[("host-a", "siem:rule-1", 2)].techniques == ()


def test_a_severity_3_row_with_null_techniques_is_kept_and_the_rest_is_counted(rig, ledger):
    w = T0 + 2 * H
    rig.rows(
        ("host-a", w + timedelta(minutes=1), {"sev": 3, "techs": None, "uid": "null-techs"}),
        ("host-a", w + timedelta(minutes=2), {"sev": 3, "techs": [], "uid": "empty-techs"}),
        (
            "host-a",
            w + timedelta(minutes=3),
            {"sev": 1, "techs": ["T1059"], "uid": "low-with-tech"},
        ),
        ("host-a", w + timedelta(minutes=4), {"sev": 1, "techs": None, "uid": "low-null"}),
        ("host-a", w + timedelta(minutes=5), {"sev": 1, "techs": [], "uid": "low-empty"}),
        ("host-a", w + timedelta(minutes=6), {"sev": 2, "techs": None, "uid": "at-the-bar"}),
    )
    r = run(rig, ledger, T0 + 6 * H, cfg(history_hours=6))
    assert {o.rule for o in stored(ledger)} == {
        "siem:null-techs", "siem:empty-techs", "siem:low-with-tech", "siem:at-the-bar",
    }  # fmt: skip
    assert (r.rows_kept, r.left_out) == (4, 2)
    assert r.summary()["left_out"] == 2


def test_a_higher_bar_reads_fewer_rows(rig, ledger):
    rig.rows(("host-a", T0 + H, {"sev": 2}), ("host-a", T0 + H, {"sev": 4, "uid": "r2"}))
    r = run(rig, ledger, T0 + 6 * H, cfg(history_hours=6, min_severity=3))
    assert [o.rule for o in stored(ledger)] == ["siem:r2"]
    assert r.left_out == 1


def test_unattributed_and_nameless_rows_are_counted_and_not_stored(rig, ledger):
    w = T0 + 2 * H
    rig.rows(
        ("sensor-a", w, {"sev": 3, "uid": "traffic"}),
        ("sensor-a", w, {"sev": 3, "uid": "traffic"}),
        ("sensor-a", w, {"sev": 3, "uid": "own-os"}),
        (None, w, {"sev": 3, "uid": "nobody"}),
        ("", w, {"sev": 3, "uid": "blank"}),
        ("host-a", w, {"sev": 3, "uid": "real"}),
    )
    r = run(rig, ledger, T0 + 6 * H, cfg(history_hours=6, unattributed_rules={"siem:traffic"}))
    assert sorted((o.entity, o.rule) for o in stored(ledger)) == [
        ("host-a", "siem:real"),
        ("sensor-a", "siem:own-os"),
    ]
    assert (r.unattributed, r.nameless, r.rows_kept) == (2, 2, 6)


def test_the_row_limit_is_an_error_for_the_span_and_not_a_short_answer(rig, ledger):
    for i in range(4):
        rig.rows((f"host-{i}", T0 + 2 * H, {"sev": 3}))
    r = run(rig, ledger, T0 + 6 * H, cfg(history_hours=6, max_rows=3))
    assert not r.ok and "more than 3 buckets" in r.error
    assert stored(ledger) == []
    c = ledger.cursor(SRC)
    assert c.position is None and c.failures == 1 and "more than 3" in c.last_error
    ok = run(rig, ledger, T0 + 6 * H, cfg(history_hours=6, max_rows=4))  # exactly the limit is fine
    assert ok.ok and len(stored(ledger)) == 4


# ----------------------------------------------------------------------------- the spans
def test_a_first_run_reads_history_back_in_spans_of_six_hours(ledger):
    now = T0 + 20 * H + timedelta(minutes=20)
    spans = plan_spans(cfg(history_hours=15), None, now)
    assert spans == [
        (T0 + 5 * H, T0 + 11 * H),
        (T0 + 11 * H, T0 + 17 * H),
        (T0 + 17 * H, now),
    ]


def test_every_run_starts_three_hours_before_the_cursor_and_the_cursor_is_the_last_whole_hour(
    rig, ledger
):
    r = run(rig, ledger, T0 + 10 * H + timedelta(minutes=30))
    assert r.cursor == T0 + 10 * H  # the partial hour 10 is not final
    assert ledger.cursor(SRC).position == T0 + 10 * H
    spans = plan_spans(cfg(), T0 + 10 * H, T0 + 11 * H + timedelta(minutes=5))
    assert spans[0][0] == T0 + 7 * H


def test_the_partial_hour_is_read_again_and_replaced(rig, ledger):
    rig.rows(("host-a", T0 + 10 * H + timedelta(minutes=2), {"sev": 3}))
    run(rig, ledger, T0 + 10 * H + timedelta(minutes=30))
    assert total(ledger) == 1
    rig.rows(("host-a", T0 + 10 * H + timedelta(minutes=40), {"sev": 3}))
    run(rig, ledger, T0 + 11 * H + timedelta(minutes=10))
    (o,) = stored(ledger)
    assert (o.count, o.hour) == (2, T0 + 10 * H)
    assert ledger.cursor(SRC).position == T0 + 11 * H


def test_late_rows_inside_the_overlap_are_picked_up(rig, ledger):
    run(rig, ledger, T0 + 10 * H + timedelta(minutes=30))
    rig.rows(("host-a", T0 + 8 * H + timedelta(minutes=5), {"sev": 3}))  # arrived late, hour 8
    run(rig, ledger, T0 + 10 * H + timedelta(minutes=50))
    assert total(ledger) == 1


def test_a_two_day_outage_is_caught_up_over_several_spans_with_nothing_lost_at_the_edges(
    rig, ledger
):
    run(rig, ledger, T0 + 10 * H + timedelta(minutes=30))
    # one finding at every full hour (on every span edge too) and one a minute before it
    items = []
    for k in range(11, 11 + 49):
        items.append(("host-a", T0 + k * H, {"sev": 3, "uid": "edge"}))
        items.append(("host-a", T0 + k * H - timedelta(minutes=1), {"sev": 3, "uid": "before"}))
    rig.rows(*items)
    now = T0 + 59 * H + timedelta(minutes=30)
    before = len(rig.calls)
    r = run(rig, ledger, now, cfg(history_hours=24, max_spans=20))
    assert r.ok and r.spans_read > 4
    assert (len(rig.calls) - before) == 2 * r.spans_read  # one read and one count per span
    seen = {(o.rule, (o.hour - T0) // H): o.count for o in stored(ledger)}
    for k in range(11, 60):  # hour 59 is ``now``'s own partial hour: its edge finding is read too
        assert seen[("siem:edge", k)] == 1, k
    for k in range(10, 59):  # a minute before each edge belongs to the hour before it
        assert seen[("siem:before", k)] == 1, k
    assert total(ledger) == len(items)  # nothing lost, nothing counted twice
    assert r.cursor == T0 + 59 * H and r.behind_hours == 0


def test_spans_per_run_are_limited_and_the_result_says_how_far_behind_it_is(rig, ledger):
    run(rig, ledger, T0 + 10 * H)
    now = T0 + 58 * H
    r = run(rig, ledger, now, cfg(history_hours=24, max_spans=2))
    assert r.ok and r.spans_read == 2 and r.more_to_read and r.spans_planned > 2
    assert r.behind_hours == (T0 + 58 * H - r.cursor) / H
    assert r.behind_hours > 30
    while True:
        r = run(rig, ledger, now, cfg(history_hours=24, max_spans=2))
        if not r.more_to_read:
            break
    assert r.behind_hours == 0


def test_a_failure_in_the_third_span_keeps_two_and_leaves_the_cursor_there(rig, ledger):
    rig.rows(*[("host-a", T0 + k * H + timedelta(minutes=3), {"sev": 3}) for k in range(0, 24)])
    rig.fail_on_call = 5  # span 1: calls 1-2, span 2: calls 3-4, span 3: call 5
    now = T0 + 24 * H + timedelta(minutes=30)
    r = run(rig, ledger, now, cfg(history_hours=24, max_spans=10))
    assert not r.ok and r.spans_read == 2 and "the engine said no" in r.error
    assert sorted((o.hour - T0) // H for o in stored(ledger)) == list(range(12))
    c = ledger.cursor(SRC)
    assert c.position == T0 + 12 * H and c.failures == 1 and "engine said no" in c.last_error
    rig.fail_on_call = None  # the next run resumes three hours before the cursor and finishes
    r = run(rig, ledger, now, cfg(history_hours=24, max_spans=10))
    assert r.ok and total(ledger) == 24
    assert ledger.cursor(SRC).failures == 0


def test_a_zoneless_now_is_refused(rig, ledger):
    with pytest.raises(ValueError, match="without a zone"):
        run(rig, ledger, datetime(2026, 3, 1, 10))


def test_a_run_reads_no_clock(rig, ledger):
    r = run(rig, ledger, datetime(2020, 1, 1, 5, tzinfo=UTC))  # the past is as good as any time
    assert r.ok and r.cursor == datetime(2020, 1, 1, 5, tzinfo=UTC)
    assert all(p["until"] <= datetime(2020, 1, 1, 5, tzinfo=UTC) for _, p in rig.calls)
