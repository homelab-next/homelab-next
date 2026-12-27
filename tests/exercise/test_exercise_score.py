# SPDX-License-Identifier: Apache-2.0
"""The exercise scorer: each verdict from a small fixture, and the two bounded lake reads."""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from homelabnext.exercise import record as record_mod
from homelabnext.exercise import score as score_mod
from homelabnext.exercise.record import RunRecord, StepRecord
from homelabnext.exercise.score import (
    DEFAULT_GRACE,
    DEFAULT_SETTLE,
    Finding,
    Findings,
    ReadConfig,
    ScoreError,
    Telemetry,
    read_findings,
    read_telemetry,
    score,
    step_windows,
)
from homelabnext.lake import FakeLake
from homelabnext.lake.errors import LakeError

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
S = timedelta(seconds=1)
HOST = "range-a.example.com"


def step(n=1, technique="T1033", target=HOST, start=0, end=60, status="success", **kw):
    return StepRecord(
        step_no=n,
        tactic="discovery",
        technique=technique,
        ability_id=f"ability-{n}",
        ability_name=f"step {n}",
        target=target,
        started_at=None if start is None else T0 + start * S,
        finished_at=None if end is None else T0 + end * S,
        exec_status=status,
        **kw,
    )


def run_of(*steps, **kw):
    base = dict(  # noqa: C408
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
    base.update(kw)
    return RunRecord(**base)


def finding(uid="f1", at=30, techs=("T1033",), host=HOST, det="d-1"):
    return Finding(uid=uid, detection_id=det, host=host, time=T0 + at * S, techniques=techs)


NOW = T0 + 100 * 3600 * S  # long after every window here has settled


def verdict(rec, rows=(), events=1, later=1, now=NOW, n=1):
    steps = range(1, 6)
    telemetry = Telemetry({(HOST, i): events for i in steps}, {(HOST, i): later for i in steps})
    return score(rec, Findings(tuple(rows)), telemetry, now=now).steps[n - 1]


# ----------------------------------------------------------------------------- the verdicts
def test_not_run_is_never_a_miss():
    for rec in (
        run_of(step(status="not_run")),
        run_of(step(start=None, end=None)),
    ):
        v = verdict(rec, events=0)
        assert v.verdict == "not_run"


def test_not_yet_until_the_window_has_settled_whatever_the_lake_holds():
    rec = run_of(step())
    due = step_windows(rec)[1][1] + DEFAULT_SETTLE
    for rows in ((), (finding(),), (finding(at=9000, host="other"),)):
        assert verdict(rec, rows, now=due - S).verdict == "not_yet"
    assert verdict(rec, now=due).verdict == "missed"


def test_a_host_silent_after_the_window_is_blind_and_not_missed():
    v = verdict(run_of(step()), later=0)
    assert v.verdict == "blind" and "after the window" in v.reason


def test_blind_when_the_host_sent_nothing():
    v = verdict(run_of(step()), events=0)
    assert v.verdict == "blind"


def test_missed_when_the_host_sent_and_nothing_fired():
    assert verdict(run_of(step()), events=5).verdict == "missed"


def test_caught_exact():
    v = verdict(run_of(step()), [finding()])
    assert (v.verdict, v.basis) == ("caught", "exact")
    assert v.detection_ids == ("d-1",)
    assert v.finding_uids == ("f1",)
    assert v.seconds_to_finding == 30


def test_caught_related_shares_the_parent_technique():
    rec = run_of(step(technique="T1552.003"))
    for tech in ("T1552.004", "T1552"):
        v = verdict(rec, [finding(techs=(tech,))])
        assert (v.verdict, v.basis) == ("caught", "related")
    # an exact match wins over a related one, and only it is listed
    v = verdict(
        rec, [finding("f1", 10, ("T1552.004",), det="d-r"), finding("f2", 40, ("T1552.003",))]
    )
    assert (v.basis, v.finding_uids, v.seconds_to_finding) == ("exact", ("f2",), 40)


def test_seen_other_when_a_finding_names_another_technique():
    v = verdict(run_of(step()), [finding(techs=("T1059",))])
    assert v.verdict == "seen_other"
    assert v.finding_uids == ("f1",)


def test_a_finding_without_techniques_is_seen_other():
    assert verdict(run_of(step()), [finding(techs=())]).verdict == "seen_other"


def test_a_finding_makes_a_step_seen_even_with_no_raw_events():
    assert verdict(run_of(step()), [finding()], events=0).verdict == "caught"


def test_window_edges_are_inside_and_one_second_beyond_is_out():
    rec = run_of(step(start=100, end=160))
    end = 160 + int(DEFAULT_GRACE.total_seconds())
    for at in (100, end):
        assert verdict(rec, [finding(at=at)]).verdict == "caught"
    for at in (94, end + 1):  # 5 s of clock tolerance before the start
        assert verdict(rec, [finding(at=at)]).verdict == "missed"
    assert verdict(rec, [finding(at=95)]).verdict == "caught"


def test_a_finding_on_another_host_does_not_count():
    v = verdict(run_of(step()), [finding(host="other.example.com")])
    assert v.verdict == "missed"


def test_host_names_compare_without_case():
    assert verdict(run_of(step()), [finding(host=HOST.upper())]).verdict == "caught"


def test_steps_are_scored_by_their_own_window_and_host():
    other = "range-b.example.com"
    rec = run_of(
        step(1, "T1033", HOST, 0, 60),
        step(2, "T1057", other, 3000, 3060),
        step(3, "T1087.001", HOST, 6000, 6060, status="not_run"),
        targets=(HOST, other),
    )
    rows = [finding("a", 10, ("T1033",)), finding("b", 3010, ("T1057",), host=other)]
    res = score(rec, Findings(rows), Telemetry({(HOST, 3): 9}), now=NOW)
    assert [s.verdict for s in res.steps] == ["caught", "caught", "not_run"]
    assert res.counts() == {
        "caught": 2,
        "seen_other": 0,
        "missed": 0,
        "blind": 0,
        "not_run": 1,
        "not_yet": 0,
    }


def test_score_is_pure_and_repeatable():
    rec = run_of(step())
    findings = Findings((finding(),))
    assert score(rec, findings, Telemetry(), now=NOW) == score(rec, findings, Telemetry(), now=NOW)


def test_the_scorer_names_its_version():
    res = score(run_of(step()), Findings(), Telemetry(), now=NOW, scorer_version="9")
    assert res.scorer_version == "9"


# ----------------------------------------------------------------------------- the record
def test_a_record_round_trips_through_a_file(tmp_path):
    rec = run_of(step(command="whoami"), step(2, "T1057", status="not_run", start=None, end=None))
    path = tmp_path / "run.json"
    record_mod.write_record(rec, path)
    assert record_mod.load_record(path) == rec
    assert [p.name for p in tmp_path.iterdir()] == ["run.json"]  # no temporary left


def test_a_record_refuses_what_is_not_whole():
    with pytest.raises(record_mod.RecordError):
        step(technique="1033")
    with pytest.raises(record_mod.RecordError):
        StepRecord(1, "t", "T1033", "a", "n", HOST, datetime(2026, 3, 1), None, "success")
    with pytest.raises(record_mod.RecordError):
        run_of(step(1), step(1))
    with pytest.raises(record_mod.RecordError):
        run_of(step(), status="nonsense")
    with pytest.raises(record_mod.RecordError):
        RunRecord.from_dict({"run_id": "x"})


# ----------------------------------------------------------------------------- the lake reads
FINDINGS_FULL = '"lakecat"."soc"."detection_finding"'
RAW_FULL = '"lakecat"."soc"."raw_archive"'


class Rig:
    """The in-memory lake knows no catalog, so the wrapper cuts the prefix off every statement.  The
    raw table is stood in for by ``network_activity`` (host name in ``src_endpoint.hostname``)."""

    def __init__(self):
        self.lake = FakeLake()
        self.calls: list[tuple[str, dict]] = []
        self.n = 0

    def run(self, sql, params):
        self.calls.append((sql, dict(params)))
        sql = sql.replace(FINDINGS_FULL, '"detection_finding"').replace(
            RAW_FULL, '"network_activity"'
        )
        return self.lake.query(sql, params)

    def add_finding(self, f: Finding, **extra):
        self.n += 1
        row = {
            "uid": f.uid,
            "tlp": "red",
            "time": f.time,
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "severity_id": 1,
            "finding_uid": "rule",
            "finding_title": "t",
            "detection_id": f.detection_id,
            "attack_techniques": list(f.techniques) or None,
            "host_name": f.host,
            "metadata": {"version": "1.3.0", "product": "siem"},
        }
        self.lake.write_batch("detection_finding", [row], idempotency_key=f"f{self.n}")

    def add_event(self, host, when):
        self.n += 1
        row = {
            "uid": f"e{self.n}",
            "tlp": "red",
            "time": when,
            "class_uid": 4001,
            "category_uid": 4,
            "activity_id": 1,
            "severity_id": 1,
            "src_endpoint": {"hostname": host},
            "dst_endpoint": {"hostname": "peer.example.com"},
        }
        self.lake.write_batch("network_activity", [row], idempotency_key=f"e{self.n}")


@pytest.fixture
def rig():
    return Rig()


def cfg(**kw):
    return ReadConfig(
        **{"catalog": "lakecat", "telemetry_host_column": "src_endpoint.hostname", **kw}
    )


def read_both(rig, rec, config=None):
    config = config or cfg()
    return (
        read_findings(rig.run, rig.lake, config, rec),
        read_telemetry(rig.run, rig.lake, config, rec),
    )


def test_findings_and_telemetry_from_the_lake_score_end_to_end(rig):
    rec = run_of(
        step(1, "T1033", start=0, end=60),
        step(2, "T1057", start=120, end=180),
        step(3, "T1087.001", start=240, end=300),
        step(4, "T1070.003", start=360, end=420, status="not_run"),
    )
    rig.add_finding(finding("a", 30, ("T1033",)))
    rig.add_finding(finding("late", 9000, ("T1033",)))  # past every window, sets the newest
    rig.add_event(HOST, T0 + 130 * S)  # in the windows of steps 1 and 2 ...
    rig.add_event(HOST, T0 + 9000 * S)  # ... and after them
    findings, telemetry = read_both(rig, rec)
    res = score(rec, findings, telemetry, now=NOW)
    assert [s.verdict for s in res.steps] == ["caught", "missed", "blind", "not_run"]


def test_a_finding_one_second_outside_the_window_is_left_out(rig):
    rec = run_of(step(1, start=0, end=60))
    end = 60 + int(DEFAULT_GRACE.total_seconds())
    rig.add_finding(finding("edge", end, ("T1033",)))
    rig.add_finding(finding("past", end + 1, ("T1033",)))
    rig.add_finding(finding("far", 9000, ("T1033",)))
    findings, telemetry = read_both(rig, rec)
    assert [f.uid for f in findings.rows if f.uid != "far"] == ["edge", "past"]
    v = score(rec, findings, telemetry, now=NOW).steps[0]
    assert v.finding_uids == ("edge",)  # "past" is one second outside


def test_a_finding_on_another_host_is_not_read(rig):
    rec = run_of(step())
    rig.add_finding(finding("x", 30, host="other.example.com"))
    findings, _ = read_both(rig, rec)
    assert findings.rows == ()


def test_telemetry_counts_each_window_edge_inclusively(rig):
    rec = run_of(step(1, start=100, end=160))
    end = 160 + int(DEFAULT_GRACE.total_seconds())
    for at in (94, end + 1):
        rig.add_event(HOST, T0 + at * S)
    _, telemetry = read_both(rig, rec)
    assert telemetry.events(HOST, 1) == 0
    rig.add_event(HOST, T0 + 100 * S)
    rig.add_event(HOST, T0 + end * S)
    _, telemetry = read_both(rig, rec)
    assert telemetry.events(HOST, 1) == 2


def test_the_reads_carry_whole_days_and_the_host_list(rig):
    other = "range-b.example.com"
    rec = run_of(
        step(1, start=0, end=60),
        step(2, target=other, start=90000, end=90060),
        targets=(HOST, other),
    )
    read_both(rig, rec)
    assert len(rig.calls) == 2  # one for the findings, one for the telemetry
    for sql, params in rig.calls:
        assert params["since"] == datetime(2026, 3, 1, tzinfo=UTC)
        assert params["until"] == datetime(2026, 3, 4, tzinfo=UTC)  # a day past the last window
        assert ":since" in sql and ":until" in sql
    for sql, params in rig.calls:
        assert sorted(v for k, v in params.items() if k[0] == "h") == sorted([other, HOST])
        assert "IN (" in sql


def test_a_value_cannot_change_a_statement(rig):
    evil = "x') OR 1=1 --"
    rec = run_of(step(target=evil), targets=(evil,))
    read_both(rig, rec)
    for sql, _ in rig.calls:
        assert evil not in sql and "1=1" not in sql


def test_no_read_when_no_step_ran(rig):
    rec = run_of(step(status="not_run"))
    findings, telemetry = read_both(rig, rec)
    assert rig.calls == []
    assert (findings, telemetry.counts) == (Findings(), {})


def test_the_row_limit_raises(rig):
    rec = run_of(step())
    for i in range(3):
        rig.add_finding(finding(f"f{i}", 10 + i))
    with pytest.raises(ScoreError):
        read_findings(rig.run, rig.lake, cfg(max_rows=2), rec)
    assert len(read_findings(rig.run, rig.lake, cfg(max_rows=3), rec).rows) == 3


def test_table_names_must_be_plain_identifiers():
    with pytest.raises(LakeError):
        ReadConfig(catalog="a b")
    with pytest.raises(ScoreError):
        ReadConfig(catalog="c", max_rows=0)


# ----------------------------------------------------------------------------- what the package may do
def test_the_scorer_only_reads():
    """No statement the module builds writes, and it imports no client that could send anything."""
    for mod in (score_mod, record_mod):
        tree = ast.parse(Path(mod.__file__).read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        assert not {
            i
            for i in imported
            if i.split(".")[0] in {"requests", "urllib", "http", "socket", "subprocess", "smtplib"}
        }
    rig = Rig()
    rec = run_of(step())
    read_both(rig, rec)
    for sql, _ in rig.calls:
        assert sql.lstrip().upper().startswith("SELECT")
        assert not any(w in sql.upper().split() for w in ("INSERT", "UPDATE", "DELETE", "DROP"))


# ----------------------------------------------------------------------------- one finding, one step
def two_steps(first, second):
    """Step 1 at 0 to 60 s, step 2 at 120 to 180 s: the windows overlap."""
    return run_of(step(1, first, start=0, end=60), step(2, second, start=120, end=180))


def both(rec, *rows):
    telemetry = Telemetry({(HOST, 1): 1, (HOST, 2): 1}, {(HOST, 1): 1, (HOST, 2): 1})
    return [s.verdict for s in score(rec, Findings(rows), telemetry, now=NOW).steps]


@pytest.mark.parametrize(
    ("first", "second", "at", "names", "want"),
    [
        ("T1083", "T1083", 150, "T1083", ["blind", "caught"]),  # cannot be told apart
        ("T1033", "T1057", 150, "T1057", ["missed", "caught"]),
        ("T1033", "T1057", 150, "T1033", ["caught", "missed"]),  # late, after step 2 began
        ("T1033", "T1057", 150, "T1059", ["blind", "seen_other"]),
        ("T1552.003", "T1057", 150, "T1552.004", ["caught", "missed"]),
        ("T1033", "T1057", 117, "T1033", ["caught", "missed"]),  # in step 2's tolerance only
        ("T1033", "T1057", 117, "T1057", ["missed", "caught"]),
        ("T1083", "T1083", 117, "T1083", ["caught", "missed"]),
        ("T1033", "T1057", 117, "T1059", ["seen_other", "missed"]),
    ],
)
def test_each_finding_counts_for_one_step(first, second, at, names, want):
    assert both(two_steps(first, second), finding(at=at, techs=(names,))) == want


def test_a_finding_before_the_start_is_at_zero_seconds():
    assert verdict(run_of(step(start=100, end=160)), [finding(at=97)]).seconds_to_finding == 0


def test_a_step_that_did_not_finish_is_not_measured_and_keeps_its_findings():
    rec = run_of(
        step(1, "T1033", start=0, end=60),
        step(2, "T1057", start=120, end=None, status="unfinished"),
    )
    res = score(
        rec,
        Findings((finding(at=150, techs=("T1057",)),)),
        Telemetry({(HOST, 1): 1}, {(HOST, 1): 1}),
        now=NOW,
    )
    assert [s.verdict for s in res.steps] == ["missed", "blind"]
    assert "did not finish" in res.steps[1].reason


# ----------------------------------------------------------------------------- other forms of a name
def test_an_earlier_step_that_lost_an_equal_finding_says_to_which_step():
    rec = two_steps("T1083", "T1083")
    res = score(
        rec,
        Findings((finding(at=150, techs=("T1083",)),)),
        Telemetry({(HOST, 1): 1, (HOST, 2): 1}, {(HOST, 1): 1, (HOST, 2): 1}),
        now=NOW,
    )
    assert "step 2" in res.steps[0].reason and "told apart" in res.steps[0].reason
    both_seen = (finding("a", 30, ("T1083",)), finding("b", 150, ("T1083",)))
    assert both(rec, *both_seen) == ["caught", "caught"]


def test_blind_after_a_silent_end_says_a_person_can_rule_it():
    assert "a person can rule it" in verdict(run_of(step()), later=0).reason


NAMES = [("range-a", "Range-A.example.com"), ("range-a.example.com", "range-a")]


def named(rig, target, *, sending, other_finding=None, other_raw=False, own_finding=False):
    rec = run_of(step(target=target), targets=(target,))
    if sending:
        rig.add_event(target, T0 + 30 * S)
    rig.add_event(target, T0 + 9000 * S)
    if other_finding:
        rig.add_finding(finding("other", at=30, host=other_finding))
    if other_raw:
        rig.add_event(other_raw, T0 + 30 * S)
    if own_finding:
        rig.add_finding(finding("own", at=40, host=target))
    return score(rec, *read_both(rig, rec), now=NOW).steps[0]


@pytest.mark.parametrize(("target", "sent"), NAMES)
def test_a_hit_under_the_exact_name_stands_and_the_other_name_is_a_note(rig, target, sent):
    v = named(rig, target, sending=False, other_finding=sent, other_raw=sent, own_finding=True)
    assert v.verdict == "caught" and sent.lower() in v.reason


@pytest.mark.parametrize(("target", "sent"), NAMES)
def test_a_finding_under_another_form_of_the_name_is_blind(rig, target, sent):
    v = named(rig, target, sending=True, other_finding=sent)
    assert v.verdict == "blind" and sent.lower() in v.reason


@pytest.mark.parametrize(("target", "sent"), NAMES)
def test_raw_events_only_under_another_form_of_the_name_are_blind(rig, target, sent):
    v = named(rig, target, sending=False, other_raw=sent)
    assert v.verdict == "blind" and sent.lower() in v.reason


@pytest.mark.parametrize(("target", "sent"), NAMES)
def test_raw_events_under_both_names_are_measured_with_a_note(rig, target, sent):
    v = named(rig, target, sending=True, other_raw=sent)
    assert v.verdict == "missed" and sent.lower() in v.reason


ADDRESSES = ("192.0.2.10", "192.0.2.11")  # no-raw-endpoint: allow documentation-range addresses


@pytest.mark.parametrize(
    ("target", "neighbour"),
    [ADDRESSES, (ADDRESSES[0], "192"), ("2001:db8::1", "2001:db8::1.example.com")],
)
def test_an_address_has_no_other_forms(rig, target, neighbour):
    v = named(rig, target, sending=False, other_finding=neighbour, other_raw=neighbour)
    assert v.verdict == "blind" and v.reason == score_mod.SILENT


def test_a_longer_name_that_only_starts_alike_is_another_host(rig):
    rec = run_of(step(target="range-a"), targets=("range-a",))
    rig.add_event("range-a", T0 + 30 * S)
    rig.add_event("range-a", T0 + 9000 * S)
    rig.add_event("range-a2.example.com", T0 + 30 * S)
    assert score(rec, *read_both(rig, rec), now=NOW).steps[0].verdict == "missed"


def test_the_clock_tolerance_is_bounded():
    for bad in (-1, 61):
        with pytest.raises(ScoreError):
            ReadConfig(catalog="c", slack=bad * S)
