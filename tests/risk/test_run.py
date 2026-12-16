# SPDX-License-Identifier: Apache-2.0
"""One run: intake, coverage, score, remember; and the backfill."""

from __future__ import annotations

from datetime import timedelta

import pytest

from homelabnext.risk.ledger import Ledger
from homelabnext.risk.report import explain
from homelabnext.risk.run import MAX_BACKFILL_HOURS, backfill, run_once
from homelabnext.risk.settings import WINDOWS
from tests.risk.rig import DAY0, DAY1, H, Lake, expected, settings


@pytest.fixture
def ledger(tmp_path):
    return Ledger(tmp_path / "l.db")


@pytest.fixture
def cfg(tmp_path):
    return settings(tmp_path)


def snaps(ledger, window=None):
    return {(s.entity, s.window_hours, s.at): s for s in ledger.latest_snapshots(window)}


def test_two_runs_a_day_apart_the_second_sees_both_findings(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - timedelta(minutes=5))
    lake.finding("host-a", DAY0 - timedelta(hours=1), rule="r1", techs=("T1110",))
    first = run_once(cfg, ledger, lake, expected("host-a"), now=DAY0)
    assert first.ok and first.exit_code == 0 and first.summary["scored"] == 1
    v1 = {s.window_hours: s for s in ledger.latest_snapshots()}
    assert v1[24].value > 0 and v1[24].breadth == 1

    lake.archive("host-a", DAY1 - timedelta(minutes=5))
    lake.finding("host-a", DAY1 - timedelta(minutes=30), rule="r2", techs=("T1059",))
    second = run_once(cfg, ledger, lake, expected("host-a"), now=DAY1)
    assert second.ok
    s24 = ledger.snapshots("host-a", 24)
    s168 = ledger.snapshots("host-a", 168)
    assert [s.at for s in s168] == [DAY0, DAY1]
    # a day on, the first finding has left the 24 hour window and is still in the 7 day one
    x24 = explain(ledger, cfg.score, "host-a", window_hours=24)
    x168 = explain(ledger, cfg.score, "host-a", window_hours=168)
    assert {c.rule for c in x24.score.contributions} == {"siem:r2"}
    assert {c.rule for c in x168.score.contributions} == {"siem:r1", "siem:r2"}
    assert s168[-1].breadth == 2 and s168[-1].value > s168[0].value
    assert s24[-1].breadth == 1
    assert second.summary["highest"]["168"]["entity"] == "host-a"
    assert second.summary["attack_version"]


def test_a_locked_second_start_changes_nothing(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("host-a", DAY0 - H)
    with Ledger(ledger.path).lock() as got:
        assert got
        result = run_once(cfg, ledger, lake, expected("host-a"), now=DAY0)
    assert not result.ran and result.ok and result.exit_code == 0
    assert "already running" in result.summary["status"]
    assert ledger.runs() == [] and ledger.latest_snapshots() == []
    assert ledger.cursor(cfg.intake.source).position is None
    assert lake.statements == []  # not even a read


def test_an_intake_failure_stores_coverage_and_no_snapshot(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("host-a", DAY0 - H)
    assert run_once(cfg, ledger, lake, expected("host-a"), now=DAY0).ok
    before = ledger.latest_snapshots()
    lake.archive("host-a", DAY1 - H)
    lake.fail_findings = True
    bad = run_once(cfg, ledger, lake, expected("host-a"), now=DAY1)
    assert not bad.ok and bad.exit_code == 1
    assert any("intake failed" in p for p in bad.summary["problems"])
    assert ledger.latest_snapshots() == before  # nothing new stored as a score
    assert ledger.runs(1)[0][3]["ok"] is False
    assert ledger.latest_coverage()  # the proof of what could be seen is kept
    assert ledger.cursor(cfg.intake.source).failures == 1


def test_intake_behind_by_more_than_the_stale_limit_is_not_ok(tmp_path, ledger):
    cfg = settings(tmp_path, intake={"history_hours": 48, "max_spans": 1})
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("host-a", DAY0 - H)
    result = run_once(cfg, ledger, lake, expected("host-a"), now=DAY0)
    assert not result.ok and "behind" in result.summary["problems"][0]
    assert ledger.latest_snapshots() == [] and ledger.latest_coverage()


def test_a_dark_host_has_no_snapshot_and_a_quiet_seen_host_has_zero(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("host-a", DAY0 - H)
    lake.archive("host-b", DAY0 - H)  # seen, no finding
    lake.archive("host-c", DAY0 - timedelta(hours=12))  # dark: silent past the limit
    result = run_once(cfg, ledger, lake, expected("host-a", "host-b", "host-c", "host-d"), now=DAY0)
    assert result.ok
    got = snaps(ledger)
    names = {k[0] for k in got}
    assert names == {"host-a", "host-b"}  # host-c is dark, host-d never seen: no row at all
    assert {k: v.value for k, v in got.items() if k[0] == "host-b"} == {
        ("host-b", 24, DAY0): 0.0,
        ("host-b", 168, DAY0): 0.0,
    }
    assert sorted(result.summary["blind"]) == ["host-c", "host-d"]
    assert result.summary["scored_zero"] == 1
    states = {c.entity: c.sight.value for c in ledger.latest_coverage()}
    assert states["host-c"] == "dark" and states["host-d"] == "never-seen"


def test_case_folding_makes_one_host_one_entity(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("HOST-A", DAY0 - H, rule="r1")
    lake.finding("Host-A", DAY0 - H, rule="r1")  # the same rule in the same hour, spelled again
    lake.finding("host-A", DAY0 - 2 * H, rule="r2", techs=("T1059",))
    result = run_once(cfg, ledger, lake, expected("Host-A"), now=DAY0)
    assert result.ok and result.summary["scored"] == 1
    assert {s.entity for s in ledger.latest_snapshots()} == {"Host-A"}  # the list's spelling
    x = explain(ledger, cfg.score, "HOST-a")
    assert x.entity == "Host-A" and {c.rule for c in x.score.contributions} == {
        "siem:r1",
        "siem:r2",
    }
    assert sum(c.count for c in x.score.contributions if c.rule == "siem:r1") == 2


def test_an_unlisted_name_is_scored_and_marked(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.archive("stray-1", DAY0 - H)
    lake.finding("stray-1", DAY0 - H)
    lake.finding("only-in-findings", DAY0 - H)  # not in the raw archive at all
    result = run_once(cfg, ledger, lake, expected("host-a"), now=DAY0)
    assert result.ok
    got = {k[0]: v for k, v in snaps(ledger, 24).items()}
    assert set(got) == {"host-a", "stray-1", "only-in-findings"}
    assert got["stray-1"].value > 0
    states = {c.entity: c.sight.value for c in ledger.latest_coverage()}
    assert states["stray-1"] == states["only-in-findings"] == "unlisted"


def test_a_stale_source_scores_nobody_and_reads_as_blind(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    lake.finding("host-a", DAY0 - timedelta(minutes=90))  # newest finding is older than the limit
    result = run_once(cfg, ledger, lake, expected("host-a"), now=DAY0)
    assert result.ok and result.summary["source_stale"] is True
    assert result.summary["blind"] == ["host-a"]
    assert ledger.latest_snapshots() == []


def test_explain_equals_the_stored_value_and_the_parts_add_up(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY0 - H)
    for i, (rule, tech) in enumerate([("r1", "T1110"), ("r2", "T1059"), ("r3", "T1059")]):
        lake.finding("host-a", DAY0 - (i + 1) * H, rule=rule, techs=(tech,), sev=4)
    lake.finding("host-a", DAY0 - H, rule="r4", techs=None, sev=2)  # a rule with no technique
    assert run_once(cfg, ledger, lake, expected("host-a"), now=DAY0).ok
    for w in WINDOWS:
        stored = snaps(ledger, w)[("host-a", w, DAY0)]
        x = explain(ledger, cfg.score, "host-a", window_hours=w)
        assert x.stored == stored.value and not x.differs
        assert x.score.value == pytest.approx(stored.value)
        parts = sum(p for c in x.score.contributions for _, _, p in c.parts)
        assert parts == pytest.approx(sum(c.points for c in x.score.contributions))
        assert parts * x.score.factor == pytest.approx(x.score.value)
        assert x.score.breadth == stored.breadth


def test_explain_at_an_earlier_time_recomputes_that_moment(cfg, ledger):
    lake = Lake()
    lake.archive("host-a", DAY1 - H)
    lake.finding("host-a", DAY0 - H, rule="r1")
    assert run_once(cfg, ledger, lake, expected("host-a"), now=DAY0).ok
    lake.finding("host-a", DAY1 - H, rule="r2", techs=("T1059",))
    assert run_once(cfg, ledger, lake, expected("host-a"), now=DAY1).ok
    then = explain(ledger, cfg.score, "host-a", window_hours=168, at=DAY0)
    assert {c.rule for c in then.score.contributions} == {"siem:r1"}
    assert then.stored == ledger.snapshots("host-a", 168)[0].value


# ------------------------------------------------------------------------------ backfill
def seeded():
    lake = Lake()
    lake.archive("host-a", DAY1 - H)
    lake.archive("host-b", DAY1 - H)
    for h in range(1, 60, 7):
        lake.finding("host-a", DAY1 - h * H, rule=f"r{h}", techs=("T1110",))
    lake.finding("host-a", DAY1 - H, rule="recent", techs=("T1059",))
    return lake


def keyed(ledger):
    return sorted(
        (s.entity, s.window_hours, s.at, s.value, s.breadth)
        for e in ("host-a", "host-b")
        for w in WINDOWS
        for s in ledger.snapshots(e, w)
    )


def test_backfill_twice_is_the_same_and_skips_hours_without_a_full_window(cfg, ledger):
    lake = seeded()
    exp = expected("host-a", "host-b")
    first = backfill(cfg, ledger, lake, exp, hours=30, now=DAY1)
    assert first.ok
    once = keyed(ledger)
    start = DAY1.replace(minute=0) - 30 * H
    a24 = [s.at for s in ledger.snapshots("host-a", 24)]
    assert a24 == [start + 24 * H + i * H for i in range(7)]  # only hours with 24 read hours behind
    assert min(a24) == start + 24 * H
    assert ledger.snapshots("host-a", 168) == []  # the 168 hour window was never read whole
    assert first.summary["snapshots_by_window"] == {"24": 14, "168": 0}
    assert backfill(cfg, ledger, lake, exp, hours=30, now=DAY1).ok
    assert keyed(ledger) == once  # the same hour twice leaves one snapshot
    assert len(once) == len({(e, w, at) for e, w, at, _, _ in once})


def test_backfill_gives_the_168_hour_snapshot_only_with_168_hours_read(tmp_path, ledger):
    cfg = settings(tmp_path)
    lake = seeded()
    result = backfill(cfg, ledger, lake, expected("host-a", "host-b"), hours=170, now=DAY1)
    start = DAY1.replace(minute=0) - 170 * H
    assert result.ok
    assert min(s.at for s in ledger.snapshots("host-a", 24)) == start + 24 * H
    assert [s.at for s in ledger.snapshots("host-a", 168)] == [
        start + 168 * H,
        start + 169 * H,
        start + 170 * H,
    ]
    assert ledger.snapshots("host-b", 24)[0].value == 0.0  # seen and quiet: zero


def test_backfill_stores_nothing_when_a_span_fails(cfg, ledger):
    lake = seeded()
    lake.fail_findings = True
    result = backfill(cfg, ledger, lake, expected("host-a"), hours=48, now=DAY1)
    assert not result.ok and result.exit_code == 1
    assert ledger.latest_snapshots() == []


def test_backfill_hours_are_bounded_and_it_respects_the_lock(cfg, ledger):
    with pytest.raises(ValueError):
        backfill(cfg, ledger, Lake(), expected("host-a"), hours=MAX_BACKFILL_HOURS + 1, now=DAY1)
    with Ledger(ledger.path).lock():
        assert not backfill(cfg, ledger, Lake(), expected("host-a"), hours=30, now=DAY1).ran
