# SPDX-License-Identifier: Apache-2.0
"""A range target of the drills is listed by the risk scorer and never scored (ADR-0064, 8)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from homelabnext.risk.coverage import CoverageError, Expected
from homelabnext.risk.ledger import Ledger
from homelabnext.risk.model import Sight
from homelabnext.risk.report import NotScored, explain, render_top, top
from homelabnext.risk.run import backfill, run_once
from tests.risk.rig import DAY0, DAY1, H, Lake, settings

RANGE = Expected("range-a", True, kind="exercise-target")
HOSTS = [Expected("host-a", True), RANGE]


def lake():
    out = Lake()
    for host in ("host-a", "range-a"):
        for day in (DAY0, DAY1):
            out.archive(host, day - timedelta(minutes=5))
        out.finding(host, DAY1 - H)
    return out


def test_a_range_target_is_listed_and_never_scored(tmp_path):
    cfg, ledger = settings(tmp_path), Ledger(tmp_path / "ledger.db")
    result = run_once(cfg, ledger, lake(), HOSTS, now=DAY1)
    assert result.ok, result.summary
    assert result.summary["coverage"]["exercise-target"] == 1
    assert {s.entity for s in ledger.latest_snapshots(24)} == {"host-a"}
    (row,) = [c for c in ledger.latest_coverage() if c.entity == "range-a"]
    assert row.sight is Sight.EXERCISE_TARGET and not row.scored
    view = top(ledger, cfg.score)
    assert [s["entity"] for s in view["scores"]] == ["host-a"]
    assert "range-a  " in render_top(view) and "exercise-target" in str(view["cannot_be_scored"])
    with pytest.raises(NotScored, match="exercise-target"):
        explain(ledger, cfg.score, "range-a", at=DAY1)


def test_a_backfill_stores_no_score_of_a_range_target(tmp_path):
    cfg, ledger = settings(tmp_path), Ledger(tmp_path / "ledger.db")
    assert backfill(cfg, ledger, lake(), HOSTS, hours=48, now=DAY1).ok
    assert ledger.snapshots("range-a", 24) == []
    assert ledger.snapshots("host-a", 24)


def test_an_unknown_kind_is_still_refused():
    with pytest.raises(CoverageError):
        Expected("x", True, kind="range")
