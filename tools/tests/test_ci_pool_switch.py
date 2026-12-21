# SPDX-License-Identifier: Apache-2.0
"""tools/ci_pool_switch.py: the hysteresis of the automatic pool switch."""

from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ci_pool_switch as sw

T0 = dt.datetime(2026, 12, 21, 15, 0, tzinfo=dt.UTC)


def at(minutes: int) -> dt.datetime:
    return T0 + dt.timedelta(minutes=minutes)


def test_a_deep_queue_turns_the_pool_on():
    on, since, _ = sw.decide(sw.ON_ABOVE + 1, False, None, T0)
    assert on and since is None


def test_a_shallow_queue_leaves_hosted_alone():
    assert sw.decide(sw.ON_ABOVE, False, None, T0)[0] is False


def test_between_the_thresholds_the_pool_stays_on():
    on, since, _ = sw.decide(sw.OFF_BELOW, True, None, T0)
    assert on and since is None


def test_off_needs_the_whole_hold_below_the_threshold():
    on, since, _ = sw.decide(0, True, None, T0)
    assert on and since == T0  # the clock starts
    on, since2, _ = sw.decide(0, True, since, at(sw.HOLD_MINUTES - 1))
    assert on and since2 == T0
    on, since3, _ = sw.decide(0, True, since, at(sw.HOLD_MINUTES))
    assert not on and since3 is None


def test_a_rise_resets_the_hold():
    on, since, _ = sw.decide(sw.OFF_BELOW + 5, True, T0, at(10))
    assert on and since is None


def test_the_workflow_is_off_until_the_operator_switches_it_on():
    import yaml

    root = Path(__file__).resolve().parents[2]
    doc = yaml.safe_load((root / ".github/workflows/ci-pool-switch.yml").read_text())
    assert doc["jobs"]["switch"]["if"] == "vars.HNX_POOL_SWITCH == 'on'"


def test_a_full_pool_is_never_turned_on_and_is_left_when_it_fills():
    assert sw.decide(sw.ON_ABOVE + 50, False, None, T0, free=sw.MIN_FREE - 1)[0] is False
    assert sw.decide(sw.ON_ABOVE + 50, False, None, T0, free=sw.MIN_FREE)[0] is True
    assert sw.decide(sw.ON_ABOVE + 50, True, None, T0, free=sw.SATURATED - 1)[0] is False
