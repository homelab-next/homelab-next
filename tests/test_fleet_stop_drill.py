# SPDX-License-Identifier: Apache-2.0
"""The parts of the fleet stop drill (tools/fleet_stop_drill.py) that need no process: CI's
``fleet-stop-drill`` job runs the drill itself."""

import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import fleet_stop_drill as drill

NOW = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)


def _results(**other):
    return dict.fromkeys(drill.CHECKS, (drill.PASS, "")) | {
        n.replace("_", "-"): (status, "why") for n, status in other.items()
    }


def test_every_check_is_a_method_of_the_drill():
    for name in drill.CHECKS:
        assert callable(getattr(drill.Drill, name.replace("-", "_"))), name


def test_a_check_that_could_not_be_measured_is_never_a_pass():
    results = _results(runs_cancelled=drill.UNMEASURED)
    assert drill.exit_code(results) == 3
    out = drill.record(results, 12.4, NOW)
    assert out["verified"] is False
    assert "last_verified" not in out and "last_failure" not in out
    assert out["checks"]["runs-cancelled"] == drill.UNMEASURED


def test_the_record_of_a_pass_and_of_a_failure():
    assert drill.exit_code(_results()) == 0
    out = drill.record(_results(), 12.4, NOW)
    assert (out["verified"], out["last_verified"], out["duration"]) == (
        True,
        "2030-01-02T03:04:05Z",
        12,
    )
    failed = _results(submits_refused=drill.FAIL, runs_cancelled=drill.UNMEASURED)
    assert drill.exit_code(failed) == 1
    out = drill.record(failed, 1, NOW)
    assert out["last_failure"] == "2030-01-02T03:04:05Z" and out["verified"] is False
    assert out["failure"] == "submits-refused: why"


def test_a_late_refusal_fails_unless_the_machine_was_slow_before_the_stop():
    d = drill.Drill.__new__(drill.Drill)
    d.seconds, d.left, d.control_s = {"submits-refused": 20.0}, {}, 0.2
    for name, error in (("submits-refused", AssertionError), ("runs-cancelled", AssertionError)):
        try:
            d.within(name)
        except error:
            continue
        raise AssertionError(f"{name} passed")
    d.control_s = drill.SLOW_CONTROL_S + 1
    try:
        d.within("submits-refused")
    except drill.Unmeasured:
        return
    raise AssertionError("a slow machine's late answer was judged")
