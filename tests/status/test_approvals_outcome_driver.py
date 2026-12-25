# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811  (pytest fixtures imported from test_approvals are used as arguments)
"""The shared process of the Approvals page's scenarios (app_driver.OUTCOME) keeps the promises that
test_app_driver.py proves for the phone app's: scenarios see nothing of each other, and one that goes
wrong fails alone."""

from __future__ import annotations

import json

import app_driver
import pytest
from test_approvals import APPROVER, broker, served  # noqa: F401
from test_approvals_outcome import needs_jsdom


@pytest.fixture
def driver():
    one = app_driver.Driver(app_driver.OUTCOME_DRIVER)
    yield one
    one.close()


def given(base, scenario, arg):
    return {"base": base, "headers": APPROVER, "scenario": scenario, "arg": arg}


@needs_jsdom
def test_a_scenario_sees_nothing_of_the_one_before_it(served, driver):
    base, _ = served()
    good = given(base, "answer", [502, "Bad Gateway"])
    before = driver.ask(good)
    first = driver.proc
    leaves = json.loads(driver.ask(given(base, "fault", "leaves")))
    # its errors are its own, the uncaught one too, and are all there
    assert leaves["out"] == {"found": 0} and leaves["stdout"] == ""
    assert leaves["stderr"].count("left by the page") == 1
    assert "uncaught in a timer" in leaves["stderr"]
    # its storage, its headers and its page's timers are gone with it
    assert driver.ask(good) == before
    again = json.loads(driver.ask(given(base, "fault", "leaves")))
    assert again["out"] == {"found": 0} and "ran on" not in again["stderr"]
    # a timer that is about to run is waited for, not called left over
    assert json.loads(driver.ask(given(base, "fault", "soon")))["stderr"] == ""
    assert driver.proc is first  # all in the one process
    driver.close()  # it ends with its input
    assert first.returncode == 0 and driver.proc is None


FAULTS = {
    "throws": "a fault that throws",
    "hangs": "did not end in time",
    "lingers": "left a timer of node running",
    "rejects": "a fault nobody catches",
}


@needs_jsdom
def test_a_scenario_that_goes_wrong_fails_alone(served, driver):
    """Each in turn ends the process it ran in, and the next scenario starts a new one."""
    base, _ = served()
    good = given(base, "answer", [502, "Bad Gateway"])
    before, last = driver.ask(good), driver.proc
    for fault, why in FAULTS.items():
        limit = 2 if fault == "hangs" else app_driver.LIMIT_S
        with pytest.raises(AssertionError, match=why):
            driver.ask(given(base, "fault", fault), limit=limit)
        assert driver.proc is None, why
    assert last.returncode is not None
    assert driver.ask(good) == before and driver.proc is not last
    # one that waits for a line of its test in the middle cannot share the process
    with pytest.raises(AssertionError, match="needs a process of its own, to say DEAD"):
        driver.ask(given(base, "waits-again", None))
