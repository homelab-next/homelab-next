# SPDX-License-Identifier: Apache-2.0
"""The driver of the phone app's tests (app_driver.py): scenarios that share its process see nothing
of each other, and one that goes wrong fails alone."""

from __future__ import annotations

import json

import app_driver
import pytest
from test_app_script import AT_REQUEST, REQUEST, edit, in_jsdom, lab, scenario, told

__all__ = ["lab"]  # the fixture


@pytest.fixture
def driver():
    one = app_driver.Driver()
    yield one
    one.close()


def left_behind(lab, *steps):
    """A scenario that leaves things behind: a pin on the phone, a clock that is off, timers."""
    return scenario(
        told(lab), *steps, url=AT_REQUEST, skew=12345, stored={"hubapp-pins": '[["a","b"]]'},
    )  # fmt: skip


def armed(lab):
    """It ends with a press armed."""
    return left_behind(lab, ["click", "Hold to approve"], "look")


def sent(lab):
    """It ends with its decision still on the way."""
    given = left_behind(
        lab, ["click", "Hold to approve"], ["click", "Press again to approve"], "look",
    )  # fmt: skip
    late = {"status": 502, "text": "x", "late": 9**9}
    given["answers"] = {**given["answers"], "/approvals/decide": late}
    return given


def logged(lab):
    """It ends with an error the app logged: a request it cannot draw."""
    given = left_behind(lab, "look")
    r = given["answers"][REQUEST]["doc"]["request"]
    given["answers"] = edit(given["answers"], REQUEST, request={**r, "others": 5})
    return given


def stashed(lab):
    """It ends signed out, with what was typed in the tab's store."""
    given = left_behind(
        lab, ["click", "=Deny"], ["type", ["note", "kept"]], ["tick", 600], ["click", "Deny this request"], "look",
    )  # fmt: skip
    given["answers"] = {**given["answers"], "/approvals/decide": {"status": 401, "text": "x"}}
    return given


@in_jsdom
def test_a_scenario_sees_nothing_of_the_one_before_it(lab, driver):
    plain = scenario(told(lab), "look", url=AT_REQUEST)
    given = [armed(lab), sent(lab), logged(lab), stashed(lab), plain]
    wanted = [app_driver.alone(s) for s in given]
    # they do leave all of that
    press, going, _broken, lost = (json.loads(w)["seen"][0] for w in wanted[:4])
    assert press["hold"]["said"] == "Press again to approve" and press["timers"] > 0
    assert len(going["posted"]) == 1 and going["timers"] > 0
    assert json.loads(wanted[2])["errors"]
    assert any(k.startswith("hubapp-draft:") for k in lost["session"])
    for n in (0, 4, 0, 1, 4, 2, 4, 3, 4, 0, 1, 2):
        assert driver.ask(given[n]) == wanted[n]


@in_jsdom
@pytest.mark.parametrize(
    "steps,why",
    [
        ([["click", "no such button"]], "nothing to press"),
        ([["tick", 10**12]], "did not end in time"),
        (["linger"], "left a timer of node running"),
    ],
    ids=["throws", "hangs", "leaves a timer"],
)
def test_a_scenario_that_goes_wrong_fails_alone(lab, driver, steps, why):
    good = scenario(told(lab), "look", url=AT_REQUEST)
    before = driver.ask(good)
    first = driver.proc
    limit = 3 if why == "did not end in time" else app_driver.LIMIT_S
    with pytest.raises(AssertionError, match=why):
        driver.ask(scenario(told(lab), *steps, url=AT_REQUEST), limit=limit)
    assert driver.proc is None and first.returncode is not None  # ended, and never used again
    assert driver.ask(good) == before and driver.proc is not first


@in_jsdom
def test_a_timer_that_is_about_to_run_is_not_left_over(lab, driver):
    """jsdom sets timers of 0 ms itself, and a fast scenario ends before they ran."""
    good = scenario(told(lab), "look", url=AT_REQUEST)
    before = driver.ask(good)
    first = driver.proc
    assert json.loads(driver.ask(scenario(told(lab), "soon", url=AT_REQUEST)))["errors"] == []
    assert driver.ask(good) == before and driver.proc is first


@in_jsdom
def test_the_shared_process_ends_with_its_input(lab, driver):
    driver.ask(scenario(told(lab), "look", url=AT_REQUEST))
    proc = driver.proc
    driver.close()
    assert proc.returncode == 0 and driver.proc is None


@in_jsdom
@pytest.mark.parametrize("stopped", [KeyboardInterrupt, RuntimeError])
def test_an_answer_that_was_not_waited_for_is_nobody_elses(lab, driver, monkeypatch, stopped):
    first = scenario(told(lab), "look", url=AT_REQUEST)
    second = scenario(told(lab), "look", url="/app/requests")
    wanted = app_driver.alone(second)
    driver.ask(first)

    def gave_up(*_a):
        raise stopped

    with monkeypatch.context() as patched:
        patched.setattr(app_driver.Driver, "_line", gave_up)
        with pytest.raises(stopped):
            driver.ask(first)
    assert driver.proc is None and driver.ask(second) == wanted
