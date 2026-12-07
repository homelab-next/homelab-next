# SPDX-License-Identifier: Apache-2.0
"""A producer's event types are one set (``homelabnext/events/producers.py``): the controller's
own constants, the package's table and the events bus role's filter (which restates it) agree, and
a caller allowed part of a set is refused by both."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

from homelabnext.events.producers import TYPE_SETS, type_set_problems

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "hnx_bus", ROOT / "ansible/plugins/filter/hnx_bus.py"
)
bus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bus)
CONTROLLER = "the orchestration controller"
STARTED, FINISHED, FAILED = (
    f"homelabnext.agent.job.{t}" for t in ("started", "finished", "failed")
)


def test_the_controllers_set_is_every_event_type_its_queue_declares():
    """A type the controller gains (orchestrator/internal/queue/events.go) joins the set, or this
    fails: a caller would be allowed the old set and refused the new type."""
    src = (ROOT / "orchestrator/internal/queue/events.go").read_text()
    declared = set(re.findall(r'^\s*EventJob\w+\s*=\s*"(homelabnext\.[a-z0-9_.]+)"', src, re.M))
    assert declared == {STARTED, FINISHED, FAILED}
    assert TYPE_SETS[CONTROLLER] == declared


def test_the_role_filter_restates_the_packages_table():
    assert dict(TYPE_SETS) == bus._TYPE_SETS


@pytest.mark.parametrize("check", [type_set_problems, bus.hnx_bus_type_set_problems])
def test_part_of_a_set_is_refused_and_none_or_all_of_it_is_not(check):
    # the first live deploy's caller: failed and finished, not started
    [problem] = check([FAILED, FINISHED])
    assert CONTROLLER in problem and STARTED in problem.split("also be allowed")[1]
    assert check([STARTED]) != []
    assert check([STARTED, FINISHED, FAILED]) == []
    assert check([STARTED, FINISHED, FAILED, "homelabnext.status.observed"]) == []
    assert check(["homelabnext.status.observed"]) == []
    assert check([]) == []
