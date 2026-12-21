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
STARTED, FINISHED, FAILED, ACCEPTED, REJECTED = (
    f"homelabnext.agent.job.{t}" for t in ("started", "finished", "failed", "accepted", "rejected")
)
_JOB_CONST = re.compile(r'"(homelabnext\.agent\.job\.[a-z0-9_.]+)"')


def controller_job_event_types() -> set[str]:
    """Every ``homelabnext.agent.job.*`` string constant in the controller's non-test Go sources
    (any file: the acceptance events live in queue/acceptance.go, not queue/events.go)."""
    found: set[str] = set()
    for path in sorted((ROOT / "orchestrator").rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        found |= set(_JOB_CONST.findall(path.read_text()))
    return found


def test_the_controllers_set_is_every_event_type_its_go_source_names():
    """A type the controller gains, in any Go file, joins the set, or this fails: a caller would
    be allowed the old set and refused the new type, and the outbox would hold on it."""
    declared = controller_job_event_types()
    assert declared == {STARTED, FINISHED, FAILED, ACCEPTED, REJECTED}
    missing = declared - TYPE_SETS[CONTROLLER]
    assert not missing, f"controller publishes {sorted(missing)} but TYPE_SETS lacks them"
    assert TYPE_SETS[CONTROLLER] == declared


def test_every_controller_job_event_has_a_schema_and_the_scan_is_not_empty():
    """The Go scan is cross-checked against the event schemas: a type the scan misses (a raw
    string, a concatenation) but that has a schema fails here, and an empty scan cannot pass."""
    scanned = controller_job_event_types()
    assert scanned, "the Go scan found no agent.job event type: wrong root or regex"
    schemas = {
        f"homelabnext.{p.name.removesuffix('.schema.json')}"
        for p in (ROOT / "schemas/events").glob("agent.job.*.schema.json")
    }
    assert scanned == schemas


def test_every_bridge_durable_has_its_grants_in_the_lab_nats_conf():
    """Each bridge.json durable needs its four grants in the compose lab's nats.conf (info, next,
    both ack forms); a durable without them is a runtime consumer error, not a test failure."""
    import json

    conf = (ROOT / "compose/lab-in-a-box/config/nats/nats.conf").read_text()
    subs = json.loads(next((ROOT / "workflows").glob("*/bridge.json")).read_text())["subscriptions"]
    for d in (s["durable"] for s in subs):
        for form in (
            'CONSUMER.INFO.HNXLAB_BROKER.%s"',
            'CONSUMER.MSG.NEXT.HNXLAB_BROKER.%s"',
            "$JS.ACK.HNXLAB_BROKER.%s.",
            "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.%s.",
        ):
            assert form % d in conf, f"nats.conf lacks {form % d}"


def test_the_role_filter_restates_the_packages_table():
    assert dict(TYPE_SETS) == bus._TYPE_SETS


@pytest.mark.parametrize("check", [type_set_problems, bus.hnx_bus_type_set_problems])
def test_part_of_a_set_is_refused_and_none_or_all_of_it_is_not(check):
    # the first live deploy's caller: failed and finished, not started
    [problem] = check([FAILED, FINISHED])
    assert CONTROLLER in problem and STARTED in problem.split("also be allowed")[1]
    assert check([STARTED]) != []
    every = [STARTED, FINISHED, FAILED, ACCEPTED, REJECTED]
    assert check(every) == []
    [old] = check([STARTED, FINISHED, FAILED])  # the pre-acceptance set is now part of five
    assert ACCEPTED in old and REJECTED in old
    assert check([*every, "homelabnext.status.observed"]) == []
    assert check(["homelabnext.status.observed"]) == []
    assert check([]) == []
