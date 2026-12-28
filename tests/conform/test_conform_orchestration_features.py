# SPDX-License-Identifier: Apache-2.0
"""The optional orchestration features (clauses f-j, the ``orchestration-features`` suite): what
the suite and its mutants do not pin by themselves.

``lower-priority-number-starts-first`` is a SHOULD, so the defect it catches cannot be a registered
mutant (only a MUST failure fails a capability, ``docs/conformance.md``); it is pinned here, as
the records deciders are."""

import sys
from pathlib import Path

import pytest

from conformance.fakes.orchestrator import (
    BACKENDS,
    FakeOrchestrator,
    FirstComeFirstServedOrchestrator,
)
from conformance.protocols.orchestration import (
    Capacity,
    ConstraintsUnsatisfiable,
    ShadowRunPending,
    SubmitOptions,
)
from conformance.suites import orchestration_features as suite
from homelabnext.conform.adapters.orchestrator import ProcessFaults
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from tests.conform.controller_rig import controller_binary, harness, live_controller

__all__ = ["controller_binary"]  # the session fixture, imported for its tests

PRIORITY = "lower-priority-number-starts-first"
OPTIONAL = {
    "priority",
    "shadow",
    "constraints",
    "local-only",
    "list-runs",
    "fleet-stop",
    "budgets",
    "trace",
    "auth",
}


def test_first_come_first_served_fails_the_priority_check_and_nothing_else():
    res = run_checks(suite.SUITE, FirstComeFirstServedOrchestrator)
    failed = [(r.check, r.severity) for r in res if not r.ok]
    assert failed == [(PRIORITY, "should")], failed
    (bad,) = [r for r in res if r.check == PRIORITY]
    assert "['low', 'high']" in bad.evidence


def test_the_priority_check_skips_without_a_reported_limit():
    class NoLimit(FakeOrchestrator):
        def capacity(self):
            return Capacity(None, *super().capacity()[1:])

    (res,) = run_checks(suite.SUITE, NoLimit, only=[PRIORITY])
    assert res.status == "skip" and "no limit" in res.evidence


def test_the_suite_is_extended_and_every_check_needs_an_optional_feature():
    s = load_suite("orchestration-features")
    assert s.tier == "extended"
    for spec in s.specs:
        assert set(spec.requires) & OPTIONAL, spec.id


def test_a_target_without_the_features_skips_every_check():
    class Plain(FakeOrchestrator):
        features = frozenset({"admission", "deadline", "fault-injection"})

    assert {r.status for r in run_checks(suite.SUITE, Plain)} == {"skip"}


def test_the_fake_refuses_bad_feature_arguments():
    o = FakeOrchestrator()
    o.define("j", lambda p: 1)
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError, match="priority"):
            o.submit("j", {}, idempotency_key=f"k{bad}", priority=bad)
    for bad in ({"tags": ["x"]}, {"require_tags": "gpu"}, {"min_context": 0}):
        with pytest.raises(ValueError):
            o.define("c", lambda p: 1, constraints=bad)
    o.define("c", lambda p: 1, constraints={"require_tags": ["large"]})  # local-a, cloud-a
    with pytest.raises(ConstraintsUnsatisfiable):  # only cloud-a has that much context
        o.define("c", lambda p: 1, constraints={"min_context": 150000}, local_only=True)
    o.define("s", lambda p: 1)
    first = o.submit("s", {}, idempotency_key="a", shadow=True)
    with pytest.raises(ShadowRunPending):
        o.submit("s", {}, idempotency_key="b", shadow=True)
    o.cancel(first)
    assert {b.locality for b in BACKENDS} == {"local", "cloud"}


def test_the_controller_adapter_declares_priority_and_sends_it(controller_binary, tmp_path):
    """Was the stand-in's; now the binary: the job API reports the priority the adapter sent."""
    with live_controller(controller_binary, tmp_path / "work") as o:
        assert "priority" in o.features and isinstance(o, SubmitOptions)
        o.define("j", lambda p: "ok")
        rid = o.submit("j", {}, idempotency_key="k", priority=7)
        assert o._get(rid)["priority"] == 7
        assert o._get(o.submit("j", {}, idempotency_key="d"))["priority"] == 50
        for bad in (0, 101, True):
            with pytest.raises(ValueError, match="1 to 100"):
                o.submit("j", {}, idempotency_key=f"b{bad}", priority=bad)
        # the only optional features it declares: the job API shows no backend, lane or run list
        assert not (o.features & (OPTIONAL - {"priority", "fleet-stop"}))


def test_the_controller_passes_the_fleet_stop_checks(controller_binary, tmp_path):
    """On the binary, its restart a real kill: the harness's concurrency 1 keeps a run queued."""
    checks = [s.id for s in suite.SUITE.specs if "fleet-stop" in s.requires]
    assert len(checks) == 4
    work = tmp_path / "work"
    restart = [sys.executable, str(Path(harness.__file__)), "restart", "--work", str(work)]
    with live_controller(controller_binary, work) as o:
        o._faults = ProcessFaults(work / "pids", restart, o.healthy)
        close, o.close = o.close, lambda: None  # run_checks closes after each check
        try:
            res = run_checks(suite.SUITE, lambda: o, only=checks)
        finally:
            o.close = close
    assert all(r.status == "pass" for r in res), [(r.check, r.status, r.evidence) for r in res]


class _Eager(FakeOrchestrator):
    """A correct target that starts a run as soon as it is submitted (a controller admits on
    its own tick, waited on or not)."""

    def submit(self, name, params, **kw):
        rid = super().submit(name, params, **kw)
        with self._cv:
            self._runs[rid]["wanted"] = True
            self._admit()
        return rid


def test_the_shadow_limit_check_passes_a_target_that_starts_runs_eagerly():
    """The first shadow run must still be unfinished when the second is submitted: with a body
    that returns at once, an eager target finished it first and the check failed a correct
    subject."""
    (res,) = run_checks(suite.SUITE, _Eager, only=["one-unfinished-shadow-run-per-job"])
    assert res.status == "pass", res.evidence


def test_the_controller_starts_the_lower_priority_number_first(controller_binary, tmp_path):
    """What the adapter's ``priority`` claim rests on, on the binary at the harness's concurrency
    1 (moved from the retired stand-in): with the one slot busy, a priority-9 job and then a
    priority-1 job are queued; when the slot frees, the priority-1 job starts first."""
    import threading

    release, started, order = threading.Event(), threading.Event(), []
    with live_controller(controller_binary, tmp_path / "work") as o:
        try:

            def block(p):
                started.set()
                release.wait(60)
                return "done"

            o.define("block", block)
            o.define("rec", lambda p: order.append(p["tag"]))
            busy = o.submit("block", {}, idempotency_key="busy")
            assert started.wait(60), "the blocking job never started"
            low = o.submit("rec", {"tag": "low"}, idempotency_key="low", priority=9)
            high = o.submit("rec", {"tag": "high"}, idempotency_key="high", priority=1)
            for rid in (low, high):
                assert o._get(rid)["state"] == "queued"
            release.set()
            for rid in (busy, low, high):
                assert o.wait(rid, timeout=60).state == "succeeded"
            assert order == ["high", "low"], order
        finally:
            release.set()


def test_the_placement_check_says_when_it_is_vacuous():
    class OneBackend(FakeOrchestrator):
        def backends(self):
            return BACKENDS[:1]

    (res,) = run_checks(suite.SUITE, OneBackend, only=["every-attempt-meets-the-constraints"])
    assert res.status == "pass" and "vacuous" in res.evidence
    (res,) = run_checks(suite.SUITE, FakeOrchestrator, only=["every-attempt-meets-the-constraints"])
    assert res.evidence == "ok"


def test_the_controller_passes_the_auth_checks(controller_binary, tmp_path):
    """On the binary: its tokens file, its scopes and the actor header."""
    checks = [s.id for s in suite.SUITE.specs if "auth" in s.requires]
    assert len(checks) == 3
    work = tmp_path / "work"
    tokens = {
        key: lambda name=name: harness.derived_token(work, name)
        for key, name in (("read_token", "reader"), ("actor_token", "namer"))
    }
    with live_controller(controller_binary, work, **tokens) as o:
        assert "auth" in o.features
        close, o.close = o.close, lambda: None  # run_checks closes after each check
        try:
            res = run_checks(suite.SUITE, lambda: o, only=checks)
        finally:
            o.close = close
    assert all(r.status == "pass" for r in res), [(r.check, r.status, r.evidence) for r in res]
