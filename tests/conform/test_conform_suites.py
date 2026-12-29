# SPDX-License-Identifier: Apache-2.0
"""Every capability ships a suite of 6-24 checks and a fake that passes all of them."""

import re
from pathlib import Path

import pytest

from homelabnext.conform import CAPABILITIES, EXTENDED, run_capability
from homelabnext.conform.registry import load_module, load_suite
from homelabnext.conform.surface import live_versions
from homelabnext.conform.versions import missing_members

ROOT = Path(__file__).resolve().parents[2]
ALL = [*CAPABILITIES, *EXTENDED]
#: docs/conformance.md: at least six checks, so a suite says something; at most 24, one per
#: clause of a Protocol docstring with room to grow, so a suite stays one readable file and a run
#: against a real service stays short (a contract with more clauses than that is two capabilities)
MIN_CHECKS, MAX_CHECKS = 6, 24
#: suites that hold more, each with the reason: ``inference`` carries the gateway's Anthropic
#: Messages caller route (ADR-0058) as the features ``anthropic-messages`` and ``anthropic-tools``
#: beside the chat route's; splitting that into a capability of its own is a change to the
#: capability list (docs/interfaces.md section 3) that this decision did not make; the feature
#: ``trace-context`` (ADR-0047) is the gateway's run token admission and ``fleet-stop`` its part of
#: the fleet stop.  ``log-pipeline`` has one extra check because the known-guest marker is an
#: independent pipeline-owned label.
#: ``broker``'s features ``trace-context`` and ``run-budgets`` (ADR-0047) are its run token
#: admission and budgets, beside ``fleet-stop``
#: ``records`` 1.2 (ADR-0044) has one scenario per thing the file vault did and one per refusal
#: ``agent-runner`` 1.1 (ADR-0068 decision 13) has one check per thing the pack and the report
#: added, and one per thing that must not happen to them
MAX_CHECKS_EXCEPTIONS = {
    "agent-runner": 30,
    "broker": 27,
    "inference": 51,
    "log-pipeline": 25,
    "records": 77,
}


@pytest.mark.static
def test_the_documented_bound_is_the_one_tested():
    text = (ROOT / "docs" / "conformance.md").read_text(encoding="utf-8")
    # whitespace, not a space: a reflow that wraps "6 to\n24 checks" must not hide one
    bounds = re.findall(r"(\d+)\s+to\s+(\d+)\s+checks", text)
    assert bounds == [(str(MIN_CHECKS), str(MAX_CHECKS))] * 2, bounds


@pytest.mark.static
def test_capability_list_is_the_one_in_interfaces_md():
    text = (ROOT / "docs" / "interfaces.md").read_text(encoding="utf-8")
    para = re.search(r"^- Capability names.*?(?=^- )", text, re.S | re.M).group(0)
    names = tuple(re.findall(r"`([a-z-]+)`", para.split(":", 1)[1]))
    assert names == CAPABILITIES and len(names) == 18


@pytest.mark.static
def test_capabilities_yml_matches_the_core_list():
    import yaml

    doc = yaml.safe_load((ROOT / "capabilities.yml").read_text(encoding="utf-8"))
    assert doc["capabilities"] == list(CAPABILITIES)


def _check_set(cap: str, version: str) -> frozenset:
    return frozenset((s.id, s.severity_at(version)) for s in load_suite(cap).specs_at(version))


def _minors() -> list:
    """(capability, version) for every version a lock holds and has not removed; a minor with the
    same checks as the one before says so in its test id."""
    out = []
    for cap in ALL:
        before = None
        for v in live_versions(cap, ROOT):
            same = before is not None and _check_set(cap, v) == _check_set(cap, before)
            name = f"{cap}@{v}" + (f"-same-checks-as-{before}" if same else "")
            out.append(pytest.param(cap, v, id=name))
            before = v
    return out


@pytest.mark.static
def test_every_suite_has_a_version_to_run_the_fake_at():
    assert {p.values[0] for p in _minors()} == set(ALL)


@pytest.mark.parametrize("cap", ALL)
def test_suite_shape(cap):
    suite = load_suite(cap)
    assert suite.name == cap
    assert suite.tier == ("core" if cap in CAPABILITIES else "extended")
    n = len(suite.specs)
    assert MIN_CHECKS <= n <= MAX_CHECKS_EXCEPTIONS.get(cap, MAX_CHECKS), f"{cap} has {n} checks"
    assert sum(s.severity == "must" for s in suite.specs) >= 6, "too few MUST checks"
    assert all(s.summary.strip() for s in suite.specs)
    assert suite.protocol and ":" in suite.protocol
    mod, _, attr = suite.protocol.partition(":")
    import importlib

    assert hasattr(importlib.import_module(mod), attr), f"protocol {suite.protocol} missing"


@pytest.mark.parametrize(("cap", "version"), _minors())
def test_the_fake_passes_every_check_with_no_skips(cap, version):
    run = run_capability(cap, "fake", contract_version=version)
    assert run.error is None
    bad = [(r.check, r.evidence) for r in run.results if r.status != "pass"]
    assert not bad, f"{cap}: {bad}"
    assert run.passing


@pytest.mark.parametrize(("cap", "version"), _minors())
def test_the_fake_satisfies_its_protocol(cap, version):
    mod = load_module(cap)
    subject = mod.make_fake()
    try:
        assert missing_members(subject, mod.SUITE, version) == []
    finally:
        getattr(subject, "close", lambda: None)()


@pytest.mark.parametrize("cap", ALL)
def test_each_capability_has_a_test_folder_for_x04(cap):
    assert list((ROOT / "conformance" / cap).glob("test_*.py")), cap


def test_checks_are_deterministic_across_two_runs():
    for cap in ("secrets", "events", "idp", "cases"):
        a = [r.to_dict() for r in run_capability(cap, "fake").results]
        b = [r.to_dict() for r in run_capability(cap, "fake").results]
        assert a == b


@pytest.mark.parametrize("cap", ALL)
def test_mutants_name_checks_that_cannot_skip(cap):
    """A mutant caught only by a check that can skip proves nothing where that check skips."""
    mod = load_module(cap)
    specs = {s.id: s for s in mod.SUITE.specs}
    for name, m in mod.MUTANTS.items():
        assert not specs[m.fails].can_skip_with(m.features), f"{cap}/{name}: {m.fails} can skip"
