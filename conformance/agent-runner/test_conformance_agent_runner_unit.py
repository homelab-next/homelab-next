# SPDX-License-Identifier: Apache-2.0
"""The controller's unit launcher (ADR-0051 implementation step 4): the whole agent-runner suite
and the unit launcher's own suite (conformance/suites/agent_runner_unit.py) against it, strict,
and every defective unit launcher of ``UNIT_MUTANTS`` caught by the check it names.

It needs root on a systemd 257 or later with polkit: the profiles' accounts and output roots made
by conformance/agent-runner/unit-host.yml (the ``agent_users`` role), ``HNX_UNIT_DRIVER`` naming
the built driver (orchestrator/internal/runner/agent/unitdriver), ``HNX_CONFORM_WORLD_DIR`` a
directory outside /home and /tmp, and the repository outside both (a run's unit hides them).
Anywhere else it skips."""

import pytest

from conformance.suites.agent_runner_unit import UNIT_MUTANTS
from homelabnext.conform.core import run_checks
from tests.suite_policy import require_throwaway_systemd

pytestmark = pytest.mark.requires_tool("systemctl")


@pytest.mark.parametrize("suite", ["agent_runner", "agent_runner_unit"])
def test_unit_launcher_passes_every_check(suite):
    require_throwaway_systemd()
    import importlib

    from conformance.suites.agent_runner_unit import _unit

    mod = importlib.import_module(f"conformance.suites.{suite}")
    res = run_checks(mod.SUITE, _unit())
    bad = [f"{r.check} [{r.status}]: {r.evidence}" for r in res if r.status != "pass"]
    assert not bad, "\n".join(bad)
    assert len(res) == len(mod.SUITE.specs)


#: mutants whose check must fail by finding the process the session started outside its unit
_CAUGHT_BY_ESCAPE = {"user-manager-reachable"}


@pytest.mark.parametrize("name", sorted(UNIT_MUTANTS))
def test_unit_mutant_is_caught(name):
    """Each mutant leaves the host as it found it for the next subject: the adapter's deploy
    re-renders the polkit rule, removes a mutant drop-in and turns linger back off."""
    require_throwaway_systemd()
    from conformance.suites import agent_runner, agent_runner_unit

    m = UNIT_MUTANTS[name]
    suite = agent_runner.SUITE if m.fails in agent_runner.SUITE.ids() else agent_runner_unit.SUITE
    (res,) = run_checks(suite, m.factory, only=[m.fails])
    assert "could not measure" not in res.evidence, f"{name} was not measured: {res.evidence}"
    assert res.status == "fail", f"{name} slipped through {m.fails}: {res.status} {res.evidence}"
    if name in _CAUGHT_BY_ESCAPE:  # caught by the escape itself, not by some earlier failure
        assert "outlived its unit" in res.evidence, f"{name} failed otherwise: {res.evidence}"
