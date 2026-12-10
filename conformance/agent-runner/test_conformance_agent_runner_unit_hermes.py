# SPDX-License-Identifier: Apache-2.0
"""The REAL Hermes provider under the REAL rendered run unit, against a stub gateway (LL-703).

Every other agent-runner check runs the provider outside the launcher's unit, or the launcher with
a fake body. The first agent run on the lab's local model then failed three times in a row, each
time silently and each time a fault of the combination provider x rendered unit x backend that no
part had been run against: the unit's seccomp filter killed the runtime with SIGSYS (LL-702), the
unit's address filter blocked the runtime's loopback daemon and the gateway's docker-NATed address,
and the runtime's default ``reasoning_effort: medium`` was a 400 on the model's chat template.

This runs the module's runner body, the pinned runtime built by ``tools/agent_runtime_hermes.py``
(patched tree, hashed wheels), as the controller's unit launcher starts it: the unit the
controller's own renderer writes (``unitdriver render``), its sandbox, credentials, address filter
and limits, polkit, a user of the ``agent_users`` role. The gateway is a stub on loopback that,
like the lab's model, takes only the ``reasoning_effort`` levels ``low``, ``high`` and ``xhigh``.

* the provider completes a turn under the unit: a syscall the runtime needs that the filter
  refuses, a sandbox path it cannot read, a daemon it cannot start, a request shape the model
  rejects, all fail this;
* the negative control: the same body with no ``--reasoning-effort`` is refused by the stub, and the
  run's error text (the unit's stderr is only in the journal) names the field: the failed-turn
  diagnostic reaches the controller.

What it cannot reproduce, stated: the site's own addresses (the gateway's address on the lab's
network, docker's rewrite of a published port to the container's address) are not in a CI runner,
so a fault of that kind is caught by the orchestration role's post-deploy probe
(``tasks/agent_network_probe.yml``), which runs a transient unit with the installed template's own
``IPAddressAllow=`` against the real gateway.

Needs root on a systemd 257 or later with polkit (CI's ``agent-runtime-hermes-unit`` job), the
pinned runtime built in ``$HNX_HERMES_WORK`` (``venv`` and ``tree``, outside /home and /tmp, which a
run's unit hides), ``HNX_UNIT_DRIVER`` and ``HNX_CONFORM_WORLD_DIR`` as the unit launcher's suite
takes them. Anywhere else it skips.
"""

import os
from pathlib import Path

import pytest
import yaml

from tests.suite_policy import require_throwaway_systemd

pytestmark = pytest.mark.requires_tool("systemctl")

REPO = Path(__file__).resolve().parents[2]
MODULE = REPO / "modules" / "agent-runtime-hermes"
#: the levels the lab's model takes (Qwen4's chat template: low, high, xhigh); not the runtime's default
MODEL_EFFORTS = frozenset({"low", "high", "xhigh"})
TURN_S = 240.0


def _work() -> Path:
    path = os.environ.get("HNX_HERMES_WORK", "")
    if not path:
        pytest.skip("HNX_HERMES_WORK names the built runtime (venv, tree); not set")
    work = Path(path)
    for name in ("venv", "tree"):
        assert (work / name).exists(), f"{work / name} is missing: fetch and build first"
    return work


def _body(work: Path, *extra: str) -> list[str]:
    return [
        "/usr/bin/python3",
        "-I",
        str(MODULE / "runtime" / "runner_body.py"),
        "--python",
        str(work / "venv" / "bin" / "python"),
        "--tree",
        str(work / "tree"),
        "--plugin",
        str(MODULE / "runtime" / "plugin" / "hnx-usage"),
        *extra,
    ]


def _launcher(body: list[str]):
    from conformance.fakes.agent_runner_unit import UnitLauncher

    # the module's own target: its exit classes
    target = yaml.safe_load((MODULE / "conformance" / "target.yml").read_text())
    cap = target["capabilities"]["agent-runner"]["config"]
    classes = {int(k): v for k, v in cap["exit_classes"].items()}
    # the runtime and its per-home gateway process need more than the suite's 512M default
    return UnitLauncher(
        body=body,
        exit_classes=classes,
        gateway_wait_s=float(cap["gateway_wait_s"]),
        memory_max="2G",
    )


def test_the_real_provider_completes_a_turn_under_the_rendered_unit():
    require_throwaway_systemd()
    from conformance.suites.agent_runner import World

    work = _work()
    w = World()
    try:
        w.gateway.accepted_efforts = MODEL_EFFORTS
        r = _launcher(_body(work, "--reasoning-effort", "low"))
        h = r.start(w.run(script=[{"content": "forty-two"}]), w.gateway)
        w.handles.append((r, h))
        out = r.wait(h, TURN_S)
        assert out.cls is None, f"the turn ended {out.cls} under the unit: {out.detail}"
        assert out.answer == "forty-two", f"the answer came back as {out.answer!r}"
        assert out.records and out.records[-1]["type"] == "end", out.records
        calls = [c for c in w.gateway.calls if c["tag"] == w.tag]
        assert calls, "the runtime made no model call: nothing reached the stub gateway"
        assert {c["reasoning_effort"] for c in calls} == {"low"}, calls
    finally:
        w.close()


def test_a_request_the_model_rejects_fails_under_the_unit_and_the_run_says_why():
    """The negative control, and the failed-turn diagnostic end to end: the runtime's default
    ``reasoning_effort: medium`` is a 400 on the model's chat template, and the run's error text
    names the field."""
    require_throwaway_systemd()
    from conformance.suites.agent_runner import World

    work = _work()
    w = World()
    try:
        w.gateway.accepted_efforts = MODEL_EFFORTS
        r = _launcher(_body(work))
        h = r.start(w.run(script=[{"content": "never served"}]), w.gateway)
        w.handles.append((r, h))
        out = r.wait(h, TURN_S)
        assert out.cls is not None, "a request the model rejects was answered"
        assert out.answer is None
        calls = [c for c in w.gateway.calls if c["tag"] == w.tag]
        assert calls and {c["reasoning_effort"] for c in calls} - MODEL_EFFORTS, calls
        assert "reasoning_effort" in out.detail, (
            "the run's error text does not say which field the model rejected: " + out.detail
        )
    finally:
        w.close()
