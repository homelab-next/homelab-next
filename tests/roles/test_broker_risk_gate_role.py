# SPDX-License-Identifier: Apache-2.0
"""The broker role's risk gate settings (ADR-0054): unset, the unit is as before; set, it carries
them; the inputs that would silently do nothing are refused."""

import shutil

import pytest
import yaml
from test_control_plane_roles import BROKER, ROLES, _here_registry, _manifest, _refusals, _render

pytestmark = pytest.mark.requires_tool("ansible-playbook")

TASKS = ROLES / "broker/tasks"


def _task(name):
    tasks = yaml.safe_load((TASKS / "manifest.yml").read_text())
    return next(t for t in tasks if t.get("name", "").startswith(name))


def test_the_role_deploys_with_the_gate_unset(tmp_path):
    assert shutil.which("ansible-playbook")
    unit = _render(tmp_path, "broker", BROKER)["hnx-broker.service"]
    assert "RISK" not in unit


def test_the_unit_carries_the_gate_settings(tmp_path):
    settings = {
        "broker_risk_policy": "/srv/site/policy.yml",
        "broker_risk_mode": "shadow",
        "broker_risk_emergency_file": "/etc/hnx-broker/emergency",
    }
    unit = _render(tmp_path, "broker", {**BROKER, **settings})["hnx-broker.service"]
    lines = [ln for ln in unit.splitlines() if ln.startswith("Environment=HNX_BROKER_RISK")]
    assert lines == [
        "Environment=HNX_BROKER_RISK_MODE=shadow",
        "Environment=HNX_BROKER_RISK_POLICY=/etc/hnx-broker/risk-policy.yml",
        "Environment=HNX_BROKER_RISK_EMERGENCY_FILE=/etc/hnx-broker/emergency",
    ]


def test_the_role_refuses_a_gate_that_would_do_nothing_or_cannot_be_read(tmp_path):
    good = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": _here_registry(tmp_path)}  # fmt: skip
    _refusals(tmp_path, "broker", good, [
        {"broker_risk_mode": "on"},
        {"broker_risk_mode": "shadow"},
        {"broker_risk_mode": "enforce"},
        {"broker_risk_emergency_file": "/tmp/emergency"},  # no-tmp: refused input
        {"broker_risk_emergency_file": "emergency"},
        {"broker_risk_emergency_file": "/etc/../tmp/x"},
    ])  # fmt: skip


def test_the_policy_is_validated_with_the_manifest_before_it_is_installed():
    argv = _task("Validate the staged manifest")["ansible.builtin.command"]["argv"]
    assert "--risk-policy" in argv
    names = [t.get("name", "") for t in yaml.safe_load((TASKS / "manifest.yml").read_text())]
    order = ["Stage the risk policy", "Validate the staged manifest", "Install the validated risk"]
    found = [next(i for i, n in enumerate(names) if n.startswith(o)) for o in order]
    assert found == sorted(found)
    install = _task("Install the validated risk policy")["ansible.builtin.copy"]
    assert install["owner"] == "{{ broker_config_owner }}" and install["mode"] == "0640"
