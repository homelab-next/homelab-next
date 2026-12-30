# SPDX-License-Identifier: Apache-2.0
"""The hub's Agent runs pages through the status_hub role: off by default, and one path when set."""

from __future__ import annotations

import yaml
from test_control_plane_roles import HUB, ROLES, _refusals, _render

FILE = "/var/lib/hnx-agent-ops-runs/runs.json"


def test_the_flag_is_there_only_with_the_setting(tmp_path):
    defaults = yaml.safe_load((ROLES / "status_hub" / "defaults" / "main.yml").read_text())
    assert defaults["status_hub_agent_runs_file"] == ""
    on = _render(tmp_path / "on", "status_hub", {**HUB, "status_hub_agent_runs_file": FILE})
    off = _render(tmp_path / "off", "status_hub", HUB)
    unit, flag = "hnx-hub.service", f" --agent-runs {FILE}"
    assert flag not in off[unit]
    assert on[unit].replace(flag, "") == off[unit] != on[unit]


def test_the_path_is_checked(tmp_path):
    _refusals(tmp_path, "status_hub", {**HUB, "status_hub_agent_runs_file": FILE}, [
        {"status_hub_agent_runs_file": "runs.json"},
        {"status_hub_agent_runs_file": "/var/lib//x/runs.json"},
        {"status_hub_agent_runs_file": "/var/lib/x/../runs.json"},
        {"status_hub_agent_runs_file": "/var/lib/x/"},
        {"status_hub_agent_runs_file": "/var/lib/x --plain-http"},
    ])  # fmt: skip
