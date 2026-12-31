# SPDX-License-Identifier: Apache-2.0
"""The pages' time zone through the status_hub role: UTC by default, one flag when set."""

from __future__ import annotations

import yaml
from test_control_plane_roles import HUB, ROLES, _refusals, _render

# no lab map: the name is checked either way, and the map would need views and more
ON = HUB


def test_the_flag_is_there_only_with_the_setting(tmp_path):
    defaults = yaml.safe_load((ROLES / "status_hub" / "defaults" / "main.yml").read_text())
    assert defaults["status_hub_time_zone"] == "UTC"
    on = _render(tmp_path / "on", "status_hub", {**ON, "status_hub_time_zone": "Europe/Vienna"})
    off = _render(tmp_path / "off", "status_hub", ON)
    unit, flag = "hnx-hub.service", " --time-zone Europe/Vienna"
    assert flag not in off[unit]
    assert on[unit].replace(flag, "") == off[unit] != on[unit]


def test_the_name_is_checked(tmp_path):
    _refusals(tmp_path, "status_hub", {**ON, "status_hub_time_zone": "Europe/Vienna"}, [
        {"status_hub_time_zone": ""},
        {"status_hub_time_zone": "../etc/passwd"},
        {"status_hub_time_zone": "UTC --plain-http"},
    ])  # fmt: skip
