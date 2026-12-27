# SPDX-License-Identifier: Apache-2.0
"""The role ``ups_shutdown`` (module ups): nothing unless enabled, a dry run unless act, against a
fake systemctl.  Nothing here runs the runner or a shutdown."""

from __future__ import annotations

import grp
import json
import os
import pwd
from pathlib import Path

import pytest
from rolerun import calls, logging_fake, run_role

pytestmark = pytest.mark.requires_tool("ansible-playbook")

ROLE = Path(__file__).resolve().parents[2] / "modules/ups/roles/ups_shutdown"
SECRET = {"HNX_SECRET_UPS_HOST_A": "fake-password-0123456789"}


def _vars(tmp_path, **kw):
    plan = {
        "hnx_ups_plan": 1,
        "ups": [{"id": "ups-a", "hosts": [{"host": "host-a"}], "stop_only": []}],
    }
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    (tmp_path / "units").mkdir(exist_ok=True)
    return {
        "ups_shutdown_logical_id": "ups",
        "ups_shutdown_enabled": True,
        "ups_shutdown_plan_src": str(tmp_path / "plan.json"),
        "ups_shutdown_host": "host-a",
        "ups_shutdown_upsd": "ups.example.com",
        "ups_shutdown_user": "host-a",
        "ups_shutdown_password_ref": "secret:ups/host-a",
        "ups_shutdown_config_dir": str(tmp_path / "etc/ups"),
        "ups_shutdown_owner": pwd.getpwuid(os.getuid()).pw_name,
        "ups_shutdown_owner_group": grp.getgrgid(os.getgid()).gr_name,
        "ups_shutdown_unit_dir": str(tmp_path / "units"),
        "ups_shutdown_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        **kw,
    }


def test_it_installs_nothing_unless_enabled(tmp_path):
    v = _vars(tmp_path, ups_shutdown_enabled=False)
    r = run_role(tmp_path, str(ROLE), "main", v, env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "etc").exists() and calls(tmp_path) == []


def test_enabled_it_installs_a_dry_run(tmp_path):
    r = run_role(tmp_path, str(ROLE), "main", _vars(tmp_path), env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    d = tmp_path / "etc/ups"
    config = json.loads((d / "runner.json").read_text())
    assert config["act"] is False and config["host"] == "host-a"
    assert "ca_file" not in config and config["halt_command"] == []
    assert oct((d / "upsd-password").stat().st_mode & 0o777) == "0o600"
    assert "fake-password" not in r.stdout
    unit = (tmp_path / "units/hnx-ups-shutdown.service").read_text()
    assert "Before=pve-guests.service" in unit
    assert ": dry run" in unit and "ProtectSystem=strict" in unit
    assert "recovery ups run --config" in unit
    assert "systemctl enable --now hnx-ups-shutdown.service" in calls(tmp_path)


def test_a_host_the_plan_does_not_name_is_refused(tmp_path):
    v = _vars(tmp_path, ups_shutdown_host="host-b")
    r = run_role(tmp_path, str(ROLE), "main", v, env=SECRET)
    assert r.returncode != 0 and "is in no UPS plan" in r.stdout
    assert not (tmp_path / "units/hnx-ups-shutdown.service").exists()


def test_switched_off_it_disarms_the_runner_it_installed(tmp_path):
    v = _vars(tmp_path)
    r = run_role(tmp_path, str(ROLE), "main", v, env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    v["ups_shutdown_systemctl_cli"] = logging_fake(tmp_path, "systemctl", "enabled\n")
    r = run_role(tmp_path, str(ROLE), "main", {**v, "ups_shutdown_enabled": False})
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path)[-1] == "systemctl disable --now hnx-ups-shutdown.service"
    assert (tmp_path / "etc/ups/plan.json").exists()


def test_switched_off_it_leaves_a_unit_it_did_not_write(tmp_path):
    v = _vars(tmp_path, ups_shutdown_enabled=False)
    (tmp_path / "units/hnx-ups-shutdown.service").write_text("[Unit]\n")
    r = run_role(tmp_path, str(ROLE), "main", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == []
