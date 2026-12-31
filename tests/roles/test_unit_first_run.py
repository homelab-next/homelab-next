# SPDX-License-Identifier: Apache-2.0
"""Role ``unit_first_run``: a timer's changed oneshot service is started once at install, and the
install fails when the run fails.  Run on localhost against a fake systemctl.  Also which roles
declare their unit safe to start at install, and that each passes its own unit and switch."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from rolerun import calls, fake, run_role
from test_automation_role import ID as AUTOMATION

ROOT = Path(__file__).resolve().parents[2]
UNIT = "hnx-example.service"
SYSTEMCTL = """
import os, sys
open(os.path.join(HERE, "calls.log"), "a").write("systemctl " + " ".join(sys.argv[1:]) + "\\n")
def there(name):
    return os.path.exists(os.path.join(HERE, name))
if sys.argv[1] == "is-failed":
    print("failed" if there("failed") else "inactive")
    sys.exit(0 if there("failed") else 1)
if sys.argv[1] == "start":
    sys.exit(1 if there("start.fails") else 0)
print("Result=exit-code\\nExecMainStatus=2")
"""
ASKED = f"systemctl is-failed {UNIT}"
STARTED = f"systemctl start {UNIT}"


def _run(tmp_path: Path, check=False, **kw):
    ctl = fake(tmp_path / "systemctl", f"HERE = {str(tmp_path)!r}\n" + SYSTEMCTL)
    v = {"unit_first_run_unit": UNIT, "unit_first_run_systemctl_cli": ctl}
    v.update({f"unit_first_run_{k}": val for k, val in kw.items()})
    return run_role(tmp_path, "unit_first_run", "main", v, check=check)


@pytest.mark.parametrize(
    ("kw", "failed_before", "want"),
    [
        ({"changed": True}, False, []),  # off unless the caller says the unit is safe to run
        ({"enabled": True, "changed": True}, False, [ASKED, STARTED]),
        ({"enabled": True}, False, [ASKED]),  # nothing changed: the timer's business
        ({"enabled": True}, True, [ASKED, STARTED]),  # a failed run is not passed over
    ],
    ids=["off", "changed", "unchanged", "unchanged-but-failed"],
)
def test_the_service_is_started_only_when_it_should_be(tmp_path, kw, failed_before, want):
    if failed_before:
        (tmp_path / "failed").touch()
    r = _run(tmp_path, **kw)
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == want


def test_a_run_that_fails_fails_the_install_and_says_how_it_ended(tmp_path):
    (tmp_path / "start.fails").touch()
    r = _run(tmp_path, enabled=True, changed=True)
    assert r.returncode != 0
    out = r.stdout + r.stderr
    assert "was started once after its install and failed" in out
    assert "Result=exit-code, ExecMainStatus=2" in out and "journalctl -u" in out


def test_check_mode_asks_and_starts_nothing(tmp_path):
    r = _run(tmp_path, check=True, enabled=True, changed=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert calls(tmp_path) == []


def test_a_name_that_is_not_one_service_is_refused(tmp_path):
    r = _run(tmp_path, unit="hnx-example.timer", enabled=True, changed=True)
    assert r.returncode != 0 and "name of one .service unit" in r.stdout + r.stderr
    assert calls(tmp_path) == []


DECLARED = {
    "lab_checks": "modules/lab-checks/roles/lab_checks",
    "hardware_metrics": "ansible/roles/hardware_metrics",
    "pci_reset_method": "ansible/roles/pci_reset_method",
    "kernel_module_options": "ansible/roles/kernel_module_options",
}


def _includes(role: str) -> list[dict]:
    name = "run_on_install.yml" if role == "lab_checks" else "config.yml"
    tasks = yaml.safe_load((ROOT / DECLARED[role] / "tasks" / name).read_text())
    return [
        t
        for t in tasks
        if (t.get("ansible.builtin.include_role") or {}).get("name") == "unit_first_run"
    ]


@pytest.mark.parametrize("role", DECLARED)
def test_a_role_that_declares_its_unit_safe_passes_its_own_unit_and_switch(role):
    defaults = yaml.safe_load((ROOT / DECLARED[role] / "defaults" / "main.yml").read_text())
    # lab-checks pages from its run, so a site opts in; the others only read the host
    assert defaults[f"{role}_run_on_install"] is (role != "lab_checks")
    (task,) = _includes(role)
    v = task["vars"]
    assert f"{role}_run_on_install" in v["unit_first_run_enabled"]
    assert v["unit_first_run_systemctl_cli"] == f"{{{{ {role}_systemctl_cli }}}}"
    assert f"{role}_unit" in v["unit_first_run_unit"]
    changed = "lab_checks_install_changed" if role == "lab_checks" else f"{role}_units is changed"
    assert changed in v["unit_first_run_changed"]


def test_no_other_role_starts_a_unit_this_way_without_being_listed_here():
    found = {
        p.parent.parent.name
        for top in ("ansible/roles", "modules/*/roles")
        for p in ROOT.glob(f"{top}/*/tasks/*.yml")
        if "name: unit_first_run" in p.read_text(encoding="utf-8")
    }
    # the automation module repeats its feed's failed pass (test_automation_failed_runs.py)
    assert found - set(DECLARED) == {AUTOMATION} and set(DECLARED) <= found
