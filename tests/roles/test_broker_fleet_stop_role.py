# SPDX-License-Identifier: Apache-2.0
"""The broker role's fleet stop (ADR-0047 decision 11): unset, the unit is as before; set, the
unit reads the stop file, the role keeps the directory root's and never drops a set stop."""

import os
import shutil
import subprocess

import pytest
import yaml
from test_control_plane_roles import BROKER, ROLES, _here_registry, _manifest, _refusals, _render

pytestmark = pytest.mark.requires_tool("ansible-playbook")

TASKS = ROLES / "broker/tasks"
SET = {**BROKER, "broker_fleet_stop_dir": "/etc/hnx/fleet-stop"}


def _tasks(name):
    return yaml.safe_load((TASKS / name).read_text())


def test_unset_the_unit_has_no_stop_file(tmp_path):
    assert shutil.which("ansible-playbook")
    assert "FLEET" not in _render(tmp_path, "broker", BROKER)["hnx-broker.service"]


def test_the_unit_reads_the_stop_file_and_cannot_write_its_directory(tmp_path):
    lines = _render(tmp_path, "broker", SET)["hnx-broker.service"].splitlines()
    assert "Environment=HNX_BROKER_FLEET_STOP_FILE=/etc/hnx/fleet-stop/stop" in lines
    assert "ReadOnlyPaths=-/etc/hnx/fleet-stop" in lines
    assert not any(ln.startswith("ReadWritePaths=") and "fleet-stop" in ln for ln in lines)


def test_the_role_makes_the_directory_roots_and_never_removes_it():
    [task] = [t for t in _tasks("main.yml") if "fleet stop's directory" in t.get("name", "")]
    assert task["ansible.builtin.file"] == {
        "path": "{{ broker_fleet_stop_dir }}",
        "state": "directory",
        "owner": "root",
        "group": "root",
        "mode": "0755",
    }
    for path in TASKS.glob("*.yml"):
        for line in path.read_text().splitlines():
            if "broker_fleet_stop_dir" in line:
                assert path.name in ("main.yml", "validate.yml", "fleet_stop_kept.yml"), path


def test_the_role_refuses_a_directory_the_broker_could_write_or_that_is_lost(tmp_path):
    good = {**SET, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": _here_registry(tmp_path)}  # fmt: skip
    _refusals(tmp_path, "broker", good, [
        {"broker_fleet_stop_dir": "/run/hnx/fleet-stop"},
        {"broker_fleet_stop_dir": "/etc/../var/x"},
        {"broker_fleet_stop_dir": "fleet-stop"},
        {"broker_fleet_stop_dir": "/var/lib/hnx-broker/fleet-stop"},
        {"broker_fleet_stop_dir": "/etc/hnx-broker/fleet-stop"},
    ])  # fmt: skip


@pytest.mark.parametrize(
    ("set_to", "file_there", "refused"),
    [("same", True, False), ("", True, True), ("other", True, True), ("", False, False)],
)
def test_a_set_stop_file_is_never_left_behind(tmp_path, set_to, file_there, refused):
    stops, units = tmp_path / "stops", tmp_path / "units"
    stops.mkdir()
    units.mkdir()
    if file_there:
        (stops / "stop").write_text("")
    (units / "hnx-broker.service").write_text(
        f"[Service]\nEnvironment=HNX_BROKER_FLEET_STOP_FILE={stops}/stop\n"
    )
    new = {"same": str(stops), "": "", "other": str(tmp_path / "other")}[set_to]
    play = [{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"broker_systemd_dir": str(units), "broker_fleet_stop_dir": new},
        "tasks": _tasks("fleet_stop_kept.yml"),
    }]  # fmt: skip
    path = tmp_path / "play.yml"
    path.write_text(yaml.safe_dump(play))
    env = dict(os.environ, ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_NOCOLOR="1")
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(path)],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    assert (r.returncode != 0) is refused, r.stdout + r.stderr
    assert not refused or "starts the fleet again" in r.stdout
