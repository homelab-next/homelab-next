# SPDX-License-Identifier: Apache-2.0
"""The hub role's memory reader (status_hub_memory_reader): off by default, a user of its own, one
socket, one machine it may reach, and nothing left behind when it is switched off."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_control_plane_roles import HUB, ROLES, _directives, _refusals, _render

ROLE = ROLES / "status_hub"
#: what is this unit's or the sender's own
DIFFERS = {
    "Description", "After", "User", "Group", "SupplementaryGroups", "RuntimeDirectory",
    "StateDirectory", "StateDirectoryMode", "ExecStart", "PrivateNetwork",
    "RestrictAddressFamilies",
}  # fmt: skip
HOSTS = yaml.safe_load((Path(HUB["status_hub_registry"])).read_text())["hosts"]
HOST = sorted(HOSTS)[0]
ON = {
    **HUB,
    "status_hub_memory_reader": True,
    "status_hub_memory_reader_host": HOST,
    "status_hub_memory_reader_ssh_user": "keeper",
    "status_hub_memory_reader_host_key": "ssh-ed25519 " + "A" * 68,
    "status_hub_memory_reader_key_ref": "secret:status/hub-memory-key",
}


def _tasks(name: str) -> list[dict]:
    return yaml.safe_load((ROLE / "tasks" / name).read_text())


def test_it_ships_switched_off(tmp_path):
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["status_hub_memory_reader"] is False
    includes = {t.get("ansible.builtin.include_tasks"): t.get("when") for t in _tasks("main.yml")}
    assert includes["memory_reader.yml"] == "status_hub_memory_reader | bool"
    assert includes["memory_reader_off.yml"] == "not status_hub_memory_reader | bool"
    off = _render(tmp_path, "status_hub", {**HUB, "status_hub_memory_reader_host": HOST})
    assert "--memory-reader-socket" not in off["hnx-hub.service"]
    assert "hnx-hub-memory" not in off["hnx-hub.service"]


def test_the_unit_is_a_user_of_its_own_that_reaches_one_machine(tmp_path):
    files = _render(tmp_path, "status_hub", ON)
    unit = _directives(files["hnx-hub-memory-reader.service"])
    assert unit["User"] == unit["Group"] == ["hnx-hub-memory"]
    assert "SupplementaryGroups" not in unit and "StateDirectory" not in unit
    assert "ReadWritePaths" not in unit and "EnvironmentFile" not in unit
    assert unit["RuntimeDirectoryMode"] == ["0750"] and unit["LimitCORE"] == ["0"]
    assert unit["IPAddressDeny"] == ["any"]
    assert unit["IPAddressAllow"] == [str(HOSTS[HOST]["address"])]
    assert "PrivateNetwork" not in unit
    # otherwise hardened as the sender's unit is
    sender = _directives(
        _render(tmp_path / "s", "status_hub", {**HUB, "status_hub_sender": True})[
            "hnx-hub-sender.service"
        ]
    )
    hard = [k for k in sender if k not in DIFFERS]
    assert "SystemCallFilter" in hard and "NoNewPrivileges" in hard
    assert {k: unit[k] for k in hard} == {k: sender[k] for k in hard}
    argv = unit["ExecStart"][0].split()
    assert argv[:3] == ["/opt/hnx/bin/hnx", "status", "memory-reader"]
    assert argv[argv.index("--hub-user") + 1] == "hnx-hub"
    hub = _directives(files["hnx-hub.service"])
    assert "hnx-hub-memory" in hub["SupplementaryGroups"]
    served = hub["ExecStart"][0].split()
    assert served[served.index("--memory-reader-socket") + 1] == argv[argv.index("--socket") + 1]


def test_proposing_is_off_until_set_and_adds_only_the_brokers_socket(tmp_path):
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["status_hub_memory_reader_proposes"] is False
    plain = _render(tmp_path / "off", "status_hub", ON)["hnx-hub-memory-reader.service"]
    files = _render(
        tmp_path / "on", "status_hub", {**ON, "status_hub_memory_reader_proposes": True}
    )
    off, on = _directives(plain), _directives(files["hnx-hub-memory-reader.service"])
    assert "SupplementaryGroups" not in off and "hnx-broker" not in plain.split("[Service]")[1]
    assert on["SupplementaryGroups"] == [defaults["status_hub_broker_clients_group"]]
    changed = {"SupplementaryGroups", "After"}
    assert {k: v for k, v in on.items() if k not in changed} == {
        k: v for k, v in off.items() if k not in changed
    }
    (config,) = [
        t
        for t in _tasks("memory_reader.yml")
        if t["name"] == "Write the memory reader's configuration"
    ]
    content = config["ansible.builtin.copy"]["content"]
    assert "'broker_socket': status_hub_memory_reader_broker_socket" in content
    assert "if status_hub_memory_reader_proposes | bool else {}" in content


def test_the_key_is_roots_file_and_stays_out_of_the_log():
    tasks = {t["name"]: t for t in _tasks("memory_reader.yml")}
    key = tasks["Write the memory reader's key (its group reads it)"]
    assert key["no_log"] is True and key["diff"] is False
    assert key["ansible.builtin.copy"]["owner"] == "root"
    assert key["ansible.builtin.copy"]["mode"] == "0640"
    account = tasks["Create the memory reader's account"]["ansible.builtin.user"]
    assert "groups" not in account  # neither the hub's group nor the broker's


def test_switched_off_the_key_and_the_unit_go():
    (removal,) = [t for t in _tasks("memory_reader_off.yml") if "loop" in t]
    assert removal["ansible.builtin.file"]["state"] == "absent"
    assert [p.rpartition("/")[2] for p in removal["loop"]] == [
        "id_memory", "known_hosts", "reader.json", "hnx-hub-memory-reader.service",
    ]  # fmt: skip


def test_picking_is_off_until_it_is_switched_on(tmp_path):
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["status_hub_memory_pick"] is False
    assert "--memory-pick" not in _render(tmp_path, "status_hub", ON)["hnx-hub.service"]
    picks = {"status_hub_memory_pick": True, "status_hub_memory_reader_proposes": True}
    on = _render(tmp_path / "on", "status_hub", {**ON, **picks})
    assert "--memory-pick" in _directives(on["hnx-hub.service"])["ExecStart"][0].split()
    _refusals(tmp_path, "status_hub", ON, [
        {**picks, "status_hub_memory_reader": False},
        {**picks, "status_hub_memory_reader_proposes": False},
    ])  # fmt: skip


@pytest.mark.parametrize("bad", [
    {"status_hub_memory_reader_user": "hnx-hub"},
    {"status_hub_memory_reader_user": "hnx-hub-sender"},
    {"status_hub_memory_reader_user": "root"},
    {"status_hub_memory_reader_config_dir": "etc/x"},
    {"status_hub_memory_reader_config_dir": "/etc/hnx-hub"},
    {"status_hub_memory_reader_host": "no-such-host"},
    {"status_hub_memory_reader_port": 0},
    {"status_hub_memory_reader_ssh_user": ""},
    {"status_hub_memory_reader_ssh_user": "root"},
    {"status_hub_memory_reader_host_key": ""},
    {"status_hub_memory_reader_host_key": "ssh-ed25519 short"},
    {"status_hub_memory_reader_key_ref": ""},
    {"status_hub_memory_reader_key_ref": "secret:status/approvals-csrf-secret"},
    {"status_hub_memory_reader_proposes": True, "status_hub_memory_reader_broker_socket": "b"},
])  # fmt: skip
def test_the_settings_are_checked(tmp_path, bad):
    _refusals(tmp_path, "status_hub", ON, [bad])
