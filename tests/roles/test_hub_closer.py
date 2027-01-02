# SPDX-License-Identifier: Apache-2.0
"""The hub role's "Close this alert" (status_hub_closer): off by default, a user of its own, one
socket, no key and no network, and of the hub's state directory the state file alone."""

from __future__ import annotations

from pathlib import Path

import yaml
from test_control_plane_roles import HUB, ROLES, _directives, _render

ROLE = ROLES / "status_hub"
ON = {
    **HUB,
    "status_hub_closer": True,
    "status_hub_collect": True,
    "status_hub_messages": "shadow",
    "status_hub_person_store": "/var/lib/hnx-hub/person.db",
    "status_hub_approvals_socket": "/run/hnx-broker/broker.sock",
    "status_hub_views_file": str(Path(__file__).resolve().parents[2] / "examples/status/views.yml"),
}


def _tasks(name: str) -> list[dict]:
    return yaml.safe_load((ROLE / "tasks" / name).read_text())


def test_it_ships_switched_off(tmp_path):
    assert yaml.safe_load((ROLE / "defaults/main.yml").read_text())["status_hub_closer"] is False
    (include,) = [
        t for t in _tasks("main.yml")
        if t.get("ansible.builtin.include_tasks") == "closer.yml"
    ]  # fmt: skip
    assert include["when"] == "status_hub_closer | bool"
    off = _render(tmp_path, "status_hub", HUB)
    assert "closer" not in off["hnx-hub.service"] and "close" not in off["hnx-hub-collect.service"]


def test_the_unit_is_a_user_of_its_own_with_no_secret_and_no_network(tmp_path):
    files = _render(tmp_path, "status_hub", ON)
    unit = _directives(files["hnx-hub-closer.service"])
    assert unit["User"] == unit["Group"] == ["hnx-hub-closer"]
    assert unit["SupplementaryGroups"] == ["hnx-broker-clients"]
    assert unit["RuntimeDirectoryMode"] == unit["StateDirectoryMode"] == ["0750"]
    assert unit["PrivateNetwork"] == ["yes"] and unit["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert "EnvironmentFile" not in unit and "ReadWritePaths" not in unit
    argv = unit["ExecStart"][0].split()
    assert argv[:3] == ["/opt/hnx/bin/hnx", "status", "closer"]
    assert argv[argv.index("--hub-user") + 1] == "hnx-hub"
    assert argv[argv.index("--max-per-hour") + 1] == "30"
    hub_unit = _directives(files["hnx-hub.service"])
    assert "hnx-hub-closer" in hub_unit["SupplementaryGroups"]
    served = hub_unit["ExecStart"][0].split()
    assert served[served.index("--closer-socket") + 1] == argv[argv.index("--socket") + 1]
    collect = _directives(files["hnx-hub-collect.service"])["ExecStart"][0].split()
    assert collect[collect.index("--close-ledger") + 1] == argv[argv.index("--ledger") + 1]
    assert served[served.index("--close-ledger") + 1] == argv[argv.index("--ledger") + 1]


def test_with_the_sender_on_it_reads_the_state_file_through_the_senders_group(tmp_path):
    files = _render(tmp_path, "status_hub", {**ON, "status_hub_sender": True})
    unit = _directives(files["hnx-hub-closer.service"])
    assert unit["SupplementaryGroups"] == ["hnx-broker-clients", "hnx-hub-sender"]
    tasks = {t["name"]: t for t in _tasks("closer.yml")}
    start = tasks["Start the state file when the hub has none yet (the closer reads it)"]
    assert start["ansible.builtin.copy"]["force"] is False
    assert "status_hub_sender_user if status_hub_sender" in start["ansible.builtin.copy"]["group"]
    account = tasks["Create the closer's account"]["ansible.builtin.user"]
    assert "status_hub_group" not in account["groups"]  # never the hub's group
