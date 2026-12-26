# SPDX-License-Identifier: Apache-2.0
"""The hub role's "Send an agent" (status_hub_sender): off by default, a user of its own, one socket,
and of the hub's state directory the state file alone."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_control_plane_roles import HUB, ROLES, _directives, _refusals, _render

ROLE = ROLES / "status_hub"
ON = {
    **HUB,
    "status_hub_sender": True,
    "status_hub_collect": True,
    "status_hub_views_file": str(Path(__file__).resolve().parents[2] / "examples/status/views.yml"),
}


def _tasks(name: str) -> list[dict]:
    return yaml.safe_load((ROLE / "tasks" / name).read_text())


def test_it_ships_switched_off():
    assert yaml.safe_load((ROLE / "defaults/main.yml").read_text())["status_hub_sender"] is False
    (include,) = [
        t for t in _tasks("main.yml")
        if t.get("ansible.builtin.include_tasks") == "sender.yml"
    ]  # fmt: skip
    assert include["when"] == "status_hub_sender | bool"


def test_the_unit_is_a_user_of_its_own_with_no_secret_and_no_network(tmp_path):
    files = _render(tmp_path, "status_hub", ON)
    unit = _directives(files["hnx-hub-sender.service"])
    assert unit["User"] == unit["Group"] == ["hnx-hub-sender"]
    assert unit["SupplementaryGroups"] == ["hnx-broker-clients"]
    assert unit["RuntimeDirectory"] == ["hnx-hub-sender"]
    assert unit["RuntimeDirectoryMode"] == ["0750"]
    assert unit["PrivateNetwork"] == ["yes"] and unit["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert "EnvironmentFile" not in unit and "ReadWritePaths" not in unit
    argv = unit["ExecStart"][0].split()
    assert argv[:3] == ["/opt/hnx/bin/hnx", "status", "sender"]
    assert argv[argv.index("--hub-user") + 1] == "hnx-hub"
    assert argv[argv.index("--max-per-hour") + 1] == "6"
    assert argv[argv.index("--hold-s") + 1] == "3600"
    assert argv[argv.index("--action") + 1] == "agent.job.submit"
    assert argv[argv.index("--state") + 1] == "/var/lib/hnx-hub/state.json"
    hub_unit = _directives(files["hnx-hub.service"])
    assert hub_unit["SupplementaryGroups"] == ["hnx-broker-clients", "hnx-hub-sender"]
    # the hub reads the ledger through the sender's group, and writes nothing there
    assert unit["StateDirectoryMode"] == ["0750"]
    assert hub_unit["ReadWritePaths"] == ["/var/lib/hnx-hub"]
    served = hub_unit["ExecStart"][0].split()
    assert served[served.index("--sender-socket") + 1] == argv[argv.index("--socket") + 1]
    assert served[served.index("--sender-ledger") + 1] == argv[argv.index("--ledger") + 1]
    assert served[served.index("--sender-max-per-hour") + 1] == "6"
    off = _render(tmp_path / "off", "status_hub", HUB)["hnx-hub.service"]
    assert _directives(off)["SupplementaryGroups"] == ["hnx-broker-clients"]
    assert "--sender" not in off


def test_of_the_state_directory_it_gets_the_state_file_only():
    main = _tasks("main.yml")
    names = [t["name"] for t in main]
    made = main[names.index("Create the directories")]
    (state,) = [d for d in made["loop"] if d["path"] == "{{ status_hub_state_dir }}"]
    assert "'2710' if status_hub_sender" in state["mode"]  # traverse, never list
    # made, with the group there, before the hub's unit starts in it
    assert names.index("Create the sender's group and let the hub join it") < names.index(
        "Create the directories"
    ) < names.index("Enable and start the hub, restarting it when its unit, configuration or "
                    "secrets changed")  # fmt: skip
    tasks = {t["name"]: t for t in _tasks("sender.yml")}
    start = tasks["Start the state file when the hub has none yet"]["ansible.builtin.copy"]
    assert start["force"] is False and start["mode"] == "0640"
    account = tasks["Create the sender's account"]["ansible.builtin.user"]
    assert account["groups"] == ["{{ status_hub_broker_clients_group }}"]  # never the hub's group


def test_a_restore_gives_the_sender_its_state_file_back():
    (block,) = _tasks("restore.yml")
    (task,) = [t for t in block["block"] if t["name"].startswith("Give the sender")]
    assert task["when"] == "status_hub_sender | default(false) | bool"
    assert [d["mode"] for d in task["loop"]] == ["2710", "0640"]


@pytest.mark.parametrize("bad", [
    {"status_hub_sender_user": "hnx-hub"},
    {"status_hub_sender_user": "root"},
    {"status_hub_sender_config_dir": "/etc/hnx-hub"},
    {"status_hub_sender_max_per_hour": 0},
    {"status_hub_sender_hold_s": 0},
    {"status_hub_sender_action": "agent.job.send --socket /tmp/x"},
    {"status_hub_sender_action": "send"},
    {"status_hub_collect": False},
    {"status_hub_views_file": ""},
    {"status_hub_sender_broker_socket": "/run/a b"},
])  # fmt: skip
def test_the_settings_are_checked(tmp_path, bad):
    _refusals(tmp_path, "status_hub", ON, [bad])


# ---------------------------------------------------------------- what the sent agent found
PULL = {
    "name": "agent-answers",
    "host": "mon-core",
    "user": "reader",
    "host_key": "ssh-ed25519 " + "A" * 68,
    "dest": "agent-answers/agent-answers.json",
    "ask": "agent-answers",
}
PULLS = {**ON, "status_hub_pull_key_ref": "secret:status/hub-pull-key"}


def test_the_answers_of_the_agent_are_off_and_need_the_sender(tmp_path):
    defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text())
    assert defaults["status_hub_agent_answers_dir"] == ""
    folder = "/var/lib/hnx-hub/files/agent-answers"
    on = _render(tmp_path / "on", "status_hub", {**ON, "status_hub_agent_answers_dir": folder})
    off = _render(tmp_path / "off", "status_hub", ON)
    # the hub shows it and the agent is told so, or neither
    for unit, flag in (
        ("hnx-hub.service", f" --agent-answers {folder}"),
        ("hnx-hub-sender.service", " --answers-shown"),
    ):
        assert on[unit].replace(flag, "") == off[unit] != on[unit]
        assert flag not in off[unit]
    _refusals(tmp_path, "status_hub", {**ON, "status_hub_agent_answers_dir": folder}, [
        {"status_hub_sender": False},
        {"status_hub_agent_answers_dir": "/var/lib//hnx-hub/x"},
        {"status_hub_agent_answers_dir": "/var/lib/hnx-hub/files/../.."},
        {"status_hub_agent_answers_dir": "/var/lib/x --plain-http"},
        {"status_hub_agent_answers_dir": "agent-answers"},
    ])  # fmt: skip


def test_a_pull_asks_for_one_record_by_one_word(tmp_path):
    bundle = {k: v for k, v in PULL.items() if k != "dest"}
    bundle["bundle"] = {"dir": "answers", "modules": ["a"]}
    _refusals(tmp_path, "status_hub", {**PULLS, "status_hub_pulls": [PULL]}, [
        {"status_hub_pulls": [{**PULL, "ask": word}]} for word in ("a b", "-oProxyCommand=x", "../x", "")
    ] + [{"status_hub_pulls": [bundle]}])  # fmt: skip


def test_the_collector_judges_the_agents_with_what_its_account_may_read_already(tmp_path):
    """Dismissed items (status_hub_item_store): the ledger, the reports and the waiting requests,
    from where the page has them; no new user, group or secret."""
    store = {"status_hub_item_store": True, "status_hub_person_store": "/var/lib/hnx-hub/p.sqlite"}
    files = _render(tmp_path, "status_hub", {**ON, **store})
    unit = _directives(files["hnx-hub-collect.service"])
    page = _directives(files["hnx-hub.service"])["ExecStart"][0].split()
    argv = unit["ExecStart"][0].split()
    for flag, of_page in (("--sender-ledger",) * 2, ("--agent-reports", "--agents")):
        assert argv[argv.index(flag) + 1] == page[page.index(of_page) + 1]
    agents = yaml.safe_load(files["agents.yml"])
    assert argv[argv.index("--broker-socket") + 1] == agents["approvals"]["socket"]
    plain = _directives(_render(tmp_path / "off", "status_hub", {**ON, "status_hub_sender": False,
                                **store})["hnx-hub-collect.service"])  # fmt: skip
    assert {k: v for k, v in unit.items() if k != "ExecStart"} == {
        k: v for k, v in plain.items() if k != "ExecStart"
    }
    alone = _directives(_render(tmp_path / "alone", "status_hub", ON)["hnx-hub-collect.service"])
    for other in (plain, alone):
        assert not {"--sender-ledger", "--broker-socket", "--agent-reports"} & set(
            other["ExecStart"][0].split()
        )
