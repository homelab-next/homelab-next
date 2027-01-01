# SPDX-License-Identifier: Apache-2.0
"""The hub role and the answers to the written questions (ADR-0072 part 1): off unless switched on."""

from __future__ import annotations

from pathlib import Path

import yaml
from test_control_plane_roles import HUB, ROLES, _directives, _refusals, _render

SITE = {
    **HUB,
    "status_hub_registers_dir": "/srv/registers",
    "status_hub_person_store": "/var/lib/hnx-hub/person.sqlite",
    "status_hub_approvals_socket": "/run/hnx-broker/broker.sock",
}
ON = {**SITE, "status_hub_answers": True, "status_hub_answers_wait_minutes": 15}
VIEWS = str(Path(__file__).resolve().parents[2] / "examples/status/views.yml")
#: all an answering hub needs: validate takes it
WHOLE = {
    **ON,
    "status_hub_collect": True,
    "status_hub_views_file": VIEWS,
    "status_hub_messages": "on",
}


def serve(tmp_path, variables):
    return _directives(_render(tmp_path, "status_hub", variables)["hnx-hub.service"])


def test_without_the_setting_the_unit_takes_no_answers(tmp_path):
    unit = serve(tmp_path, SITE)
    assert "--answers" not in unit["ExecStart"][0]
    assert unit["ReadWritePaths"] == ["/var/lib/hnx-hub"]


def test_with_it_the_unit_gets_the_file_the_limits_and_the_folder(tmp_path):
    unit = serve(tmp_path, ON)
    args = unit["ExecStart"][0].split()
    at = args.index("--answers")
    assert args[at : at + 10] == [
        "--answers", "/var/lib/hnx-hub-answers/answers.json", "--answers-wait-minutes", "15",
        "--answers-per-question", "20", "--answers-per-day", "200", "--answers-late-hours", "4"]  # fmt: skip
    assert unit["ReadWritePaths"] == ["/var/lib/hnx-hub /var/lib/hnx-hub-answers"]


def test_the_setting_is_refused_without_what_it_needs(tmp_path):
    _refusals(tmp_path, "status_hub", WHOLE, [
        {"status_hub_person_store": ""},
        {"status_hub_registers_dir": ""},
        {"status_hub_approvals_socket": ""},
        {"status_hub_answers_dir": "/var/lib/hnx-hub/answers"},
        {"status_hub_answers_dir": "/var/lib"},
        {"status_hub_answers_per_day": 0},
        {"status_hub_answers_wait_minutes": -1},
    ])  # fmt: skip


def test_a_hard_choice_without_messages_is_off_until_the_site_says_so(tmp_path):
    assert "--answers-hard-without-messages" not in serve(tmp_path, ON)["ExecStart"][0]
    (tmp_path / "on").mkdir()
    args = serve(tmp_path / "on", {**ON, "status_hub_answers_hard_without_messages": True})["ExecStart"][0]  # fmt: skip
    args = args.split()
    at = args.index("--answers-late-hours")
    assert args[at : at + 3] == [
        "--answers-late-hours", "4", "--answers-hard-without-messages"]  # fmt: skip


def test_messages_need_not_be_on_and_the_collector_makes_the_file_anew(tmp_path):
    for mode in ("shadow", "off"):
        (tmp_path / f"v-{mode}").mkdir()
        _refusals(tmp_path / f"v-{mode}", "status_hub", {**WHOLE, "status_hub_messages": mode},
                  [{"status_hub_person_store": ""}])  # fmt: skip
        units = _render(tmp_path / mode, "status_hub", {**WHOLE, "status_hub_messages": mode})
        collect = _directives(units["hnx-hub-collect.service"])
        args = collect["ExecStart"][0].split()
        assert args[args.index("--answers") + 1] == "/var/lib/hnx-hub-answers/answers.json"
        assert args[args.index("--answers-wait-minutes") + 1] == "15"
        assert args.count("--person-store") == args.count("--registers") == 1
        assert collect["ReadWritePaths"] == ["/var/lib/hnx-hub /var/lib/hnx-hub-answers"]
    off = _render(tmp_path / "none", "status_hub", {**SITE, "status_hub_collect": True})
    assert "--answers" not in off["hnx-hub-collect.service"]


def test_the_hub_learns_the_ceiling_and_switching_off_removes_the_file(tmp_path):
    args = serve(tmp_path, ON)["ExecStart"][0].split()
    assert args[args.index("--notify-ceiling") + 1] == "red"
    tasks = yaml.safe_load((ROLES / "status_hub" / "tasks" / "main.yml").read_text())
    (gone,) = [t for t in tasks if t["name"] == "Remove the answers' file while answers are off"]
    assert gone["when"] == "not status_hub_answers | bool"
    assert gone["ansible.builtin.file"] == {
        "path": "{{ status_hub_answers_dir }}/answers.json", "state": "absent"}  # fmt: skip
