# SPDX-License-Identifier: Apache-2.0
"""The proposal form on the approval card (role status_hub, ``status_hub_approvals_form``):
off unless a labels file is set, and then copied root-owned 0644 and named in the unit."""

from __future__ import annotations

import yaml
from test_control_plane_roles import HUB, ROLES, _directives, _refusals, _render

SITE = {**HUB, "status_hub_approvals_socket": "/run/hnx-broker/broker.sock"}
ON = {**SITE, "status_hub_approvals_form": "/srv/lab/approvals-form.json"}


def unit(tmp_path, variables):
    return _directives(_render(tmp_path, "status_hub", variables)["hnx-hub.service"])


def test_without_the_setting_the_unit_names_no_form(tmp_path):
    args = unit(tmp_path, SITE)["ExecStart"][0].split()
    assert "--approvals-form" not in args


def test_with_it_the_unit_reads_the_copy_beside_the_registry(tmp_path):
    args = unit(tmp_path, ON)["ExecStart"][0].split()
    assert args[args.index("--approvals-form") + 1] == "/etc/hnx-hub/approvals-form.json"


def test_the_labels_are_copied_root_owned_and_a_change_restarts_the_hub(tmp_path):
    tasks = yaml.safe_load((ROLES / "status_hub" / "tasks" / "main.yml").read_text())
    (copy,) = [t for t in tasks if t["name"] == "Deliver the proposal form's labels"]
    assert copy["ansible.builtin.copy"] == {
        "src": "{{ status_hub_approvals_form }}",
        "dest": "{{ status_hub_config_dir }}/approvals-form.json",
        "owner": "root", "group": "root", "mode": "0644"}  # fmt: skip
    assert copy["when"] == "status_hub_approvals_form | length > 0"
    (gone,) = [
        t
        for t in tasks
        if t["name"] == "Remove the proposal form's labels while it is switched off"
    ]
    assert gone["when"] == "status_hub_approvals_form | length == 0"
    assert gone["ansible.builtin.file"] == {
        "path": "{{ status_hub_config_dir }}/approvals-form.json", "state": "absent"}  # fmt: skip
    hub, = [t for t in tasks if t["name"].startswith("Enable and start the hub")]  # fmt: skip
    said = hub["ansible.builtin.systemd_service"]["state"]
    assert "status_hub_approvals_form_delivered is changed" in said


def test_a_path_that_is_not_absolute_is_refused(tmp_path):
    _refusals(
        tmp_path,
        "status_hub",
        ON,
        [{"status_hub_approvals_form": "approvals-form.json"}],
    )
