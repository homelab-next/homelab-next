# SPDX-License-Identifier: Apache-2.0
"""A setting the installed network sensor module does not have stops the run instead of being ignored."""

import json
import os
import subprocess

import pytest
import yaml

from tests.modules.network_sensor_module import ROLE_DIR, var

REQUIRED = {
    var("capture_interfaces"): ["eth0"],
    var("guests"): [{"name": "a"}],
    var("logical_id"): "sensor",
}
UNKNOWN = "has no setting"


def run(tmp_path, given, play_tasks):
    """The role's real readiness and validate files in a probe role whose main file validates, then registers a result."""
    role = tmp_path / "roles" / "probe"
    for part in ("tasks", "vars", "meta", "defaults"):
        (role / part).mkdir(parents=True)
    copies = (
        "tasks/readiness.yml",
        "tasks/validate.yml",
        "vars/main.yml",
        "defaults/main.yml",
        "meta/argument_specs.yml",
    )
    for part in copies:
        (role / part).write_text((ROLE_DIR / part).read_text())
    first = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text())[0]
    register = {"ansible.builtin.command": "true", "register": var("was_active")}
    (role / "tasks" / "main.yml").write_text(yaml.safe_dump([first, register]))
    fake = tmp_path / "bin" / "ip"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\necho '[]'\n")
    fake.chmod(0o755)
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, **play_tasks}]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "given.json").write_text(json.dumps({**REQUIRED, **given}))
    argv = [
        "ansible-playbook",
        "-i",
        "localhost,",
        "-e",
        f"@{tmp_path / 'given.json'}",
        str(tmp_path / "play.yml"),
    ]
    env = {**os.environ, "PATH": f"{fake.parent}{os.pathsep}{os.environ['PATH']}"}
    return subprocess.run(argv, capture_output=True, text=True, timeout=120, env=env)


def include(**kwargs):
    return {"ansible.builtin.include_role": {"name": "probe", **kwargs}}


# the apply path and playbooks/install.yml: the readiness hook in pre_tasks (it registers a result), then the role
APPLY = {"pre_tasks": [include(tasks_from="readiness")], "roles": ["probe"]}


@pytest.mark.requires_tool("ansible-playbook")
def test_an_apply_with_the_settings_of_this_version_passes(tmp_path):
    given = {var("iface_check"): True, var("enroll_config_dir"): "/etc/example"}
    result = run(tmp_path, given, APPLY)
    assert result.returncode == 0, result.stdout + result.stderr
    assert var("iface_state") not in result.stderr


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "play", [APPLY, {"roles": ["probe"]}, {"tasks": [include(tasks_from="readiness")]}]
)
def test_an_unknown_setting_stops_the_run_and_only_it_is_named(tmp_path, play):
    result = run(tmp_path, {var("external_nett"): "any"}, play)
    assert result.returncode != 0
    assert f"{UNKNOWN} {var('external_nett')}:" in result.stdout, result.stdout


@pytest.mark.requires_tool("ansible-playbook")
def test_a_second_pass_does_not_judge_what_the_role_registered(tmp_path):
    result = run(tmp_path, {}, {"tasks": [include(), include()]})
    assert result.returncode == 0, result.stdout + result.stderr
