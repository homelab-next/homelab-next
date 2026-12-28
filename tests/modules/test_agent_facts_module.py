# SPDX-License-Identifier: Apache-2.0
"""``modules/agent-facts``: the fleet facts server as a module. The public tree loads clean with it,
it is off by default, and a dry-run render of the enabled role gives the unit and settings the
server itself accepts."""

from __future__ import annotations

import getpass
import ipaddress
from pathlib import Path

import pytest
import yaml

from homelabnext import facts_mcp
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.roles.rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "agent-facts"
DOC = ld.load_yaml(MODULE / "module.yml")
ROLE = MODULE / "roles" / "agent_facts"
LOOP = str(ipaddress.IPv4Address(0x7F000001))


def defaults() -> dict:
    return yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())


def site(tmp_path: Path, **extra) -> dict:
    for d in ("units", "etc"):
        (tmp_path / d).mkdir(exist_ok=True)
    return {
        "agent_facts_logical_id": "agent-facts",
        "agent_facts_enable": True,
        "agent_facts_listen_host": LOOP,
        "agent_facts_listen_port": 9198,
        "agent_facts_notes_root": "/srv/vault",
        "agent_facts_repo": "/srv/repo.git",
        "agent_facts_profiles_dir": "lab/profiles/",
        "agent_facts_schedule_file": "lab/schedules.json",
        "agent_facts_guests_dir": "lab/guests/",
        "agent_facts_controller_url": f"https://{LOOP}:8443",
        "agent_facts_callers": [{"user": "mgr", "agent": "manager", "tools": ["stale_tasking"]}],
        "agent_facts_config_dir": str(tmp_path / "etc"),
        "agent_facts_unit_dir": str(tmp_path / "units"),
        "agent_facts_systemd_manage": False,
        "agent_facts_root_owner": getpass.getuser(),
        **extra,
    }


def test_the_module_is_an_off_by_default_read_only_feature():
    assert DOC["kind"] == "feature" and DOC["id"] == "agent-facts" and DOC["egress"] == "none"
    assert "provides" not in DOC
    v = defaults()
    assert v["agent_facts_enable"] is False and DOC["config"]["enable"]["default"] is False
    assert v["agent_facts_listen_host"] == "" and v["agent_facts_callers"] == []
    assert DOC["config"]["read_token"]["default"] == v["agent_facts_read_cred"]


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


@pytest.mark.static
def test_the_criterion_runs_the_servers_own_check():
    cr = yaml.safe_load((MODULE / "criteria" / "criteria.yml").read_text())["criteria"][0]
    assert cr["id"].startswith("agent-facts/")
    assert "hnx scripts run agent-facts/facts-sources --config " in cr["observable"]


def test_off_installs_nothing(tmp_path):
    values = site(tmp_path, agent_facts_enable=False)
    r = run_role(tmp_path, str(ROLE), "main", values, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list((tmp_path / "units").iterdir()) and not list((tmp_path / "etc").iterdir())


def test_the_rendered_unit_and_settings(tmp_path):
    values = site(tmp_path)
    # only the two files that render without an account on this machine: the settings and the unit
    values["hnx_render_dir"] = str(tmp_path)
    play_role = tmp_path / "render_role"
    for d in ("tasks", "vars", "defaults", "templates"):
        (play_role / d).mkdir(parents=True)
    for d in ("vars", "defaults", "templates"):
        for f in (ROLE / d).iterdir():
            (play_role / d / f.name).write_text(f.read_text())
    (play_role / "tasks" / "render.yml").write_text(
        "- ansible.builtin.template:\n"
        "    src: agent-facts.service.j2\n"
        "    dest: '{{ hnx_render_dir }}/unit'\n"
        "- ansible.builtin.copy:\n"
        "    dest: '{{ hnx_render_dir }}/facts.yml'\n"
        "    content: '{{ agent_facts_settings | to_nice_yaml }}'\n"
    )
    r = run_role(tmp_path, str(play_role), "render", values)
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (tmp_path / "unit").read_text()
    for line in (
        "User=hnx-facts",
        f"ExecStart=/opt/hnx/bin/hnx facts mcp --config {tmp_path}/etc/facts.yml",
        "ProtectSystem=strict",
        "IPAddressDeny=any",
        f"IPAddressAllow={LOOP}",
    ):
        assert line in unit.splitlines(), line
    settings = facts_mcp.load_settings(tmp_path / "facts.yml")
    assert settings.listen_port == 9198 and settings.callers[0].tools == ("stale_tasking",)


@pytest.mark.parametrize(
    "bad",
    [
        {"agent_facts_controller_url": "https://controller.invalid"},
        {"agent_facts_repo": "/home/someone/repo.git"},
    ],
)
def test_what_the_unit_could_not_reach_is_refused(tmp_path, bad):
    r = run_role(tmp_path, str(ROLE), "readiness", site(tmp_path, **bad))
    assert r.returncode != 0 and "literal address" in r.stdout


def test_enabled_without_its_inputs_is_refused(tmp_path):
    r = run_role(tmp_path, str(ROLE), "readiness", site(tmp_path, agent_facts_callers=[]))
    assert r.returncode != 0 and "at least one caller" in r.stdout


def test_a_board_grant_without_a_board_file_is_refused(tmp_path):
    callers = [{"user": "mgr", "agent": "manager", "tools": ["board_summary"]}]
    r = run_role(tmp_path, str(ROLE), "readiness", site(tmp_path, agent_facts_callers=callers))
    assert r.returncode != 0 and "agent_facts_board_file" in r.stdout


@pytest.mark.parametrize("place", ["", "lib/fleet.json", "/home/someone/fleet.json"])
def test_a_fleet_record_grant_needs_its_file(tmp_path, place):
    callers = [{"user": "mgr", "agent": "manager", "tools": ["fleet_record"]}]
    values = site(tmp_path, agent_facts_callers=callers, agent_facts_fleet_record_file=place)
    r = run_role(tmp_path, str(ROLE), "readiness", values)
    assert r.returncode != 0 and "agent_facts_fleet_record_file" in r.stdout
    values["agent_facts_fleet_record_file"] = "/srv/fleet/record.json"
    r = run_role(tmp_path, str(ROLE), "readiness", values)
    assert "All assertions passed" in r.stdout, r.stdout + r.stderr


def test_the_fleet_record_file_is_written_only_when_set():
    """An installed release that does not know the key refuses the whole settings file."""
    text = (ROLE / "vars" / "main.yml").read_text()
    assert (
        "combine({'fleet_record_file': agent_facts_fleet_record_file} if agent_facts_fleet_record_file else {})"
        in text
    )


@pytest.mark.parametrize("dir_exists", [True, False], ids=["directory", "no-directory"])
def test_check_mode_passes_before_the_group_and_account_exist(tmp_path, dir_exists):
    """``--check`` creates neither, so nothing after them may be handed to them yet."""
    values = site(
        tmp_path,
        agent_facts_user="hnx-facts-nobody-yet",
        agent_facts_group="hnx-facts-nobody-yet",
    )
    if not dir_exists:
        values["agent_facts_config_dir"] = str(tmp_path / "not-yet")
    env = {"HNX_SECRET_AGENT_FACTS_READ_TOKEN": "synthetic", "BAO_ADDR": ""}
    r = run_role(tmp_path, str(ROLE), "main", values, env=env, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not list((tmp_path / "units").iterdir()) and not list((tmp_path / "etc").iterdir())
