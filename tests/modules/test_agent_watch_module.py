# SPDX-License-Identifier: Apache-2.0
"""``modules/agent-watch``: one calendar timer, a command that exists, and a unit that shows the job the
broker's audit folder and nothing else of the broker."""

from __future__ import annotations

import shlex
from pathlib import Path

import yaml

from homelabnext.agent_watch import cli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "agent-watch"
ROLE = MODULE / "roles" / "agent_watch"
DOC = ld.load_yaml(MODULE / "module.yml")
SERVICE = (ROLE / "templates" / "agent-watch.service.j2").read_text()
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
BROKER = yaml.safe_load((ROOT / "ansible/roles/broker/defaults/main.yml").read_text())


def test_the_module_has_one_timer_and_nothing_that_pages():
    assert DOC["kind"] == "feature" and DOC["egress"] == "none" and "provides" not in DOC
    assert DOC["contributes"]["scheduler_jobs"] == [
        {"timer": "timer:agent_watch/agent-watch", "unit": "hnx-agent-watch"}
    ]
    assert "OnFailure" not in SERVICE and SERVICE.count("--job timer:agent_watch/agent-watch") == 2
    timer = (ROLE / "templates" / "agent-watch.timer.j2").read_text()
    assert "OnCalendar=" in timer and "Persistent=true" in timer and "OnUnit" not in timer
    assert DEFAULTS["agent_watch_oncalendar"].endswith("UTC")


def test_the_unit_runs_a_command_that_exists():
    (line,) = [x for x in SERVICE.splitlines() if x.startswith("ExecStart=")]
    argv = shlex.split(line.removeprefix("ExecStart=").replace("{{ ", "{{").replace(" }}", "}}"))
    assert argv[1:4] == ["agent-watch", "run", "--config"]
    assert cli._parser().parse_args(argv[2:]).cmd == "run"


def test_the_job_sees_the_audit_folder_and_the_manifest_alone_and_has_no_network():
    lines = SERVICE.splitlines()
    for line in (
        "User={{ agent_watch_user }}",
        "TemporaryFileSystem={{ agent_watch_broker_state_root }}:ro "
        "{{ agent_watch_manifest | dirname }}:ro",
        "BindReadOnlyPaths={{ agent_watch_audit_dir }} {{ agent_watch_manifest }}",
        "InaccessiblePaths={{ agent_watch_hidden_paths | map('regex_replace', '^', '-') "
        "| join(' ') }}",
        "ReadWritePaths={{ agent_watch_root }}/days {{ agent_watch_findings_dir }}",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "CapabilityBoundingSet=",
    ):
        assert line in lines, line


def test_the_unit_has_its_own_process_view():
    assert "PrivatePIDs=yes" in SERVICE.splitlines()


def test_the_defaults_are_the_broker_roles_own():
    for mine, theirs in (
        ("user", "user"),
        ("group", "group"),
        ("broker_state_root", "state_root"),
    ):
        assert DEFAULTS[f"agent_watch_{mine}"] == BROKER[f"broker_{theirs}"]
    hidden = ("socket_dir", "handler_socket_dir", "data_root", "relay_config_dir",
              "relay_state_dir", "backup_dir")  # fmt: skip
    assert DEFAULTS["agent_watch_hidden_paths"] == [BROKER[f"broker_{x}"] for x in hidden]
    assert DEFAULTS["agent_watch_manifest"] == BROKER["broker_config_dir"] + "/manifest.yml"


def test_a_removal_keeps_what_was_written():
    remove = (MODULE / "playbooks" / "remove.yml").read_text()
    assert "/var/lib/hnx-modules/agent-watch" not in remove and "/var/log" not in remove
    for task in (ROLE / "tasks").glob("*.yml"):
        assert "state: absent" not in task.read_text(), task.name


def test_the_readme_says_what_must_be_ready_before_the_first_run():
    """A SIEM agent that meets the file after the first run would lose thirty days of findings."""
    text = " ".join((MODULE / "README.md").read_text().split())
    steps = (
        "install creates the findings file empty",
        "have the agent follow it, with the rules in place",
        "before the first run",
        "start `hnx-agent-watch.service` by hand",
    )
    places = [text.index(step) for step in steps]
    assert places == sorted(places)
    dirs = (ROLE / "tasks" / "dirs.yml").read_text()
    assert 'path: "{{ agent_watch_findings_file }}"' in dirs and "state: touch" in dirs
    started = [t.name for t in (ROLE / "tasks").glob("*.yml") if "}}.service" in t.read_text()]
    assert started == [], "the install itself must not start the first run"
