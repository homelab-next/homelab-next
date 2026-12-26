# SPDX-License-Identifier: Apache-2.0
"""``modules/daily-brief``: one calendar timer, a command that exists, and nothing that pages or
deletes."""

from __future__ import annotations

import shlex
from pathlib import Path

import yaml

from homelabnext.brief import cli as brief_cli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "daily-brief"
ROLE = MODULE / "roles" / "daily_brief"
DOC = ld.load_yaml(MODULE / "module.yml")
SERVICE = (ROLE / "templates" / "daily-brief-run.service.j2").read_text()


def test_the_module_is_a_feature_with_one_timer_and_no_notify_slot():
    assert DOC["kind"] == "feature" and DOC["egress"] == "none" and "provides" not in DOC
    caps = {r["cap"] for r in DOC["requires"]["capabilities"]}
    assert caps == {"cap:lake-query", "cap:lake-catalog", "cap:secrets"}
    assert DOC["contributes"]["scheduler_jobs"] == [
        {"timer": "timer:daily_brief/daily-brief-run", "unit": "hnx-daily-brief-run"}
    ]
    assert (
        "OnFailure" not in SERVICE and SERVICE.count("--job timer:daily_brief/daily-brief-run") == 2
    )


def test_the_unit_runs_a_command_that_exists_as_its_own_user():
    (line,) = [x for x in SERVICE.splitlines() if x.startswith("ExecStart=")]
    argv = shlex.split(line.removeprefix("ExecStart=").replace("{{ ", "{{").replace(" }}", "}}"))
    assert argv[1:4] == ["brief", "write", "--config"]
    assert brief_cli._parser().parse_args(["write", "--config", "x"]).cmd == "write"
    assert "User={{ daily_brief_user }}" in SERVICE and "ProtectSystem=strict" in SERVICE
    assert "ReadWritePaths={{ daily_brief_briefs_dir }}" in SERVICE


def test_the_timer_is_a_calendar_timer_and_the_credential_name_agrees():
    timer = (ROLE / "templates" / "daily-brief-run.timer.j2").read_text()
    assert "OnCalendar=" in timer and "Persistent=true" in timer and "OnUnit" not in timer
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert defaults["daily_brief_oncalendar"].endswith("UTC")
    assert (
        DOC["config"]["reader_password"]["default"]
        == defaults["daily_brief_reader_cred"]
        == brief_cli.CREDENTIAL_REF
    )
    assert defaults["daily_brief_lake_user"] == brief_cli.DEFAULT_USER


def test_no_task_removes_a_brief():
    remove = (MODULE / "playbooks" / "remove.yml").read_text()
    assert "/var/lib/hnx-modules/daily-brief" not in remove
    for task in (ROLE / "tasks").glob("*.yml"):
        assert "state: absent" not in task.read_text(), task.name
