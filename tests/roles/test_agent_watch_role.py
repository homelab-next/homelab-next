# SPDX-License-Identifier: Apache-2.0
"""Role ``agent_watch`` (modules/agent-watch), run on localhost: the rendered settings load into the
command, a setting it refuses stops the deploy, and the site must say whom the job leaves out."""

from __future__ import annotations

import grp
import os
import pwd
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

from homelabnext.agent_watch.settings import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "agent-watch" / "roles" / "agent_watch")
USER = pwd.getpwuid(os.getuid()).pw_name
PURPOSE = {
    "name": "smoke-test",
    "caller": "profile:smoke",
    "action": "smoke.refused",
    "why": "The smoke test proves a refusal.",
}


def role_vars(tmp: Path, **kw) -> dict:
    out = {
        "agent_watch_logical_id": "agent-watch",
        "agent_watch_exclude_accounts": [],
        "agent_watch_user": USER,
        "agent_watch_group": USER,
        "agent_watch_root_owner": USER,
        "agent_watch_root": str(tmp / "var" / "modules" / "watch"),
        "agent_watch_config_dir": str(tmp / "etc" / "modules" / "watch"),
        "agent_watch_findings_dir": str(tmp / "log"),
        "agent_watch_broker_state_root": str(tmp / "broker"),
        "agent_watch_manifest": str(tmp / "broker" / "manifest.yml"),
        "agent_watch_hnx_bin": str(tmp / "bin" / "hnx"),
        "agent_watch_as_service_user": [],
        "agent_watch_systemctl_cli": str(tmp / "bin" / "systemctl"),
        **kw,
    }
    return {k: v for k, v in out.items() if v is not None}


def systemctl(tmp: Path, version: int) -> None:
    """A ``systemctl`` that answers ``--version`` and accepts every other call."""
    fake(
        tmp / "bin" / "systemctl",
        f'import sys\nif "--version" in sys.argv:\n    print("systemd {version} ({version}.1)")\n',
    )


@pytest.fixture
def host(tmp_path: Path) -> Path:
    """The broker's audit folder and manifest, and this checkout's ``hnx``."""
    (tmp_path / "broker" / "state" / "audit").mkdir(parents=True)
    manifest = ROOT / "examples" / "broker" / "manifest.yml"
    (tmp_path / "broker" / "manifest.yml").write_text(manifest.read_text())
    (tmp_path / "bin").mkdir()
    hnx = tmp_path / "bin" / "hnx"
    hnx.write_text(
        f'#!/bin/sh\nexport PYTHONPATH="{ROOT}"\nexec "{sys.executable}" -m homelabnext.cli "$@"\n'
    )
    hnx.chmod(0o755)
    systemctl(tmp_path, 257)
    return tmp_path


def converge(tmp: Path, **kw):
    v = role_vars(tmp, **kw)
    first = run_role(tmp, ROLE, "dirs", v)
    return first if first.returncode else run_role(tmp, ROLE, "config", v)


def test_the_rendered_settings_load_and_the_hooks_pass(host):
    v = {"agent_watch_exclude_accounts": ["pat-example"], "agent_watch_expected": [PURPOSE]}
    r = run_role(host, ROLE, "readiness", role_vars(host, **v))
    assert r.returncode == 0, r.stdout + r.stderr
    r = converge(host, **v)
    assert r.returncode == 0, r.stdout + r.stderr
    s = load_settings(host / "etc" / "modules" / "watch" / "watch.yml")  # the command's own loader
    assert s.audit == host / "broker" / "state" / "audit" and s.lookback_days == 30
    assert s.exclude_accounts == ("pat-example",) and s.expected[0].name == "smoke-test"
    assert s.findings_file == host / "log" / "findings.json"
    assert s.days_dir.is_dir(), "the only folder of the state the unit may write"
    r = run_role(host, ROLE, "health", role_vars(host, **v))
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_findings_file_is_there_before_the_first_run_and_keeps_its_content(host):
    assert converge(host).returncode == 0
    found = host / "log" / "findings.json"
    assert found.read_text() == "" and found.stat().st_mode & 0o777 == 0o640
    found.write_text("{}\n")
    assert converge(host).returncode == 0 and found.read_text() == "{}\n"
    for parent in ("var", "etc"):  # the folders above are other modules' too
        assert (host / parent / "modules").stat().st_mode & 0o777 == 0o755


def test_health_fails_when_the_grants_cannot_be_read(host):
    assert converge(host).returncode == 0
    (host / "broker" / "manifest.yml").write_text(yaml.safe_dump({"manifest_id": "x"}))
    assert run_role(host, ROLE, "health", role_vars(host)).returncode != 0


def test_a_setting_the_command_refuses_stops_the_deploy(host):
    r = converge(host, agent_watch_expected=[{**PURPOSE, "why": ""}])
    assert r.returncode != 0 and not (host / "etc" / "modules" / "watch" / "watch.yml").exists()


@pytest.mark.parametrize(
    "over",
    [
        {"agent_watch_exclude_accounts": None},  # not said
        {"agent_watch_exclude_accounts": "pat-example"},
        {"agent_watch_user": "root"},
        {"agent_watch_oncalendar": "*-*-* 00:20:00"},  # no UTC
        {"agent_watch_findings_dir": "/var/log/../etc"},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(host, over):
    assert run_role(host, ROLE, "validate", role_vars(host)).returncode == 0
    assert run_role(host, ROLE, "validate", role_vars(host, **over)).returncode != 0


def test_readiness_refuses_a_host_without_the_broker(host):
    (host / "broker" / "state" / "audit").rmdir()
    r = run_role(host, ROLE, "readiness", role_vars(host))
    assert r.returncode != 0 and "broker's own guest" in r.stdout


@pytest.mark.parametrize("hook", ["readiness", "units"])
def test_an_older_systemd_is_refused_before_a_unit_is_written(host, hook):
    """An older systemd ignores ``PrivatePIDs=`` with a warning only."""
    systemctl(host, 256)
    units = host / "units"
    units.mkdir()
    r = run_role(host, ROLE, hook, role_vars(host, agent_watch_unit_dir=str(units)))
    assert r.returncode != 0 and "systemd 257 or later" in r.stdout, r.stdout + r.stderr
    assert not list(units.iterdir())


def test_the_unit_runs_the_hnx_the_role_was_given(host):
    """``agent_watch_hnx_bin`` checked and validated one program while ``ExecStart`` ran a fixed other one."""
    units = host / "units"
    units.mkdir()
    r = run_role(host, ROLE, "units", role_vars(
        host, agent_watch_unit_dir=str(units), agent_watch_last_run_dir=str(host / "last-run"),
        agent_watch_last_run_group=grp.getgrgid(os.getgid()).gr_name,
        agent_watch_last_run_writer=str(host / "libexec" / "hnx-last-run")))  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    lines = (units / "hnx-agent-watch.service").read_text().splitlines()
    assert [ln for ln in lines if ln.startswith("ExecStart=")] == [
        f"ExecStart={host / 'bin' / 'hnx'} agent-watch run --config {host / 'etc/modules/watch/watch.yml'}"
    ]
