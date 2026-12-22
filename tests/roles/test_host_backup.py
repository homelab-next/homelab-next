# SPDX-License-Identifier: Apache-2.0
"""Role host_backup: the rendered backup script run against a fake backup client, and the units."""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "ansible" / "roles" / "host_backup" / "templates"

PATHS = [
    {"name": "etc", "path": "/etc"},
    {"name": "rules", "path": "/srv/rules"},
    {"name": "scripts", "path": "/srv/scripts", "optional": True},
]


def render(name: str, **over) -> str:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(TEMPLATES),
        undefined=jinja2.StrictUndefined,
        # shell scripts and unit files, not HTML: escaping would corrupt them (as Ansible renders)
        autoescape=jinja2.select_autoescape(default=False),
    )
    env.filters["quote"] = lambda s: shlex.quote(str(s))
    env.filters["ternary"] = lambda c, a, b: a if c else b
    ctx = {
        "host_backup_paths": PATHS,
        "host_backup_excludes": ["*.pcap", "/var/log/big/*"],
        "host_backup_pbs_authid": "sensors-backup@pbs!sensors",
        "host_backup_pbs_host": "pbs.example.internal",
        "host_backup_pbs_port": 8007,
        "host_backup_datastore": "store-a",
        "host_backup_namespace": "sensors",
        "host_backup_backup_id": "",
        "host_backup_nice": 10,
        "host_backup_cpu_weight": 0,
        "host_backup_client_cli": "backup-client",
        "host_backup_state_dir": "/state",
        "host_backup_schedule": "*-*-* 09:00:00 UTC",
        "host_backup_env_file": "/etc/hnx/host-backup.env",
        "host_backup_last_run_dir": "/var/lib/homelabnext/last-run",
        "host_backup_last_run_group": "root",
        "ansible_facts": {"hostname": "sensor-1"},
        **over,
    }
    return env.get_template(name).render(**ctx)


#: a stand-in value for the token secret, never a real one
FAKE_PASSWORD = "-".join(("fixture", "only"))


def run_script(tmp_path: Path, paths, *, password=FAKE_PASSWORD, client_rc=0):
    log = tmp_path / "client.log"
    client = tmp_path / "client"
    client.write_text(f'#!/bin/sh\necho "$PBS_REPOSITORY|$@" >> {log}\nexit {client_rc}\n')
    client.chmod(0o755)
    state = tmp_path / "state"
    script = tmp_path / "backup.sh"
    script.write_text(
        render(
            "backup.sh.j2",
            host_backup_paths=paths,
            host_backup_client_cli=str(client),
            host_backup_state_dir=str(state),
        )
    )
    script.chmod(stat.S_IRWXU)
    env = {"PATH": os.environ["PATH"]}
    if password:
        env["PBS_PASSWORD"] = password
    r = subprocess.run(["sh", str(script)], capture_output=True, text=True, env=env)
    return r, log, state / "last-run"


@pytest.mark.static
def test_script_makes_one_host_snapshot_in_the_namespace(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    paths = [{"name": "a", "path": str(a)}, {"name": "b", "path": str(b)}]
    r, log, last = run_script(tmp_path, paths)
    assert r.returncode == 0, r.stderr
    line = log.read_text().strip()
    assert line.startswith("sensors-backup@pbs!sensors@pbs.example.internal:8007:store-a|backup ")
    assert f"a.pxar:{a}" in line and f"b.pxar:{b}" in line
    assert "--backup-type host --backup-id sensor-1 --ns sensors" in line
    assert "--exclude *.pcap --exclude /var/log/big/*" in line
    assert "s3cret" not in line and last.read_text().strip() == "0"


@pytest.mark.static
def test_a_missing_required_path_fails_after_backing_up_the_rest(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    paths = [{"name": "a", "path": str(a)}, {"name": "gone", "path": str(tmp_path / "gone")}]
    r, log, last = run_script(tmp_path, paths)
    assert r.returncode == 1 and "REQUIRED path is not on this host" in r.stderr
    assert "a.pxar:" in log.read_text() and "gone.pxar" not in log.read_text()
    assert last.read_text().strip() == "1"


@pytest.mark.static
def test_a_missing_optional_path_is_fine_and_no_paths_is_not(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    r, _, last = run_script(
        tmp_path,
        [
            {"name": "a", "path": str(a)},
            {"name": "o", "path": str(tmp_path / "o"), "optional": True},
        ],
    )
    assert r.returncode == 0 and "optional path" in r.stderr and last.read_text().strip() == "0"
    other = tmp_path / "other"
    other.mkdir()
    r, _, last = run_script(other, [{"name": "o", "path": str(other / "nope"), "optional": True}])
    assert r.returncode == 1 and last.read_text().strip() == "1"


@pytest.mark.static
def test_no_credentials_stops_before_the_client_runs(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    r, log, last = run_script(tmp_path, [{"name": "a", "path": str(a)}], password="")
    assert r.returncode == 2 and not log.exists() and last.read_text().strip() == "2"


@pytest.mark.static
def test_client_failure_is_the_jobs_failure(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    r, _, last = run_script(tmp_path, [{"name": "a", "path": str(a)}], client_rc=5)
    assert r.returncode == 5 and last.read_text().strip() == "5"


@pytest.mark.static
def test_units_read_the_secret_from_the_environment_file_and_report_runs():
    svc, timer = render("backup.service.j2"), render("backup.timer.j2")
    assert "EnvironmentFile=/etc/hnx/host-backup.env" in svc
    assert svc.count("--job timer:host_backup/backup") == 2 and "PBS_PASSWORD" not in svc
    assert "OnCalendar=*-*-* 09:00:00 UTC" in timer and "Persistent=true" in timer


@pytest.mark.static
def test_the_run_can_be_given_the_lowest_priority_and_the_default_adds_nothing():
    default = render("backup.service.j2")
    assert (
        "Nice=10\n" in default
        and "IOSchedulingClass=idle" in default
        and "CPUWeight" not in default
    )
    low = render("backup.service.j2", host_backup_nice=19, host_backup_cpu_weight=1)
    assert "Nice=19\n" in low and "CPUWeight=1\n" in low
