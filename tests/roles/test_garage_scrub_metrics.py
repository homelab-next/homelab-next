# SPDX-License-Identifier: Apache-2.0
"""Module garage, the data check as metrics: the script run against a fake docker, and the role's tasks on localhost."""

import json
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
from rolerun import last_run_vars, run_role

ROLE = Path(__file__).resolve().parents[2] / "modules" / "garage" / "roles" / "garage"
TEMPLATE = ROLE / "templates" / "scrub-metrics.py.j2"


def fake_docker(tmp, answers, code=0):
    """A docker whose `compose ... worker get NAME` answers like the server, log lines included."""
    path = tmp / "docker"
    path.write_text(
        f"#!{sys.executable}\nimport sys\nanswers = {answers!r}\nname = sys.argv[-1]\n"
        "print('2026-01-01T00:00:00Z INFO garage_net: Connected', file=sys.stderr)\n"
        "if name in answers: print('0123456789abcdef  ' + name + '  ' + answers[name])\n"
        f"sys.exit({code})\n"
    )
    path.chmod(0o755)
    return path


def export(tmp, answers, code=0):
    out = tmp / "textfile"
    out.mkdir(exist_ok=True)
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["to_json"] = json.dumps
    script = tmp / "script.py"
    script.write_text(env.from_string(TEMPLATE.read_text()).render(
        ansible_managed="test", garage_docker_cli=str(fake_docker(tmp, answers, code)),
        garage_dir=str(tmp), garage_scrub_metrics_dir=str(out)))  # fmt: skip
    r = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr  # a failed read must not fail the unit
    assert [p.name for p in out.iterdir()] == ["garage_scrub.prom"]
    lines = (out / "garage_scrub.prom").read_text().splitlines()
    return {k: int(v) for k, v in (line.split() for line in lines if not line.startswith("#"))}


GOOD = {"scrub-corruptions_detected": "37", "scrub-last-completed": "2026-01-02T03:04:05.678Z"}


def test_the_count_and_the_last_scrub_are_exported(tmp_path):
    values = export(tmp_path, GOOD)
    assert values.pop("garage_scrub_export_timestamp_seconds") > 0
    assert values == {
        "garage_scrub_read_ok": 1,
        "garage_scrub_corruptions_detected": 37,
        "garage_scrub_last_completed_timestamp_seconds": 1767323045,
    }


def test_a_server_that_never_scrubbed_exports_zero_as_its_last(tmp_path):
    values = export(tmp_path, {**GOOD, "scrub-last-completed": "never"})
    assert values["garage_scrub_last_completed_timestamp_seconds"] == 0


@pytest.mark.parametrize(
    ("answers", "code"),
    [(GOOD, 1), ({}, 0), ({**GOOD, "scrub-corruptions_detected": "many"}, 0)],
    ids=["the command fails", "no such variable", "not a number"],
)
def test_a_failed_read_says_so_and_exports_no_value(tmp_path, answers, code):
    values = export(tmp_path, answers, code)
    assert set(values) == {"garage_scrub_read_ok", "garage_scrub_export_timestamp_seconds"}
    assert values["garage_scrub_read_ok"] == 0


def test_the_script_never_asks_for_statistics_or_the_metrics_endpoint():
    code = TEMPLATE.read_text().split('"""', 2)[2]
    assert "stats" not in code and "/metrics" not in code


def role_vars(tmp):
    return {
        "garage_scrub_metrics_dir": str(tmp / "textfile"),
        "garage_scrub_metrics_libexec_dir": str(tmp / "libexec"),
        "garage_unit_dir": str(tmp),
        "garage_dir": str(tmp / "compose"),
        **last_run_vars(tmp, "garage"),
    }


def stand_in_systemctl(tmp):
    """Logs every call; a timer is enabled and active once it has been restarted."""
    path = tmp / "systemctl"
    path.write_text(
        "#!/bin/sh\n"
        f'echo "systemctl $*" >> {tmp}/calls.log\n'
        f'case "$1" in restart) : > {tmp}/running;; is-enabled|is-active) test -e {tmp}/running;; esac\n'
    )
    path.chmod(0o755)
    return str(path)


TIMER = "hnx-garage-scrub-metrics.timer"
ASK = [f"systemctl is-enabled {TIMER}", f"systemctl is-active {TIMER}"]
SETUP = ["systemctl daemon-reload", f"systemctl enable {TIMER}", f"systemctl restart {TIMER}",
         "systemctl start hnx-garage-scrub-metrics.service"]  # fmt: skip


def called(tmp):
    log = tmp / "calls.log"
    lines = log.read_text().splitlines() if log.exists() else []
    log.unlink(missing_ok=True)
    return lines


@pytest.mark.requires_tool("ansible-playbook")
def test_the_tasks_install_start_repair_and_otherwise_change_nothing(tmp_path):
    v = {**role_vars(tmp_path), "garage_systemctl_cli": stand_in_systemctl(tmp_path)}
    dry = run_role(tmp_path, str(ROLE), "scrub_metrics", v, check=True)
    assert dry.returncode == 0, dry.stdout + dry.stderr
    assert not (tmp_path / "libexec").exists() and called(tmp_path) == ASK
    r = run_role(tmp_path, str(ROLE), "scrub_metrics", v)
    assert r.returncode == 0, r.stdout + r.stderr
    assert called(tmp_path) == ASK + SETUP
    assert (tmp_path / "libexec" / "garage-scrub-metrics").stat().st_mode & 0o111
    again = run_role(tmp_path, str(ROLE), "scrub_metrics", v)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert called(tmp_path) == ASK
    (tmp_path / "running").unlink()  # disabled, or a first run that never got this far
    repair = run_role(tmp_path, str(ROLE), "scrub_metrics", v)
    assert repair.returncode == 0, repair.stdout + repair.stderr
    assert called(tmp_path) == ASK + SETUP
