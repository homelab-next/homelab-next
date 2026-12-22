# SPDX-License-Identifier: Apache-2.0
"""The network sensor's daily ruleset update and its one-owner log rotation rule."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

from tests.modules.network_sensor_module import MID, ROLE_DIR, var


def load(tail):
    path = ROLE_DIR / "files" / f"hnx-{MID}-{tail}.py"
    spec = importlib.util.spec_from_file_location(f"sensor_{tail}", path)
    mod = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:  # no __pycache__ inside the role: its tests read every file there as text
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def fake(path, body):
    path.write_text(f'#!/bin/sh\necho "$0 $*" >> {path.parent}/calls\n{body}\n')
    path.chmod(0o755)
    return str(path)


def update_args(tmp_path, update="exit 0", active="exit 0", reload='echo \'{"return": "OK"}\''):
    return [
        f"--{MID}-update",
        fake(tmp_path / "update", update),
        "--systemctl",
        fake(tmp_path / "systemctl", active),
        f"--{MID}sc",
        fake(tmp_path / "ctl", reload),
    ]


def calls(tmp_path):
    return [Path(c.split()[0]).name for c in (tmp_path / "calls").read_text().splitlines()]


def test_update_fetches_strictly_then_reloads(tmp_path):
    assert load("rules").main(update_args(tmp_path)) == 0
    first = (tmp_path / "calls").read_text().splitlines()[0]
    assert "--force --fail --no-reload" in first
    assert calls(tmp_path) == ["update", "systemctl", "ctl"]


def test_failed_update_exits_1_without_a_reload(tmp_path):
    assert load("rules").main(update_args(tmp_path, update="exit 1")) == 1
    assert calls(tmp_path) == ["update"]


def test_stopped_engine_is_not_reloaded(tmp_path):
    assert load("rules").main(update_args(tmp_path, active="exit 3")) == 0
    assert calls(tmp_path) == ["update", "systemctl"]


@pytest.mark.parametrize(
    "reload", ["exit 1", "echo not-json", 'echo \'{"return": "NOK", "message": "busy"}\'']
)
def test_refused_reload_exits_2(tmp_path, reload):
    assert load("rules").main(update_args(tmp_path, reload=reload)) == 2


def test_metrics_say_when_the_rules_were_fetched(tmp_path):
    metrics = load("metrics")
    rules = tmp_path / "all.rules"
    rules.write_text("")
    os.utime(rules, (1_700_000_000, 1_700_000_000))
    out = tmp_path / "out.prom"
    cli = fake(tmp_path / "ctl", "exit 1")
    args = ["--out", str(out), f"--{MID}sc", cli, "--rules", str(rules)]
    assert metrics.main(args) == 0
    assert "hnx_network_sensor_rules_timestamp_seconds 1700000000\n" in out.read_text()
    rules.unlink()
    assert metrics.main(args) == 0
    assert "rules_timestamp" not in out.read_text()


def test_one_rotation_rule_owns_the_log_directory():
    template = (ROLE_DIR / "templates" / "logrotate.j2").read_text()
    assert f"{{{{ {var('log_dir')} }}}}/*.log {{" in template
    rules = [line for line in template.splitlines() if not line.startswith(("#", "{#"))]
    assert not any("*.json" in line for line in rules)
    units = (ROLE_DIR / "tasks" / "units.yml").read_text()
    assert f'path: "{{{{ {var("logrotate_dir")} }}}}/{MID}"\n    state: absent' in units


def test_removal_keeps_a_rotation_rule_for_the_kept_logs():
    remove = (ROLE_DIR.parents[1] / "playbooks" / "remove.yml").read_text()
    assert f"logrotate.d/hnx-{MID}" not in remove
