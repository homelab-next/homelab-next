# SPDX-License-Identifier: Apache-2.0
"""Role drift_check (ADR-0004 decision 5): the units it writes, and its health hook."""

from __future__ import annotations

import os
import time

from rolerun import calls, last_run_vars, logging_fake, run_role


def _vars(tmp_path, **kw):
    d = {
        "drift_check_playbooks": ["/srv/pb/one.yml", "/srv/pb/two.yml"],
        "drift_check_inventory": "/srv/inv/hosts.yml",
        "drift_check_results_file": str(tmp_path / "state" / "results.json"),
        "drift_check_unit_dir": str(tmp_path / "units"),
        "drift_check_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "drift_check_run_user": os.environ.get("USER") or "root",
        **last_run_vars(tmp_path, "drift_check"),
    }
    d.update(kw)
    return d


def test_main_writes_a_daily_timer_and_a_service_that_checks_every_playbook(tmp_path):
    (tmp_path / "units").mkdir()
    r = run_role(tmp_path, "drift_check", "main", _vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    svc = (tmp_path / "units" / "hnx-drift-check.service").read_text()
    assert "drift check -i /srv/inv/hosts.yml" in svc
    assert svc.rstrip().count("/srv/pb/one.yml /srv/pb/two.yml") == 1
    assert "SuccessExitStatus=1 100" in svc and "timer:drift_check/hnx-drift-check" in svc
    assert (
        "OnCalendar=*-*-* 04:30:00 UTC"
        in (tmp_path / "units" / "hnx-drift-check.timer").read_text()
    )
    assert any("enable --now hnx-drift-check.timer" in c for c in calls(tmp_path))
    assert (tmp_path / "state").is_dir()


def test_main_refuses_no_playbooks_and_a_relative_inventory(tmp_path):
    (tmp_path / "units").mkdir()
    for bad in ({"drift_check_playbooks": []}, {"drift_check_inventory": "hosts.yml"}):
        assert run_role(tmp_path, "drift_check", "main", _vars(tmp_path, **bad)).returncode != 0


def test_health_needs_a_recent_results_document(tmp_path):
    results = tmp_path / "state" / "results.json"
    results.parent.mkdir()
    assert run_role(tmp_path, "drift_check", "health", _vars(tmp_path)).returncode != 0
    results.write_text("{}")
    assert run_role(tmp_path, "drift_check", "health", _vars(tmp_path)).returncode == 0
    old = time.time() - 40 * 3600
    os.utime(results, (old, old))
    assert run_role(tmp_path, "drift_check", "health", _vars(tmp_path)).returncode != 0
