# SPDX-License-Identifier: Apache-2.0
"""Role ``risk_score`` (modules/risk-score/roles/risk_score), run on localhost against fakes (CI is
unprivileged): bad settings are refused before anything is written, the credential is written by
name as a 0600 file, the settings hold no secret and load into the scorer, the unit is the one the
design asks for, and the ledger hooks never overwrite a ledger that holds runs."""

from __future__ import annotations

import json
import os
import pwd
import stat
from pathlib import Path

import pytest
import yaml
from rolerun import calls, logging_fake, run_role

from homelabnext.risk.coverage import load_expected
from homelabnext.risk.settings import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "risk-score" / "roles" / "risk_score")
USER = pwd.getpwuid(os.getuid()).pw_name
PASSWORD = "pw" * 4
ENV = {"HNX_SECRET_RISK_SCORE_READER_PASSWORD": PASSWORD}
HOSTS = [
    {"name": "host-a", "sensor": True},
    {"name": "host-b.example.com", "sensor": True},
    {"name": "host-ci", "sensor": False, "reason": "no agent on purpose"},
]


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "risk_score_logical_id": "risk-score",
        "risk_score_lake_domain": "lab.example.internal",
        "risk_score_lake_warehouse": "wh",
        "risk_score_lake_catalog": "cat",
        "risk_score_expected": HOSTS,
        "risk_score_user": USER,
        "risk_score_group": USER,
        "risk_score_root": str(tmp_path / "var"),
        "risk_score_config_dir": str(tmp_path / "etc"),
        "risk_score_export_dir": str(tmp_path / "export"),
        "risk_score_root_owner": USER,
        "risk_score_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "risk_score_as_service_user": [],  # CI is not root: the hooks run as this user
    }
    v.update(kw)
    return v


def real_hnx(tmp_path: Path) -> None:
    """A stand-in for ``/opt/hnx/bin/hnx`` that runs this checkout's command."""
    (tmp_path / "bin").mkdir(exist_ok=True)
    hnx = tmp_path / "bin" / "hnx"
    hnx.write_text(
        f'#!/bin/sh\nexport PYTHONPATH="{ROOT}"\nexec "{os.sys.executable}" -m homelabnext.cli "$@"\n'
    )
    hnx.chmod(0o755)


def dirs(tmp_path: Path) -> None:
    """The directories (``dirs.yml`` makes a system user and group, which needs root)."""
    for d, mode in (("var/state", 0o700), ("etc/credentials", 0o700)):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d).chmod(mode)


class Converged:
    def __init__(self, results):
        self.returncode = next((r.returncode for r in results if r.returncode), 0)
        self.stdout = "".join(r.stdout for r in results)
        self.stderr = "".join(r.stderr for r in results)


def converge(tmp_path: Path, **kw):
    dirs(tmp_path)
    real_hnx(tmp_path)
    v = role_vars(tmp_path, **kw)
    return Converged(
        [run_role(tmp_path, ROLE, hook, v, env=ENV) for hook in ("credentials", "config")]
    )


def test_validate_passes_for_the_defaults(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"risk_score_expected": []},  # a scorer that proves nothing would read as all clear
        {"risk_score_expected": "host-a"},
        {"risk_score_expected": ["host-a"]},
        {"risk_score_expected": [{"sensor": True}]},
        {"risk_score_expected": [{"name": "host-a"}]},
        {"risk_score_expected": [{"name": "host-a", "sensor": "yes"}]},
        {"risk_score_expected": [{"name": "host a", "sensor": True}]},
        {"risk_score_expected": [{"name": "host-a\nx", "sensor": True}]},
        {"risk_score_expected": [{"name": "host-a;rm", "sensor": True}]},
        {"risk_score_expected": [{"name": "../x", "sensor": True}]},
        {"risk_score_expected": [{"name": "", "sensor": True}]},
        {"risk_score_expected": [{"name": "hôst", "sensor": True}]},
        {"risk_score_expected": [{"name": "host-a", "sensor": False}]},  # no reason
        {"risk_score_expected": [{"name": "host-a", "sensor": False, "reason": "  "}]},
        {"risk_score_expected": [{"name": "host-a", "sensor": True, "colour": "red"}]},
        {
            "risk_score_expected": [
                {"name": "Host-A", "sensor": True},
                {"name": "host-a", "sensor": True},
            ]
        },
        {"risk_score_lake_domain": "Not A Domain"},
        {"risk_score_lake_catalog": "bad catalog"},
        {"risk_score_lake_warehouse": ""},
        {"risk_score_min_severity": 0},
        {"risk_score_history_hours": 5},
        {"risk_score_span_hours": 7},
        {"risk_score_max_spans": 0},
        {"risk_score_silence_hours": 0},
        {"risk_score_stale_minutes": 0},
        {"risk_score_score": "heavy"},
        {"risk_score_unattributed_rules": "siem:noise"},
        {"risk_score_reader_cred": "a-value-not-a-reference"},
        {"risk_score_oncalendar": "*-*-* *:00/10:00"},  # no UTC
        {"risk_score_oncalendar": "every 10 minutes UTC; x"},
        {"risk_score_hnx_bin": "bin/hnx"},
        {"risk_score_root": "/var/lib/../etc"},
        {"risk_score_lake_ca_file": "relative/ca.pem"},
        {"risk_score_expected_change_live_paths": ["etc/cron.d"]},
        {"risk_score_expected_change_live_paths": "/etc/cron.d"},
        {"risk_score_expected_change_live_paths": ["/etc/../x"]},
        {"risk_score_expected_change_never_paths": ["/etc/ssh/"]},
        {"risk_score_expected_change_never_paths": "/etc/ssh"},
        {"risk_score_expected_change_live_lag_minutes": 0},
        {"risk_score_expected_change_live_lag_minutes": 99999},
        {"risk_score_expected_change_applies_file": "applies.jsonl"},
        {
            "risk_score_expected_change_applies_file": "/var/a",
            "risk_score_expected_change_min_hosts": 1,
        },
        {
            "risk_score_expected_change_applies_file": "/var/a",
            "risk_score_expected_change_lag_hours": 0,
        },
        {
            "risk_score_expected_change_applies_file": "/var/a",
            "risk_score_expected_change_margin_minutes": -1,
        },
        {
            "risk_score_expected_change_applies_file": "/var/a",
            "risk_score_expected_change_max_rows": 0,
        },
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **over})
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "etc" / "risk.yml").exists()


def test_a_missing_credential_is_refused_by_readiness(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "hnx").write_text("#!/bin/sh\nexit 0\n")
    (tmp_path / "bin" / "hnx").chmod(0o755)
    v = role_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode == 0
    unset = run_role(tmp_path, ROLE, "readiness", v, env={})
    assert (
        unset.returncode != 0 and "secret:risk-score/reader-password" in unset.stdout + unset.stderr
    )


def test_readiness_needs_the_runtime_with_the_risk_command(tmp_path):
    v = role_vars(tmp_path)
    missing = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert missing.returncode != 0 and "hnx_runtime" in missing.stdout + missing.stderr
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "hnx").write_text("#!/bin/sh\nexit 3\n")
    (tmp_path / "bin" / "hnx").chmod(0o755)
    broken = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert broken.returncode != 0 and "does not carry the scorer" in broken.stdout + broken.stderr


def test_converge_writes_a_0600_credential_by_name_and_settings_without_a_secret(tmp_path):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    creds = tmp_path / "etc" / "credentials"
    assert [p.name for p in creds.iterdir()] == ["reader-password"]
    assert stat.S_IMODE((creds / "reader-password").stat().st_mode) == 0o600
    assert (creds / "reader-password").read_text().strip() == PASSWORD
    assert PASSWORD not in (tmp_path / "etc" / "risk.yml").read_text()
    assert PASSWORD not in r.stdout + r.stderr  # no_log: a value never reaches the output
    assert stat.S_IMODE((tmp_path / "var" / "state").stat().st_mode) == 0o700


def test_the_rendered_files_load_into_the_scorer(tmp_path):
    over = {
        "risk_score_min_severity": 3,
        "risk_score_unattributed_rules": ["siem:noise"],
        "risk_score_silence_hours": 12,
        "risk_score_score": {"confidence": 0.3, "half_life_hours": {"discovery": 6}},
        "risk_score_lake_ca_file": str(tmp_path / "ca.pem"),
    }
    r = converge(tmp_path, **over)
    assert r.returncode == 0, r.stdout + r.stderr
    s = load_settings(tmp_path / "etc" / "risk.yml")  # the very loader the command uses
    assert s.intake.min_severity == 3 and s.intake.unattributed_rules == {"siem:noise"}
    assert s.intake.catalog == "cat" and s.silence_hours == 12
    assert s.score.confidence == 0.3 and s.score.half_life_hours["discovery"] == 6
    assert s.lake["credential_file"] == str(tmp_path / "etc" / "credentials" / "reader-password")
    assert s.lake["ca_file"] == str(tmp_path / "ca.pem") and s.lake["user"] == "risk-score"
    assert s.state_dir == tmp_path / "var" / "state"
    listed = load_expected(s.expected)
    assert [(e.name, e.sensor) for e in listed] == [
        ("host-a", True), ("host-b.example.com", True), ("host-ci", False),
    ]  # fmt: skip
    assert listed[2].reason == "no agent on purpose"


def test_expected_change_is_off_by_default_and_loads_when_named(tmp_path):
    assert converge(tmp_path).returncode == 0
    assert "\nexpected_change:" not in (tmp_path / "etc" / "risk.yml").read_text()
    assert load_settings(tmp_path / "etc" / "risk.yml").expected_change is None
    r = converge(
        tmp_path,
        risk_score_expected_change_applies_file="/var/lib/hnx-modules/risk-score/applies.jsonl",
        risk_score_expected_change_lag_hours=12,
        risk_score_expected_change_min_hosts=3,
        risk_score_expected_change_live_paths=["/etc/cron.d"],
        risk_score_expected_change_live_lag_minutes=10,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    ec = load_settings(tmp_path / "etc" / "risk.yml").expected_change
    assert str(ec.applies_file) == "/var/lib/hnx-modules/risk-score/applies.jsonl"
    assert (
        ec.lag_hours == 12 and ec.min_hosts == 3 and ec.margin_minutes == 5 and ec.max_rows == 20000
    )


def test_an_unknown_score_setting_stops_the_deploy_and_keeps_the_old_file(tmp_path):
    assert converge(tmp_path).returncode == 0
    before = (tmp_path / "etc" / "risk.yml").read_text()
    r = converge(tmp_path, risk_score_score={"tactic_capp": 3})
    assert r.returncode != 0
    assert (tmp_path / "etc" / "risk.yml").read_text() == before


def test_converge_is_idempotent(tmp_path):
    assert converge(tmp_path).returncode == 0
    r = converge(tmp_path)
    assert r.returncode == 0 and r.stdout.count("changed=0") == 2, r.stdout


@pytest.mark.static
def test_main_runs_validate_then_dirs_then_credentials_then_settings_then_the_unit():
    steps = yaml.safe_load((Path(ROLE) / "tasks" / "main.yml").read_text())
    assert [t["ansible.builtin.include_tasks"] for t in steps[:-1]] == [
        "validate.yml", "dirs.yml", "credentials.yml", "config.yml", "units.yml",
    ]  # fmt: skip
    # after them, the nightly copy of the ledger (off unless risk_score_db_dump)
    assert steps[-1]["ansible.builtin.include_role"] == {
        "name": "compose_app",
        "tasks_from": "export_timer",
    }


@pytest.mark.static
def test_the_state_is_the_service_users_alone_and_the_credentials_are_private():
    dirs_text = (Path(ROLE) / "tasks" / "dirs.yml").read_text()
    assert "shell: /usr/sbin/nologin" in dirs_text and "system: true" in dirs_text
    tasks = yaml.safe_load(dirs_text)
    parent = next(t for t in tasks if "settings parent" in t["name"])["ansible.builtin.file"]
    assert parent["path"] == "{{ risk_score_config_dir | dirname }}" and parent["mode"] == "0755"
    modes = {i["path"]: i["mode"] for i in next(t for t in tasks if "loop" in t)["loop"]}
    assert modes["{{ risk_score_state_dir }}"] == "0700"
    assert modes["{{ risk_score_cred_dir }}"] == "0700"


def test_health_needs_the_credential_at_0600_and_settings_the_command_accepts(tmp_path):
    assert converge(tmp_path).returncode == 0
    ok = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    (tmp_path / "etc" / "credentials" / "reader-password").chmod(0o644)
    bad = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
    assert bad.returncode != 0 and "is not 0600" in bad.stdout + bad.stderr
    (tmp_path / "etc" / "credentials" / "reader-password").chmod(0o600)
    (tmp_path / "etc" / "risk.yml").write_text("surprise: 1\n")
    worse = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
    assert worse.returncode != 0 and "unknown key" in worse.stdout + worse.stderr


def test_health_runs_the_check_as_the_service_user(tmp_path):
    """Root reads a settings file the service user cannot: the first install was healthy and could not run."""
    assert converge(tmp_path).returncode == 0
    log = tmp_path / "as-user.log"
    prefix = tmp_path / "bin" / "as-user"
    prefix.write_text(f'#!/bin/sh\necho "$@" >> "{log}"\nexit 13\n')
    prefix.chmod(0o755)
    variables = role_vars(tmp_path, risk_score_as_service_user=[str(prefix)])
    r = run_role(tmp_path, ROLE, "health", variables)
    assert r.returncode != 0
    assert "risk check --config" in log.read_text()


def _seed_ledger(tmp_path):
    from datetime import UTC, datetime

    from homelabnext.risk.ledger import Ledger

    ledger = Ledger(tmp_path / "var" / "state" / "ledger.db")
    ledger.add_run(datetime(2026, 3, 1, tzinfo=UTC), datetime(2026, 3, 1, tzinfo=UTC), {"ok": True})
    return ledger


def test_export_restore_round_trip_and_restore_never_overwrites_a_ledger_with_runs(tmp_path):
    assert converge(tmp_path).returncode == 0
    v = role_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "export", v).returncode == 0  # no ledger yet: nothing to copy
    assert not (tmp_path / "export" / "ledger.db").exists()
    _seed_ledger(tmp_path)
    r = run_role(tmp_path, ROLE, "export", v)
    assert r.returncode == 0, r.stdout + r.stderr
    exported = tmp_path / "export"
    assert stat.S_IMODE((exported / "ledger.db").stat().st_mode) == 0o600
    assert (exported / "ledger.sha256").read_text().endswith("  ledger.db\n")
    # a ledger that holds runs is never overwritten
    again = run_role(tmp_path, ROLE, "restore", {**v, "risk_score_restore_source": str(exported)})
    assert again.returncode != 0 and "would lose them" in again.stdout + again.stderr
    # an empty ledger takes the copy
    for f in (tmp_path / "var" / "state").glob("ledger.db*"):
        f.unlink()
    r = run_role(tmp_path, ROLE, "restore", {**v, "risk_score_restore_source": str(exported)})
    assert r.returncode == 0, r.stdout + r.stderr
    from homelabnext.risk.ledger import Ledger

    assert len(Ledger(tmp_path / "var" / "state" / "ledger.db").runs()) == 1


def test_restore_refuses_a_ledger_that_does_not_match_its_hash(tmp_path):
    assert converge(tmp_path).returncode == 0
    src = tmp_path / "src"
    src.mkdir()
    (src / "ledger.db").write_text("not a database")
    (src / "ledger.sha256").write_text("0" * 64 + "  ledger.db\n")
    r = run_role(
        tmp_path, ROLE, "restore", {**role_vars(tmp_path), "risk_score_restore_source": str(src)}
    )
    assert r.returncode != 0 and "does not match its sha256" in r.stdout + r.stderr


def test_backup_declares_the_export_and_no_credential(tmp_path):
    assert converge(tmp_path).returncode == 0
    r = run_role(tmp_path, ROLE, "backup", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    manifest = json.loads((tmp_path / "var" / "state" / "backup-manifest.json").read_text())
    assert manifest["paths"] == [str(tmp_path / "export")]
    assert "credentials are not listed" in manifest["note"] and PASSWORD not in json.dumps(manifest)


def test_upgrade_records_the_release(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "hnx").write_text(
        '#!/bin/sh\n[ "$1" = "--version" ] && echo "hnx 9.9.9"\nexit 0\n'
    )
    (tmp_path / "bin" / "hnx").chmod(0o755)
    dirs(tmp_path)
    r = run_role(tmp_path, ROLE, "upgrade", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((tmp_path / "var" / "state" / "release.json").read_text()) == {
        "runtime": "hnx 9.9.9"
    }


def unit_vars(tmp_path: Path) -> dict:
    (tmp_path / "etc").mkdir(exist_ok=True)
    (tmp_path / "units").mkdir(exist_ok=True)
    return role_vars(
        tmp_path,
        risk_score_unit_dir=str(tmp_path / "units"),
        risk_score_systemctl_cli=logging_fake(tmp_path, "systemctl"),
        risk_score_last_run_dir=str(tmp_path / "last-run"),
        risk_score_last_run_group=USER,
        risk_score_last_run_writer=str(tmp_path / "bin" / "hnx-last-run"),
        # the example registry's rows for the two lake services
        risk_score_lake_query_id="query-core",
        risk_score_lake_catalog_id="lake-catalog",
    )


def test_the_unit_runs_the_command_every_ten_minutes_and_never_pages_on_failure(tmp_path):
    v = unit_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "units", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = (tmp_path / "units" / "hnx-risk-score-run.service").read_text()
    timer = (tmp_path / "units" / "hnx-risk-score-run.timer").read_text()
    assert f"User={USER}" in svc and "Type=oneshot" in svc
    assert f"ExecStart=/opt/hnx/bin/hnx risk run --config {tmp_path / 'etc' / 'risk.yml'}" in svc
    assert "OnFailure" not in svc and "OnFailure" not in timer
    assert "SuccessExitStatus" not in svc  # exit 1 is a run that is not ok: it fails the unit
    assert "ExecStartPre=-+" in svc and "ExecStopPost=-+" in svc
    assert svc.count("--job timer:risk_score/risk-score-run") == 2  # start and finish
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                 "MemoryMax=", "CPUQuota=", "TasksMax="):  # fmt: skip
        assert line in svc
    assert f"ReadWritePaths={tmp_path / 'var' / 'state'}" in svc
    assert "OnCalendar=*-*-* *:00/10:00 UTC" in timer
    assert "\nPersistent=true\n" in timer and "\nRandomizedDelaySec=60\n" in timer
    env = (tmp_path / "etc" / "risk.env").read_text()
    for name in ("LAKE_QUERY", "LAKE_CATALOG"):
        assert f"HNX_ENDPOINT_{name}=http" in env
    assert PASSWORD not in env and "NOTIFY" not in env
    assert "systemctl enable --now hnx-risk-score-run.timer" in calls(tmp_path)
    again = run_role(tmp_path, ROLE, "units", v, env=ENV)
    assert again.returncode == 0 and calls(tmp_path).count("systemctl daemon-reload") == 1
