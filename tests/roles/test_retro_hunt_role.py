# SPDX-License-Identifier: Apache-2.0
"""Role ``retro_hunt`` (modules/retro-hunt/roles/retro_hunt), run on localhost against fakes (CI is
unprivileged): bad settings are refused before anything is written, the two credentials are written
by name as 0600 files, the settings hold no secret and load into the job, the unit is the one the
design asks for, and the state hooks never overwrite a state that holds a queue."""

from __future__ import annotations

import json
import os
import pwd
import stat
from pathlib import Path

import pytest
import yaml
from rolerun import calls, logging_fake, run_role

from homelabnext.retro import cli as retro_cli
from homelabnext.retro.run import State
from homelabnext.retro.settings import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "retro-hunt" / "roles" / "retro_hunt")
USER = pwd.getpwuid(os.getuid()).pw_name
PASSWORD = "pw" * 4
INTEL_KEY = "ik" * 5
NET = ".".join(["198", "51", "100", "0"]) + "/24"
CA_TEXT = "ca-certificate-" + "text"
ENV = {
    "HNX_SECRET_RETRO_HUNT_READER_PASSWORD": PASSWORD,
    "HNX_SECRET_RETRO_HUNT_THREAT_INTEL_KEY": INTEL_KEY,
    "HNX_SECRET_RETRO_HUNT_CA": CA_TEXT,
}


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "retro_hunt_logical_id": "retro-hunt",
        "retro_hunt_lake_domain": "lab.example.internal",
        "retro_hunt_lake_warehouse": "wh",
        "retro_hunt_lake_catalog": "cat",
        "retro_hunt_intel_url": "https://intel.example.com",
        "retro_hunt_user": USER,
        "retro_hunt_group": USER,
        "retro_hunt_root": str(tmp_path / "var"),
        "retro_hunt_config_dir": str(tmp_path / "etc"),
        "retro_hunt_export_dir": str(tmp_path / "export"),
        "retro_hunt_root_owner": USER,
        "retro_hunt_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "retro_hunt_as_service_user": [],  # CI is not root: the hooks run as this user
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
        {"retro_hunt_lookback_days": 366},  # a bound above its ceiling
        {"retro_hunt_lookback_days": 0},
        {"retro_hunt_span_days": 32},
        {"retro_hunt_statement_deadline_s": 901},
        {"retro_hunt_batch_size": 5001},
        {"retro_hunt_chunk_size": 401},
        {"retro_hunt_max_statements_per_run": 2001},
        {"retro_hunt_max_runtime_s": 21601},
        {"retro_hunt_max_indicators_per_day": 200001},
        {"retro_hunt_max_pages_per_run": 501},
        {"retro_hunt_max_entities": 501},
        {"retro_hunt_max_entities": "many"},
        {"retro_hunt_first_days": 31},
        {"retro_hunt_first_days": -1},
        {"retro_hunt_first_days": "none"},  # not a number, although 0 is allowed
        {"retro_hunt_overlap_hours": 169},
        {"retro_hunt_overlap_hours": 0},
        {"retro_hunt_search_timeout_s": 601},
        {"retro_hunt_intel_url": "http://intel.example.com"},  # plain http
        {"retro_hunt_intel_url": "intel.example.com"},
        {"retro_hunt_intel_url": "https://intel.example.com/a b"},
        {"retro_hunt_intel_types": []},
        {"retro_hunt_intel_types": "domain"},
        {"retro_hunt_intel_types": ["domain", "domain"]},
        {"retro_hunt_intel_types": ["domain", "md5"]},  # not a type the job reads
        {"retro_hunt_oncalendar": "*-*-* 03:40:00"},  # no UTC
        {"retro_hunt_oncalendar": "daily UTC; x"},
        {"retro_hunt_hnx_bin": "bin/hnx"},  # a bad path
        {"retro_hunt_root": "/var/lib/../etc"},
        {"retro_hunt_lake_ca_file": "relative/ca.pem"},
        {"retro_hunt_lake_domain": "Not A Domain"},
        {"retro_hunt_lake_catalog": "bad catalog"},
        {"retro_hunt_lake_warehouse": ""},
        {"retro_hunt_ignore_domains": "example.com"},
        {"retro_hunt_ignore_domains": ["bad name"]},
        {"retro_hunt_ignore_networks": "192" + ".0.2.0/24"},
        {"retro_hunt_reader_cred": "a-value-not-a-reference"},  # a bad secret reference
        {"retro_hunt_threat_intel_key_cred": "plain-value"},
        {"retro_hunt_threat_intel_ca_cred": "secret:Bad Name"},
        {"retro_hunt_threat_intel_key_cred": "secret:retro-hunt/reader-password"},  # one name twice
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **over})
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "etc" / "retro.yml").exists()


def test_a_missing_credential_is_refused_by_readiness(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "hnx").write_text("#!/bin/sh\nexit 0\n")
    (tmp_path / "bin" / "hnx").chmod(0o755)
    v = role_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode == 0
    for name in ENV:
        env = {k: x for k, x in ENV.items() if k != name}
        unset = run_role(tmp_path, ROLE, "readiness", v, env=env)
        assert unset.returncode != 0, name
        assert "not set in the secret store" in unset.stdout + unset.stderr
    unset = run_role(tmp_path, ROLE, "readiness", v, env={})
    assert "secret:retro-hunt/threat-intel-key" in unset.stdout + unset.stderr


def test_readiness_needs_the_runtime_with_the_run_command(tmp_path):
    v = role_vars(tmp_path)
    missing = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert missing.returncode != 0 and "hnx_runtime" in missing.stdout + missing.stderr
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "hnx").write_text("#!/bin/sh\nexit 3\n")
    (tmp_path / "bin" / "hnx").chmod(0o755)
    broken = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert broken.returncode != 0 and "does not carry the job" in broken.stdout + broken.stderr


def test_converge_writes_two_0600_credentials_by_name_and_settings_without_a_secret(tmp_path):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    creds = tmp_path / "etc" / "credentials"
    assert sorted(p.name for p in creds.iterdir()) == ["reader-password", "threat-intel-key"]
    for name, value in (("reader-password", PASSWORD), ("threat-intel-key", INTEL_KEY)):
        assert stat.S_IMODE((creds / name).stat().st_mode) == 0o600
        assert (creds / name).read_text().strip() == value
    ca = tmp_path / "etc" / "ca.pem"
    assert ca.read_text().strip() == CA_TEXT and stat.S_IMODE(ca.stat().st_mode) == 0o644
    text = (tmp_path / "etc" / "retro.yml").read_text()
    assert PASSWORD not in text and INTEL_KEY not in text
    assert PASSWORD not in r.stdout + r.stderr  # no_log: a value never reaches the output
    assert INTEL_KEY not in r.stdout + r.stderr
    assert stat.S_IMODE((tmp_path / "var" / "state").stat().st_mode) == 0o700


def test_the_rendered_settings_load_into_the_job(tmp_path):
    over = {
        "retro_hunt_lookback_days": 14,
        "retro_hunt_batch_size": 1500,
        "retro_hunt_max_entities": 20,
        "retro_hunt_first_days": 2,
        "retro_hunt_overlap_hours": 24,
        "retro_hunt_ignore_domains": ["internal.example.com"],
        "retro_hunt_ignore_networks": [NET],
        "retro_hunt_intel_types": ["domain", "sha256"],
        "retro_hunt_lake_ca_file": str(tmp_path / "lake-ca.pem"),
    }
    r = converge(tmp_path, **over)
    assert r.returncode == 0, r.stdout + r.stderr
    s = load_settings(str(tmp_path / "etc" / "retro.yml"))  # the very loader the command uses
    assert s.lookback_days == 14 and s.batch_size == 1500 and s.max_entities == 20
    assert s.first_days == 2 and s.overlap_hours == 24 and s.search_timeout_s == 60
    assert s.span_days == 7 and s.statement_deadline_s == 300 and s.max_statements_per_run == 400
    assert s.intel.url == "https://intel.example.com" and s.intel.types == ("domain", "sha256")
    assert s.intel.key_file == str(tmp_path / "etc" / "credentials" / "threat-intel-key")
    assert s.intel.ca_file == str(tmp_path / "etc" / "ca.pem")
    assert s.lake["credential_file"] == str(tmp_path / "etc" / "credentials" / "reader-password")
    assert s.lake["user"] == "retro-hunt" and s.lake["ca_file"] == str(tmp_path / "lake-ca.pem")
    assert s.catalog == "cat" and s.state_dir == str(tmp_path / "var" / "state")


def test_the_ceilings_the_role_checks_are_the_ones_the_command_holds():
    from homelabnext.retro.settings import CEILINGS, DEFAULTS

    vars_ = yaml.safe_load((Path(ROLE) / "vars" / "main.yml").read_text())
    defaults = yaml.safe_load((Path(ROLE) / "defaults" / "main.yml").read_text())
    assert vars_["retro_hunt_ceilings"] == CEILINGS
    assert {k: defaults[f"retro_hunt_{k}"] for k in DEFAULTS} == DEFAULTS


def test_an_unknown_setting_stops_the_deploy_and_keeps_the_old_file(tmp_path):
    assert converge(tmp_path).returncode == 0
    before = (tmp_path / "etc" / "retro.yml").read_text()
    # the validate command is the command's own: a settings error it finds stops the replace
    r = converge(tmp_path, retro_hunt_max_statements_per_run=5)  # below what one batch needs
    assert r.returncode != 0
    assert (tmp_path / "etc" / "retro.yml").read_text() == before


def test_converge_is_idempotent(tmp_path):
    assert converge(tmp_path).returncode == 0
    r = converge(tmp_path)
    assert r.returncode == 0 and r.stdout.count("changed=0") == 2, r.stdout


@pytest.mark.static
def test_main_runs_validate_then_dirs_then_credentials_then_settings_then_the_unit():
    steps = yaml.safe_load((Path(ROLE) / "tasks" / "main.yml").read_text())
    assert [t["ansible.builtin.include_tasks"] for t in steps] == [
        "validate.yml", "dirs.yml", "credentials.yml", "config.yml", "units.yml",
    ]  # fmt: skip


@pytest.mark.static
def test_the_state_is_the_service_users_alone_and_the_credentials_are_private():
    dirs_text = (Path(ROLE) / "tasks" / "dirs.yml").read_text()
    assert "shell: /usr/sbin/nologin" in dirs_text and "system: true" in dirs_text
    tasks = yaml.safe_load(dirs_text)
    modes = {i["path"]: i["mode"] for i in next(t for t in tasks if "loop" in t)["loop"]}
    assert modes["{{ retro_hunt_state_dir }}"] == "0700"
    assert modes["{{ retro_hunt_cred_dir }}"] == "0700"
    creds = yaml.safe_load((Path(ROLE) / "tasks" / "credentials.yml").read_text())
    first = creds[0]["ansible.builtin.copy"]
    assert first["mode"] == "0600" and creds[0]["no_log"] is True


def test_health_needs_both_credentials_at_0600_and_settings_the_command_accepts(tmp_path):
    assert converge(tmp_path).returncode == 0
    ok = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    for name in ("reader-password", "threat-intel-key"):
        path = tmp_path / "etc" / "credentials" / name
        path.chmod(0o644)
        bad = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
        assert bad.returncode != 0 and "is not 0600" in bad.stdout + bad.stderr, name
        path.chmod(0o600)
    (tmp_path / "etc" / "retro.yml").write_text("surprise: 1\n")
    worse = run_role(tmp_path, ROLE, "health", role_vars(tmp_path))
    assert worse.returncode != 0 and "unknown key" in worse.stdout + worse.stderr


def _seed_state(tmp_path, queue):
    state = State(tmp_path / "var" / "state")
    state.doc["queue"] = queue
    state.save()


def test_export_restore_round_trip_and_restore_never_overwrites_a_state_with_a_queue(tmp_path):
    assert converge(tmp_path).returncode == 0
    v = role_vars(tmp_path)
    assert run_role(tmp_path, ROLE, "export", v).returncode == 0  # no state yet: nothing to copy
    assert not (tmp_path / "export" / "state.json").exists()
    _seed_state(tmp_path, [{"batch_id": "b1"}])
    r = run_role(tmp_path, ROLE, "export", v)
    assert r.returncode == 0, r.stdout + r.stderr
    exported = tmp_path / "export"
    assert stat.S_IMODE((exported / "state.json").stat().st_mode) == 0o600
    assert (exported / "state.sha256").read_text().endswith("  state.json\n")
    # a state that holds a queue is never overwritten
    again = run_role(tmp_path, ROLE, "restore", {**v, "retro_hunt_restore_source": str(exported)})
    assert again.returncode != 0 and "would lose them" in again.stdout + again.stderr
    # an empty queue takes the copy
    _seed_state(tmp_path, [])
    r = run_role(tmp_path, ROLE, "restore", {**v, "retro_hunt_restore_source": str(exported)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert State(tmp_path / "var" / "state").doc["queue"] == [{"batch_id": "b1"}]


def test_restore_refuses_a_state_that_does_not_match_its_hash_or_is_not_the_jobs(tmp_path):
    assert converge(tmp_path).returncode == 0
    src = tmp_path / "src"
    src.mkdir()
    (src / "state.json").write_text("not a state")
    (src / "state.sha256").write_text("0" * 64 + "  state.json\n")
    v = {**role_vars(tmp_path), "retro_hunt_restore_source": str(src)}
    r = run_role(tmp_path, ROLE, "restore", v)
    assert r.returncode != 0 and "does not match its sha256" in r.stdout + r.stderr
    text = '{"data": {"other": {}}, "schema_version": 1}\n'
    (src / "state.json").write_text(text)
    import hashlib

    digest = hashlib.sha256(text.encode()).hexdigest()
    (src / "state.sha256").write_text(f"{digest}  state.json\n")
    r = run_role(tmp_path, ROLE, "restore", v)
    assert r.returncode != 0 and "not a retro job state" in r.stdout + r.stderr


def test_backup_declares_the_state_and_no_credential(tmp_path):
    assert converge(tmp_path).returncode == 0
    r = run_role(tmp_path, ROLE, "backup", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    manifest = json.loads((tmp_path / "var" / "state" / "backup-manifest.json").read_text())
    assert manifest["paths"] == [str(tmp_path / "export")]
    dumped = json.dumps(manifest)
    assert "credentials are not listed" in manifest["note"]
    assert PASSWORD not in dumped and INTEL_KEY not in dumped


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


def unit_vars(tmp_path: Path, **kw) -> dict:
    (tmp_path / "etc").mkdir(exist_ok=True)
    (tmp_path / "units").mkdir(exist_ok=True)
    return role_vars(
        tmp_path,
        retro_hunt_unit_dir=str(tmp_path / "units"),
        retro_hunt_systemctl_cli=logging_fake(tmp_path, "systemctl"),
        retro_hunt_last_run_dir=str(tmp_path / "last-run"),
        retro_hunt_last_run_group=USER,
        retro_hunt_last_run_writer=str(tmp_path / "bin" / "hnx-last-run"),
        # the example registry's rows for the two lake services
        retro_hunt_lake_query_id="query-core",
        retro_hunt_lake_catalog_id="lake-catalog",
        **kw,
    )


def test_the_unit_runs_the_job_once_a_day_reports_to_the_last_run_record_and_never_pages(tmp_path):
    v = unit_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "units", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = (tmp_path / "units" / "hnx-retro-hunt-run.service").read_text()
    timer = (tmp_path / "units" / "hnx-retro-hunt-run.timer").read_text()
    assert f"User={USER}" in svc and "Type=oneshot" in svc
    assert "OnFailure" not in svc and "OnFailure" not in timer
    assert "SuccessExitStatus" not in svc  # exit 2, 3 and 100 fail the unit on purpose
    assert "NOTIFY" not in svc and "notify" not in svc.lower().replace("notify the ", "")
    assert "ExecStartPre=-+" in svc and "ExecStopPost=-+" in svc
    assert svc.count("--job timer:retro_hunt/retro-hunt-run") == 2  # start and finish
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                 "MemoryMax=", "CPUQuota=", "TasksMax="):  # fmt: skip
        assert line in svc
    assert f"ReadWritePaths={tmp_path / 'var' / 'state'}" in svc
    assert "TimeoutStartSec=3300" in svc  # a little above max_runtime_s (3000)
    assert "OnCalendar=*-*-* 03:40:00 UTC" in timer
    assert "\nPersistent=true\n" in timer and "\nRandomizedDelaySec=300\n" in timer
    env = (tmp_path / "etc" / "retro.env").read_text()
    for name in ("LAKE_QUERY", "LAKE_CATALOG"):
        assert f"HNX_ENDPOINT_{name}=http" in env
    assert PASSWORD not in env and INTEL_KEY not in env and "NOTIFY" not in env
    assert "systemctl enable --now hnx-retro-hunt-run.timer" in calls(tmp_path)
    again = run_role(tmp_path, ROLE, "units", v, env=ENV)
    assert again.returncode == 0 and calls(tmp_path).count("systemctl daemon-reload") == 1


def test_the_unit_cannot_skip_the_self_test(tmp_path):
    r = run_role(tmp_path, ROLE, "units", unit_vars(tmp_path), env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = (tmp_path / "units" / "hnx-retro-hunt-run.service").read_text()
    (line,) = [x for x in svc.splitlines() if x.startswith("ExecStart=")]
    assert line == f"ExecStart=/opt/hnx/bin/hnx retro run --config {tmp_path / 'etc' / 'retro.yml'}"


def test_the_derived_feeds_are_written_only_when_on_and_the_command_accepts_them(tmp_path):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "baseline" not in yaml.safe_load((tmp_path / "etc/retro.yml").read_text())
    on = {"retro_hunt_baseline_enabled": True, "retro_hunt_baseline_inside": [NET]}
    r = converge(tmp_path, **on)
    assert r.returncode == 0, r.stdout + r.stderr
    written = yaml.safe_load((tmp_path / "etc/retro.yml").read_text())
    assert written["baseline"]["inside"] == [NET] and written["baseline"]["learning_days"] == 14
    assert retro_cli.main(["check", "--config", str(tmp_path / "etc/retro.yml")]) == 0


@pytest.mark.parametrize("inside", [[], ["2001:db8::/32"], [NET.replace("/24", "/25")]])
def test_the_derived_feeds_need_the_site_networks(tmp_path, inside):
    on = {"retro_hunt_baseline_enabled": True, "retro_hunt_baseline_inside": inside}
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **on))
    assert r.returncode != 0


def test_the_metrics_file_is_named_to_the_job_and_to_the_unit_only_when_a_directory_is_set(
    tmp_path,
):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "metrics_file" not in yaml.safe_load((tmp_path / "etc/retro.yml").read_text())
    text = tmp_path / "textfile"
    r = converge(tmp_path, retro_hunt_textfile_dir=str(text))
    assert r.returncode == 0, r.stdout + r.stderr
    want = str(text / "hnx_retro_hunt.prom")
    assert yaml.safe_load((tmp_path / "etc/retro.yml").read_text())["metrics_file"] == want
    assert (text / "hnx_retro_hunt.prom").is_file()
    v = unit_vars(tmp_path, retro_hunt_textfile_dir=str(text))
    r = run_role(tmp_path, ROLE, "units", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    svc = (tmp_path / "units" / "hnx-retro-hunt-run.service").read_text()
    assert f"ReadWritePaths=-{want}" in svc
