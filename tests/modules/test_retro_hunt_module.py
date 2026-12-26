# SPDX-License-Identifier: Apache-2.0
"""``modules/retro-hunt``: the retro job as a module.

* The public tree loads clean with it, and it names slots and no product.
* Its timer is the one the role installs, and the command it runs accepts the arguments it is given.
* It can notify nobody: no notify slot, no pair, no OnFailure.
* The settings path, the state path and the credential names agree across the manifest, the role,
  the command and the README.
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.retro import cli as retro_cli
from homelabnext.retro.settings import CREDENTIAL_REF, DEFAULT_USER

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "retro-hunt"
ROLE = MODULE / "roles" / "retro_hunt"
DOC = ld.load_yaml(MODULE / "module.yml")
SETTINGS = "/etc/hnx-modules/retro-hunt/retro.yml"


def _defaults() -> dict:
    return yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())


def test_the_module_is_a_feature_that_requires_slots_and_provides_none():
    assert DOC["kind"] == "feature" and DOC["id"] == "retro-hunt"
    assert "provides" not in DOC
    caps = {r["cap"] for r in DOC["requires"]["capabilities"]}
    assert caps == {"cap:lake-query", "cap:lake-catalog", "cap:secrets", "cap:threat-intel"}
    assert DOC["egress"] == "none"
    assert "notify_pairs" not in DOC["contributes"]


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


def test_its_files_are_what_the_manifest_contributes():
    c = DOC["contributes"]
    assert [e["file"] for e in c["roles"]] == ["roles/retro_hunt"]
    assert c["scheduler_jobs"] == [
        {"timer": "timer:retro_hunt/retro-hunt-run", "unit": "hnx-retro-hunt-run"}
    ]
    for e in c["docs"]:
        assert (MODULE / e["file"]).is_file(), e
    for hook in ("install", "upgrade", "remove"):
        assert (MODULE / "playbooks" / f"{hook}.yml").is_file()


@pytest.mark.static
def test_the_timer_job_is_the_one_the_units_report_as():
    job = DOC["contributes"]["scheduler_jobs"][0]["timer"]
    for name in ("retro-hunt-run.service.j2", "retro-hunt-run.timer.j2"):
        assert (ROLE / "templates" / name).is_file()
    service = (ROLE / "templates" / "retro-hunt-run.service.j2").read_text()
    assert service.count(f"--job {job}") == 2 and "OnFailure" not in service


@pytest.mark.static
def test_the_unit_runs_a_command_that_exists_with_the_settings_the_role_writes():
    service = (ROLE / "templates" / "retro-hunt-run.service.j2").read_text()
    line, feeds = [x for x in service.splitlines() if x.startswith("ExecStart=")]
    assert shlex.split(feeds.replace("{{ ", "{{").replace(" }}", "}}"))[1:4] == [
        "retro", "baseline", "run",
    ]  # fmt: skip
    assert "{% if retro_hunt_baseline_enabled %}" in service
    argv = shlex.split(line.removeprefix("ExecStart=").replace("{{ ", "{{").replace(" }}", "}}"))
    assert argv[0] == "/opt/hnx/bin/hnx"  # the runtime release
    assert argv[1:3] == ["retro", "run"] and argv[3] == "--config" and len(argv) == 5
    ns = retro_cli._parser().parse_args(["run", "--config", SETTINGS])
    assert ns.cmd == "run" and ns.config == SETTINGS
    check = retro_cli._parser().parse_args(["check", "--config", SETTINGS])
    assert check.cmd == "check"
    vars_ = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
    assert (
        vars_["retro_hunt_config_file"].replace(
            "{{ retro_hunt_config_dir }}", "/etc/hnx-modules/retro-hunt"
        )
        == SETTINGS
    )
    assert vars_["retro_hunt_state_dir"].endswith("/state")


@pytest.mark.static
def test_the_credential_names_are_the_ones_the_manifest_and_the_command_agree_on():
    cfg = DOC["config"]
    defaults = _defaults()
    assert cfg["lake_password"]["default"] == defaults["retro_hunt_reader_cred"] == CREDENTIAL_REF
    assert cfg["threat_intel_key"]["default"] == defaults["retro_hunt_threat_intel_key_cred"]
    assert cfg["threat_intel_ca"]["default"] == defaults["retro_hunt_threat_intel_ca_cred"]
    assert defaults["retro_hunt_lake_user"] == DEFAULT_USER
    assert all(c["type"] == "secret" for k, c in cfg.items() if k in (
        "lake_password", "threat_intel_key", "threat_intel_ca"))  # fmt: skip


@pytest.mark.static
def test_the_module_has_the_hooks_the_manifest_names():
    for hook in ("readiness", "health", "backup", "export", "restore", "upgrade"):
        assert (ROLE / "tasks" / f"{hook}.yml").is_file()
    assert DOC["contributes"]["preflight"] == [{"role": "role:retro_hunt", "hook": "readiness"}]
    assert DOC["data"][0]["export"]["via"] == "role:retro_hunt"
    assert DOC["lifecycle"]["remove"]["export_first"] is True


@pytest.mark.static
def test_the_key_is_its_own_and_not_the_ingests():
    key = DOC["config"]["threat_intel_key"]["default"]
    assert key.startswith("secret:" + "retro-hunt/")
    ingest = ld.load_yaml(ROOT / "modules" / "intel-ingest" / "module.yml")
    assert key != ingest["config"]["threat_intel_key"]["default"]
    assert "intel-ingest" not in (ROLE / "defaults" / "main.yml").read_text()


@pytest.mark.static
def test_the_readme_states_the_grants_and_that_the_risk_scorer_has_none():
    text = (MODULE / "README.md").read_text()
    for table in ("dns_activity", "http_activity", "network_activity", "file_activity"):
        assert f"soc.{table}" in text
    assert "`SELECT`" in text and "create, read, insert and delete" in text and "`retro`" in text
    assert "risk scorer's login has no grant on `retro`" in text
    assert len(text.splitlines()) <= 50  # one screen
