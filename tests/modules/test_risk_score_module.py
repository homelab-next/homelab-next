# SPDX-License-Identifier: Apache-2.0
"""``modules/risk-score``: the risk scorer as a module.

* The public tree loads clean with it, and it names slots and no product.
* Its timer is the one the role installs, and the command it runs accepts the arguments it is given.
* It can notify nobody: no notify slot, no pair, no OnFailure.
* The settings path, the state path and the credential name agree across the manifest and the role.
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.risk import cli as risk_cli

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "risk-score"
ROLE = MODULE / "roles" / "risk_score"
DOC = ld.load_yaml(MODULE / "module.yml")
SETTINGS = "/etc/hnx-modules/risk-score/risk.yml"


def test_the_module_is_a_feature_that_requires_slots_and_provides_none():
    assert DOC["kind"] == "feature" and DOC["id"] == "risk-score"
    assert "provides" not in DOC
    caps = {r["cap"] for r in DOC["requires"]["capabilities"]}
    assert caps == {"cap:lake-query", "cap:lake-catalog", "cap:secrets"}  # no notify slot
    assert DOC["egress"] == "none"
    assert "notify_pairs" not in DOC["contributes"]


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


def test_its_files_are_what_the_manifest_contributes():
    c = DOC["contributes"]
    assert [e["file"] for e in c["roles"]] == ["roles/risk_score"]
    assert c["scheduler_jobs"] == [
        {"timer": "timer:risk_score/risk-score-run", "unit": "hnx-risk-score-run"}
    ]
    for e in c["docs"]:
        assert (MODULE / e["file"]).is_file(), e
    for hook in ("install", "upgrade", "remove"):
        assert (MODULE / "playbooks" / f"{hook}.yml").is_file()


@pytest.mark.static
def test_the_timer_job_is_the_one_the_units_report_as():
    job = DOC["contributes"]["scheduler_jobs"][0]["timer"]
    for name in ("risk-score-run.service.j2", "risk-score-run.timer.j2"):
        assert (ROLE / "templates" / name).is_file()
    service = (ROLE / "templates" / "risk-score-run.service.j2").read_text()
    assert service.count(f"--job {job}") == 2 and "OnFailure" not in service


@pytest.mark.static
def test_the_unit_runs_a_command_that_exists_with_the_settings_the_role_writes():
    service = (ROLE / "templates" / "risk-score-run.service.j2").read_text()
    (line,) = [x for x in service.splitlines() if x.startswith("ExecStart=")]
    argv = shlex.split(line.removeprefix("ExecStart=").replace("{{ ", "{{").replace(" }}", "}}"))
    assert argv[0] == "/opt/hnx/bin/hnx"  # the runtime release, as the census unit
    assert argv[1:3] == ["risk", "run"] and argv[3] == "--config"
    ns = risk_cli._parser().parse_args(["run", "--config", SETTINGS])
    assert ns.cmd == "run" and ns.config == SETTINGS
    vars_ = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
    assert (
        vars_["risk_score_config_file"].replace(
            "{{ risk_score_config_dir }}", "/etc/hnx-modules/risk-score"
        )
        == SETTINGS
    )
    assert vars_["risk_score_state_dir"].endswith("/state")


@pytest.mark.static
def test_the_credential_name_is_the_one_the_manifest_and_the_command_agree_on():
    cfg = DOC["config"]["reader_password"]
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    assert cfg["default"] == defaults["risk_score_reader_cred"] == risk_cli.CREDENTIAL_REF
    assert defaults["risk_score_lake_user"] == risk_cli.DEFAULT_USER


@pytest.mark.static
def test_the_module_has_the_hooks_the_manifest_names():
    for hook in ("readiness", "health", "backup", "export", "restore", "upgrade"):
        assert (ROLE / "tasks" / f"{hook}.yml").is_file()
    assert DOC["contributes"]["preflight"] == [{"role": "role:risk_score", "hook": "readiness"}]
    assert DOC["data"][0]["export"]["via"] == "role:risk_score"
