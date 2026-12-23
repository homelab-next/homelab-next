# SPDX-License-Identifier: Apache-2.0
"""The ``github-audit`` module's manifest and role: secrets by reference, one egress, switched off by default,
the token a systemd credential, and the table the lake writer's (opt-in)."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "github-audit"
ROLE = MODULE / "roles" / "github_audit"
LAKE_WRITER = ROOT / "modules" / "lake-writer"


def _yaml(path: Path):
    return yaml.safe_load(path.read_text())


def test_the_manifest_names_its_secrets_by_reference_and_one_egress():
    m = _yaml(MODULE / "module.yml")
    defaults = _yaml(ROLE / "defaults" / "main.yml")
    assert m["kind"] == "feature" and m["id"] == "github-audit"
    assert [e["to"] for e in m["egress"]] == [["internet"]]
    refs = {v for k, v in defaults.items() if k.endswith("_ref")}
    assert refs == {c["default"] for c in m["config"].values()}


@pytest.mark.static
def test_it_is_switched_off_by_default_and_holds_no_lab_value():
    text = (ROLE / "defaults" / "main.yml").read_text()
    assert yaml.safe_load(text)["github_audit_enabled"] is False
    assert "192.168" not in text and "/home/" not in text
    arm = _yaml(ROLE / "tasks" / "config.yml")[-1]["ansible.builtin.systemd_service"]
    assert arm["enabled"] == "{{ github_audit_enabled | bool }}"


@pytest.mark.static
def test_the_token_reaches_the_unit_as_a_systemd_credential_only():
    unit = (ROLE / "templates" / "github-audit.service.j2").read_text()
    assert "LoadCredential=github-token:{{ github_audit_login_file }}" in unit
    assert "User={{ github_audit_user }}" in unit and "CapabilityBoundingSet=\n" in unit
    assert (
        "token"
        not in (ROLE / "templates" / "github-audit.env.j2")
        .read_text()
        .split("-#}")[1]
        .split("\n", 3)[3]
    )
    tasks = _yaml(ROLE / "tasks" / "config.yml")
    holding = [t for t in tasks if "lookup('hnx_secret'" in str(t)]
    assert len(holding) == 2
    for task in holding:
        assert task["no_log"] is True and task["ansible.builtin.copy"]["mode"] == "0600"


@pytest.mark.static
def test_the_table_is_the_lake_writers_and_opt_in():
    lw = _yaml(LAKE_WRITER / "module.yml")
    assert {"file": "lake/github_audit.table.yml"} in lw["contributes"]["lake_tables"]
    record = _yaml(LAKE_WRITER / "lake" / "github_audit.table.yml")
    assert record["id"] == "table:soc.github_audit" and record["owner"] == "lake-writer"
    role = LAKE_WRITER / "roles" / "lake_writer"
    assert "github_audit" in _yaml(role / "vars" / "main.yml")["lake_writer_known_tables"]
    assert "github_audit" not in _yaml(role / "defaults" / "main.yml")["lake_writer_tables"]


def test_the_env_file_and_the_units_render_with_no_undefined_variable():
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        keep_trailing_newline=True,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["bool"] = bool
    values = {**_yaml(ROLE / "defaults" / "main.yml"), **_yaml(ROLE / "vars" / "main.yml")}
    values |= {"github_audit_logical_id": "github-audit", "github_audit_org": "example-org",
               "github_audit_s3_region": "region-example-1",
               "github_audit_effective_object_store_url": "https://store.example.internal"}  # fmt: skip

    def resolve(value):
        while isinstance(value, str) and "{{" in value:
            value = env.from_string(value).render(values)
        return value

    values = {k: resolve(v) for k, v in values.items()}
    out = {
        p.name: env.from_string(p.read_text()).render(values)
        for p in (ROLE / "templates").glob("*.j2")
    }
    assert len(out) == 3 and not any("{{" in text for text in out.values())
    metrics = values["github_audit_metrics_file"]
    assert f"HNX_GHA_METRICS_FILE={metrics}" in out["github-audit.env.j2"]
    assert metrics.startswith(values["github_audit_state_dir"] + "/")
    assert f"publish {metrics} {values['github_audit_textfile']}" in out["github-audit.service.j2"]
    # every variable a task names is one the role defines, or one a task itself sets
    known = set(values) | {"github_audit_ref_forms", "github_audit_files", "github_audit_active",
                           "github_audit_metrics", "github_audit_metrics_stat", "github_audit_units",
                           "github_audit_script_copy", "github_audit_textfile_stat",
                           "github_audit_systemd_stat", "github_audit_runtime_probe"}  # fmt: skip
    for task_file in (ROLE / "tasks").glob("*.yml"):
        for expr in re.findall(r"\{\{(.*?)\}\}", task_file.read_text(), re.S):
            assert set(re.findall(r"\bgithub_audit_[a-z0-9_]+\b", expr)) <= known, task_file.name


def test_role_lint_passes_the_role():
    r = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "role_lint.py"), str(ROLE)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
