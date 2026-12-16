# SPDX-License-Identifier: Apache-2.0
"""The ``audit-trail`` feature module's manifest and public tree: it names slots and its secrets by
reference, declares no egress and no lab value and no product, its lake table is the lake writer's, its
ATT&CK mapping is attributed, and its role passes the role lint."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "audit-trail"
ROLE = MODULE / "roles" / "audit_trail"
LAKE_WRITER = ROOT / "modules" / "lake-writer"


def _manifest() -> dict:
    return yaml.safe_load((MODULE / "module.yml").read_text())


def test_the_manifest_is_a_feature_that_requires_the_object_store_and_the_secret_store():
    m = _manifest()
    assert m["kind"] == "feature" and m["id"] == "audit-trail"
    assert {c["cap"] for c in m["requires"]["capabilities"]} == {"cap:secrets", "cap:object-store"}
    assert m["egress"] == "none"
    assert [h["role"] for h in m["requires"]["hosts"]] == ["server"]
    assert not {"product", "licence", "credentials", "provides"} & set(m)


@pytest.mark.static
def test_every_secret_default_is_a_reference_and_the_spool_is_exportable():
    m = _manifest()
    for cfg in m["config"].values():
        assert cfg["type"] == "secret" and cfg["default"].split("/")[0] == "secret:audit-trail"
    assert [d["id"] for d in m["data"]] == ["spool"]
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    refs = {v for k, v in defaults.items() if k.endswith("_ref") and v}
    assert refs == {c["default"] for c in m["config"].values()}


@pytest.mark.static
def test_the_defaults_hold_no_address_and_no_lab_name_and_the_label_is_a_canonical_one():
    text = (ROLE / "defaults" / "main.yml").read_text()
    assert "192.168" not in text and "/home/" not in text
    d = yaml.safe_load(text)
    assert (
        d["audit_trail_tlp"]
        in yaml.safe_load((ROLE / "vars" / "main.yml").read_text())["audit_trail_tlp_labels"]
    )
    from homelabnext import tlp

    assert (
        list(tlp.LABELS)
        == yaml.safe_load((ROLE / "vars" / "main.yml").read_text())["audit_trail_tlp_labels"]
    )


@pytest.mark.static
def test_the_unit_runs_as_its_own_user_with_the_secrets_in_a_root_only_file():
    unit = (ROLE / "templates" / "audit-trail.service.j2").read_text()
    assert "User={{ audit_trail_user }}" in unit and "NoNewPrivileges=yes" in unit
    assert "CapabilityBoundingSet=\n" in unit
    cfg = (ROLE / "tasks" / "config.yml").read_text()
    logins = cfg[cfg.index("Write the secrets for the unit") :].split("- name:")[0]
    assert 'mode: "0600"' in logins and "no_log: true" in logins
    assert "{{ lookup" not in (ROLE / "templates" / "audit-trail.env.j2").read_text()


@pytest.mark.static
def test_the_script_runs_under_the_runtime_release_and_imports_only_the_platform_and_the_stdlib():
    text = (ROLE / "files" / "hnx_audit_trail.py").read_text()
    assert text.startswith("#!/opt/hnx/current/bin/python\n")
    assert "from homelabnext.agent_audit import from_adapter, row_from_event" in text
    assert "/api/v1/audit/ingest" in text and "X-API-Key" in text


@pytest.mark.static
def test_the_lake_table_is_the_lake_writers_and_the_module_lists_it():
    lw = yaml.safe_load((LAKE_WRITER / "module.yml").read_text())
    assert {"file": "lake/agent_audit.table.yml"} in lw["contributes"]["lake_tables"]
    rec = yaml.safe_load((LAKE_WRITER / "lake" / "agent_audit.table.yml").read_text())
    assert rec["id"] == "table:soc.agent_audit" and rec["owner"] == "lake-writer"
    schema = json.loads((LAKE_WRITER / rec["schema"]).read_text())
    assert (
        schema["x-lake"]["table"] == "agent_audit" and schema["x-lake"]["partition"] == "day(time)"
    )
    assert (ROOT / "modules" / "lake-writer" / "README.md").read_text().count("`agent_audit`") >= 1
    assert "audit-trail" not in (MODULE / "module.yml").read_text().split("contributes:")[1].split(
        "data:"
    )[0].replace("agent_audit", "")  # it contributes no table of its own


@pytest.mark.static
def test_the_table_has_a_column_for_every_flat_field_the_rows_produce():
    from homelabnext.agent_audit.rows import row_from_event

    schema = json.loads(
        (LAKE_WRITER / "roles/lake_writer/files/schemas/agent_audit.v1.json").read_text()
    )
    ev = {
        "event_id": "e", "session_id": "s", "correlation_id": "c", "timestamp_utc": "2026-12-01T00:00:00Z",
        "host_id": "h", "source": {"app": "claude"}, "actor": {"type": "agent", "id": "a"},
        "action": {"type": "tool_call", "outcome": "success"},
        "tool": {"name": "Bash", "qualified": "Bash"}, "mcp": {"server_id": "m"},
        "model": {"id": "x"},
        "tool_policy": {"rule_id": "r", "action": "allow", "blocked": True},
    }  # fmt: skip
    row = row_from_event(ev, "amber")
    assert set(row) == set(schema["properties"])
    assert schema["required"] == ["uid", "time"]


@pytest.mark.static
def test_the_attack_mapping_is_attributed_to_its_source_in_the_file_and_in_notice():
    head = (ROOT / "homelabnext" / "agent_audit" / "attack.py").read_text().splitlines()[:3]
    assert head[0] == "# SPDX-License-Identifier: Apache-2.0"
    assert "ATT&CK mapping adapted from" in head[1] and "(Apache-2.0)" in head[1]
    notice = (ROOT / "NOTICE").read_text()
    assert "homelabnext/agent_audit/attack.py" in notice and "Apache License, Version 2.0" in notice


def test_role_lint_passes_the_role():
    r = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "role_lint.py"), str(ROLE)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
