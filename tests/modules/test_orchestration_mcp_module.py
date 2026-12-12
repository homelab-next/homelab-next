# SPDX-License-Identifier: Apache-2.0
"""``modules/orchestration-mcp``: the read-only orchestrator-status MCP server as a module
(ADR-0059 decision 8, ADR-0026 decision 6).

* The public tree loads clean with it; it requires slots and provides none, and has no egress.
* The server command the unit runs is a verb of the runtime's own CLI, and the role's defaults
  name the module's declared secret.
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
import yaml

from homelabnext import cli
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "orchestration-mcp"
DOC = ld.load_yaml(MODULE / "module.yml")
ROLE = MODULE / "roles" / "orchestration_mcp"


def _vars() -> dict:
    v = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
    v.update(yaml.safe_load((ROLE / "vars" / "main.yml").read_text()))
    return v


def _expand(text: str, v: dict) -> str:
    for _ in range(4):
        for k, val in v.items():
            if isinstance(val, str):
                text = text.replace("{{ " + k + " }}", val)
    return text


def test_the_module_is_a_feature_that_requires_slots_and_provides_none():
    assert DOC["kind"] == "feature" and DOC["id"] == "orchestration-mcp"
    assert "provides" not in DOC
    caps = {r["cap"] for r in DOC["requires"]["capabilities"]}
    assert caps == {"cap:orchestration", "cap:secrets"}
    assert DOC["egress"] == "none"


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


@pytest.mark.static
def test_the_server_command_is_a_verb_the_runtime_answers():
    v = _vars()
    command = shlex.split(_expand(v["orchestration_mcp_command"], v))
    assert command[1:3] == ["orchestration", "mcp"] and command[3] == "--config"
    assert "orchestration" in cli.COMMANDS
    unit = (ROLE / "templates" / "orchestration-mcp-http.service.j2").read_text()
    assert "orchestration mcp --config {{ orchestration_mcp_config_file }}" in unit
    assert "lake" not in unit


def test_the_role_reads_the_modules_declared_secret():
    refs = {k: c["default"] for k, c in DOC["config"].items() if c["type"] == "secret"}
    assert refs == {"read_token": _vars()["orchestration_mcp_read_cred"]}
    assert refs["read_token"].startswith("secret:" + DOC["id"] + "/")


def test_there_is_no_default_address_port_or_client():
    v = _vars()
    assert v["orchestration_mcp_listen_host"] == "" and v["orchestration_mcp_listen_port"] == 0
    assert v["orchestration_mcp_clients"] == []


@pytest.mark.static
def test_the_readme_names_the_layers_the_listener_and_the_probe():
    text = (MODULE / "README.md").read_text()
    for needle in ("scope `read`", "POST /jobs", "403", "--check", "Origin", "no job text"):
        assert needle in text, needle
