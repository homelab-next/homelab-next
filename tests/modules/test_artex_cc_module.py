# SPDX-License-Identifier: Apache-2.0
"""The ``artex-cc`` module: manifest, role and the classifier in the file the role deploys."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "artex-cc"
ROLE = MODULE / "roles" / "artex_cc"
ENTRYPOINT = ROLE / "files" / "hnx_artex_cc.py"
MANIFEST = yaml.safe_load((MODULE / "module.yml").read_text())
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
PROVIDER_KEY = re.compile(
    r"OPENAI|GEMINI|MISTRAL|GOOGLE_API|AWS_|AZURE|BEDROCK|COHERE|GROQ|HF_TOKEN|CLAUDE_CODE_OAUTH|ANTHROPIC"
    r"|api\.openai|api\.anthropic|generativelanguage|amazonaws"
)


def _mod():
    """Load the deployed file itself (no homelabnext import path involved)."""
    name = "hnx_artex_cc"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ENTRYPOINT)
        assert spec and spec.loader
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


def test_the_manifest_is_a_feature_on_one_isolated_role_with_install_egress_only():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "artex-cc"
    hosts = m["requires"]["hosts"]
    assert [(h["role"], h["exposure"], h["roles"]) for h in hosts] == [
        ("server", "isolated", ["role:artex_cc"])
    ]
    assert [(e["to"], e["optional"]) for e in m["egress"]] == [(["internet"], True)]


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(ROLE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_role_installs_no_unit_and_no_timer():
    names = [p.name for p in MODULE.rglob("*") if p.is_file()]
    assert not [n for n in names if re.search(r"\.(service|timer)(\.j2)?\Z", n)]


def test_every_locked_package_carries_a_hash_and_pip_requires_it():
    lock = (ROLE / "files" / "requirements.txt").read_text()
    blocks = re.split(r"^(?=[A-Za-z])", lock, flags=re.M)[1:]
    assert {"mcp", "pyyaml"} <= {b.split("==")[0] for b in blocks}
    assert all("==" in b.splitlines()[0] and "--hash=sha256:" in b for b in blocks)
    assert "--require-hashes" in (ROLE / "tasks" / "venv.yml").read_text()


def test_defaults_hold_no_lab_value_and_the_user_is_not_root():
    assert "artex_cc_logical_id" not in DEFAULTS
    assert DEFAULTS["artex_cc_user"] == "hnx-artex-cc"


def test_health_runs_the_check_as_the_service_user():
    text = (ROLE / "tasks" / "health.yml").read_text()
    assert '[sudo, -n, -u, "{{ artex_cc_user }}"' in text and "--check" in text


def test_no_provider_credential_anywhere_in_the_module():
    for p in MODULE.rglob("*"):
        if p.is_file() and p.name != "requirements.txt":
            matches = PROVIDER_KEY.findall(p.read_text(encoding="utf-8", errors="ignore"))
            assert not matches, f"{p}: {matches}"


SYNTHETIC_SCOPE = {
    "classes": {
        "target": {
            "cidrs": ["192.0.2.0/24"],
            "aws_account_ids": ["000000000000"],
            "range_slice": "192.0.2.192/27",
        },
        "trusted": {"cidrs": ["198.51.100.0/27"]},
        "excluded": {"cidrs": ["203.0.113.0/24"], "note": "doc range placeholder"},
    }
}


def _classifier():
    s = _mod()
    return s.ScopeClassifier.from_mapping(SYNTHETIC_SCOPE)


def test_show_returns_three_classes_in_order():
    s = _mod()
    c = _classifier()
    out = c.show()
    assert list(out.keys()) == list(s.SCOPE_CLASSES)
    assert out["target"]["cidrs"] == ["192.0.2.0/24", "192.0.2.192/27"]
    assert out["target"]["aws_account_ids"] == ["000000000000"]
    assert out["trusted"]["cidrs"] == ["198.51.100.0/27"]
    assert out["excluded"]["cidrs"] == ["203.0.113.0/24"]
    assert out["excluded"]["note"] == "doc range placeholder"


def test_classify_target_ip():
    assert _classifier().classify("192.0.2.5") == "target"


def test_classify_trusted_ip():
    assert _classifier().classify("198.51.100.1") == "trusted"


def test_classify_range_slice_target():
    assert _classifier().classify("192.0.2.200") == "target"


def test_classify_excluded_explicit():
    assert _classifier().classify("203.0.113.5") == "excluded"


def test_classify_unscoped_when_no_class_matches():
    assert _classifier().classify("198.51.100.200") == "unscoped"
    assert _classifier().classify("198.51.100.128") == "unscoped"


def test_classify_accepts_cidr_input():
    assert _classifier().classify("192.0.2.0/24") == "target"
    assert _classifier().classify("198.51.100.0/27") == "trusted"


def test_classify_refuses_cidr_that_spans_classes():
    s = _mod()
    spanning = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/25"]},
            "trusted": {"cidrs": ["192.0.2.128/25"]},
            "excluded": {"note": "default deny"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(spanning)
    with pytest.raises(s.ScopeError, match="more than one class"):
        cl.classify("192.0.2.0/24")


def test_classify_refuses_cidr_that_partially_overlaps_one_class():
    s = _mod()
    partial = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/25"]},
            "trusted": {"cidrs": []},
            "excluded": {"note": "default deny"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(partial)
    with pytest.raises(s.ScopeError, match="more than one class"):
        cl.classify("192.0.2.0/24")


def test_classify_trusted_wins_over_overlapping_target():
    s = _mod()
    overlap = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/24"]},
            "trusted": {"cidrs": ["192.0.2.0/27"]},
            "excluded": {"note": "default deny"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(overlap)
    assert cl.classify("192.0.2.1") == "trusted"
    assert cl.classify("192.0.2.100") == "target"


def test_classify_with_excluded_catchall_matches_everything_unlisted():
    s = _mod()
    catchall = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/24"]},
            "trusted": {"cidrs": ["198.51.100.0/27"]},
            "excluded": {"cidrs": ["0.0.0.0/0"], "note": "default-deny catchall"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(catchall)
    assert cl.classify("192.0.2.5") == "target"
    assert cl.classify("198.51.100.1") == "trusted"
    assert cl.classify("203.0.113.5") == "excluded"
    assert cl.classify("198.51.100.200") == "excluded"


def test_classify_refuses_garbage_input():
    s = _mod()
    with pytest.raises(s.ScopeError, match="not a valid CIDR"):
        _classifier().classify("not-an-ip")


def test_from_mapping_rejects_unknown_class():
    s = _mod()
    with pytest.raises(s.ScopeError, match="unknown scope classes"):
        s.ScopeClassifier.from_mapping(
            {
                "classes": {
                    "target": {"cidrs": []},
                    "trusted": {"cidrs": []},
                    "excluded": {"note": ""},
                    "bogus": {"cidrs": []},
                }
            }
        )


def test_from_mapping_requires_all_three_classes():
    s = _mod()
    with pytest.raises(s.ScopeError, match="missing required classes"):
        s.ScopeClassifier.from_mapping({"classes": {"target": {"cidrs": []}}})


def test_from_mapping_rejects_malformed_cidr():
    s = _mod()
    with pytest.raises(s.ScopeError, match="not a valid CIDR"):
        s.ScopeClassifier.from_mapping(
            {
                "classes": {
                    "target": {"cidrs": ["192.0.2.300/24"]},
                    "trusted": {"cidrs": []},
                    "excluded": {"note": ""},
                }
            }
        )


def test_from_mapping_rejects_non_mapping():
    s = _mod()
    with pytest.raises(s.ScopeError, match="must be a mapping"):
        s.ScopeClassifier.from_mapping(["not a mapping"])  # type: ignore[arg-type]


def test_from_mapping_treats_null_class_block_as_empty():
    s = _mod()
    cl = s.ScopeClassifier.from_mapping(
        {
            "classes": {
                "target": None,
                "trusted": {"cidrs": ["198.51.100.0/24"]},
                "excluded": {"note": "default deny"},
            }
        }
    )
    assert cl.classify("198.51.100.1") == "trusted"
    assert cl.classify("203.0.113.1") == "unscoped"


def test_from_path_reads_yaml(tmp_path: Path):
    s = _mod()
    p = tmp_path / "scope.yml"
    p.write_text(
        "classes:\n"
        "  target:\n    cidrs: [192.0.2.0/24]\n"
        "  trusted:\n    cidrs: [198.51.100.0/27]\n"
        "  excluded:\n    note: default deny\n",
        encoding="utf-8",
    )
    cl = s.ScopeClassifier.from_path(p)
    assert cl.classify("192.0.2.5") == "target"
    assert cl.classify("198.51.100.1") == "trusted"
    assert cl.classify("203.0.113.1") == "unscoped"


def test_from_path_rejects_missing_file(tmp_path: Path):
    s = _mod()
    with pytest.raises(s.ScopeError, match="cannot read scope file"):
        s.ScopeClassifier.from_path(tmp_path / "nope.yml")


def test_from_path_rejects_bad_yaml(tmp_path: Path):
    s = _mod()
    p = tmp_path / "scope.yml"
    p.write_text("classes: {not: valid: yaml\n", encoding="utf-8")
    with pytest.raises(s.ScopeError, match="not valid YAML"):
        s.ScopeClassifier.from_path(p)


def test_iter_cidrs_covers_all_classes():
    s = _mod()
    cl = _classifier()
    collected = {(name, str(cidr)) for name, cidr in s.iter_cidrs(cl)}
    assert ("target", "192.0.2.0/24") in collected
    assert ("target", "192.0.2.192/27") in collected
    assert ("trusted", "198.51.100.0/27") in collected
    assert ("excluded", "203.0.113.0/24") in collected


def test_scope_class_dataclass_is_frozen():
    import dataclasses

    s = _mod()
    cl = s.ScopeClass(name="target")
    with pytest.raises(dataclasses.FrozenInstanceError):
        cl.name = "other"  # type: ignore[misc]


def test_a_range_holding_trusted_addresses_is_not_reported_as_target():
    s = _mod()
    cl = s.ScopeClassifier.from_mapping(
        {
            "classes": {
                "target": {"cidrs": ["192.0.2.0/24"]},
                "trusted": {"cidrs": ["192.0.2.0/27"]},
                "excluded": {},
            }
        }
    )
    with pytest.raises(s.ScopeError, match="more than one class"):
        cl.classify("192.0.2.0/24")
    assert cl.classify("192.0.2.128/25") == "target"


def test_an_exclusion_inside_a_target_range_wins():
    s = _mod()
    cl = s.ScopeClassifier.from_mapping(
        {
            "classes": {
                "target": {"cidrs": ["192.0.2.0/24"]},
                "trusted": {},
                "excluded": {"cidrs": ["192.0.2.5/32", "0.0.0.0/0"]},
            }
        }
    )
    assert cl.classify("192.0.2.5") == "excluded"
    assert cl.classify("192.0.2.6") == "target"
    assert cl.classify("203.0.113.1") == "excluded"
    with pytest.raises(s.ScopeError, match="more than one class"):
        cl.classify("192.0.2.0/24")


@pytest.mark.parametrize(
    "block",
    [{"cidrs": "192.0.2.0/24"}, {"cidrs": [], "aws_account_ids": [123456789012]}],
)
def test_a_scalar_list_or_a_numeric_account_id_is_refused(block):
    s = _mod()
    with pytest.raises(s.ScopeError, match="list of quoted strings"):
        s.ScopeClassifier.from_mapping(
            {"classes": {"target": block, "trusted": {}, "excluded": {}}}
        )


def test_check_fails_on_a_scope_without_a_target(tmp_path: Path, capsys):
    s = _mod()
    p = tmp_path / "scope.yml"
    p.write_text("classes:\n  target:\n  trusted:\n  excluded:\n", encoding="utf-8")
    assert s.main(["mcp", "--scope-file", str(p), "--check"]) == 2
    assert "no target network" in capsys.readouterr().err


def test_the_server_answers_both_tools_over_stdio(tmp_path: Path):
    """The deployed file, run as its caller runs it, spoken to by the real MCP client."""
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    p = tmp_path / "scope.yml"
    p.write_text(yaml.safe_dump(SYNTHETIC_SCOPE), encoding="utf-8")
    params = StdioServerParameters(
        command=sys.executable, args=[str(ENTRYPOINT), "mcp", "--scope-file", str(p)]
    )

    async def talk():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            names = sorted(t.name for t in (await session.list_tools()).tools)
            answer = await session.call_tool("scope_classify", {"dest": "192.0.2.5"})
            return names, json.loads(answer.content[0].text)

    names, answer = asyncio.run(asyncio.wait_for(talk(), timeout=60))
    assert names == ["scope_classify", "scope_show"]
    assert answer == {"class": "target", "dest": "192.0.2.5"}


def test_every_yaml_file_of_the_module_parses():
    """The linter and ansible's syntax check do not read an included task file."""
    for path in MODULE.rglob("*.yml"):
        list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
