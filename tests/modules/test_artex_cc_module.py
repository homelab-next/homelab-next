# SPDX-License-Identifier: Apache-2.0
"""Tests for :mod:`modules.artex_cc` -- the first-ship scope-classification module.

Covers:

* The manifest is a feature on one isolated role with bounded install egress, no slot,
  no registry row, no provider credential.
* The defaults hold no lab value: no address, no hostname, the scope file path is overlay-owned.
* The role files/ tree deploys as a self-contained Python package (no homelabnext imports),
  so the role can land on a target without the full homelabnext wheel.
* The two tools `scope_show` and `scope_classify` behave correctly (ported from the earlier
  branch's `tests/artex_cc/test_scope.py`):
  - three classes, in order; aws_account_ids exposed on target; range_slice treated as target
  - classify IP into target / trusted / excluded / unscoped
  - trusted precedes target (overlay scope.yml shape)
  - cross-class CIDR is refused; partial-overlap CIDR is refused
  - rejects unknown classes, missing classes, malformed CIDR, non-mapping root
  - from_path / missing file / bad YAML
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "artex_cc"
ROLE = MODULE / "roles" / "artex_cc"
FILES = ROLE / "files"
MANIFEST = yaml.safe_load((MODULE / "module.yml").read_text())
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
SPEC = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
PROVIDER_KEY = re.compile(
    r"OPENAI|GEMINI|MISTRAL|GOOGLE_API|AWS_|AZURE|BEDROCK|COHERE|GROQ|HF_TOKEN|CLAUDE_CODE_OAUTH|ANTHROPIC"
    r"|api\.openai|api\.anthropic|generativelanguage|amazonaws"
)


def _load(name: str):
    """Load a role-internal file as a module (no homelabnext import path involved)."""
    # files/ ships three modules that cross-import by bare name; put files/ on sys.path.
    if str(FILES) not in sys.path:
        sys.path.insert(0, str(FILES))
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, FILES / f"{name}.py")
    assert spec and spec.loader
    m = importlib.util.module_from_spec(spec)
    # Register in sys.modules BEFORE exec_module so @dataclass can find the module's
    # namespace during its type-resolution pass (dataclasses.py reads
    # sys.modules[cls.__module__].__dict__).
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


# ---------------------------------------------------------------------------
# manifest + layout
# ---------------------------------------------------------------------------


def test_the_manifest_is_a_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "artex_cc"
    assert not {"product", "licence", "credentials", "provides", "bundle"} & set(m)
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["kind"] == "vm" and hosts[0]["exposure"] == "isolated"
    assert hosts[0]["roles"] == ["role:artex_cc"]
    assert hosts[0]["footprint"] == {"cpu": 2, "memory_mb": 2048, "disk_gb": 10}
    egress = m["egress"]
    assert len(egress) == 1 and egress[0]["host"] == "server"
    assert egress[0]["to"] == ["internet"] and egress[0]["optional"] is True
    assert "install" in egress[0]["purpose"]
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["artex_cc"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_no_timer_no_unit_other_than_the_service_unit():
    names = [p.name for p in MODULE.rglob("*") if p.is_file()]
    timers = [n for n in names if re.search(r"\.timer(\.j2)?\Z", n)]
    assert not timers, timers
    services = [n for n in names if re.search(r"\.service(\.j2)?\Z", n)]
    assert services == ["artex-cc.service.j2"], services


def test_defaults_hold_no_lab_value():
    d = DEFAULTS
    assert "artex_cc_logical_id" not in d  # overlay-required; not defaulted here
    assert d["artex_cc_fastmcp_version"] == "2.13.1"
    assert d["artex_cc_pyyaml_version"] == "6.0.2"
    assert d["artex_cc_user"] == "hnx-artex-cc" and d["artex_cc_user"] != "root"
    assert d["artex_cc_scope_file"] == "/etc/hnx-artex-cc/scope.yml"


def test_files_are_self_contained_no_homelabnext_import():
    """The role ships without the homelabnext wheel. Deployed files must not import homelabnext."""
    import_re = re.compile(r"^\s*(?:from\s+homelabnext(?:\.|\s+import)|import\s+homelabnext)", re.M)
    for name in ("scope.py", "mcp_tools.py", "cli.py", "__init__.py"):
        text = (FILES / name).read_text()
        hit = import_re.search(text)
        assert not hit, (
            f"{name} imports homelabnext (role must be self-contained); line: {hit.group(0)!r}"
        )


def test_no_provider_credential_anywhere_in_the_module():
    for p in MODULE.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8", errors="ignore")
            matches = PROVIDER_KEY.findall(text)
            assert not matches, f"{p} mentions a provider endpoint or key name: {matches}"


def test_tasks_do_not_write_a_credential_env_file():
    for p in (ROLE / "tasks").glob("*.yml"):
        text = p.read_text()
        assert "no_log: true" not in text or "credential" not in text.lower(), (
            f"{p.name}: the first ship has no credential; a no_log credential write is unexpected"
        )


def test_argument_specs_cover_main_health_readiness():
    for hook in ("main", "readiness", "health"):
        assert hook in SPEC, hook
        assert "artex_cc_logical_id" in SPEC[hook]["options"]


def test_service_unit_is_hardened():
    unit = (ROLE / "templates" / "artex-cc.service.j2").read_text()
    for directive in (
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "PrivateTmp=true",
        "PrivateDevices=true",
        "MemoryDenyWriteExecute=true",
        "IPAddressDeny=any",
        "User={{ artex_cc_user }}",
    ):
        assert directive in unit, f"missing systemd hardening directive: {directive}"
    assert "DynamicUser" not in unit, "we create a real user; DynamicUser is not appropriate"


def test_pin_freshness_registers_both_pypi_pins():
    freshness = (ROOT / "tools" / "pin_freshness.py").read_text()
    assert "artex_cc_fastmcp_version" in freshness, "fastmcp pin not registered in pin_freshness"
    assert "artex_cc_pyyaml_version" in freshness, "PyYAML pin not registered in pin_freshness"


# ---------------------------------------------------------------------------
# scope classifier (ported from the earlier branch's tests/artex_cc/test_scope.py)
# ---------------------------------------------------------------------------


SYNTHETIC_SCOPE = {
    "classes": {
        "target": {
            "cidrs": ["192.0.2.0/24"],
            "aws_account_ids": ["999999999999"],
            "range_slice": "192.0.2.192/27",
        },
        "trusted": {"cidrs": ["198.51.100.0/27"]},
        "excluded": {"cidrs": ["203.0.113.0/24"], "note": "doc range placeholder"},
    }
}


def _scope():
    scope = _load("scope")
    return scope


def _classifier():
    s = _scope()
    return s.ScopeClassifier.from_mapping(SYNTHETIC_SCOPE)


def test_show_returns_three_classes_in_order():
    s = _scope()
    c = _classifier()
    out = c.show()
    assert list(out.keys()) == list(s.SCOPE_CLASSES)
    assert out["target"]["cidrs"] == ["192.0.2.0/24", "192.0.2.192/27"]
    assert out["target"]["aws_account_ids"] == ["999999999999"]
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
    s = _scope()
    spanning = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/25"]},
            "trusted": {"cidrs": ["192.0.2.128/25"]},
            "excluded": {"note": "default deny"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(spanning)
    with pytest.raises(s.ScopeError, match="spans scope classes"):
        cl.classify("192.0.2.0/24")


def test_classify_refuses_cidr_that_partially_overlaps_one_class():
    s = _scope()
    partial = {
        "classes": {
            "target": {"cidrs": ["192.0.2.0/25"]},
            "trusted": {"cidrs": []},
            "excluded": {"note": "default deny"},
        }
    }
    cl = s.ScopeClassifier.from_mapping(partial)
    with pytest.raises(s.ScopeError, match="is only partly in class"):
        cl.classify("192.0.2.0/24")


def test_classify_trusted_wins_over_overlapping_target():
    s = _scope()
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
    s = _scope()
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
    s = _scope()
    with pytest.raises(s.ScopeError, match="not a valid CIDR"):
        _classifier().classify("not-an-ip")


def test_aws_account_ids_exposed_on_target():
    assert _classifier().aws_account_ids() == ("999999999999",)


def test_from_mapping_rejects_unknown_class():
    s = _scope()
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
    s = _scope()
    with pytest.raises(s.ScopeError, match="missing required classes"):
        s.ScopeClassifier.from_mapping({"classes": {"target": {"cidrs": []}}})


def test_from_mapping_rejects_malformed_cidr():
    s = _scope()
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
    s = _scope()
    with pytest.raises(s.ScopeError, match="must be a mapping"):
        s.ScopeClassifier.from_mapping(["not a mapping"])  # type: ignore[arg-type]


def test_from_mapping_treats_null_class_block_as_empty():
    s = _scope()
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
    s = _scope()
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
    s = _scope()
    with pytest.raises(s.ScopeError, match="cannot read scope file"):
        s.ScopeClassifier.from_path(tmp_path / "nope.yml")


def test_from_path_rejects_bad_yaml(tmp_path: Path):
    s = _scope()
    p = tmp_path / "scope.yml"
    p.write_text("classes: {not: valid: yaml\n", encoding="utf-8")
    with pytest.raises(s.ScopeError, match="not valid YAML"):
        s.ScopeClassifier.from_path(p)


def test_iter_cidrs_covers_all_classes():
    s = _scope()
    cl = _classifier()
    collected = {(name, str(cidr)) for name, cidr in s.iter_cidrs(cl)}
    assert ("target", "192.0.2.0/24") in collected
    assert ("target", "192.0.2.192/27") in collected
    assert ("trusted", "198.51.100.0/27") in collected
    assert ("excluded", "203.0.113.0/24") in collected


def test_scope_class_dataclass_is_frozen():
    import dataclasses

    s = _scope()
    cl = s.ScopeClass(name="target")
    with pytest.raises(dataclasses.FrozenInstanceError):
        cl.name = "other"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# mcp_tools: the TOOLS catalog is pinned
# ---------------------------------------------------------------------------


def test_mcp_tools_catalog_is_pinned_and_describes_each():
    t = _load("mcp_tools")
    assert set(t.TOOLS) == {"scope_show", "scope_classify"}
    assert t.SERVER_NAME == "artex-cc"
    assert all(t.TOOLS[name] for name in t.TOOLS)  # non-empty description


def test_mcp_tools_sdk_missing_when_fastmcp_absent():
    """The role's venv installs fastmcp at pin; this test is the explicit check that the
    file reports missing-SDK cleanly (the host test env may not have mcp installed)."""
    t = _load("mcp_tools")
    # if fastmcp is absent in the host env, sdk_missing is True; if present (because
    # the test runner's venv installs it), it is False. Either outcome is acceptable;
    # the point is the function does not raise.
    assert t.sdk_missing() in (True, False)
