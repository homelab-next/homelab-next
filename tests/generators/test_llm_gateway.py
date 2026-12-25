# SPDX-License-Identifier: Apache-2.0
"""LLM gateway config generator: render, the locality rule, the audit of rendered files, the CLI
drift check, LiteLLM key provisioning (against a stdlib fake; no network) and the
product-neutral config of ADR-0038 (``gateway/gateway.json``: shape, refusals, audit)."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from homelabnext.cli import main as hnx
from homelabnext.generators import llm_gateway as gw
from homelabnext.schema_registry import validator

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "compose" / "lab-in-a-box" / "config" / "llm-gateway"
LAB_SPEC = LAB / "gateway.yml"
LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow test servers bind loopback only

#: the proxy config file and the per-deployment parameter key it renders
PROXY_CONFIG = "litellm/config.yaml"
DEPLOY_PARAMS = "litellm_params"

ROLES = {
    "version": 1,
    "roles": {
        "agent-local": {
            "tier": "large",
            "bindings": [{"backend": "svc:infer-a", "model_id": "example-27b"}],
            "fallback": "mdl:small-local",
        },
        "small-local": {
            "tier": "fast",
            "bindings": [{"backend": "svc:infer-b", "model_id": "example-4b"}],
            "limits": {"window_s": 3600, "max_requests": 120},
        },
        "cloud-reasoner": {
            "tier": "large",
            "bindings": [
                {"backend": "svc:cloud", "model_id": "example-cloud-1", "leaves_lab": True}
            ],
        },
    },
}


def spec_doc(**over):
    doc = {
        "roles": "roles.json",
        "master_key": "secret:llm-gateway/master-key",
        "database_url": "secret:llm-gateway/database-url",
        "backends": {
            "svc:infer-a": {"locality": "local", "port": 8000},
            "svc:infer-b": {"locality": "local", "port": 8000},
            "svc:cloud": {
                "locality": "cloud",
                "provider": "anthropic",
                "api_key": "secret:llm-gateway/anthropic-api-key",
            },
        },
        "keys": [
            {
                "name": "local-agent",
                "key": "secret:llm-gateway/key-local-agent",
                "roles": ["mdl:agent-local"],
                "data_tier": "local-only",
            },
            {
                "name": "cloud-tool",
                "key": "secret:llm-gateway/key-cloud-tool",
                "roles": ["mdl:cloud-reasoner"],
                "data_tier": "cloud-allowed",
                "limits": {"window_s": 60, "max_requests": 10},
            },
        ],
    }
    doc.update(over)
    return doc


def make_spec(tmp_path, roles=None, **over):
    (tmp_path / "roles.json").write_text(json.dumps(roles or ROLES))
    path = tmp_path / "gateway.yml"
    path.write_text(yaml.safe_dump(spec_doc(**over)))
    return path


# --- render --------------------------------------------------------------------------------------


def test_render_the_gateway_from_one_spec(tmp_path):
    files = gw.render_file(make_spec(tmp_path))
    assert sorted(files) == [  # LiteLLM, and the neutral config of ADR-0038 beside it
        "gateway/.hnx-generated",
        "gateway/gateway.json",
        "litellm/config.yaml",
        "litellm/keys.json",
    ]
    lt = yaml.safe_load(files[PROXY_CONFIG])
    names = {d["model_name"]: d[DEPLOY_PARAMS] for d in lt["model_list"]}
    assert sorted(names) == ["agent-local", "cloud-reasoner", "small-local"]  # role = alias
    assert names["agent-local"]["model"] == "openai/example-27b"
    want = "http://infer-a.svc.example.internal:8000/v1"  # no-raw-endpoint: allow rendered alias
    assert names["agent-local"]["api_base"] == want
    assert names["cloud-reasoner"]["model"] == "anthropic/example-cloud-1"
    assert names["small-local"]["rpm"] == 2  # 120 per hour, as a per-minute share rounded down
    assert lt["router_settings"]["fallbacks"] == [{"agent-local": ["small-local"]}]
    assert lt["router_settings"]["enable_pre_call_checks"] is True
    assert lt["general_settings"]["database_url"].startswith("os.environ/HNX_SECRET_")
    keys = {k["key_alias"]: k for k in json.loads(files["litellm/keys.json"])["keys"]}
    assert keys["local-agent"]["models"] == ["agent-local", "small-local"]
    assert keys["cloud-tool"]["rpm_limit"] == 10
    assert keys["local-agent"]["key_env"] == "HNX_SECRET_LLM_GATEWAY_KEY_LOCAL_AGENT"


def test_render_is_deterministic(tmp_path):
    p = make_spec(tmp_path)
    assert gw.render_file(p) == gw.render_file(p)


def test_no_secret_value_or_literal_in_the_output(tmp_path):
    text = "".join(gw.render_file(make_spec(tmp_path)).values())
    assert "secret:" not in text  # references are mapped to their environment variables


def test_agent_profiles_become_one_key_each_and_their_tier_binds_the_role():
    spec = gw.load_spec(LAB_SPEC)
    by_owner = {k.owner: k for k in spec.keys if k.owner}
    assert set(by_owner) == {"profile:responder", "profile:reader"}
    assert by_owner["profile:reader"].secret == "secret:llm-gateway/key-reader"
    assert spec.local_only["main-reasoner"] == "profile:responder is data_tier local-only"


# --- the locality rule: fails on a bad input, passes on the examples ----------------------------


def test_the_lab_spec_and_its_committed_output_pass():
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(LAB), "--check"]) == 0


def test_local_only_role_falling_back_to_cloud_is_refused(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["fallback"] = "mdl:cloud-reasoner"
    with pytest.raises(gw.GatewaySpecError) as ei:
        gw.render_file(make_spec(tmp_path, roles))
    msg = str(ei.value)
    assert "mdl:agent-local is local-only (key local-agent is data_tier local-only)" in msg
    assert "falls back to mdl:cloud-reasoner, which binds cloud backend svc:cloud" in msg


def test_local_only_role_bound_to_cloud_is_refused(tmp_path):
    keys = spec_doc()["keys"] + [
        {
            "name": "private",
            "key": "secret:llm-gateway/key-private",
            "roles": ["mdl:cloud-reasoner"],
            "data_tier": "local-only",
        }
    ]
    with pytest.raises(gw.GatewaySpecError, match="binds cloud backend svc:cloud"):
        gw.render_file(make_spec(tmp_path, keys=keys))


def test_an_agent_role_may_not_fall_back_across_providers_even_cloud_allowed(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["cloud-reasoner"]["fallback"] = "mdl:small-local"
    prof = {
        "id": "profile:researcher",
        "model_role": "mdl:cloud-reasoner",
        "data_tier": "cloud-allowed",
    }
    (tmp_path / "profile.researcher.json").write_text(json.dumps(prof))
    with pytest.raises(gw.GatewaySpecError, match="falls back across providers to mdl:small-local"):
        gw.render_file(make_spec(tmp_path, roles, profiles=["profile.*.json"]))


def test_render_reports_an_unreadable_profile_as_unreadable_input(tmp_path, capsys):
    """A profile that is not JSON used to escape the CLI as a traceback."""
    (tmp_path / "profile.broken.json").write_text("{not json")
    spec = make_spec(tmp_path, profiles=["profile.*.json"])
    assert hnx(["gen", "gateway", "render", str(spec), str(tmp_path / "out")]) == 2
    assert "gateway: cannot read spec" in capsys.readouterr().err


def test_a_non_agent_cloud_role_may_fall_back_to_local(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["cloud-reasoner"]["fallback"] = "mdl:small-local"
    files = gw.render_file(make_spec(tmp_path, roles))  # cloud-tool is no agent: allowed
    lt = yaml.safe_load(files["litellm/config.yaml"])
    assert {"cloud-reasoner": ["small-local"]} in lt["router_settings"]["fallbacks"]


@pytest.mark.parametrize(
    "over, words",
    [
        ({"master_key": "sk-fake-literal-master-key"}, "master_key: must be a secret:"),
        ({"backends": {"svc:infer-a": {"locality": "local", "port": 8000}}}, "backends does not"),
        ({"local_only": ["not-a-role"]}, "is not an mdl: role id"),
        ({"surprise": 1}, "unknown key 'surprise'"),
        ({"database_url": "secret:db\nx"}, "control characters"),
    ],
)
def test_spec_errors_are_reported(tmp_path, over, words):
    with pytest.raises(gw.GatewaySpecError, match=words):
        gw.render_file(make_spec(tmp_path, **over))


# --- locality is where a backend is, not what the spec calls it ---------------------------------

SELF_DECLARED = {"locality": "local", "host": "api.example.com", "port": 443, "scheme": "https"}


def test_a_self_declared_local_backend_is_refused(tmp_path):
    backends = spec_doc()["backends"] | {"svc:infer-a": SELF_DECLARED}
    with pytest.raises(gw.GatewaySpecError) as ei:
        gw.render_file(make_spec(tmp_path, backends=backends))
    assert "backends.svc:infer-a: locality local is not self-declared: api.example.com" in str(
        ei.value
    )


def test_a_local_host_under_the_service_domain_is_accepted(tmp_path):
    host = {"locality": "local", "host": "gpu-box.svc.example.internal", "port": 8000}
    files = gw.render_file(
        make_spec(tmp_path, backends=spec_doc()["backends"] | {"svc:infer-a": host})
    )
    lt = yaml.safe_load(files["litellm/config.yaml"])
    bases = {d["litellm_params"].get("api_base") for d in lt["model_list"]}
    assert "http://gpu-box.svc.example.internal:8000/v1" in bases  # no-raw-endpoint: allow alias


def registry_with(tmp_path, zone_name):
    doc = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())
    doc["zones"][zone_name] = doc["zones"].pop("compute")
    for h in doc["hosts"].values():
        if h["zone"] == "compute":
            h["zone"] = zone_name
    for s in doc["services"].values():
        s["clients"] = [zone_name if c == "compute" else c for c in s.get("clients", [])]
    (tmp_path / "registry.yml").write_text(yaml.safe_dump(doc))
    return "registry.yml"


def test_a_registry_service_in_a_cloud_zone_is_not_local(tmp_path):
    backends = spec_doc()["backends"] | {"svc:inference": {"locality": "local"}}
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:inference"
    reg = registry_with(tmp_path, "cloud")
    with pytest.raises(
        gw.GatewaySpecError, match="registry service inference is not in a lab zone"
    ):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))
    reg = registry_with(tmp_path, "compute")
    files = gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))
    assert "inference.svc.example.internal" in files["litellm/config.yaml"]


def test_a_primary_alias_host_meets_the_registry_s_locality_check(tmp_path):
    # the alias names the registry service: a self-declared host may not skip its zone check
    doc = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())
    port = doc["services"]["inference"]["port"]
    backends = spec_doc()["backends"] | {
        "svc:llm-alias": {
            "locality": "local",
            "host": "inference.svc.example.internal",
            "port": port,
        }
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-alias"
    reg = registry_with(tmp_path, "cloud")
    with pytest.raises(
        gw.GatewaySpecError, match=r"registry service inference .*is not in a lab zone"
    ):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))
    reg = registry_with(tmp_path, "compute")
    gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


def test_a_primary_alias_host_with_another_scheme_is_refused(tmp_path):
    doc = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())
    svc = doc["services"]["inference"]
    other = "http" if svc.get("tls", "none") != "none" or svc["protocol"] == "https" else "https"
    backends = spec_doc()["backends"] | {
        "svc:llm-alias": {
            "locality": "local",
            "host": "inference.svc.example.internal",
            "port": svc["port"],
            "scheme": other,
        }
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-alias"
    reg = registry_with(tmp_path, "compute")
    with pytest.raises(gw.GatewaySpecError, match=f"scheme {other} is not registry service"):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


def test_a_cloud_api_domain_named_as_the_lab_domain_is_refused(tmp_path):
    # the spec's own domain cannot make a provider's API internal (review of #32)
    host = {"locality": "local", "host": "x.api.anthropic.com", "port": 443, "scheme": "https"}
    backends = spec_doc()["backends"] | {"svc:infer-a": host}
    with pytest.raises(gw.GatewaySpecError, match="under a model provider's API domain"):
        gw.render_file(
            make_spec(tmp_path, backends=backends, domain="anthropic.com", svc_label="api")
        )


def test_audit_counts_a_host_under_a_cloud_api_domain_as_cloud(tmp_path):
    spec = dataclasses.replace(
        gw.load_spec(make_spec(tmp_path)), service_domain="api.anthropic.com"
    )
    assert not gw.internal_host(spec, "x.api.anthropic.com")


def registry_with_candidate(tmp_path, tier):
    """The example registry plus an inference row of standing ``tier`` named
    ``inference-candidate`` (ADR-0039)."""
    doc = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())
    row = copy.deepcopy(doc["services"]["inference"])
    row.pop("env_var", None)
    row.pop("mcp", None)
    row.pop("status_sources", None)
    row.pop("public_hostname", None)
    row["port"] = row["port"] + 1
    row["standing"] = {"tier": tier, "until": "2027-01-31", "why": "a candidate engine"}
    doc["services"]["inference-candidate"] = row
    (tmp_path / "registry.yml").write_text(yaml.safe_dump(doc))
    return "registry.yml"


@pytest.mark.parametrize("tier", ["eval", "retiring", "legacy"])
def test_a_gateway_backend_naming_a_non_primary_row_is_refused(tmp_path, tier):
    backends = spec_doc()["backends"] | {"svc:inference-candidate": {"locality": "local"}}
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:inference-candidate"
    reg = registry_with_candidate(tmp_path, tier)
    with pytest.raises(gw.GatewaySpecError, match=f"inference-candidate is an? {tier} row"):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


@pytest.mark.parametrize("tier", ["eval", "retiring"])
def test_a_backend_of_another_name_may_not_reach_a_non_primary_row_by_its_host(tmp_path, tier):
    reg = registry_with_candidate(tmp_path, tier)
    doc = yaml.safe_load((tmp_path / reg).read_text())
    row = doc["services"]["inference-candidate"]
    host = f"inference-candidate.{doc['lab']['svc_label']}.{doc['lab']['domain']}"
    backends = spec_doc()["backends"] | {
        "svc:llm-shadow": {"locality": "local", "host": host, "port": row["port"]}
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-shadow"
    with pytest.raises(gw.GatewaySpecError, match=f"host {host} is an? {tier} row's record"):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


@pytest.mark.parametrize("kind", ["capability", "row"])
def test_a_self_declared_host_naming_a_registry_row_or_capability_is_refused(tmp_path, kind):
    reg = registry_with_candidate(tmp_path, "eval")
    services = yaml.safe_load((tmp_path / reg).read_text())["services"]
    caps = {v["capability"] for v in services.values()}
    # a primary row named apart from its capability: its name and its capability are both
    # registry names that no record of this form answers by
    row, svc = next((k, v) for k, v in services.items() if k not in caps and "standing" not in v)
    label = svc["capability"] if kind == "capability" else row
    host = f"{label}.extra.svc.example.internal"
    backends = spec_doc()["backends"] | {
        "svc:llm-shadow": {"locality": "local", "host": host, "port": 9}
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-shadow"
    words = f"names registry {kind} {label} but is not a capability's primary alias"
    with pytest.raises(gw.GatewaySpecError, match=re.escape(words)):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


def test_the_primary_alias_with_a_candidate_s_port_is_refused(tmp_path):
    # a candidate engine shares the primary's host; the alias with its port reaches it
    reg = registry_with_candidate(tmp_path, "eval")
    doc = yaml.safe_load((tmp_path / reg).read_text())
    port = doc["services"]["inference-candidate"]["port"]
    backends = spec_doc()["backends"] | {
        "svc:llm-shadow": {
            "locality": "local",
            "host": "inference.svc.example.internal",
            "port": port,
        }
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-shadow"
    with pytest.raises(gw.GatewaySpecError, match=r"is not registry service inference's port"):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


def test_a_made_up_name_under_a_non_primary_row_s_record_is_refused(tmp_path):
    reg = registry_with_candidate(tmp_path, "eval")
    host = "x.inference-candidate.svc.example.internal"
    backends = spec_doc()["backends"] | {
        "svc:llm-shadow": {"locality": "local", "host": host, "port": 9}
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-shadow"
    with pytest.raises(gw.GatewaySpecError, match=f"host {re.escape(host)} is under an eval row"):
        gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))


def test_a_backend_with_no_host_is_held_to_its_default_alias(tmp_path):
    # a backend named after a capability (not a row) defaults to that capability's alias: the
    # primary's port only
    reg = registry_with_candidate(tmp_path, "eval")
    doc = yaml.safe_load((tmp_path / reg).read_text())
    caps = {v["capability"] for v in doc["services"].values()}
    _row, svc = next(
        (k, v) for k, v in doc["services"].items() if k not in caps and "standing" not in v
    )
    cap = svc["capability"]
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = f"svc:{cap}"
    for port, ok in ((svc["port"] + 1, False), (svc["port"], True)):
        backends = spec_doc()["backends"] | {f"svc:{cap}": {"locality": "local", "port": port}}
        spec = make_spec(tmp_path, roles, registry=reg, backends=backends)
        if ok:
            gw.render_file(spec)
        else:
            with pytest.raises(gw.GatewaySpecError, match=r"is not registry service \S+'s port"):
                gw.render_file(spec)


def test_a_self_declared_host_at_a_capability_s_primary_alias_is_accepted(tmp_path):
    reg = registry_with_candidate(tmp_path, "eval")
    doc = yaml.safe_load((tmp_path / reg).read_text())
    host = f"inference.{doc['lab']['svc_label']}.{doc['lab']['domain']}"
    port = doc["services"]["inference"]["port"]
    backends = spec_doc()["backends"] | {
        "svc:llm-main": {"locality": "local", "host": host, "port": port}
    }
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["bindings"][0]["backend"] = "svc:llm-main"
    files = gw.render_file(make_spec(tmp_path, roles, registry=reg, backends=backends))
    assert host in files[PROXY_CONFIG]


def test_a_spec_domain_that_differs_from_the_registry_is_refused(tmp_path):
    reg = registry_with(tmp_path, "compute")
    with pytest.raises(gw.GatewaySpecError, match="differs from the registry's"):
        gw.render_file(make_spec(tmp_path, registry=reg, domain="elsewhere.example"))


@pytest.mark.static
def test_audit_refuses_a_self_declared_local_backend():
    spec, files = lab_files()
    bad = dataclasses.replace(spec.backends["inference-small"], host="api.example.com", port=443)
    spec.backends["inference-small"] = bad
    doc = yaml.safe_load(files["litellm/config.yaml"])
    for d in doc["model_list"]:
        if d["model_name"] == "fast-classifier":
            url = "https://api.example.com:443/v1"  # no-raw-endpoint: allow a cloud host in a test
            d["litellm_params"]["api_base"] = url
    files["litellm/config.yaml"] = yaml.safe_dump(doc)
    problems = "\n".join(gw.audit(files, spec))
    assert "backend svc:inference-small is declared local but api.example.com" in problems
    assert (
        "fast-classifier (profile:reader is data_tier local-only) has a cloud deployment"
        in problems
    )


# --- no second gateway (ADR-0022, amended 2026-10-31) ---------------------------------------------


def test_a_spec_with_a_bifrost_block_is_refused(tmp_path):
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.render_file(make_spec(tmp_path, bifrost={"data_dir": "/app/data"}))
    assert any("bifrost" in p for p in exc.value.problems), exc.value.problems


def test_two_cloud_backends_of_one_provider_render_as_two_deployments(tmp_path):
    # refused only while a second gateway kept one provider per name; the proxy keeps each apart
    roles = copy.deepcopy(ROLES)
    roles["roles"]["second-cloud"] = {
        "tier": "large",
        "bindings": [{"backend": "svc:cloud-b", "model_id": "example-cloud-2", "leaves_lab": True}],
    }
    backends = spec_doc()["backends"] | {
        "svc:cloud-b": {
            "locality": "cloud",
            "provider": "anthropic",
            "api_key": "secret:llm-gateway/anthropic-team-b",
        }
    }
    files = gw.render_file(make_spec(tmp_path, roles, backends=backends))
    lt = yaml.safe_load(files[PROXY_CONFIG])
    by_role = {d["model_name"]: d[DEPLOY_PARAMS] for d in lt["model_list"]}
    assert by_role["second-cloud"]["model"] == "anthropic/example-cloud-2"
    assert by_role["cloud-reasoner"]["model"] == "anthropic/example-cloud-1"
    assert by_role["second-cloud"]["api_key"] != by_role["cloud-reasoner"]["api_key"]


def test_a_role_bound_twice_on_one_backend_renders_both_bindings(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["bindings"].append(
        {"backend": "svc:infer-b", "model_id": "small-model-alt"}
    )
    files = gw.render_file(make_spec(tmp_path, roles))
    lt = yaml.safe_load(files[PROXY_CONFIG])
    models = [
        d[DEPLOY_PARAMS]["model"] for d in lt["model_list"] if d["model_name"] == "small-local"
    ]
    assert len(models) == 2 and models[1] == "openai/small-model-alt"


# --- binding priority: failover by position, or balanced by equal priority ----------------------


def _three_backends(prios):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["bindings"] = [
        {
            "backend": "svc:infer-b",
            "model_id": f"m{i}",
            **({"priority": p} if p is not None else {}),
        }
        for i, p in enumerate(prios)
    ]
    roles["roles"]["small-local"].pop("limits")
    return roles


def _orders(tmp_path, roles):
    lt = yaml.safe_load(gw.render_file(make_spec(tmp_path, roles))[PROXY_CONFIG])
    return [d[DEPLOY_PARAMS]["order"] for d in lt["model_list"] if d["model_name"] == "small-local"]


def test_bindings_without_priority_keep_their_position_as_order(tmp_path):
    assert _orders(tmp_path, _three_backends([None, None, None])) == [1, 2, 3]
    (tmp_path / "z").mkdir()
    assert _orders(tmp_path / "z", _three_backends([0, 0, 0])) == [1, 2, 3]


def test_equal_priority_renders_equal_order_and_a_lower_tier_stays_first(tmp_path):
    assert _orders(tmp_path, _three_backends([1, 1, 1])) == [1, 1, 1]
    (tmp_path / "b").mkdir()
    assert _orders(tmp_path / "b", _three_backends([2, 1, 1])) == [1, 1, 2]


def test_a_balanced_group_still_splits_the_limits_one_nth_each(tmp_path):
    roles = _three_backends([1, 1, 1])
    roles["roles"]["small-local"]["limits"] = {"window_s": 60, "max_requests": 30}
    lt = yaml.safe_load(gw.render_file(make_spec(tmp_path, roles))[PROXY_CONFIG])
    rpms = [d[DEPLOY_PARAMS]["rpm"] for d in lt["model_list"] if d["model_name"] == "small-local"]
    assert rpms == [10, 10, 10]


def test_the_neutral_config_carries_priority_only_for_a_role_that_sets_it(tmp_path):
    def deployments(roles):
        files = gw.render_file(make_spec(tmp_path, roles))
        return json.loads(files["gateway/gateway.json"])["roles"]["small-local"]["deployments"]

    assert all("priority" not in d for d in deployments(_three_backends([None, None, None])))
    (tmp_path / "p").mkdir()
    out = gw.render_file(make_spec(tmp_path / "p", _three_backends([2, 1, 1])))
    got = json.loads(out["gateway/gateway.json"])["roles"]["small-local"]["deployments"]
    assert [d["priority"] for d in got] == [1, 1, 2]  # the loader sorts by priority, ties stable


def test_a_role_with_some_priorities_and_not_others_is_refused(tmp_path):
    with pytest.raises(gw.GatewaySpecError) as e:
        gw.render_file(make_spec(tmp_path, _three_backends([1, None, 1])))
    assert "have no priority while others do" in "\n".join(e.value.problems)


def test_the_schema_accepts_priority_and_refuses_a_non_integer_or_negative_one():
    from homelabnext.registry.models import schema_problems

    doc = copy.deepcopy(ROLES)
    assert not schema_problems(doc)
    doc["roles"]["small-local"]["bindings"][0]["priority"] = 2
    assert not schema_problems(doc)
    for bad in (-1, 1.5, "1"):
        doc["roles"]["small-local"]["bindings"][0]["priority"] = bad
        assert schema_problems(doc), bad


# --- a backend's declared context window --------------------------------------------------------


def _with_window(window):
    backends = copy.deepcopy(spec_doc()["backends"])
    backends["svc:infer-b"]["context_tokens"] = window
    return backends


def test_a_declared_window_is_on_that_backend_s_deployments_only_and_audited(tmp_path):
    spec = make_spec(tmp_path, backends=_with_window(131072))
    doc = json.loads(gw.render_file(spec)["gateway/gateway.json"])
    seen = {
        d["backend"]: d.get("max_context_tokens")
        for r in doc["roles"].values()
        for d in r["deployments"]
    }
    assert seen["infer-b"] == 131072
    assert all(v is None for k, v in seen.items() if k != "infer-b")
    loaded = gw.load_spec(spec)
    assert not gw._neutral_spec_problems(doc, loaded)
    for d in [d for r in doc["roles"].values() for d in r["deployments"]]:
        d.pop("max_context_tokens", None)
    assert "max_context_tokens must be 131072" in "\n".join(gw._neutral_spec_problems(doc, loaded))


@pytest.mark.parametrize("window", [0, -1, "131072", 1.5, True, None])
def test_a_window_that_is_not_a_whole_number_of_tokens_is_refused(tmp_path, window):
    with pytest.raises(gw.GatewaySpecError) as e:
        gw.render_file(make_spec(tmp_path, backends=_with_window(window)))
    assert "context_tokens" in "\n".join(e.value.problems)


# --- a key's thinking budget --------------------------------------------------------------------


def _budget_over(budget=4000, switch=True, backends=("svc:infer-a",)):
    doc = copy.deepcopy(spec_doc())
    for b in backends:
        doc["backends"][b]["thinking_budget"] = switch
    if budget is not None:
        doc["keys"][0]["thinking_budget_tokens"] = budget
    return {"backends": doc["backends"], "keys": doc["keys"]}


def test_a_thinking_budget_is_rendered_on_its_key_and_backend_only_and_audited(tmp_path):
    spec = make_spec(tmp_path, **_budget_over())
    doc = json.loads(gw.render_file(spec)["gateway/gateway.json"])
    assert validator("platform", "gateway_config.schema.json").is_valid(doc)
    budgets = {k["alias"]: k.get("thinking_budget_tokens") for k in doc["keys"]}
    assert budgets == {"cloud-tool": None, "local-agent": 4000}
    switched = {
        d["backend"]: d.get("thinking_budget")
        for r in doc["roles"].values()
        for d in r["deployments"]
    }
    assert switched["infer-a"] is True
    assert all(v is None for k, v in switched.items() if k != "infer-a")
    loaded = gw.load_spec(spec)
    assert not gw._neutral_spec_problems(doc, loaded)
    for k in doc["keys"]:
        k.pop("thinking_budget_tokens", None)
    for d in [d for r in doc["roles"].values() for d in r["deployments"]]:
        d.pop("thinking_budget", None)
    found = "\n".join(gw._neutral_spec_problems(doc, loaded))
    assert "key local-agent: thinking_budget_tokens must be 4000" in found
    assert "thinking_budget must be true" in found


def test_a_spec_without_a_thinking_budget_renders_without_the_fields(tmp_path):
    plain = gw.render_file(make_spec(tmp_path))["gateway/gateway.json"]
    assert "thinking_budget" not in plain


@pytest.mark.parametrize(
    "over, want",
    [
        (_budget_over(budget=0), "at least 1"),
        (_budget_over(budget=-5), "at least 1"),
        (_budget_over(budget="4000"), "at least 1"),
        (_budget_over(budget=1.5), "at least 1"),
        (_budget_over(budget=True), "at least 1"),
        (_budget_over(switch="yes"), "thinking_budget must be true or false"),
        (_budget_over(switch=False), "would never be sent"),
        (_budget_over(backends=("svc:cloud",)), "thinking_budget is for a local backend"),
    ],
)
def test_a_thinking_budget_that_cannot_work_is_refused(tmp_path, over, want):
    with pytest.raises(gw.GatewaySpecError) as e:
        gw.render_file(make_spec(tmp_path, **over))
    assert want in "\n".join(e.value.problems)


def test_a_thinking_budget_is_below_the_role_s_context(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["agent-local"]["max_context_tokens"] = 4000
    with pytest.raises(gw.GatewaySpecError) as e:
        gw.render_file(make_spec(tmp_path, roles=roles, **_budget_over(budget=4000)))
    assert "must be below mdl:agent-local's max_context_tokens 4000" in "\n".join(e.value.problems)


# --- one secret, one credential ------------------------------------------------------------------


def with_extra_key(ref):
    return spec_doc()["keys"] + [
        {"name": "batch", "key": ref, "roles": ["mdl:cloud-reasoner"], "data_tier": "cloud-allowed"}
    ]


@pytest.mark.parametrize(
    "over, words",
    [
        # distinct references, one environment variable: HNX_SECRET_LLM_GATEWAY_KEY_LOCAL_AGENT
        (
            {"keys": with_extra_key("secret:llm-gateway/key.local-agent")},
            "are all delivered in HNX_SECRET_LLM_GATEWAY_KEY_LOCAL_AGENT",
        ),
        (
            {"keys": with_extra_key("secret:llm-gateway/key-local-agent")},
            "key local-agent and key batch use the same secret secret:llm-gateway/key-local-agent",
        ),
        (
            {"keys": with_extra_key("secret:llm-gateway/master-key")},
            "key batch and master_key use the same secret",
        ),
        (
            {"keys": with_extra_key("secret:llm-gateway/database_url")},
            "are all delivered in HNX_SECRET_LLM_GATEWAY_DATABASE_URL",
        ),
        (
            {"keys": with_extra_key("secret:llm-gateway/anthropic-api-key")},
            "the upstream key of backend svc:cloud",
        ),
        ({"database_url": "secret:llm-gateway/master-key"}, "master_key and database_url use"),
    ],
)
def test_a_secret_serves_exactly_one_credential(tmp_path, over, words):
    with pytest.raises(gw.GatewaySpecError) as ei:
        gw.render_file(make_spec(tmp_path, **over))
    assert words in str(ei.value)


@pytest.mark.static
def test_an_agent_profile_key_may_not_be_reused_by_a_spec_key():
    doc = yaml.safe_load(LAB_SPEC.read_text())
    doc["keys"].append(
        {
            "name": "cloud-batch",
            "key": "secret:llm-gateway/key.reader",  # the reader agent's variable
            "roles": ["mdl:main-reasoner"],
            "data_tier": "cloud-allowed",
        }
    )
    with pytest.raises(gw.GatewaySpecError, match="HNX_SECRET_LLM_GATEWAY_KEY_READER"):
        gw.spec_from_dict(doc, base=LAB_SPEC.parent)


# --- limits are enforced as declared or tighter, never looser -----------------------------------


def with_limits(limits):
    keys = spec_doc()["keys"]
    keys[1] = dict(keys[1], limits=limits)
    return keys


@pytest.mark.parametrize(
    "limits, words",
    [
        ({"window_s": 3600, "max_requests": 0}, "0 would read as unlimited"),
        ({"window_s": 3600, "max_requests": 1}, "cannot be a per-minute limit"),  # was 1 rpm
        ({"window_s": 10, "max_requests": 5}, "cannot be a per-minute limit"),  # was 30 rpm
        ({"window_s": 90, "max_requests": 3}, "cannot be a per-minute limit"),
        ({"window_s": 60, "max_requests": "3"}, "must be a whole number"),
        ({"window_s": 60, "max_requests": 2.5}, "must be a whole number"),
        ({"window_s": 60, "max_tokens": True}, "must be a whole number"),
        ({"window_s": 0.5, "max_requests": 3}, "window_s must be a whole number of seconds"),
        ({"window_s": 60}, "limits needs max_requests, max_tokens or max_cost"),
    ],
)
def test_a_key_limit_that_would_render_looser_is_refused(tmp_path, limits, words):
    with pytest.raises(gw.GatewaySpecError, match=words):
        gw.render_file(make_spec(tmp_path, keys=with_limits(limits)))


def test_a_role_limit_that_would_render_looser_is_refused(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["limits"] = {"window_s": 3600, "max_requests": 1}
    with pytest.raises(gw.GatewaySpecError, match=r"mdl:small-local: limits\.max_requests 1 per"):
        gw.render_file(make_spec(tmp_path, roles))


def _two_binding_roles(limits):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["bindings"].append(
        dict(roles["roles"]["small-local"]["bindings"][0], backend="svc:infer-a")
    )
    roles["roles"]["small-local"]["limits"] = limits
    return roles


def test_a_role_limit_is_split_over_its_proxy_deployments(tmp_path):
    """The proxy limits each deployment and moves an over-limit request to the next one, so the
    role's declared figure is shared out: the sum over its deployments is never above it."""
    limits = {"window_s": 60, "max_requests": 7, "max_tokens": 1001, "max_cost": 3.0}
    files = gw.render_file(make_spec(tmp_path, _two_binding_roles(limits)))
    lt = yaml.safe_load(files[PROXY_CONFIG])
    deps = [d[DEPLOY_PARAMS] for d in lt["model_list"] if d["model_name"] == "small-local"]
    assert len(deps) == 2
    assert sum(d["rpm"] for d in deps) <= 7 and [d["rpm"] for d in deps] == [3, 3]
    assert sum(d["tpm"] for d in deps) <= 1001
    assert sum(d["max_budget"] for d in deps) <= 3.0


def test_a_role_limit_too_small_to_split_over_its_bindings_is_refused(tmp_path):
    roles = _two_binding_roles({"window_s": 60, "max_requests": 1})
    with pytest.raises(
        gw.GatewaySpecError, match=r"mdl:small-local: limits\.max_requests 1 per 60s is 1 a minute"
    ):
        gw.render_file(make_spec(tmp_path, roles))


def test_a_whole_minute_window_renders_its_exact_or_tighter_share(tmp_path):
    files = gw.render_file(
        make_spec(tmp_path, keys=with_limits({"window_s": 600, "max_requests": 25}))
    )
    keys = {k["key_alias"]: k for k in json.loads(files["litellm/keys.json"])["keys"]}
    assert keys["cloud-tool"]["rpm_limit"] == 2  # 25 per 10 min: 2 a minute, never 3


def test_duration_refuses_a_fraction_of_a_second():
    assert gw._duration(90) == "90s"
    with pytest.raises(gw.GatewaySpecError):
        gw._duration(0.5)


# --- audit of rendered files (what --check runs on disk) -----------------------------------------


def lab_files():
    spec = gw.load_spec(LAB_SPEC)
    return spec, dict(gw.render(spec))


def test_audit_passes_the_rendered_lab_config():
    spec, files = lab_files()
    assert gw.audit(files, spec) == []


@pytest.mark.static
def test_audit_catches_a_hand_added_cloud_fallback_in_litellm():
    spec, files = lab_files()
    doc = yaml.safe_load(files["litellm/config.yaml"])
    doc["model_list"].append(
        {"model_name": "cloud-x", "litellm_params": {"model": "anthropic/example-cloud-1"}}
    )
    doc["router_settings"]["fallbacks"] = [{"fast-classifier": ["cloud-x"]}]
    files["litellm/config.yaml"] = yaml.safe_dump(doc)
    problems = gw.audit(files, spec)
    assert problems[0] == (
        "litellm/config.yaml: fallbacks: fast-classifier "
        "(profile:reader is data_tier local-only) falls back to non-local cloud-x"
    )
    # the keys that call fast-classifier now reach cloud-x through the fallback (ADR-0033)
    assert problems[1:] and all(
        "reaches cloud-x, which has a cloud deployment at TLP ceiling clear" in p
        for p in problems[1:]
    ), problems


@pytest.mark.static
def test_audit_catches_a_cloud_deployment_and_a_default_fallback_in_litellm():
    spec, files = lab_files()
    doc = yaml.safe_load(files[PROXY_CONFIG])
    fast = next(m for m in doc["model_list"] if m["model_name"] == "fast-classifier")
    fast[DEPLOY_PARAMS]["api_base"] = "https://api.example.com/v1"
    doc["router_settings"]["default_fallbacks"] = ["elsewhere"]
    files[PROXY_CONFIG] = yaml.safe_dump(doc)
    problems = "\n".join(gw.audit(files, spec))
    assert (
        "fast-classifier (profile:reader is data_tier local-only) has a cloud deployment"
        in problems
    )
    assert "default_fallbacks names non-local elsewhere" in problems


def test_check_fails_on_a_tampered_output_dir_and_on_drift(tmp_path, capsys):
    out = tmp_path / "out"
    shutil.copytree(LAB, out)
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 0
    cfg = out / "litellm" / "config.yaml"
    doc = yaml.safe_load(cfg.read_text())
    doc["router_settings"]["context_window_fallbacks"] = [{"fast-classifier": ["x"]}]
    cfg.write_text(yaml.safe_dump(doc))
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 1
    err = capsys.readouterr().err
    assert "differs: litellm/config.yaml" in err
    assert "context_window_fallbacks: fast-classifier" in err


def test_render_writes_and_is_idempotent(tmp_path, capsys):
    spec = make_spec(tmp_path)
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 0
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 0
    assert "wrote 0, unchanged 4" in capsys.readouterr().out


def test_bad_spec_exits_1(tmp_path, capsys):
    spec = make_spec(tmp_path, master_key="literal")
    assert hnx(["gen", "gateway", "render", str(spec), str(tmp_path / "o")]) == 1
    assert "must be a secret" in capsys.readouterr().err


# --- provisioning LiteLLM keys (a stdlib fake of LiteLLM's key API) -----------------------------


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


class FakeKeyAPI:
    """LiteLLM's key store as it behaves: keys are kept by token (sha256 of an sk- value), aliases
    are unique, ``/key/update``'s ``key`` names the key to change (a value or its token), a
    deleted key stops authenticating, and ``/key/list`` pages (``page``, ``size``,
    ``total_pages``) and returns full objects, ``metadata`` included, on ``return_full_object``."""

    def __init__(self):
        self.keys: dict[str, dict] = {}  # token -> stored body (without the value)
        self.users: dict[str, dict] = {}  # user_id -> stored body
        self.calls: list[tuple[str, str]] = []
        api = self

        def token(k):
            return sha(k) if k.startswith("sk-") else k

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, status, out):
                data = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = urlsplit(self.path)
                api.calls.append((url.path, self.headers.get("Authorization", "")))
                q = parse_qs(url.query)
                if url.path == "/user/info":
                    uid = q.get("user_id", [""])[0]
                    if uid not in api.users:
                        return self.reply(404, {"detail": f"User {uid} not found"})
                    return self.reply(200, {"user_id": uid, "user_info": api.users[uid]})
                alias = q.get("key_alias", [None])[0]
                full = q.get("return_full_object", ["false"])[0] == "true"
                page, size = int(q.get("page", ["1"])[0]), int(q.get("size", ["10"])[0])
                rows = [
                    {"token": t, "key_alias": b["key_alias"]}
                    | ({"metadata": b.get("metadata") or {}} if full else {})
                    for t, b in api.keys.items()
                    if alias is None or b["key_alias"] == alias
                ]
                pages = max(1, -(-len(rows) // size))
                shown = rows[(page - 1) * size : page * size]
                self.reply(
                    200,
                    {
                        "keys": shown,
                        "total_count": len(rows),
                        "current_page": page,
                        "total_pages": pages,
                    },
                )

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                api.calls.append((self.path, self.headers.get("Authorization", "")))
                if self.path == "/key/generate":
                    t = token(body["key"])
                    if t in api.keys or any(
                        b["key_alias"] == body["key_alias"] for b in api.keys.values()
                    ):
                        return self.reply(400, {"error": {"message": "Key already exists"}})
                    api.keys[t] = {k: v for k, v in body.items() if k != "key"}
                    return self.reply(200, {"key": "sk-...", "key_alias": body["key_alias"]})
                if self.path == "/key/update":
                    t = token(body["key"])
                    if t not in api.keys:
                        return self.reply(404, {"error": {"message": "Key not found"}})
                    api.keys[t] |= {k: v for k, v in body.items() if k != "key"}
                    return self.reply(200, {"key_alias": api.keys[t]["key_alias"]})
                if self.path == "/user/new":
                    if body["user_id"] in api.users:
                        return self.reply(400, {"error": {"message": "user exists"}})
                    api.users[body["user_id"]] = dict(body)
                    return self.reply(200, {"user_id": body["user_id"]})
                if self.path == "/user/update":
                    if body["user_id"] not in api.users:
                        return self.reply(404, {"error": {"message": "user not found"}})
                    api.users[body["user_id"]] |= body
                    return self.reply(200, {"user_id": body["user_id"]})
                if self.path == "/key/delete":
                    gone = [token(k) for k in body["keys"] if api.keys.pop(token(k), None)]
                    return self.reply(200, {"deleted_keys": gone})
                self.reply(404, {"error": {"message": "no route"}})

        self.httpd = ThreadingHTTPServer((LOOPBACK, 0), H)
        self.url = f"http://{LOOPBACK}:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def valid(self, value):
        return sha(value) in self.keys


def lab_keys():
    doc = json.loads((LAB / "litellm" / "keys.json").read_text())
    return doc, {k["key_env"]: f"sk-fake-{k['key_alias']}" for k in doc["keys"]}


def test_provision_creates_then_updates_keys_from_the_environment():
    api = FakeKeyAPI()
    try:
        doc, env = lab_keys()
        lines = gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)
        assert len(lines) == 3 and all(": created (" in ln for ln in lines)
        lines = gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)  # idempotent
        assert all(": updated (" in ln for ln in lines)
        assert [p for p, _ in api.calls].count("/key/update") == 3
        assert {a for _, a in api.calls} == {"Bearer sk-fake-master"}
        assert api.keys[sha("sk-fake-conformance-throttle")]["rpm_limit"] == 3
        assert "key_env" not in api.keys[sha("sk-fake-agent-reader")]
        assert len(api.keys) == 3
    finally:
        api.httpd.shutdown()


def test_provision_rotates_a_changed_key_and_the_old_value_stops_working():
    api = FakeKeyAPI()
    try:
        doc, env = lab_keys()
        gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)
        reader_env = next(k["key_env"] for k in doc["keys"] if k["key_alias"] == "agent-reader")
        old, new = env[reader_env], "sk-fake-agent-reader-rotated"
        lines = gw.provision_litellm(
            doc, api.url, "sk-fake-master", environ=env | {reader_env: new}
        )
        assert "key agent-reader: rotated (fast-classifier)" in lines
        assert api.valid(new) and not api.valid(old)
        stored = api.keys[sha(new)]
        assert stored["key_alias"] == "agent-reader" and stored["models"] == ["fast-classifier"]
        assert len(api.keys) == 3  # nothing left behind under the alias
    finally:
        api.httpd.shutdown()


def test_provision_refuses_a_missing_key_and_plaintext_off_loopback():
    doc = {"keys": [{"key_alias": "a", "key_env": "HNX_SECRET_A", "models": ["m"]}]}
    with pytest.raises(gw.GatewaySpecError, match="HNX_SECRET_A is not set"):
        gw.provision_litellm(doc, f"http://{LOOPBACK}:9", "m", environ={})
    url = "http://gateway.example.internal:4000"  # no-raw-endpoint: allow refused, never called
    with pytest.raises(ValueError, match="plaintext"):
        gw.provision_litellm(doc, url, "m", environ={})


def test_provision_deletes_the_keys_of_profiles_removed_from_the_spec(monkeypatch):
    """A profile dropped from the spec loses its key: every key tagged with this gateway's name
    that the file no longer declares is deleted (over every /key/list page); a key nobody tagged
    is left alone and listed."""
    monkeypatch.setattr(gw, "_PAGE", 1)  # one key a page: the prune must follow total_pages
    api = FakeKeyAPI()
    try:
        doc, env = lab_keys()
        assert doc["managed_by"] == "lab-in-a-box"
        assert all(k["metadata"][gw.MANAGED] == "lab-in-a-box" for k in doc["keys"])
        gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)
        api.keys[sha("sk-fake-by-hand")] = {"key_alias": "by-hand", "metadata": {}}
        reader_env = next(k["key_env"] for k in doc["keys"] if k["key_alias"] == "agent-reader")
        fewer = doc | {"keys": [k for k in doc["keys"] if k["key_alias"] != "agent-reader"]}
        kept = gw.provision_litellm(fewer, api.url, "sk-fake-master", environ=env, prune=False)
        assert api.valid(env[reader_env]) and not any("deleted" in ln for ln in kept)
        dry = gw.provision_litellm(fewer, api.url, "sk-fake-master", environ=env, dry_run=True)
        assert "key agent-reader: would be deleted (no longer declared by lab-in-a-box)" in dry
        assert api.valid(env[reader_env]), "a dry run deleted a key"
        assert not [c for c, _ in api.calls[-6:] if c != "/key/list"], "a dry run wrote"
        seen = []
        lines = gw.provision_litellm(
            fewer, api.url, "sk-fake-master", environ=env, emit=seen.append
        )
        assert seen == lines
        assert "key agent-reader: deleted (no longer declared by lab-in-a-box)" in lines
        assert any("untagged key(s)" in ln and "by-hand" in ln for ln in lines)
        assert not api.valid(env[reader_env]), "a removed profile's key still works"
        assert api.valid("sk-fake-by-hand"), "an untagged key was deleted"
        assert len(api.keys) == 3
        again = gw.provision_litellm(fewer, api.url, "sk-fake-master", environ=env)
        assert not any(": deleted" in ln for ln in again)  # idempotent
    finally:
        api.httpd.shutdown()


@pytest.mark.static
def test_one_gateway_never_prunes_another_gateways_keys_and_an_empty_file_prunes_nothing():
    """Two gateway specs on one proxy: each prunes only keys tagged with its own name.  A keys
    file that declares nothing, or has no managed_by, deletes nothing; one that does not parse is
    refused."""
    api = FakeKeyAPI()
    try:
        lab, lab_env = lab_keys()
        ex = json.loads((ROOT / "examples/model-serving/gateway/litellm/keys.json").read_text())
        ex_env = {k["key_env"]: f"sk-fake-ex-{k['key_alias']}" for k in ex["keys"]}
        gw.provision_litellm(lab, api.url, "sk-m", environ=lab_env)
        lines = gw.provision_litellm(ex, api.url, "sk-m", environ=ex_env)
        assert not any("deleted" in ln for ln in lines), lines
        assert all(api.valid(lab_env[k["key_env"]]) for k in lab["keys"])
        empty = gw.provision_litellm(lab | {"keys": []}, api.url, "sk-m", environ={})
        assert any("prune refused" in ln for ln in empty)
        unnamed = {"keys": lab["keys"][:1]}
        assert any(
            "prune skipped" in ln
            for ln in gw.provision_litellm(unnamed, api.url, "sk-m", environ=lab_env)
        )
        assert len(api.keys) == 4  # nothing of either gateway was deleted
        for bad in ({"keys": "x"}, [], {"nokeys": 1}, {"keys": [{"key_env": "E"}]}):
            with pytest.raises(gw.GatewaySpecError, match="not an object with a list of keys"):
                gw.provision_litellm(bad, api.url, "sk-m", environ={})
    finally:
        api.httpd.shutdown()


def test_check_fails_a_key_without_the_managed_tag_or_with_a_duplicate_alias(tmp_path, capsys):
    out = tmp_path / "out"
    shutil.copytree(LAB, out)
    keys = out / "litellm" / "keys.json"
    on_disk = json.loads(keys.read_text())
    for k in on_disk["keys"]:
        k["metadata"].pop(gw.MANAGED)
    keys.write_text(json.dumps(on_disk, indent=2) + "\n")
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 1
    assert "keys.json: key agent-reader is not tagged metadata.hnx-managed='lab-in-a-box'" in (
        capsys.readouterr().err
    )
    doc, _ = lab_keys()
    assert gw._audit_keys(json.dumps(doc), "lab-in-a-box") == []
    untagged = json.loads(json.dumps(doc))
    del untagged["keys"][0]["metadata"][gw.MANAGED]
    (p,) = gw._audit_keys(json.dumps(untagged), "lab-in-a-box")
    assert "not tagged metadata.hnx-managed" in p
    other = json.loads(json.dumps(doc))
    other["keys"][0]["metadata"][gw.MANAGED] = True
    assert len(gw._audit_keys(json.dumps(other), "lab-in-a-box")) == 1
    twice = doc | {"keys": [doc["keys"][0], doc["keys"][0]]}
    assert gw._audit_keys(json.dumps(twice), "lab-in-a-box") == [
        f"key {doc['keys'][0]['key_alias']} is declared twice"
    ]
    assert gw._audit_keys(json.dumps(doc), "elsewhere")[0].startswith("managed_by is")
    assert gw._audit_keys("[]") == ["not a JSON object with a keys list"]


def test_a_spec_name_must_be_a_slug(tmp_path):
    spec = LAB_SPEC.read_text().replace("name: lab-in-a-box", "name: Lab In A Box")
    (tmp_path / "gateway.yml").write_text(spec)
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.spec_from_dict(yaml.safe_load(spec), base=LAB)
    assert any("must be a lower-case slug" in p for p in exc.value.problems)


# --- the telemetry reader (docs/orchestration-telemetry.md) ------------------------------------
ORCH = ROOT / "examples" / "llm-orchestrator-gateway"


def reader_keys():
    _, keys_json = gw.render_litellm(gw.load_spec(ORCH / "gateway.yml"))
    return json.loads(keys_json)


def test_the_reader_is_a_view_only_user_with_one_spend_log_key():
    spec = gw.load_spec(ORCH / "gateway.yml")
    doc = reader_keys()
    assert doc["users"] == [
        {
            "user_id": "hnx-telemetry-reader-llm-orchestrator-example",
            "user_role": "proxy_admin_viewer",
            "models": ["no-default-models"],
        }
    ]
    (key,) = [k for k in doc["keys"] if k["key_alias"] == "telemetry-reader"]
    assert key["key_env"] == "HNX_SECRET_LLM_GATEWAY_KEY_TELEMETRY_READER"
    assert key["allowed_routes"] == ["/spend/logs/v2"] and key["models"] == ["no-default-models"]
    assert key["user_id"] == doc["users"][0]["user_id"]
    assert key["metadata"][gw.MANAGED] == "llm-orchestrator-example"  # pruned like any key
    assert gw._audit_keys(json.dumps(doc), spec.name) == []
    # every other key stays a plain model key
    assert all("allowed_routes" not in k for k in doc["keys"] if k is not key)


@pytest.mark.parametrize(
    ("edit", "words"),
    [
        (
            lambda d: d["keys"][-1].update(allowed_routes=["/spend/logs/v2", "/key/generate"]),
            "only the",
        ),
        (lambda d: d["keys"][-1].update(models=[]), "only the telemetry reader"),
        (lambda d: d["keys"][0].update(allowed_routes=["/spend/logs/v2"]), "only the"),
        (lambda d: d["users"][0].update(user_role="proxy_admin"), "users: each user"),
        (lambda d: d["users"][0].update(models=[]), "users: each user"),
        (lambda d: d["users"].append({"user_id": "x", "user_role": "proxy_admin_viewer"}), "users"),
        (lambda d: d["keys"][-1].update(user_id="someone-else"), "a user of users"),
        (lambda d: d["keys"][-1].pop("user_id"), "a user of users"),
        (lambda d: d["keys"][-1].update(key_type="llm_api"), "key_type widens"),
        (lambda d: d["keys"][-1].update(team_id="t"), "team_id widens"),
        (lambda d: d["keys"][-1].update(rpm_limit=1), "only the telemetry reader"),
        (lambda d: d["keys"][0].update(key_type="management"), "key_type widens"),
        (lambda d: d["keys"][0].update(permissions={"get_spend_routes": True}), "permissions"),
        (lambda d: d["keys"][0].update(models=["all-proxy-models"]), "names every model"),
        (lambda d: d["keys"][0].update(key_alias="telemetry-reader"), "only the telemetry"),
        (lambda d: d.update(users={}), "users: each user"),
    ],
)
def test_the_audit_refuses_a_reader_that_could_do_more(edit, words):
    doc = reader_keys()
    assert doc["keys"][-1]["key_alias"] == "telemetry-reader"
    edit(doc)
    problems = gw._audit_keys(json.dumps(doc), "llm-orchestrator-example")
    assert any(words in p for p in problems), problems


@pytest.mark.parametrize(
    ("block", "words"),
    [
        ({"key": "plain"}, "telemetry_reader.key"),
        ({"key": "secret:llm-gateway/key-telemetry-reader", "x": 1}, "telemetry_reader takes key"),
        ("secret:llm-gateway/key-telemetry-reader", "telemetry_reader takes key"),
        ({"key": "secret:llm-gateway/key-home-vllm-a"}, "use the same secret"),
        ({"key": "secret:llm-gateway/master-key"}, "use the same secret"),
    ],
)
def test_a_bad_reader_block_is_a_spec_error(tmp_path, block, words):
    d = tmp_path / "s"
    shutil.copytree(ORCH, d, ignore=shutil.ignore_patterns("gateway"))
    doc = yaml.safe_load((d / "gateway.yml").read_text(encoding="utf-8"))
    doc["telemetry_reader"] = block
    (d / "gateway.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.load_spec(d / "gateway.yml")
    assert any(words in p for p in exc.value.problems), exc.value.problems


def test_a_key_named_like_the_reader_is_refused(tmp_path):
    d = tmp_path / "s"
    shutil.copytree(ORCH, d, ignore=shutil.ignore_patterns("gateway"))
    doc = yaml.safe_load((d / "gateway.yml").read_text(encoding="utf-8"))
    doc["keys"][0]["name"] = "telemetry-reader"
    (d / "gateway.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.load_spec(d / "gateway.yml")
    assert any("is the telemetry reader's" in p for p in exc.value.problems)


def test_provision_creates_the_reader_user_without_a_spare_key_then_updates_it():
    api = FakeKeyAPI()
    try:
        doc = reader_keys()
        env = {k["key_env"]: f"sk-fake-{k['key_alias']}" for k in doc["keys"]}
        uid = doc["users"][0]["user_id"]
        dry = gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env, dry_run=True)
        assert f"user {uid}: would be created (proxy_admin_viewer)" in dry
        assert not api.users and not api.keys, "a dry run wrote"
        lines = gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)
        assert lines[0] == f"user {uid}: created (proxy_admin_viewer)"  # before its key
        assert api.users[uid] == {
            "user_id": uid,
            "user_role": "proxy_admin_viewer",
            "models": ["no-default-models"],
            "auto_create_key": False,  # /user/new would otherwise mint an undeclared key
        }
        assert "key telemetry-reader: created (routes /spend/logs/v2)" in lines
        stored = api.keys[sha("sk-fake-telemetry-reader")]
        assert stored["allowed_routes"] == ["/spend/logs/v2"] and stored["user_id"] == uid
        api.users[uid]["user_role"] = "proxy_admin"  # widened by hand: provisioning puts it back
        again = gw.provision_litellm(doc, api.url, "sk-fake-master", environ=env)
        assert f"user {uid}: updated (proxy_admin_viewer)" in again
        assert api.users[uid]["user_role"] == "proxy_admin_viewer"
        # the reader dropped from the spec: its key is pruned like any other
        fewer = doc | {"users": [], "keys": [k for k in doc["keys"] if "user_id" not in k]}
        gone = gw.provision_litellm(fewer, api.url, "sk-fake-master", environ=env)
        assert any("key telemetry-reader: deleted" in ln for ln in gone)
        assert not api.valid("sk-fake-telemetry-reader")
    finally:
        api.httpd.shutdown()


@pytest.mark.parametrize(
    "doc",
    [
        {"users": [{"user_role": "proxy_admin_viewer"}], "keys": []},
        {"users": [{"user_id": "u", "user_role": "proxy_admin", "models": []}], "keys": []},
        {"keys": [{"key_alias": "a", "key_env": "X", "models": ["m"], "key_type": "management"}]},
    ],
)
def test_provision_refuses_a_keys_file_that_grants_more_before_any_request(doc):
    """A hand-edited or stale keys file never reaches the proxy: an admin user, a user of
    another shape or a widened key is refused before the first request (port 9 is never
    called)."""
    with pytest.raises(gw.GatewaySpecError, match="grants more than a gateway spec declares"):
        gw.provision_litellm(doc, f"http://{LOOPBACK}:9", "m", environ={"X": "sk-x"})


# --- TLP ceilings (ADR-0033 decisions 10, 11, 12) -------------------------------------------------
TERMS = {"retention": "none", "training": "none", "ref": "the provider's terms, 2026-09"}
#: the rendered keys file and proxy config (named by the files the generator writes)
_RENDERED = sorted(gw.render(gw.load_spec(LAB_SPEC)))
KEYS = next(f for f in _RENDERED if f.endswith("/keys.json"))
CONFIG = next(f for f in _RENDERED if f.endswith("/config.yaml"))


def _params(deployment: dict) -> dict:
    return next(v for k, v in deployment.items() if k.endswith("_params"))


def test_every_key_carries_its_sending_tlp_ceiling(tmp_path):
    spec = gw.load_spec(make_spec(tmp_path))
    assert {k.name: k.tlp_ceiling for k in spec.keys} == {
        "local-agent": gw.tlp.Label.RED,  # local-only: red, the reading that sends nothing out
        "cloud-tool": gw.tlp.Label.CLEAR,  # cloud-allowed: clear, the only ceiling it allows
    }
    assert spec.ceilings == {
        "agent-local": gw.tlp.Label.RED,
        "small-local": gw.tlp.Label.RED,
        # the table marks its cloud binding leaves_lab: clear, as admit() reads it too
        "cloud-reasoner": gw.tlp.Label.CLEAR,
    }
    keys = {k["key_alias"]: k for k in json.loads(gw.render(spec)[KEYS])["keys"]}
    assert keys["local-agent"]["metadata"]["tlp_ceiling"] == "red"
    assert keys["cloud-tool"]["metadata"]["tlp_ceiling"] == "clear"


def _roles_with(**cloud):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["cloud-reasoner"].update(cloud)
    return roles


def test_a_raised_role_keeps_its_ceiling_at_the_gateway(tmp_path):
    roles = _roles_with(tlp_ceiling="green")
    roles["roles"]["cloud-reasoner"]["bindings"][0].update(leaves_lab=True, provider_terms=TERMS)
    spec = gw.load_spec(make_spec(tmp_path, roles))
    assert spec.ceilings["cloud-reasoner"] is gw.tlp.Label.GREEN


def test_a_role_table_ceiling_the_rules_refuse_is_refused(tmp_path):
    roles = _roles_with(tlp_ceiling="amber")
    roles["roles"]["cloud-reasoner"]["bindings"][0]["leaves_lab"] = True
    # the role table's schema refuses it before the rules see it (RoleTable.load)
    with pytest.raises(gw.GatewaySpecError, match="tlp_ceiling: is not one of"):
        gw.load_spec(make_spec(tmp_path, roles))


def test_a_key_above_a_cloud_roles_ceiling_is_not_scoped_to_it(tmp_path):
    """A local-only key (sending ceiling red) scoped to a role the table marks leaves_lab is
    refused: every request from it would be above the role's ceiling."""
    keys = spec_doc()["keys"]
    keys[0]["roles"] = ["mdl:agent-local", "mdl:cloud-reasoner"]
    with pytest.raises(gw.GatewaySpecError) as ei:
        gw.load_spec(make_spec(tmp_path, keys=keys))
    msg = str(ei.value)
    assert (
        "key local-agent sends at TLP ceiling red but may call mdl:cloud-reasoner, whose prompts "
        "can leave the lab at ceiling clear"
    ) in msg, msg


def test_a_cloud_binding_the_role_table_does_not_mark_leaves_lab_is_refused(tmp_path):
    """The spec puts the role on a cloud backend while the table marks no leaves_lab: admit()
    (which reads the table) would judge it as staying in the lab, ceiling red, and admit an
    amber request the gateway then sends out.  Refused rather than reconciled."""
    roles = copy.deepcopy(ROLES)
    del roles["roles"]["cloud-reasoner"]["bindings"][0]["leaves_lab"]
    with pytest.raises(gw.GatewaySpecError) as ei:
        gw.load_spec(make_spec(tmp_path, roles))
    assert (
        "mdl:cloud-reasoner bindings[0] (svc:cloud): the gateway spec puts it on a cloud backend "
        "but the role table does not mark it leaves_lab: true"
    ) in str(ei.value)


def test_a_leaves_lab_binding_on_a_local_backend_is_refused(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["bindings"][0]["leaves_lab"] = True
    with pytest.raises(
        gw.GatewaySpecError,
        match=r"mdl:small-local bindings\[0\] \(svc:infer-b\): "
        "marked leaves_lab: true but the gateway spec puts it on a local backend",
    ):
        gw.load_spec(make_spec(tmp_path, roles))


def test_admit_and_the_gateway_agree_on_every_roles_ceiling_and_leaves_lab(tmp_path):
    """One source: the ceiling and leaves_lab the per-request rule reads are the gateway's."""
    from homelabnext.modules.rules import cloud_roles
    from homelabnext.registry import model_tlp

    spec = gw.load_spec(make_spec(tmp_path))
    cloud = {
        r
        for r in spec.table.roles
        if any("cloud" in gw.localities(spec, s) for s in gw.chain(spec.table, r))
    }
    assert {r.removeprefix("mdl:") for r in cloud_roles(ROLES["roles"])} == cloud
    for role, ceiling in spec.ceilings.items():
        a = model_tlp.admit(ROLES["roles"], role, "clear", sender=gw.tlp.Label.CLEAR)
        assert (a.ceiling, a.leaves_lab) == (ceiling, role in cloud), role
    amber = model_tlp.admit(
        ROLES["roles"],
        "mdl:cloud-reasoner",
        "amber",
        sender=model_tlp.send_ceiling(data_tier="cloud-allowed"),
    )
    assert not amber.allowed and amber.reason == model_tlp.ABOVE_CEILING


@pytest.mark.parametrize(
    "ceiling, tier, words",
    [
        ("green", "cloud-allowed", "data_tier cloud-allowed disagrees with tlp_ceiling green"),
        ("clear", "local-only", "data_tier local-only disagrees with tlp_ceiling clear"),
        ("amber-strict", "local-only", "not a TLP label"),
        ("tlp:red", "local-only", "is not written as 'red'"),
    ],
)
def test_a_declared_key_ceiling_must_be_a_label_that_agrees_with_its_data_tier(
    tmp_path, ceiling, tier, words
):
    keys = spec_doc()["keys"]
    keys[1].update(tlp_ceiling=ceiling, data_tier=tier)
    with pytest.raises(gw.GatewaySpecError, match=re.escape(words)):
        gw.load_spec(make_spec(tmp_path, keys=keys))


def test_a_profiles_tlp_ceiling_is_its_keys(tmp_path):
    prof = {
        "id": "profile:researcher",
        "model_role": "mdl:cloud-reasoner",
        "data_tier": "cloud-allowed",
        "tlp_ceiling": "clear",
    }
    (tmp_path / "profile.researcher.json").write_text(json.dumps(prof))
    spec = gw.load_spec(make_spec(tmp_path, profiles=["profile.*.json"]))
    (key,) = [k for k in spec.keys if k.owner == "profile:researcher"]
    assert key.tlp_ceiling is gw.tlp.Label.CLEAR
    prof["tlp_ceiling"] = "green"  # a cloud-allowed profile above clear disagrees
    (tmp_path / "profile.researcher.json").write_text(json.dumps(prof))
    with pytest.raises(gw.GatewaySpecError, match="disagrees with tlp_ceiling green"):
        gw.load_spec(make_spec(tmp_path, profiles=["profile.*.json"]))


@pytest.mark.parametrize(
    "edit", [lambda m: m.pop("tlp_ceiling"), lambda m: m.update(tlp_ceiling="x")]
)
def test_audit_reads_a_missing_or_edited_key_ceiling_as_red(tmp_path, edit):
    spec = gw.load_spec(make_spec(tmp_path))
    files = dict(gw.render(spec))
    assert gw.audit(files, spec) == []
    doc = json.loads(files[KEYS])
    (cloud,) = [k for k in doc["keys"] if k["key_alias"] == "cloud-tool"]
    edit(cloud["metadata"])
    files[KEYS] = json.dumps(doc)
    assert gw.audit(files, spec) == [
        f"{KEYS}: key cloud-tool (metadata.tlp_ceiling read as red) reaches "
        "cloud-reasoner, which has a cloud deployment at TLP ceiling clear"
    ]


def test_audit_holds_a_hand_scoped_key_to_the_cloud_ceiling(tmp_path):
    """A local-only key edited to list a cloud model is caught by the ceiling, read from the
    rendered config (the spec reads the role as cloud) and from a role the spec reads as local."""
    spec = gw.load_spec(make_spec(tmp_path))
    files = dict(gw.render(spec))
    doc = json.loads(files[KEYS])
    (local,) = [k for k in doc["keys"] if k["key_alias"] == "local-agent"]
    local["models"].append("cloud-reasoner")
    files[KEYS] = json.dumps(doc)
    cfg = yaml.safe_load(files[CONFIG])
    for d in cfg["model_list"]:
        if d["model_name"] == "small-local":
            _params(d)["api_base"] = "https://api.example.com/v1"
    files[CONFIG] = yaml.safe_dump(cfg)
    problems = [p for p in gw.audit(files, spec) if "TLP ceiling" in p]
    assert problems == [
        f"{KEYS}: key local-agent (metadata.tlp_ceiling read as red) reaches "
        "small-local, which has a cloud deployment at TLP ceiling clear",
        f"{KEYS}: key local-agent (metadata.tlp_ceiling read as red) reaches "
        "cloud-reasoner, which has a cloud deployment at TLP ceiling clear",
    ]


@pytest.mark.parametrize("route", ["fallback", "default", "alias"])
def test_audit_follows_fallbacks_and_aliases_to_a_cloud_model(tmp_path, route):
    """A red key that reaches a cloud model only through a fallback, a default fallback or an
    alias is refused like one that lists it."""
    spec = gw.load_spec(make_spec(tmp_path))
    files = dict(gw.render(spec))
    if route == "alias":
        doc = json.loads(files[KEYS])
        (local,) = [k for k in doc["keys"] if k["key_alias"] == "local-agent"]
        local["aliases"] = {"x": "cloud-reasoner"}
        files[KEYS] = json.dumps(doc)
    else:
        cfg = yaml.safe_load(files[CONFIG])
        if route == "fallback":
            cfg["router_settings"]["fallbacks"].append({"small-local": ["cloud-reasoner"]})
        else:
            cfg["router_settings"]["default_fallbacks"] = ["cloud-reasoner"]
        files[CONFIG] = yaml.safe_dump(cfg)
    problems = [p for p in gw.audit(files, spec) if "TLP ceiling" in p]
    assert problems == [
        f"{KEYS}: key local-agent (metadata.tlp_ceiling read as red) reaches "
        "cloud-reasoner, which has a cloud deployment at TLP ceiling clear"
    ]


# --- the product-neutral gateway config (ADR-0038 decision 1) -----------------------------------
NEUTRAL = gw.NEUTRAL
MARKER = gw.NEUTRAL_MARKER
SCHEMA = validator("platform", "gateway_config.schema.json")

#: local and cloud roles, a fallback, role and key limits, keys of both tiers and the reader
RICH_ROLES = copy.deepcopy(ROLES)
RICH_ROLES["roles"]["cloud-reasoner"]["max_context_tokens"] = 200000
RICH_ROLES["roles"]["cloud-reasoner"]["limits"] = {
    "window_s": 60,
    "max_requests": 30,
    "max_cost": 2.5,
    "cost_per_1k_tokens": 0.01,
}
RICH_ROLES["roles"]["embedder"] = {
    "tier": "fast",
    "kind": "embedding",
    "bindings": [{"backend": "svc:infer-b", "model_id": "example-embed"}],
}


def rich(tmp_path, roles=None, **over):
    over.setdefault("telemetry_reader", {"key": "secret:llm-gateway/key-telemetry-reader"})
    return gw.load_spec(make_spec(tmp_path, roles=roles or RICH_ROLES, **over))


def neutral(spec) -> dict:
    return json.loads(gw.render(spec)[NEUTRAL])


def test_the_rendered_config_has_the_contracts_shape(tmp_path):
    doc = neutral(rich(tmp_path))
    assert list(SCHEMA.iter_errors(doc)) == []
    assert set(doc) == {"version", "name", "admin_key_env", "roles", "keys", "telemetry_reader"}
    assert doc["version"] == "1.0" and doc["name"] == ""
    assert doc["admin_key_env"] == "HNX_SECRET_LLM_GATEWAY_MASTER_KEY"
    assert doc["telemetry_reader"] == {"key_env": "HNX_SECRET_LLM_GATEWAY_KEY_TELEMETRY_READER"}
    roles = doc["roles"]
    assert (
        roles["agent-local"]
        == {
            "kind": "chat",
            "max_context_tokens": None,
            "tlp_ceiling": "red",
            "leaves_lab": False,
            "deployments": [
                {
                    "id": "agent-local-1",
                    "backend": "infer-a",
                    "locality": "local",
                    "protocol": "openai",
                    "base_url": "http://infer-a.svc.example.internal:8000",  # no-raw-endpoint: allow rendered alias
                    "model": ROLES["roles"]["agent-local"]["bindings"][0]["model_id"],
                    "api_key_env": None,
                }
            ],
            "fallbacks": ["small-local"],
            "limits": None,
            "cost_per_1k_tokens": None,
        }
    )
    # a role's limit is whole (one budget, its own window), not LiteLLM's per-minute share
    assert roles["small-local"]["limits"] == {
        "window_s": 3600,
        "max_requests": 120,
        "max_tokens": None,
        "max_cost": None,
    }
    cloud = roles["cloud-reasoner"]
    assert (cloud["tlp_ceiling"], cloud["leaves_lab"], cloud["max_context_tokens"]) == (
        "clear",
        True,
        200000,
    )
    assert cloud["deployments"][0] | {"model": "-"} == {
        "id": "cloud-reasoner-1",
        "backend": "cloud",
        "locality": "cloud",
        "protocol": "anthropic",
        "base_url": "https://api.anthropic.com",
        "model": "-",
        "api_key_env": gw.secret_env_name("secret:llm-gateway/anthropic-api-key"),
    }
    assert cloud["limits"]["max_cost"] == 2.5 and cloud["cost_per_1k_tokens"] == 0.01
    assert roles["embedder"]["kind"] == "embedding"
    keys = {k["alias"]: k for k in doc["keys"]}
    assert [k["alias"] for k in doc["keys"]] == sorted(keys)
    assert keys["local-agent"] == {
        "alias": "local-agent",
        "key_env": "HNX_SECRET_LLM_GATEWAY_KEY_LOCAL_AGENT",
        "owner": "local-agent",
        "data_tier": "local-only",
        "tlp_ceiling": "red",
        "roles": ["agent-local", "small-local"],  # its role and the fallback chain
        "limits": None,
    }
    assert keys["cloud-tool"]["tlp_ceiling"] == "clear"
    assert keys["cloud-tool"]["limits"] == {"window_s": 60, "max_requests": 10, "max_tokens": None}


def test_the_neutral_config_agrees_with_the_proxy_files(tmp_path):
    """Fallbacks are LiteLLM's ``router_settings.fallbacks`` and key roles its ``models``."""
    files = gw.render(rich(tmp_path))
    doc = json.loads(files[NEUTRAL])
    lt = yaml.safe_load(files[PROXY_CONFIG])
    falls = {k: v for e in lt["router_settings"]["fallbacks"] for k, v in e.items()}
    assert {r: v["fallbacks"] for r, v in doc["roles"].items() if v["fallbacks"]} == falls
    models = {k["key_alias"]: k["models"] for k in json.loads(files[KEYS])["keys"]}
    models.pop(gw.READER_ALIAS)
    assert {k["alias"]: k["roles"] for k in doc["keys"]} == models


def test_an_openai_cloud_backend_uses_the_openai_api(tmp_path):
    backends = {
        "svc:infer-a": {"locality": "local", "port": 8000},
        "svc:infer-b": {"locality": "local", "port": 8000},
        "svc:cloud": {"locality": "cloud", "provider": "openai", "api_key": "secret:x/openai"},
    }
    dep = neutral(rich(tmp_path, backends=backends))["roles"]["cloud-reasoner"]["deployments"][0]
    assert (dep["protocol"], dep["base_url"]) == ("openai", "https://api.openai.com")


@pytest.mark.static
def test_every_committed_rendered_config_is_schema_valid_and_marked():
    examples = LAB.parents[3] / "examples"
    for out in (
        LAB,
        examples / "model-serving" / "gateway",
        examples / "llm-orchestrator-gateway" / "gateway",
    ):
        doc = json.loads((out / NEUTRAL).read_text())
        assert list(SCHEMA.iter_errors(doc)) == [], out
        assert (out / MARKER).read_text().startswith("# generated by hnx llm_gateway from")


# --- refusals ------------------------------------------------------------------------------------
def _refused(tmp_path, roles=None, **over):
    spec = rich(tmp_path, roles=roles, **over)
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.render_neutral(spec)
    files = gw.render(spec)  # LiteLLM is still rendered, and says why the neutral file is not
    assert sorted(files) == sorted([PROXY_CONFIG, KEYS])
    notes = [ln for ln in files[PROXY_CONFIG].splitlines() if NEUTRAL in ln]
    assert notes and all(ln.startswith(f"# note: {NEUTRAL} is not rendered: ") for ln in notes)
    return exc.value.problems


def test_a_cloud_provider_without_a_protocol_is_refused(tmp_path):
    backends = {
        "svc:infer-a": {"locality": "local", "port": 8000},
        "svc:infer-b": {"locality": "local", "port": 8000},
        "svc:cloud": {"locality": "cloud", "provider": "gemini", "api_key": "secret:x/gemini"},
    }
    (p,) = _refused(tmp_path, backends=backends)
    assert "cloud provider gemini has no protocol" in p


def test_an_embedding_role_on_anthropic_is_refused(tmp_path):
    roles = copy.deepcopy(RICH_ROLES)
    roles["roles"]["cloud-reasoner"]["kind"] = "embedding"
    (p,) = _refused(tmp_path, roles=roles)
    assert "embedding role on an anthropic deployment" in p


def test_max_cost_without_a_token_price_is_refused(tmp_path):
    roles = copy.deepcopy(RICH_ROLES)
    del roles["roles"]["cloud-reasoner"]["limits"]["cost_per_1k_tokens"]
    (p,) = _refused(tmp_path, roles=roles)
    assert p.startswith("mdl:cloud-reasoner: limits.max_cost without limits.cost_per_1k_tokens")


def test_a_config_the_spec_stops_expressing_is_pruned_and_reported_stale(tmp_path, capsys):
    path = make_spec(tmp_path, roles=RICH_ROLES)
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(path), str(out)]) == 0
    assert (out / NEUTRAL).is_file()
    roles = copy.deepcopy(RICH_ROLES)
    del roles["roles"]["cloud-reasoner"]["limits"]["cost_per_1k_tokens"]
    (tmp_path / "roles.json").write_text(json.dumps(roles))
    assert hnx(["gen", "gateway", "render", str(path), str(out), "--check"]) == 1
    assert f"stale: {NEUTRAL} (no longer rendered)" in capsys.readouterr().err
    assert hnx(["gen", "gateway", "render", str(path), str(out)]) == 0
    assert not (out / NEUTRAL).exists() and not (out / MARKER).exists()
    assert f"{NEUTRAL} not rendered: mdl:cloud-reasoner" in capsys.readouterr().err
    assert hnx(["gen", "gateway", "render", str(path), str(out), "--check"]) == 0


# --- the audit of a hand-edited file -------------------------------------------------------------
def _audit_edit(spec, edit):
    files = dict(gw.render(spec))
    doc = json.loads(files[NEUTRAL])
    edit(doc)
    files[NEUTRAL] = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    return [p for p in gw.audit(files, spec) if p.startswith(f"{NEUTRAL}:")]


def test_the_audit_passes_what_the_renderer_writes(tmp_path):
    spec = rich(tmp_path)
    assert gw.audit(gw.render(spec), spec) == []


def test_the_audit_refuses_a_cloud_deployment_on_a_local_only_role(tmp_path):
    def edit(doc):
        cloud = doc["roles"]["cloud-reasoner"]["deployments"][0]
        doc["roles"]["small-local"]["deployments"].append(cloud | {"id": "small-local-2"})

    problems = _audit_edit(rich(tmp_path), edit)
    # the local-only role whose chain reaches it, and the local-only key that may call it (R13)
    assert (
        f"{NEUTRAL}: local-only/agent role agent-local (key local-agent is data_tier local-only) "
        "falls back to non-local small-local" in problems
    )
    assert (
        f"{NEUTRAL}: key local-agent is local-only but may call small-local, which has a cloud "
        "deployment or leaves the lab" in problems
    )


def test_the_audit_refuses_a_deployment_that_only_calls_itself_local(tmp_path):
    def edit(doc):
        dep = doc["roles"]["small-local"]["deployments"][0]
        dep["base_url"] = "https://api.anthropic.com"

    problems = _audit_edit(rich(tmp_path), edit)
    assert any("small-local" in p and "has a cloud deployment" in p for p in problems)


def test_the_audit_refuses_a_widened_key(tmp_path):
    def edit(doc):
        (k,) = [k for k in doc["keys"] if k["alias"] == "local-agent"]
        k["roles"] = sorted(k["roles"] + ["cloud-reasoner"])

    problems = _audit_edit(rich(tmp_path), edit)
    assert (
        f"{NEUTRAL}: key local-agent: may call cloud-reasoner, which the spec does not "
        "grant" in problems
    )
    assert (
        f"{NEUTRAL}: key local-agent (tlp_ceiling red) may call cloud-reasoner, whose TLP "
        "ceiling is clear (ADR-0033 decision 11)" in problems
    )


def test_the_audit_refuses_a_lowered_role_ceiling(tmp_path):
    def edit(doc):
        doc["roles"]["small-local"]["tlp_ceiling"] = "clear"

    problems = _audit_edit(rich(tmp_path), edit)
    assert (
        f"{NEUTRAL}: role small-local: tlp_ceiling read as clear, but the role's ceiling is "
        "red" in problems
    )
    assert (
        f"{NEUTRAL}: key local-agent (tlp_ceiling red) may call small-local, whose TLP "
        "ceiling is clear (ADR-0033 decision 11)" in problems
    )


@pytest.mark.parametrize(
    ("edit", "words"),
    [
        (lambda d: d["roles"]["cloud-reasoner"].update(tlp_ceiling="red"), "but the role's ceil"),
        (lambda d: d["roles"]["cloud-reasoner"].update(leaves_lab=False), "leaves_lab must be"),
        (lambda d: d["keys"][0].update(tlp_ceiling="red"), "the spec's is clear"),
        (lambda d: d["keys"][0].pop("tlp_ceiling"), "read as red, the spec's is clear"),
        (
            lambda d: d["roles"]["small-local"].update(leaves_lab=True),
            "key local-agent is local-only but may call small-local",
        ),
        (lambda d: d["keys"][1].update(tlp_ceiling="clear"), "the spec's is red"),
        (lambda d: d["keys"][1].update(tlp_ceiling="white"), "tlp_ceiling read as clear"),
        (lambda d: d["keys"][1].update(roles=["nope"]), "role nope is not a role here"),
        (lambda d: d["keys"].reverse(), "keys are not sorted by alias"),
        (lambda d: d["keys"].append(dict(d["keys"][1], alias="zz")), "not a key of the spec"),
        (lambda d: d["keys"][0].update(key_env=d["admin_key_env"]), "share HNX_SECRET_LLM_"),
        (
            lambda d: d["telemetry_reader"].update(key_env=d["keys"][1]["key_env"]),
            "and telemetry_reader share",
        ),
        (
            lambda d: d["keys"][0].update(
                key_env=d["roles"]["cloud-reasoner"]["deployments"][0]["api_key_env"]
            ),
            "is the upstream key of cloud-reasoner",
        ),
        (lambda d: d["roles"]["small-local"].update(fallbacks=["small-local"]), "itself"),
        (lambda d: d.update(extra=1), "schema: (top): Additional properties"),
        (lambda d: d.update(conformance_only=True), "conformance_only is set"),
        (
            lambda d: d["roles"]["agent-local"]["deployments"][0].update(
                base_url="http://infer-a.svc.example.internal:8000/v1"  # no-raw-endpoint: allow rendered alias
            ),
            "schema: roles/agent-local/deployments/0/base_url",
        ),
    ],
)
def test_the_audit_refuses_other_hand_edits(tmp_path, edit, words):
    # keys sorted: cloud-tool (clear), local-agent (red)
    problems = _audit_edit(rich(tmp_path), edit)
    assert any(words in p for p in problems), problems


#: RICH_ROLES and a local chat role no key calls (not held local-only by any key): the audit's
#: locality rules leave it free, so only the comparison with the spec can catch an edit to it
FREE_ROLES = copy.deepcopy(RICH_ROLES)
FREE_ROLES["roles"]["free-local"] = {
    "tier": "fast",
    "bindings": [{"backend": "svc:infer-a", "model_id": "example-free"}],
}


def _swap_key_envs(d):
    a, b = d["keys"]
    a["key_env"], b["key_env"] = b["key_env"], a["key_env"]


def _cloud_fallback(d):  # the role's TLP fields made to agree, so only the spec can refuse it
    d["roles"]["free-local"].update(fallbacks=["cloud-reasoner"], leaves_lab=True)
    d["roles"]["free-local"]["tlp_ceiling"] = "clear"


def _extra_role(d):
    d["roles"]["zz-extra"] = copy.deepcopy(d["roles"]["free-local"]) | {"tlp_ceiling": "clear"}
    d["roles"]["zz-extra"]["deployments"][0]["id"] = "zz-extra-1"


@pytest.mark.parametrize(
    ("edit", "words"),
    [
        (_cloud_fallback, "role free-local: fallbacks must be [], the spec's"),
        (_swap_key_envs, 'key cloud-tool: key_env must be "HNX_SECRET_LLM_GATEWAY_KEY_CLOUD_TOOL"'),
        (
            lambda d: d.update(admin_key_env="HNX_SECRET_OTHER_MASTER"),
            'admin_key_env must be "HNX_SECRET_LLM_GATEWAY_MASTER_KEY", the spec\'s',
        ),
        (
            lambda d: d.update(telemetry_reader={"key_env": "HNX_SECRET_OTHER_READER"}),
            "telemetry_reader must be",
        ),
        (lambda d: d.update(telemetry_reader=None), "telemetry_reader must be"),
        (lambda d: d["roles"]["small-local"].update(limits=None), "role small-local: limits must"),
        (lambda d: d["keys"][0].update(limits=None), "key cloud-tool: limits must be"),
        (
            lambda d: d["roles"]["cloud-reasoner"].update(cost_per_1k_tokens=0.0),
            "role cloud-reasoner: cost_per_1k_tokens must be 0.01",
        ),
        (
            lambda d: d["roles"]["small-local"]["limits"].update(window_s=3600.0),
            "role small-local: limits must be",
        ),
        (
            lambda d: d["roles"]["cloud-reasoner"]["deployments"][0].update(model="other-model"),
            'role cloud-reasoner deployments[0]: model must be "example-cloud-1"',
        ),
        (
            lambda d: d["roles"]["cloud-reasoner"]["deployments"][0].update(
                api_key_env="HNX_SECRET_SOMEONE_ELSES_KEY"
            ),
            "role cloud-reasoner deployments[0]: api_key_env must be",
        ),
        (
            lambda d: d["roles"]["free-local"]["deployments"][0].update(
                base_url=d["roles"]["small-local"]["deployments"][0]["base_url"]
            ),
            "role free-local deployments[0]: base_url must be",
        ),
        (
            lambda d: d["roles"]["free-local"]["deployments"].append(
                d["roles"]["free-local"]["deployments"][0] | {"id": "free-local-2"}
            ),
            "role free-local: 2 deployment(s), but the spec binds 1",
        ),
        (_extra_role, "role zz-extra is not a role of the spec"),
        (lambda d: d["roles"].pop("embedder"), "role embedder of the spec is missing"),
        (lambda d: d["keys"].pop(0), "key cloud-tool of the spec is missing"),
        (lambda d: d["keys"][1].update(owner="someone-else"), "key local-agent: owner must be"),
        (lambda d: d.update(name="other-lab"), 'name must be "", the spec\'s'),
    ],
)
def test_the_audit_holds_the_file_to_the_spec(tmp_path, edit, words):
    """A file that is internally consistent but says something the spec does not is refused."""
    problems = _audit_edit(rich(tmp_path, roles=FREE_ROLES), edit)
    assert any(words in p for p in problems), problems


def test_a_keys_roles_hold_the_fallbacks_of_its_roles(tmp_path):
    """The contract's own invariant (the Go loader refuses a key that breaks it)."""

    def edit(doc):
        (k,) = [k for k in doc["keys"] if k["alias"] == "local-agent"]
        k["roles"] = ["agent-local"]

    problems = _audit_edit(rich(tmp_path), edit)
    assert (
        f"{NEUTRAL}: key local-agent may call agent-local but not its fallback small-local: a "
        "key's roles hold the fallbacks of every role it lists" in problems
    )


def test_a_hand_edit_that_rewrites_the_marker_still_fails_the_audit(tmp_path):
    spec = rich(tmp_path)
    files = dict(gw.render(spec))
    doc = json.loads(files[NEUTRAL])
    _swap_key_envs(doc)
    files[NEUTRAL] = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(files[NEUTRAL].encode()).hexdigest()
    files[MARKER] = re.sub(
        r"gateway\.json sha256:[0-9a-f]+", f"gateway.json sha256:{digest}", files[MARKER]
    )
    problems = gw.audit(files, spec)
    assert not [p for p in problems if p.startswith(MARKER)], problems
    assert (
        f'{NEUTRAL}: key cloud-tool: key_env must be "HNX_SECRET_LLM_GATEWAY_KEY_CLOUD_TOOL", '
        "the spec's" in problems
    )


def test_counts_are_json_integers(tmp_path):
    """The role table holds limits as floats and a spec may write ``60.0``; the Go loader decodes
    ``window_s``, ``max_requests`` and ``max_tokens`` strictly, so they are written as integers."""
    keys = spec_doc()["keys"]
    keys[1]["limits"] = {"window_s": 60.0, "max_requests": 10.0, "max_tokens": 6000.0}
    doc = neutral(rich(tmp_path, keys=keys))
    limits = [r["limits"] for r in doc["roles"].values() if r["limits"]]
    limits += [k["limits"] for k in doc["keys"] if k["limits"]]
    assert len(limits) == 3
    for lim in limits:
        for name in ("window_s", "max_requests", "max_tokens"):
            assert lim[name] is None or type(lim[name]) is int, (name, lim)
    assert doc["keys"][0]["limits"] == {"window_s": 60, "max_requests": 10, "max_tokens": 6000}


def test_a_gateway_json_without_its_marker_is_still_pruned(tmp_path, capsys):
    """The reviewer's reproduction: render, lose the marker, make the spec non-expressible."""
    path = make_spec(tmp_path, roles=RICH_ROLES)
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(path), str(out)]) == 0
    (out / MARKER).unlink()
    roles = copy.deepcopy(RICH_ROLES)
    del roles["roles"]["cloud-reasoner"]["limits"]["cost_per_1k_tokens"]
    (tmp_path / "roles.json").write_text(json.dumps(roles))
    capsys.readouterr()
    assert hnx(["gen", "gateway", "render", str(path), str(out), "--check"]) == 1
    assert f"stale: {NEUTRAL} (no longer rendered)" in capsys.readouterr().err
    assert hnx(["gen", "gateway", "render", str(path), str(out)]) == 0
    assert not (out / NEUTRAL).exists()
    assert hnx(["gen", "gateway", "render", str(path), str(out), "--check"]) == 0


def test_the_audit_refuses_a_marker_whose_digest_no_longer_matches(tmp_path):
    spec = rich(tmp_path)
    files = dict(gw.render(spec))
    files[NEUTRAL] = files[NEUTRAL].replace('"red"', '"red" ', 1)
    assert gw.audit(files, spec) == [
        f"{MARKER}: gateway.json does not have the sha256 this marker records (edited by hand?)"
    ]


def test_check_reads_the_neutral_config_on_disk(tmp_path, capsys):
    out = tmp_path / "lab"
    out.mkdir()
    for rel in (*gw.render(gw.load_spec(LAB_SPEC)),):
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / rel).write_text((LAB / rel).read_text())
    doc = json.loads((out / NEUTRAL).read_text())
    doc["keys"][0]["roles"].append("main-reasoner")
    (out / NEUTRAL).write_text(json.dumps(doc))
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 1
    err = capsys.readouterr().err
    assert f"differs: {NEUTRAL}" in err
    assert "key agent-reader: may call main-reasoner, which the spec does not grant" in err


def test_a_fallback_of_another_kind_is_refused_before_render(tmp_path):
    """The gateway refuses at load a fallback whose kind differs from its role's, so the role
    table refuses it first and the renderer can never emit one."""
    roles = copy.deepcopy(RICH_ROLES)
    roles["roles"]["embedder"]["fallback"] = "mdl:small-local"
    with pytest.raises(gw.GatewaySpecError) as exc:
        rich(tmp_path, roles=roles)
    assert (
        "role embedder: fallback mdl:small-local is a chat role, but embedder is embedding: a "
        "fallback must be of its role's kind" in exc.value.problems
    )


# --- the test-only render (render --conformance, ADR-0038 decision 7) ---------------------------
CONFORMANCE = ROOT / "compose" / "lab-in-a-box" / "config" / "llm-gateway-conformance"
FAKE_URL = "http://fake.svc.example.internal:8000"  # no-raw-endpoint: allow rendered alias
OUTSIDE_URL = "http://fake.example.com:8000"  # no-raw-endpoint: allow a URL the render refuses


@pytest.mark.static
def test_the_conformance_spec_and_its_committed_output_pass_only_with_the_flag(capsys):
    spec = str(CONFORMANCE / "gateway.yml")
    assert (
        hnx(["gen", "gateway", "render", spec, str(CONFORMANCE), "--conformance", "--check"]) == 0
    )
    capsys.readouterr()
    assert hnx(["gen", "gateway", "render", spec, str(CONFORMANCE), "--check"]) == 1
    assert "honoured only by the test-only render" in capsys.readouterr().err
    doc = json.loads((CONFORMANCE / NEUTRAL).read_text())
    assert doc["conformance_only"] is True and list(SCHEMA.iter_errors(doc)) == []
    assert sorted(p.name for p in (CONFORMANCE / "gateway").iterdir()) == [
        ".hnx-generated",
        "gateway.json",
    ]  # gateway/ alone: the other gateway product has no conformance mode
    assert sorted(p.name for p in CONFORMANCE.iterdir()) == [
        "gateway",
        "gateway.yml",
        "model_roles.json",
    ]


def test_the_conformance_block_is_refused_without_the_flag(tmp_path):
    with pytest.raises(gw.GatewaySpecError, match="honoured only by the test-only render"):
        gw.load_spec(
            make_spec(tmp_path, roles=RICH_ROLES, conformance={"cloud_base_url": FAKE_URL})
        )


def _conformance_spec(tmp_path, host=None, **conf):
    path = make_spec(
        tmp_path,
        roles=RICH_ROLES,
        telemetry_reader={"key": "secret:llm-gateway/key-telemetry-reader"},
        conformance=conf or {"cloud_base_url": FAKE_URL},
    )
    return gw.load_spec(path, conformance=True, conformance_host=host)


def test_the_test_only_render_writes_gateway_alone_marked_conformance_only(tmp_path):
    spec = _conformance_spec(tmp_path)
    files = gw.render(spec)
    assert sorted(files) == [gw.NEUTRAL_MARKER, NEUTRAL]
    doc = json.loads(files[NEUTRAL])
    assert doc["conformance_only"] is True and list(SCHEMA.iter_errors(doc)) == []
    cloud = doc["roles"]["cloud-reasoner"]["deployments"][0]
    assert (cloud["locality"], cloud["protocol"], cloud["base_url"]) == (
        "cloud",
        "anthropic",
        FAKE_URL,
    )
    local = doc["roles"]["agent-local"]["deployments"][0]["base_url"]
    assert local == "http://infer-a.svc.example.internal:8000"  # no-raw-endpoint: allow alias
    assert "conformance_only" in files[gw.NEUTRAL_MARKER]
    assert gw.audit(files, spec) == []


def test_conformance_host_moves_every_deployment_to_loopback(tmp_path):
    spec = _conformance_spec(tmp_path, host=LOOPBACK)
    doc = json.loads(gw.render(spec)[NEUTRAL])
    urls = {d["base_url"] for r in doc["roles"].values() for d in r["deployments"]}
    assert urls == {f"http://{LOOPBACK}:8000"}  # no-raw-endpoint: allow loopback test URL


def test_without_a_conformance_block_a_cloud_backend_is_refused(tmp_path):
    path = make_spec(tmp_path, roles=RICH_ROLES)
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.load_spec(path, conformance=True)
    assert any("svc:cloud would call their provider" in p for p in exc.value.problems)


def _local_spec(tmp_path):
    """A spec with no cloud backend: the test-only render needs no conformance block for it."""
    roles = copy.deepcopy(ROLES)
    del roles["roles"]["cloud-reasoner"]
    doc = spec_doc()
    del doc["backends"]["svc:cloud"]
    doc["keys"] = [k for k in doc["keys"] if k["name"] == "local-agent"]
    (tmp_path / "roles.json").write_text(json.dumps(roles))
    path = tmp_path / "gateway.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def test_without_a_cloud_backend_no_conformance_block_is_needed(tmp_path):
    doc = json.loads(gw.render(gw.load_spec(_local_spec(tmp_path), conformance=True))[NEUTRAL])
    assert doc["conformance_only"] is True


@pytest.mark.parametrize(
    ("conf", "host", "words"),
    [
        ({"cloud_base_url": "https://api.openai.com"}, None, "under the lab's service domain"),
        ({"cloud_base_url": OUTSIDE_URL}, None, "under the lab's service domain"),
        ({"cloud_base_url": FAKE_URL + "/v1"}, None, "no path"),
        ({"cloud_base_url": FAKE_URL + "/"}, None, "no path"),
        ({"cloud_base_url": "ftp://fake.svc.example.internal"}, None, "http(s) origin"),
        ({"cloud_base_url": "http://u:p@fake.svc.example.internal"}, None, "http(s) origin"),
        ({"cloud_base_url": 8000}, None, "http(s) origin"),
        ({"cloud_base_url": FAKE_URL, "extra": 1}, None, "takes cloud_base_url"),
        ({"cloud_base_url": FAKE_URL}, "0.0.0.0", "loopback only"),
        ({"cloud_base_url": FAKE_URL}, "fake.svc.example.internal", "loopback only"),
    ],
)
def test_the_test_only_render_refuses_a_fake_that_is_not_the_labs(tmp_path, conf, host, words):
    with pytest.raises(gw.GatewaySpecError) as exc:
        _conformance_spec(tmp_path, host=host, **conf)
    assert any(words in p for p in exc.value.problems), exc.value.problems


def test_conformance_host_needs_the_flag(tmp_path, capsys):
    out = tmp_path / "out"
    spec = str(make_spec(tmp_path, roles=RICH_ROLES))
    assert hnx(["gen", "gateway", "render", spec, str(out), "--conformance-host", LOOPBACK]) == 1
    assert "--conformance-host needs --conformance" in capsys.readouterr().err


def test_a_lab_check_refuses_a_test_only_render_and_the_reverse(tmp_path, capsys):
    spec = str(_local_spec(tmp_path))
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", spec, str(out), "--conformance"]) == 0
    capsys.readouterr()
    assert hnx(["gen", "gateway", "render", spec, str(out), "--check"]) == 1
    assert "conformance_only is set" in capsys.readouterr().err
    lab = tmp_path / "lab"
    assert hnx(["gen", "gateway", "render", spec, str(lab)]) == 0
    capsys.readouterr()
    assert hnx(["gen", "gateway", "render", spec, str(lab), "--conformance", "--check"]) == 1
    assert "conformance_only must be true" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("edit", "words"),
    [
        (lambda d: d.pop("conformance_only"), "conformance_only must be true"),
        (lambda d: d.update(conformance_only=False), "conformance_only must be true"),
        (
            lambda d: d["roles"]["cloud-reasoner"]["deployments"][0].update(
                base_url="http://other.svc.example.internal:8000"  # no-raw-endpoint: allow alias
            ),
            "deployment's base_url must be " + FAKE_URL,
        ),
    ],
)
def test_the_test_only_audit_refuses_hand_edits(tmp_path, edit, words):
    problems = _audit_edit(_conformance_spec(tmp_path), edit)
    assert any(words in p for p in problems), problems


def test_the_spec_s_role_table_is_not_read_through_a_symbolic_link(tmp_path):
    spec = make_spec(tmp_path)
    outside = tmp_path / "outside.json"
    (tmp_path / "roles.json").rename(outside)
    (tmp_path / "roles.json").symlink_to(outside)
    with pytest.raises(gw.GatewaySpecError, match="a symbolic link on its path"):
        gw.render_file(spec)
    # a linked directory on the path is refused too
    (tmp_path / "roles.json").unlink()
    real = tmp_path / "real"
    real.mkdir()
    outside.rename(real / "roles.json")
    (tmp_path / "linked").symlink_to(real, target_is_directory=True)
    doc = yaml.safe_load(spec.read_text())
    doc["roles"] = "linked/roles.json"
    spec.write_text(yaml.safe_dump(doc))
    with pytest.raises(gw.GatewaySpecError, match="a symbolic link on its path"):
        gw.render_file(spec)
    doc["roles"] = "real/roles.json"
    spec.write_text(yaml.safe_dump(doc))
    gw.render_file(spec)


def test_the_spec_s_role_table_stays_inside_the_checkout(tmp_path):
    spec_dir = tmp_path / "spec"
    spec_dir.mkdir()
    spec = make_spec(spec_dir)
    outside = tmp_path / "outside"
    outside.mkdir()
    (spec_dir / "roles.json").rename(outside / "roles.json")
    # tmp_path is in no git checkout, so the spec's own directory is the root
    for roles, words in (
        (str(outside / "roles.json"), "an absolute path"),
        ("../outside/roles.json", "outside the root"),
    ):
        doc = yaml.safe_load(spec.read_text())
        doc["roles"] = roles
        spec.write_text(yaml.safe_dump(doc))
        with pytest.raises(gw.GatewaySpecError, match=words):
            gw.render_file(spec)
    # an absolute path through a linked directory is refused before any link is followed
    (tmp_path / "linkdir").symlink_to(outside, target_is_directory=True)
    doc["roles"] = str(tmp_path / "linkdir" / "roles.json")
    spec.write_text(yaml.safe_dump(doc))
    with pytest.raises(gw.GatewaySpecError, match="an absolute path"):
        gw.render_file(spec)


@pytest.mark.static
def test_a_role_table_path_with_dotdot_inside_the_checkout_is_read():
    # the lab-in-a-box spec names ../../../../schemas/...: inside the repository, so allowed
    assert ".." in yaml.safe_load(LAB_SPEC.read_text())["roles"]
    assert gw.render_file(LAB_SPEC)


def test_render_takes_the_root_its_role_table_stays_in(tmp_path, capsys):
    spec_dir = tmp_path / "spec"
    spec_dir.mkdir()
    spec = make_spec(spec_dir)
    (spec_dir / "roles.json").rename(tmp_path / "roles.json")
    doc = yaml.safe_load(spec.read_text())
    doc["roles"] = "../roles.json"
    spec.write_text(yaml.safe_dump(doc))
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 1
    assert "outside the root" in capsys.readouterr().err
    assert hnx(["gen", "gateway", "render", str(spec), str(out), "--root", str(tmp_path)]) == 0


# --- a decision role (POST /v1/systemone): the lab's own gateway only -----------------------------
def _with_decider():
    roles = copy.deepcopy(RICH_ROLES)
    roles["roles"]["decider"] = {
        "tier": "fast",
        "kind": "decision",
        "bindings": [{"backend": "svc:infer-b", "model_id": "example-decider"}],
    }
    return roles


def test_a_decision_role_renders_in_the_neutral_config_and_not_in_the_proxy_files(tmp_path):
    spec = rich(tmp_path, roles=_with_decider())
    doc = neutral(spec)
    assert list(SCHEMA.iter_errors(doc)) == []
    assert doc["roles"]["decider"]["kind"] == "decision"
    assert doc["roles"]["decider"]["deployments"][0]["protocol"] == "openai"
    files = gw.render(spec)
    lt = yaml.safe_load(files[PROXY_CONFIG])
    assert "decider" not in {m["model_name"] for m in lt["model_list"]}
    assert (
        "mdl:decider: a decision role is served by the lab's own gateway only"
        in files[PROXY_CONFIG]
    )


def test_a_decision_role_on_anthropic_is_refused(tmp_path):
    roles = _with_decider()
    roles["roles"]["cloud-reasoner"]["kind"] = "decision"
    (p,) = _refused(tmp_path, roles=roles)
    assert "decision role on an anthropic deployment" in p


def test_a_decision_role_cannot_fall_back_to_a_chat_role(tmp_path):
    roles = _with_decider()
    roles["roles"]["decider"]["fallback"] = "mdl:small-local"
    with pytest.raises(Exception, match="a fallback must be of its role's kind"):
        rich(tmp_path, roles=roles)


def test_a_key_that_reaches_only_decision_roles_gets_the_no_model_guard(tmp_path):
    """An empty models list reads as ALL models in the proxy: a decision-only key must not render one."""
    keys = [
        *spec_doc()["keys"],
        {
            "name": "judge",
            "key": "secret:llm-gateway/key-judge",
            "roles": ["mdl:decider"],
            "data_tier": "local-only",
        },
    ]
    files = gw.render(rich(tmp_path, roles=_with_decider(), keys=keys))
    rendered = {k["key_alias"]: k for k in json.loads(files[KEYS])["keys"]}
    assert rendered["judge"]["models"] == [gw.NO_MODELS]
    assert rendered["local-agent"]["models"] != [gw.NO_MODELS]


def test_no_rendered_key_ever_has_an_empty_models_list(tmp_path):
    keys = [
        *spec_doc()["keys"],
        {
            "name": "judge",
            "key": "secret:llm-gateway/key-judge",
            "roles": ["mdl:decider"],
            "data_tier": "local-only",
        },
    ]
    for spec in (rich(tmp_path, roles=_with_decider(), keys=keys), gw.load_spec(LAB_SPEC)):
        for k in json.loads(gw.render(spec)[KEYS])["keys"]:
            assert k["models"], f"key {k['key_alias']} renders an empty models list"
