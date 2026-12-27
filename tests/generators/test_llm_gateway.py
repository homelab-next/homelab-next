# SPDX-License-Identifier: Apache-2.0
"""LLM gateway config generator: render, the locality rule, the audit of rendered files, the CLI
drift check and the config of ADR-0038 (``gateway/gateway.json``: shape, refusals, audit)."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.cli import main as hnx
from homelabnext.generators import llm_gateway as gw
from homelabnext.schema_registry import validator

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "compose" / "lab-in-a-box" / "config" / "llm-gateway"
LAB_SPEC = LAB / "gateway.yml"
LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow test servers bind loopback only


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
        "admin_key": "secret:llm-gateway/admin-key",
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
    assert sorted(files) == ["gateway/.hnx-generated", "gateway/gateway.json"]
    doc = json.loads(files[gw.NEUTRAL])
    assert sorted(doc["roles"]) == ["agent-local", "cloud-reasoner", "small-local"]
    (cloud,) = doc["roles"]["cloud-reasoner"]["deployments"]
    assert (cloud["protocol"], cloud["model"]) == ("anthropic", "example-cloud-1")
    keys = {k["alias"]: k for k in doc["keys"]}
    assert keys["local-agent"]["roles"] == ["agent-local", "small-local"]
    assert keys["local-agent"]["key_env"] == "HNX_SECRET_LLM_GATEWAY_KEY_LOCAL_AGENT"


def test_database_url_is_optional_and_not_used(tmp_path):
    """A site's spec from before the field was dropped renders the same bytes as one without."""
    with_it = gw.render_file(make_spec(tmp_path))
    doc = spec_doc()
    del doc["database_url"]
    path = tmp_path / "gateway.yml"
    path.write_text(yaml.safe_dump(doc))
    assert gw.render_file(path) == with_it
    shared = make_spec(tmp_path, database_url=doc["admin_key"])
    assert gw.render_file(shared) == with_it


def test_the_provision_command_is_gone(capsys):
    assert hnx(["gen", "gateway", "provision", "keys.json"]) == 2
    assert "invalid choice: 'provision'" in capsys.readouterr().err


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
    roles = json.loads(files[gw.NEUTRAL])["roles"]
    assert roles["cloud-reasoner"]["fallbacks"] == ["small-local"]


@pytest.mark.parametrize(
    "over, words",
    [
        ({"admin_key": "sk-fake-literal-admin-key"}, "admin_key: must be a secret:"),
        ({"backends": {"svc:infer-a": {"locality": "local", "port": 8000}}}, "backends does not"),
        ({"local_only": ["not-a-role"]}, "is not an mdl: role id"),
        ({"surprise": 1}, "unknown key 'surprise'"),
        ({"database_url": "secret:db\nx"}, "control characters"),
        ({"database_url": "postgresql://u:example@db/x"}, "database_url: must be a secret:"),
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
    roles = json.loads(files[gw.NEUTRAL])["roles"]
    bases = {d["base_url"] for r in roles.values() for d in r["deployments"]}
    assert {"http://gpu-box.svc.example.internal:8000"} <= bases  # no-raw-endpoint: allow alias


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
    assert "inference.svc.example.internal" in files[gw.NEUTRAL]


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
    assert host in files[gw.NEUTRAL]


def test_a_spec_domain_that_differs_from_the_registry_is_refused(tmp_path):
    reg = registry_with(tmp_path, "compute")
    with pytest.raises(gw.GatewaySpecError, match="differs from the registry's"):
        gw.render_file(make_spec(tmp_path, registry=reg, domain="elsewhere.example"))


@pytest.mark.static
def test_audit_refuses_a_self_declared_local_backend():
    spec, files = lab_files()
    bad = dataclasses.replace(spec.backends["inference-small"], host="api.example.com", port=443)
    spec.backends["inference-small"] = bad
    doc = json.loads(files[gw.NEUTRAL])
    for d in doc["roles"]["fast-classifier"]["deployments"]:
        d["base_url"] = (
            "https://api.example.com:443"  # no-raw-endpoint: allow a cloud host in a test
        )
    files[gw.NEUTRAL] = json.dumps(doc)
    problems = "\n".join(gw.audit(files, spec))
    assert "backend svc:inference-small is declared local but api.example.com" in problems
    assert (
        "local-only/agent role fast-classifier (profile:reader is data_tier local-only) has a "
        "cloud deployment" in problems
    )


# --- no second gateway (ADR-0022, amended 2026-10-31) ---------------------------------------------


def test_a_spec_with_a_bifrost_block_is_refused(tmp_path):
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.render_file(make_spec(tmp_path, bifrost={"data_dir": "/app/data"}))
    assert any("bifrost" in p for p in exc.value.problems), exc.value.problems


def test_two_cloud_backends_of_one_provider_render_as_two_deployments(tmp_path):
    # refused only while a second gateway kept one provider per name; each is kept apart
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
    rendered = json.loads(files[gw.NEUTRAL])["roles"]
    (second,) = rendered["second-cloud"]["deployments"]
    (first,) = rendered["cloud-reasoner"]["deployments"]
    assert (second["model"], first["model"]) == ("example-cloud-2", "example-cloud-1")
    assert second["api_key_env"] != first["api_key_env"]


def test_a_role_bound_twice_on_one_backend_renders_both_bindings(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["bindings"].append(
        {"backend": "svc:infer-b", "model_id": "small-model-alt"}
    )
    files = gw.render_file(make_spec(tmp_path, roles))
    deployments = json.loads(files[gw.NEUTRAL])["roles"]["small-local"]["deployments"]
    first = ROLES["roles"]["small-local"]["bindings"][0]["model_id"]
    assert [d["model"] for d in deployments] == [first, "small-model-alt"]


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
            {"keys": with_extra_key("secret:llm-gateway/admin-key")},
            "key batch and admin_key use the same secret",
        ),
        (
            {"keys": with_extra_key("secret:llm-gateway/anthropic-api-key")},
            "the upstream key of backend svc:cloud",
        ),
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


# --- limits are rendered as declared; a zero or missing count never means unlimited ------------


def with_limits(limits):
    keys = spec_doc()["keys"]
    keys[1] = dict(keys[1], limits=limits)
    return keys


@pytest.mark.parametrize(
    "limits, words",
    [
        ({"window_s": 3600, "max_requests": 0}, "0 would read as unlimited"),
        ({"window_s": 60, "max_requests": "3"}, "must be a whole number"),
        ({"window_s": 60, "max_requests": 2.5}, "must be a whole number"),
        ({"window_s": 60, "max_tokens": True}, "must be a whole number"),
        ({"window_s": 0.5, "max_requests": 3}, "window_s must be a whole number of seconds"),
        ({"window_s": 60}, "limits needs max_requests, max_tokens or max_cost"),
    ],
)
def test_a_key_limit_that_cannot_be_enforced_is_refused(tmp_path, limits, words):
    with pytest.raises(gw.GatewaySpecError, match=words):
        gw.render_file(make_spec(tmp_path, keys=with_limits(limits)))


def test_a_role_limit_of_zero_is_refused(tmp_path):
    roles = copy.deepcopy(ROLES)
    roles["roles"]["small-local"]["limits"] = {"window_s": 3600, "max_requests": 0}
    with pytest.raises(
        gw.GatewaySpecError, match="small-local/limits/max_requests: fails minimum 1"
    ):
        gw.render_file(make_spec(tmp_path, roles))


@pytest.mark.parametrize("window, count", [(3600, 1), (10, 5), (90, 3)])
def test_a_limit_keeps_its_own_window(tmp_path, window, count):
    limits = {"window_s": window, "max_requests": count}
    doc = json.loads(gw.render_file(make_spec(tmp_path, keys=with_limits(limits)))[gw.NEUTRAL])
    keys = {k["alias"]: k for k in doc["keys"]}
    assert keys["cloud-tool"]["limits"] == limits | {"max_tokens": None}


# --- audit of rendered files (what --check runs on disk) -----------------------------------------


def lab_files():
    spec = gw.load_spec(LAB_SPEC)
    return spec, dict(gw.render(spec))


def test_audit_passes_the_rendered_lab_config():
    spec, files = lab_files()
    assert gw.audit(files, spec) == []


def test_check_fails_on_a_tampered_output_dir_and_on_drift(tmp_path, capsys):
    out = tmp_path / "out"
    shutil.copytree(LAB, out)
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 0
    cfg = out / gw.NEUTRAL
    doc = json.loads(cfg.read_text())
    doc["roles"]["fast-classifier"]["fallbacks"] = ["x"]
    cfg.write_text(json.dumps(doc))
    assert hnx(["gen", "gateway", "render", str(LAB_SPEC), str(out), "--check"]) == 1
    err = capsys.readouterr().err
    assert f"differs: {gw.NEUTRAL}" in err
    assert "role fast-classifier falls back to x, which is not a role here" in err


def test_render_writes_and_is_idempotent(tmp_path, capsys):
    spec = make_spec(tmp_path)
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 0
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 0
    assert "wrote 0, unchanged 2" in capsys.readouterr().out


def test_bad_spec_exits_1(tmp_path, capsys):
    spec = make_spec(tmp_path, admin_key="literal")
    assert hnx(["gen", "gateway", "render", str(spec), str(tmp_path / "o")]) == 1
    assert "must be a secret" in capsys.readouterr().err


# --- the old admin key name is refused (ADR-0045 decision 5) -----------------------------------


def old_spec(tmp_path, keep_new=False, **over):
    doc = spec_doc(**over)
    if not keep_new:
        del doc["admin_key"]
    make_spec(tmp_path).write_text(yaml.safe_dump(doc))
    return tmp_path / "gateway.yml"


def problems_of(path) -> list[str]:
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.render_file(path)
    return exc.value.problems


@pytest.mark.parametrize("namespace", ["llm-gateway", "gateway"])
def test_master_key_is_refused_with_both_steps_in_order(tmp_path, namespace):
    (why,) = problems_of(old_spec(tmp_path, master_key=f"secret:{namespace}/master-key"))
    new = f"secret:{namespace}/admin-key"
    assert why.index("first seed") < why.index(f"then write admin_key: {new}")
    assert "broad and fresh" in why and "keeps running" in why


@pytest.mark.parametrize("namespace", ["llm-gateway", "gateway"])
def test_master_key_already_naming_the_new_name_is_not_told_to_seed_it_again(tmp_path, namespace):
    old = "secret:" + f"{namespace}/admin-key"
    (why,) = problems_of(old_spec(tmp_path, master_key=old))
    assert "holds the old value under this name" in why and "delete the stored value" in why
    assert why.index("first seed") < why.index(f"then write admin_key: {old}-2")


@pytest.mark.parametrize("value", [None, 5, [], "sk-fake-literal-old-admin", "secret:X/Y"])
@pytest.mark.parametrize("keep_new", [False, True])
def test_master_key_is_refused_whatever_it_holds(tmp_path, value, keep_new):
    (why,) = problems_of(old_spec(tmp_path, keep_new=keep_new, master_key=value))
    assert why.startswith("master_key is now admin_key")
    assert "admin_key: secret:llm-gateway/admin-key" in why
    assert "sk-fake" not in why


@pytest.mark.parametrize("key", ["MASTER_KEY", "Master_Key", "master-key", "Admin_Key"])
def test_another_spelling_of_the_field_is_an_unknown_key(tmp_path, key):
    over = {key: "secret:llm-gateway/admin-key"}
    assert f"unknown key {key!r}" in problems_of(make_spec(tmp_path, **over))


@pytest.mark.parametrize(
    "ref",
    [
        "secret:llm-gateway/master-key",
        "secret:gateway/master-key",
        "secret:lab/inference/master-key",
        "secret:master-key",
        "secret:gateway/master_key",
        "secret:gateway/master.key",
        "secret:llm-gateway-master-key",
        "secret:" + "gateway/master-key/",
    ],
)
def test_the_old_name_is_refused_as_the_value_of_admin_key(tmp_path, ref):
    (why,) = problems_of(make_spec(tmp_path, admin_key=ref))
    assert why.startswith(f"admin_key: {ref} is the old admin key's name")
    assert why.index("first seed") < why.index("then write admin_key: ")


@pytest.mark.parametrize(
    "value", [None, 5, "secret:" + "LLM-GATEWAY/MASTER-KEY", "SECRET:" + "a/b"]
)
def test_an_admin_key_that_is_no_reference_is_refused(tmp_path, value):
    assert problems_of(make_spec(tmp_path, admin_key=value)) == [
        "admin_key: must be a secret:<name> reference, never a literal value"
    ]


def test_a_refused_spec_writes_nothing(tmp_path, capsys):
    out = tmp_path / "o"
    spec = old_spec(tmp_path, master_key="secret:llm-gateway/master-key")
    assert hnx(["gen", "gateway", "render", str(spec), str(out)]) == 1
    assert "first seed" in capsys.readouterr().err
    assert not out.exists()


# --- the gateway's name --------------------------------------------------------------------------


def test_a_spec_name_must_be_a_slug(tmp_path):
    spec = LAB_SPEC.read_text().replace("name: lab-in-a-box", "name: Lab In A Box")
    (tmp_path / "gateway.yml").write_text(spec)
    with pytest.raises(gw.GatewaySpecError) as exc:
        gw.spec_from_dict(yaml.safe_load(spec), base=LAB)
    assert any("must be a lower-case slug" in p for p in exc.value.problems)


# --- the telemetry reader (docs/orchestration-telemetry.md) ------------------------------------
ORCH = ROOT / "examples" / "llm-orchestrator-gateway"


@pytest.mark.parametrize(
    ("block", "words"),
    [
        ({"key": "plain"}, "telemetry_reader.key"),
        ({"key": "secret:llm-gateway/key-telemetry-reader", "x": 1}, "telemetry_reader takes key"),
        ("secret:llm-gateway/key-telemetry-reader", "telemetry_reader takes key"),
        ({"key": "secret:llm-gateway/key-home-vllm-a"}, "use the same secret"),
        ({"key": "secret:llm-gateway/admin-key"}, "use the same secret"),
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


# --- TLP ceilings (ADR-0033 decisions 10, 11, 12) -------------------------------------------------
TERMS = {"retention": "none", "training": "none", "ref": "the provider's terms, 2026-09"}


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
    keys = {k["alias"]: k for k in json.loads(gw.render(spec)[gw.NEUTRAL])["keys"]}
    assert keys["local-agent"]["tlp_ceiling"] == "red"
    assert keys["cloud-tool"]["tlp_ceiling"] == "clear"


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
    assert doc["admin_key_env"] == "HNX_SECRET_LLM_GATEWAY_ADMIN_KEY"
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
    # a role's limit is whole: one budget, in its own window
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
        gw.render(spec)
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
            'admin_key_env must be "HNX_SECRET_LLM_GATEWAY_ADMIN_KEY", the spec\'s',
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


def test_a_spec_that_stops_being_expressible_writes_nothing(tmp_path, capsys):
    path = make_spec(tmp_path, roles=RICH_ROLES)
    out = tmp_path / "out"
    assert hnx(["gen", "gateway", "render", str(path), str(out)]) == 0
    before = (out / NEUTRAL).read_text()
    roles = copy.deepcopy(RICH_ROLES)
    del roles["roles"]["cloud-reasoner"]["limits"]["cost_per_1k_tokens"]
    (tmp_path / "roles.json").write_text(json.dumps(roles))
    for extra in ([], ["--check"]):
        assert hnx(["gen", "gateway", "render", str(path), str(out), *extra]) == 1
        assert "cannot express this spec" in capsys.readouterr().err
    assert (out / NEUTRAL).read_text() == before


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


def test_a_decision_role_renders_in_the_neutral_config(tmp_path):
    doc = neutral(rich(tmp_path, roles=_with_decider()))
    assert list(SCHEMA.iter_errors(doc)) == []
    assert doc["roles"]["decider"]["kind"] == "decision"
    assert doc["roles"]["decider"]["deployments"][0]["protocol"] == "openai"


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


# --- a backend's reply model is checked -----------------------------------------------------------
def _checking(switch=True, backends=("svc:infer-a",)):
    doc = copy.deepcopy(spec_doc())
    for b in backends:
        doc["backends"][b]["check_reply_model"] = switch
    return {"backends": doc["backends"]}


def test_the_reply_model_check_is_rendered_on_its_backend_only_and_audited(tmp_path):
    spec = rich(tmp_path, **_checking())
    doc = neutral(spec)
    assert list(SCHEMA.iter_errors(doc)) == []
    checked = {
        d["backend"]: d.get("check_reply_model")
        for r in doc["roles"].values()
        for d in r["deployments"]
    }
    assert checked["infer-a"] is True
    assert all(v is None for k, v in checked.items() if k != "infer-a")
    assert not gw._neutral_spec_problems(doc, spec)
    for d in [d for r in doc["roles"].values() for d in r["deployments"]]:
        d.pop("check_reply_model", None)
    assert "check_reply_model must be true" in "\n".join(gw._neutral_spec_problems(doc, spec))


def test_a_spec_without_the_reply_model_check_renders_as_before(tmp_path):
    plain = gw.render_file(make_spec(tmp_path))["gateway/gateway.json"]
    assert "check_reply_model" not in plain
    off = gw.render_file(make_spec(tmp_path, **_checking(switch=False)))
    assert off["gateway/gateway.json"] == plain


@pytest.mark.parametrize(
    "over, want",
    [
        (_checking(switch="yes"), "check_reply_model must be true or false"),
        (_checking(switch=None), "check_reply_model must be true or false"),
        (_checking(backends=("svc:cloud",)), "check_reply_model is for a local backend"),
    ],
)
def test_a_reply_model_check_that_cannot_work_is_refused(tmp_path, over, want):
    with pytest.raises(gw.GatewaySpecError) as e:
        gw.render_file(make_spec(tmp_path, **over))
    assert want in "\n".join(e.value.problems)


@pytest.mark.parametrize("kind, role", [("embedding", "embedder"), ("decision", "decider")])
def test_the_reply_model_check_is_for_chat_roles_only(tmp_path, kind, role):
    roles = _with_decider()
    if kind == "embedding":
        del roles["roles"]["decider"]
    (p,) = [
        p
        for p in _refused(tmp_path, roles=roles, **_checking(backends=("svc:infer-b",)))
        if f"mdl:{role} " in p
    ]
    assert f"check_reply_model is for chat roles only, not a {kind} role" in p


# --- run tokens (ADR-0047 decision 5) -----------------------------------------------------------

RUN_TOKENS = {
    "keys": {"k1": "secret:llm-gateway/run-token-1", "k2": "secret:llm-gateway/run-token-2"},
    "required_from": "2099-12-31",
    "profile_keys": "optional",
}
PROFILE = {"id": "profile:reader", "model_role": "mdl:agent-local", "data_tier": "local-only"}


def run_token_spec(tmp_path, run_tokens=RUN_TOKENS, **over):
    (tmp_path / "profile.json").write_text(json.dumps(PROFILE))
    over.setdefault("profiles", ["profile.json"])
    if run_tokens is not None:
        over["run_tokens"] = run_tokens
    return make_spec(tmp_path, **over)


def keys_of(path):
    doc = json.loads(gw.render_file(path)[gw.NEUTRAL])
    return doc, {k["alias"]: k for k in doc["keys"]}


def test_without_run_tokens_nothing_about_them_is_rendered(tmp_path):
    doc, keys = keys_of(run_token_spec(tmp_path, run_tokens=None))
    assert not {"run_token_keys", "run_binding_required_from"} & set(doc)
    assert not [k for k in keys.values() if "run_binding" in k]


@pytest.mark.parametrize("binding", ["required", "optional"])
def test_the_binding_of_a_profile_key_is_the_one_the_spec_states(tmp_path, binding):
    local = {**spec_doc()["keys"][0], "run_binding": "optional"}
    path = run_token_spec(
        tmp_path, {**RUN_TOKENS, "profile_keys": binding}, keys=[local, spec_doc()["keys"][1]]
    )
    doc, keys = keys_of(path)
    assert doc["run_token_keys"] == {
        "k1": "HNX_SECRET_LLM_GATEWAY_RUN_TOKEN_1",
        "k2": "HNX_SECRET_LLM_GATEWAY_RUN_TOKEN_2",
    }
    assert doc["run_binding_required_from"] == "2099-12-31"
    assert keys["agent-reader"]["run_binding"] == binding
    assert keys["local-agent"]["run_binding"] == "optional"
    assert "run_binding" not in keys["cloud-tool"]
    spec = gw.load_spec(path)
    assert gw.audit(gw.render(spec), spec) == []


def test_the_wrap_up_settings_are_rendered_only_when_the_spec_sets_them(tmp_path):
    plain, _ = keys_of(run_token_spec(tmp_path))
    assert not {"run_wrap_up_turns", "run_wrap_up_reserve_tokens"} & set(plain)
    path = run_token_spec(tmp_path, {**RUN_TOKENS, "wrap_up_turns": 3, "wrap_up_reserve_tokens": 0})
    doc, _ = keys_of(path)
    assert (doc["run_wrap_up_turns"], doc["run_wrap_up_reserve_tokens"]) == (3, 0)
    spec = gw.load_spec(path)
    assert gw.audit(gw.render(spec), spec) == []
    files = dict(gw.render(spec))
    files[gw.NEUTRAL] = json.dumps({**doc, "run_wrap_up_turns": 16})
    del files[gw.NEUTRAL_MARKER]
    assert [p for p in gw.audit(files, spec) if "run_wrap_up_turns" in p]


@pytest.mark.parametrize(
    "over, words",
    [
        ({"run_tokens": {"keys": RUN_TOKENS["keys"], "required_from": "2099-12-31"}}, "all three"),
        ({"run_tokens": {**RUN_TOKENS, "profile_keys": "yes"}}, "required or optional"),
        ({"run_tokens": {**RUN_TOKENS, "wrap_up_turns": 17}}, "from 0 to 16"),
        ({"run_tokens": {**RUN_TOKENS, "wrap_up_reserve_tokens": True}}, "from 0 to 1048576"),
        ({"run_tokens": {**RUN_TOKENS, "wrap_up": 1}}, "all three"),
        ({"run_tokens": {**RUN_TOKENS, "required_from": "2099-02-30"}}, "must be a date"),
        ({"run_tokens": {**RUN_TOKENS, "keys": {}}}, "one kid, or two"),
        ({"run_tokens": None}, "all three"),
        ({"run_tokens": {}}, "all three"),
        ({"run_tokens": {**RUN_TOKENS, "required_from": "0001-01-01"}}, "or later"),
        ({"run_tokens": {**RUN_TOKENS, "required_from": "2019-12-31"}}, "or later"),
        ({"run_tokens": {**RUN_TOKENS, "keys": {"k1": "a-literal"}}}, "secret:<name> reference"),
        (
            {"run_tokens": {**RUN_TOKENS, "keys": {"k1": "secret:llm-gateway/admin-key"}}},
            "use the same secret",
        ),
        ({"keys": [{**spec_doc()["keys"][0], "run_binding": "optional"}]}, "needs the run_tokens"),
        ({"keys": [{**spec_doc()["keys"][0], "run_binding": "maybe"}]}, "run_binding must be"),
    ],
)
def test_run_token_spec_errors_are_reported(tmp_path, over, words):
    with pytest.raises(gw.GatewaySpecError, match=words):
        gw.render_file(make_spec(tmp_path, **over))


@pytest.mark.parametrize(
    "path, value",
    [
        (("run_binding_required_from",), "2199-01-01"),
        (("run_token_keys",), {"k1": "HNX_SECRET_LLM_GATEWAY_RUN_TOKEN_2"}),
        (("keys", 0, "run_binding"), "none"),
    ],
)
def test_the_audit_refuses_an_edited_run_token_setting(tmp_path, path, value):
    spec = gw.load_spec(run_token_spec(tmp_path, {**RUN_TOKENS, "profile_keys": "required"}))
    files = dict(gw.render(spec))
    doc = json.loads(files[gw.NEUTRAL])
    node = doc
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    files[gw.NEUTRAL] = json.dumps(doc)
    del files[gw.NEUTRAL_MARKER]
    assert [p for p in gw.audit(files, spec) if "the spec's" in p]


# ------------------------------------------------------------- the fleet stop key (ADR-0047)

STOP_BLOCK = {"stop_key": "secret:llm-gateway/fleet-stop-key"}


def test_the_fleet_stop_key_is_rendered_only_for_a_spec_that_has_it(tmp_path):
    plain = gw.render_file(make_spec(tmp_path))[gw.NEUTRAL]
    assert "fleet_stop_key_env" not in plain
    path = make_spec(tmp_path, fleet_stop=STOP_BLOCK)
    files = gw.render_file(path)
    doc = json.loads(files[gw.NEUTRAL])
    assert doc.pop("fleet_stop_key_env") == "HNX_SECRET_LLM_GATEWAY_FLEET_STOP_KEY"
    assert doc == json.loads(plain)
    spec = gw.load_spec(path)
    assert gw.audit(files, spec) == []
    # a hand edit that drops the key, or gives it another credential's variable, is refused
    for edit in (None, doc["admin_key_env"]):
        changed = json.loads(files[gw.NEUTRAL])
        changed.pop("fleet_stop_key_env")
        if edit:
            changed["fleet_stop_key_env"] = edit
        assert gw.audit({**files, gw.NEUTRAL: json.dumps(changed)}, spec)


@pytest.mark.parametrize(
    "block, words",
    [
        ({}, "takes stop_key"),
        ({**STOP_BLOCK, "start_key": "secret:x/y"}, "takes stop_key"),
        (None, "takes stop_key"),
        ({"stop_key": "a-literal"}, "secret:<name> reference"),
        ({"stop_key": "secret:llm-gateway/admin-key"}, "use the same secret"),
    ],
)
def test_a_bad_fleet_stop_block_is_refused(tmp_path, block, words):
    with pytest.raises(gw.GatewaySpecError, match=words):
        gw.load_spec(make_spec(tmp_path, fleet_stop=block))


def test_a_key_marked_agent_is_rendered_and_listed_as_an_agents(tmp_path):
    keys = spec_doc()["keys"]
    assert not any("agent" in k for k in json.loads(
        gw.render_file(make_spec(tmp_path, fleet_stop=STOP_BLOCK))[gw.NEUTRAL])["keys"])  # fmt: skip
    keys[0]["agent"] = True
    path = make_spec(tmp_path, keys=keys, fleet_stop=STOP_BLOCK)
    files = gw.render_file(path)
    rows = {k["alias"]: k for k in json.loads(files[gw.NEUTRAL])["keys"]}
    assert rows["local-agent"]["agent"] is True and "agent" not in rows["cloud-tool"]
    spec = gw.load_spec(path)
    assert gw.audit(files, spec) == []
    agents, services = gw.fleet_report(spec)
    assert agents.endswith("local-agent") and services.endswith("cloud-tool")
    assert gw.fleet_report(gw.load_spec(make_spec(tmp_path, keys=keys))) == []
    keys[0]["agent"] = "yes"
    with pytest.raises(gw.GatewaySpecError, match="agent must be true or false"):
        gw.load_spec(make_spec(tmp_path, keys=keys))
