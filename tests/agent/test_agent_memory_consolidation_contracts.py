# SPDX-License-Identifier: Apache-2.0
"""The contracts of memory consolidation (ADR-0050 plan step 2): the compiler's rules for
``memory_consolidation`` and ``memory_index``, and the report fields no ordinary run may set.
The schemas' examples and negatives are held by ``tools/schema_check.py`` and the event's by
``tests/events/test_contracts.py``."""

import pytest
from agent_support import canonical_pack, library, spec, verified

from homelabnext.agent import CeilingPolicy, SpecError, compile_profile, verify_profile
from homelabnext.agent.compiler import CONSOLIDATION_SCOPE, profile_digest
from homelabnext.agent.memory import MemoryStore, MemoryUpdateError

#: a role table with one role in the lab and one that leaves it
ROLES = {
    "fast-classifier": {"bindings": [{"backend": "svc:local"}]},
    "main-reasoner": {"bindings": [{"backend": "svc:local"}]},
    "cloud-reasoner": {"bindings": [{"backend": "svc:cloud", "leaves_lab": True}]},
}


def consolidating(**extra):
    """The canonical spec opted in to consolidation."""
    s = spec()
    s["memory_consolidation"] = {"model_role": "mdl:main-reasoner", "budgets": dict(s["budgets"])}
    s.update(extra)
    return s


def block(**extra):
    return {**consolidating()["memory_consolidation"], **extra}


def compiled(s, **kw):
    kw.setdefault("roles", ROLES)
    return compile_profile(s, library(), **kw)


def policy(s, **entry):
    return CeilingPolicy(
        {s["id"]: {**s["ceiling"], "data_tier": s["data_tier"], **entry}}, source="test-policy"
    )


def test_the_compiler_fills_both_scope_lists_and_the_defaults():
    got = compiled(consolidating(memory_index={"max_bytes": 1000}))
    assert got["memory_scopes"] == ["analyst", CONSOLIDATION_SCOPE]
    assert got["platform_scopes"] == [CONSOLIDATION_SCOPE]
    assert got["memory_limits"] == {"keep_last": {CONSOLIDATION_SCOPE: {"*": 1}}}
    assert got["memory_index"] == {"max_bytes": 1000, "max_entries": 200, "tail": "off"}
    assert got["memory_consolidation"] == {
        "model_role": "mdl:main-reasoner",
        "budgets": spec()["budgets"],
        "every": "24h",
        "hypothesis_ttl": "14d",
        "max_runs": 20,
        "max_retires": 20,
        "max_pending": 10,
        "auto_promote": False,
    }


def test_a_spec_without_the_blocks_compiles_to_the_same_digest_whatever_roles_are_passed():
    assert compiled(spec()) == compile_profile(spec(), library())
    assert "memory_consolidation" not in compiled(spec())


@pytest.mark.parametrize(
    "extra",
    [
        {"memory_consolidation": block(auto_promote=True)},
        {"memory_index": {"tail": "keys"}},
    ],
)
@pytest.mark.parametrize("reads", [True, None])
def test_the_compiler_refuses_auto_promote_and_tail_keys_on_a_reader(extra, reads):
    s = consolidating(**extra)
    if reads is not None:
        s["reads_untrusted"] = reads
    with pytest.raises(SpecError, match="reads untrusted"):
        compiled(s)
    s["reads_untrusted"] = False
    assert compiled(s)["reads_untrusted"] is False


@pytest.mark.parametrize(
    "extra",
    [
        {"memory_scopes": ["analyst", CONSOLIDATION_SCOPE]},
        {"platform_scopes": [CONSOLIDATION_SCOPE]},
        {"memory_limits": {"records": {CONSOLIDATION_SCOPE: 5}}},
    ],
)
@pytest.mark.parametrize("opted", [True, False])
def test_the_compiler_refuses_a_spec_that_declares_the_platform_scope(extra, opted):
    s = consolidating() if opted else spec()
    s.update(extra)
    with pytest.raises(SpecError, match="platform's memory scope"):
        compiled(s)


def test_a_memory_index_without_consolidation_is_refused():
    s = spec()
    s["memory_index"] = {}
    with pytest.raises(SpecError, match="needs memory_consolidation"):
        compiled(s)


@pytest.mark.parametrize("missing", ["model_role", "budgets"])
def test_the_model_role_and_the_budgets_have_no_default(missing):
    s = consolidating()
    del s["memory_consolidation"][missing]
    with pytest.raises(SpecError, match=missing):
        compiled(s)


def test_the_budgets_of_a_pass_stay_within_the_ceiling():
    s = consolidating()
    s["memory_consolidation"]["budgets"]["max_input_tokens"] = 10**9
    with pytest.raises(SpecError, match="memory_consolidation"):
        compiled(s)


def test_a_cloud_role_above_the_profiles_ceiling_is_refused():
    s = consolidating(memory_consolidation=block(model_role="mdl:cloud-reasoner"))
    with pytest.raises(SpecError, match="below the profile's red"):
        compiled(s)
    # a cloud-allowed actor without the local-only MCP server: its ceiling is clear
    s.update(data_tier="cloud-allowed", mcp=[], capabilities=[])
    assert compiled(s)["memory_consolidation"]["model_role"] == "mdl:cloud-reasoner"


@pytest.mark.parametrize("roles", [None, {}, {"fast-classifier": ROLES["fast-classifier"]}])
def test_a_local_profile_needs_the_role_table_to_hold_the_role(roles):
    with pytest.raises(SpecError, match="role table"):
        compiled(consolidating(), roles=roles)


@pytest.mark.parametrize("key,cap", [("max_bytes", 65_536), ("max_entries", 512)])
def test_caps_above_the_policys_are_refused(key, cap):
    with pytest.raises(SpecError, match="above the policy's cap"):
        compiled(consolidating(memory_index={key: cap + 1}))
    s = consolidating(memory_index={key: 100})
    with pytest.raises(SpecError, match="above the policy's cap"):
        compiled(s, policy=policy(s, memory_index={key: 99}))
    assert compiled(s, policy=policy(s, memory_index={key: 100}))["memory_index"][key] == 100


@pytest.mark.parametrize("caps", [{"max_bytes": 65_537}, {"max_lines": 1}, {"max_entries": True}])
def test_a_policy_may_only_lower_the_caps(caps):
    with pytest.raises(SpecError, match="memory_index"):
        policy(spec(), memory_index=caps)


def test_verify_holds_the_same_rules_against_an_edited_profile():
    got = compiled(consolidating())
    assert verify_profile(got) == []
    got["memory_consolidation"]["auto_promote"] = True
    got["digest"] = profile_digest(got)
    assert any("auto_promote" in p for p in verify_profile(got))


@pytest.mark.parametrize(
    "extra",
    [{"rung": "note"}, {"kind": "fact"}, {"consolidation_reason": "confirmed"}, {"expect_rev": 1}],
)
def test_an_ordinary_pack_may_not_set_a_consolidation_field(extra):
    profile = verified(compiled(consolidating()))
    store = MemoryStore()
    pack, digest = canonical_pack(profile)
    update = {"scope": "analyst", "op": "add", "key": "a", "value": "v", **extra}
    with pytest.raises(MemoryUpdateError, match="consolidation"):
        store.apply_updates(profile, [update], pack=pack, pack_hash=digest)
    assert store.read(profile, "analyst")["entries"] == {}
