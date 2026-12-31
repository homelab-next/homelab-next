# SPDX-License-Identifier: Apache-2.0
"""The risk-gate engine (``homelabnext.broker.risk``, ADR-0054): the policy file and its refusals,
the score and band boundaries, floors, overrides, deny by default, the rate limit, the emergency
switch, shadow mode, the worked example and ``hnx broker gate eval``."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from homelabnext.broker import risk
from homelabnext.broker.cli import main
from homelabnext.broker.risk import PolicyError, evaluate, load_policy, parse_policy
from homelabnext.cli import main as hnx

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples" / "broker" / "risk"
POLICY = EXAMPLES / "policy.yml"
DECLARATIONS = EXAMPLES / "declarations.yml"


def doc(**changes):
    """A small valid policy: no overrides, floors, denies or exemptions unless a test adds one."""
    base = {
        "policy_id": "test",
        "mode": "enforce",
        "applies_to": ["profile:responder"],
        "weights": {"reversibility": 1, "blast_radius": 1, "sensitivity": 1, "reach": 1},
        "bands": {"auto_max": 2, "notify_max": 5, "approve_max": 8},
        "attribute_floors": [],
        "overrides": [],
        "target_floors": [],
        "hard_deny": [],
        "rate": {"max_unapproved_per_action_per_hour": 6, "actions": {}},
        "lockdown_exempt": [],
    }
    base.update(changes)
    return base


def attrs(reversibility=0, blast_radius=0, sensitivity=0, reach=0, **extra):
    return {
        "reversibility": reversibility,
        "blast_radius": blast_radius,
        "sensitivity": sensitivity,
        "reach": reach,
        **extra,
    }


def judge(policy=None, action="demo.act", attributes=None, **kwargs):
    kwargs.setdefault("recent_unapproved", 0)
    kwargs.setdefault("lockdown", False)
    return evaluate(
        parse_policy(policy or doc()),
        action,
        attrs() if attributes is None else attributes,
        **kwargs,
    )


def of_score(score):
    """Four attributes, none above 3, adding up to ``score``."""
    values = []
    for _ in range(4):
        values.append(min(3, score - sum(values)))
    return attrs(*values)


# ---------------------------------------------------------------- score and thresholds
@pytest.mark.parametrize(
    "score, tier",
    [
        (0, "auto"),
        (1, "auto"),
        (2, "auto"),
        (3, "auto_notify"),
        (4, "auto_notify"),
        (5, "auto_notify"),
        (6, "needs_approval"),
        (7, "needs_approval"),
        (8, "needs_approval"),
        (9, "operator_only"),
        (10, "operator_only"),
        (11, "operator_only"),
        (12, "operator_only"),
    ],
)
def test_every_score_maps_to_its_tier(score, tier):
    d = judge(attributes=of_score(score))
    assert (d.score, d.tier, d.computed_tier) == (score, tier, tier)
    assert d.applied_floors == () and d.overrides == () and d.rate_limit_hit is False


def test_the_score_is_the_weighted_sum():
    weights = {"reversibility": 2, "blast_radius": 0, "sensitivity": 3, "reach": 1}
    d = judge(doc(weights=weights), attributes=attrs(1, 3, 1, 2))
    assert d.score == 2 * 1 + 0 * 3 + 3 * 1 + 1 * 2 == 7
    assert d.tier == "needs_approval"


def test_tightened_thresholds_move_the_boundaries():
    p = doc(bands={"auto_max": 0, "notify_max": 1, "approve_max": 3})
    got = [judge(p, attributes=of_score(s)).tier for s in range(5)]
    assert got == ["auto", "auto_notify", "needs_approval", "needs_approval", "operator_only"]


def test_reasons_say_each_non_zero_attribute_in_words():
    d = judge(attributes=attrs(1, 0, 3, 0))
    assert "reversibility=1: easily undone (restart, re-run, remove a rule)" in d.reasons
    assert "sensitivity=3: the lake, backups, GPU cards" in d.reasons
    assert "score 4: auto_notify" in d.reasons
    assert not [r for r in d.reasons if r.startswith(("blast_radius", "reach"))]


# ---------------------------------------------------------------- deny by default
def test_an_undeclared_action_is_operator_only():
    d = evaluate(parse_policy(doc()), "demo.act", None, recent_unapproved=0, lockdown=False)
    assert (d.score, d.tier, d.computed_tier) == (None, "operator_only", "operator_only")
    assert d.reasons == ("risk-undeclared: the action declares no risk",)
    assert d.blocks is True


def test_an_undeclared_action_cannot_be_overridden():
    p = doc(overrides=[{"action": "demo.act", "band": "auto", "why": "convenient"}])
    d = evaluate(parse_policy(p), "demo.act", None, recent_unapproved=0, lockdown=False)
    assert d.tier == "operator_only" and d.overrides == ()


@pytest.mark.parametrize(
    "declared",
    [
        {},
        {"reversibility": 0, "blast_radius": 0, "sensitivity": 0},
        attrs(reversibility=4),
        attrs(blast_radius=-1),
        attrs(sensitivity=1.0),
        attrs(reach=True),
        attrs(reach="0"),
        attrs(colour=0),
        attrs(relaxable="yes"),
        [0, 0, 0, 0],
    ],
)
def test_a_malformed_declaration_counts_as_undeclared(declared):
    d = evaluate(parse_policy(doc()), "demo.act", declared, recent_unapproved=0, lockdown=False)
    assert d.tier == "operator_only" and d.score is None
    assert d.reasons[0].startswith("risk-undeclared: ")


# ---------------------------------------------------------------- hard deny
def test_the_hard_deny_list_wins_whatever_the_score():
    p = doc(hard_deny=[{"action": "demo.act", "why": "never by itself"}])
    d = judge(p)
    assert (d.score, d.computed_tier, d.tier) == (0, "auto", "operator_only")
    assert "hard-deny: never by itself" in d.reasons


def test_a_hard_denied_action_that_declares_nothing_says_both():
    p = doc(hard_deny=[{"action": "demo.act", "why": "never by itself"}])
    d = evaluate(parse_policy(p), "demo.act", None, recent_unapproved=0, lockdown=False)
    assert d.tier == "operator_only"
    assert d.reasons[-1] == "hard-deny: never by itself"


# ---------------------------------------------------------------- attribute floors
ANY_THREE = [
    {"attribute": a, "at_least": 3, "band": "approve"}
    for a in ("reversibility", "blast_radius", "sensitivity", "reach")
]


@pytest.mark.parametrize("attribute", ["reversibility", "blast_radius", "sensitivity", "reach"])
def test_any_single_attribute_at_three_waits_for_the_operator(attribute):
    d = judge(doc(attribute_floors=ANY_THREE), attributes=attrs(**{attribute: 3}))
    assert (d.computed_tier, d.tier) == ("auto_notify", "needs_approval")
    assert d.applied_floors == (f"attribute: {attribute} at least 3 is needs_approval",)
    assert [r for r in d.reasons if r.startswith(f"{attribute}=3: ")]


@pytest.mark.parametrize("attribute", ["reversibility", "blast_radius", "sensitivity", "reach"])
def test_two_is_below_the_floor(attribute):
    d = judge(doc(attribute_floors=ANY_THREE), attributes=attrs(**{attribute: 2}))
    assert d.tier == "auto" and d.applied_floors == ()


def test_a_floor_never_lowers():
    low = [{"attribute": "reach", "at_least": 1, "band": "notify"}]
    d = judge(doc(attribute_floors=low), attributes=attrs(3, 3, 2, 1))
    assert d.tier == "operator_only"
    assert d.applied_floors == ("attribute: reach at least 1 is auto_notify",)


def test_a_floor_can_demand_the_operator():
    floors = [{"attribute": "sensitivity", "at_least": 3, "band": "operator"}]
    assert judge(doc(attribute_floors=floors), attributes=attrs(sensitivity=3)).tier == (
        "operator_only"
    )


# ---------------------------------------------------------------- target floors
def test_a_target_floor_raises_only_its_target():
    p = doc(target_floors=[{"target": "svc:secrets", "band": "approve", "why": "it seals"}])
    held = judge(p, target="svc:secrets")
    assert held.tier == "needs_approval"
    assert held.applied_floors == ("target: svc:secrets is needs_approval",)
    assert "target floor svc:secrets: it seals" in held.reasons
    assert judge(p, target="svc:web").tier == "auto"
    assert judge(p).tier == "auto"


# ---------------------------------------------------------------- overrides
def override(band, why="written reason", action="demo.act"):
    return doc(overrides=[{"action": action, "band": band, "why": why}])


@pytest.mark.parametrize(
    "score, band, tier",
    [
        (0, "notify", "auto_notify"),
        (0, "approve", "needs_approval"),
        (0, "operator", "operator_only"),
        (3, "auto", "auto"),
        (5, "auto", "auto"),
        (6, "operator", "operator_only"),
        (8, "approve", "needs_approval"),
    ],
)
def test_an_override_replaces_the_band_and_records_its_reason(score, band, tier):
    d = judge(override(band), attributes=of_score(score))
    assert d.tier == tier
    assert d.overrides == (f"override to {tier}: written reason",)
    assert d.overrides[0] in d.reasons


@pytest.mark.parametrize("score", [6, 7, 8])
@pytest.mark.parametrize("band", ["auto", "notify"])
def test_an_override_never_drops_a_six_below_the_operators_approval(score, band):
    d = judge(override(band), attributes=of_score(score))
    assert d.tier == "needs_approval" and d.overrides == ()
    assert [r for r in d.reasons if r.startswith("override ignored: ")]


@pytest.mark.parametrize("score", [9, 12])
@pytest.mark.parametrize("band", ["auto", "notify", "approve"])
def test_an_override_never_softens_a_nine(score, band):
    d = judge(override(band), attributes=of_score(score))
    assert d.tier == "operator_only" and d.overrides == ()
    assert [r for r in d.reasons if r.startswith("override ignored: ")]


def test_an_override_never_softens_a_floor():
    p = override("auto")
    p["attribute_floors"] = ANY_THREE
    p["target_floors"] = [{"target": "svc:secrets", "band": "approve", "why": "it seals"}]
    assert judge(p, attributes=attrs(reversibility=3)).tier == "needs_approval"
    assert judge(p, target="svc:secrets").tier == "needs_approval"
    assert judge(p, recent_unapproved=6).tier == "needs_approval"
    assert judge(p, attributes=attrs(1), lockdown=True).tier == "needs_approval"
    assert judge(p, broker_tier="privileged").tier == "needs_approval"
    assert judge(p, requires_approval=True).tier == "needs_approval"


def test_a_computed_operator_only_is_final_even_under_a_six():
    p = override("approve")
    p["bands"] = {"auto_max": 0, "notify_max": 1, "approve_max": 3}
    d = judge(p, attributes=of_score(4))
    assert d.tier == "operator_only" and d.overrides == ()
    assert "override ignored: a computed operator_only is final" in d.reasons


def test_an_override_for_another_action_does_nothing():
    d = judge(override("operator", action="other.act"))
    assert d.tier == "auto" and d.overrides == ()


# ---------------------------------------------------------------- manifest floors
def test_a_privileged_action_never_runs_by_itself():
    d = judge(broker_tier="privileged")
    assert d.tier == "needs_approval"
    assert d.applied_floors == ("manifest: privileged is needs_approval",)


@pytest.mark.parametrize("tier", ["read", "write", "execute", None])
def test_other_broker_tiers_add_no_floor(tier):
    assert judge(broker_tier=tier).tier == "auto"


def test_requires_approval_holds_unless_the_declaration_is_relaxable():
    held = judge(requires_approval=True)
    assert held.tier == "needs_approval"
    assert held.applied_floors == ("manifest: requires_approval is needs_approval",)
    assert judge(attributes=attrs(relaxable=False), requires_approval=True).tier == (
        "needs_approval"
    )
    assert judge(attributes=attrs(relaxable=True), requires_approval=True).tier == "auto"


def test_an_unknown_broker_tier_is_a_caller_error():
    with pytest.raises(ValueError, match="broker_tier"):
        judge(broker_tier="root")


# ---------------------------------------------------------------- rate limit
@pytest.mark.parametrize("recent, hit", [(0, False), (5, False), (6, True), (7, True), (600, True)])
def test_the_rate_limit_holds_the_run_past_the_limit(recent, hit):
    d = judge(recent_unapproved=recent)
    assert d.rate_limit_hit is hit
    assert d.tier == ("needs_approval" if hit else "auto")
    if hit:
        assert d.applied_floors == ("rate: 6 unapproved runs an hour is needs_approval",)
        assert f"rate limit: {recent} unapproved runs in the last hour (limit 6)" in d.reasons


def test_an_action_can_carry_its_own_rate_limit():
    p = doc(rate={"max_unapproved_per_action_per_hour": 1, "actions": {"demo.busy": 60}})
    assert judge(p, action="demo.busy", recent_unapproved=59).rate_limit_hit is False
    assert judge(p, action="demo.busy", recent_unapproved=60).rate_limit_hit is True
    assert judge(p, recent_unapproved=1).rate_limit_hit is True


def test_the_rate_limit_never_lowers_an_operator_only():
    d = judge(attributes=of_score(9), recent_unapproved=100)
    assert d.tier == "operator_only" and d.rate_limit_hit is True


@pytest.mark.parametrize("recent", [-1, None, True, 1.5])
def test_a_count_that_is_not_a_count_is_a_caller_error(recent):
    with pytest.raises(ValueError, match="recent_unapproved"):
        judge(recent_unapproved=recent)


# ---------------------------------------------------------------- the emergency switch
@pytest.mark.parametrize("state, why", [(True, "lockdown is on"), (None, "cannot be read")])
def test_lockdown_holds_whatever_changes_something(state, why):
    d = judge(attributes=attrs(reversibility=1), lockdown=state)
    assert d.tier == "needs_approval"
    assert d.applied_floors == ("lockdown is needs_approval",)
    assert [r for r in d.reasons if why in r]


@pytest.mark.parametrize("state", ["off", 0, "", "on"])
def test_a_lockdown_state_that_is_not_false_counts_as_locked(state):
    assert judge(attributes=attrs(reversibility=1), lockdown=state).tier == "needs_approval"


@pytest.mark.parametrize("action", ["notify.page", "case.open"])
def test_lockdown_exempt_actions_keep_their_tier(action):
    p = doc(lockdown_exempt=["notify.page", "case.open"])
    d = judge(p, action=action, attributes=attrs(1, 0, 0, 1), lockdown=True)
    assert d.tier == "auto" and d.applied_floors == ()
    assert "lockdown: exempt, not raised" in d.reasons
    assert judge(p, attributes=attrs(1, 0, 0, 1), lockdown=True).tier == "needs_approval"


@pytest.mark.parametrize("tier", ["execute", "privileged"])
def test_an_execute_or_privileged_action_is_never_exempt_from_lockdown(tier):
    p = doc(lockdown_exempt=["demo.act"])
    d = judge(p, attributes=attrs(reversibility=1), lockdown=True, broker_tier=tier)
    assert d.tier == "needs_approval"
    assert "lockdown is needs_approval" in d.applied_floors


@pytest.mark.parametrize("tier", ["read", "write", None])
def test_the_exemption_holds_for_the_other_tiers(tier):
    p = doc(lockdown_exempt=["demo.act"])
    d = judge(p, attributes=attrs(reversibility=1), lockdown=True, broker_tier=tier)
    assert d.tier == "auto"


def test_lockdown_leaves_reads_and_lane_writes_alone():
    assert judge(attributes=attrs(sensitivity=2), lockdown=True).tier == "auto"
    assert judge(attributes=attrs(reversibility=1), lockdown=True, lane_write=True).tier == "auto"


def test_lockdown_does_not_exempt_from_other_floors():
    p = doc(lockdown_exempt=["demo.act"], attribute_floors=ANY_THREE)
    assert judge(p, attributes=attrs(reversibility=3), lockdown=True).tier == "needs_approval"
    assert judge(p, recent_unapproved=6, lockdown=True).tier == "needs_approval"


# ---------------------------------------------------------------- shadow
@pytest.mark.parametrize("score", [0, 4, 7, 10])
def test_shadow_mode_returns_the_same_decision_and_never_blocks(score):
    live = judge(attributes=of_score(score))
    shadow = judge(doc(mode="shadow"), attributes=of_score(score))
    assert (shadow.tier, shadow.score, shadow.reasons) == (live.tier, live.score, live.reasons)
    assert shadow.shadow is True and live.shadow is False
    assert shadow.blocks is False
    assert live.blocks is (live.tier in ("needs_approval", "operator_only"))


def test_an_undeclared_action_in_shadow_is_flagged_but_not_blocking():
    p = parse_policy(doc(mode="shadow"))
    d = evaluate(p, "demo.act", None, recent_unapproved=0, lockdown=False)
    assert d.tier == "operator_only" and d.shadow is True and d.blocks is False


def test_the_record_is_plain_data():
    d = judge(override("notify"), recent_unapproved=1)
    assert d.to_dict() == {
        "action": "demo.act",
        "score": 0,
        "computed_tier": "auto",
        "tier": "auto_notify",
        "reasons": list(d.reasons),
        "applied_floors": [],
        "overrides": ["override to auto_notify: written reason"],
        "rate_limit_hit": False,
        "shadow": False,
        "blocks": False,
    }


def test_the_policy_says_which_callers_it_gates():
    p = parse_policy(doc())
    assert p.applies_to == frozenset({"profile:responder"})


def test_changing_the_source_document_later_changes_nothing():
    source = doc(lockdown_exempt=["demo.act"])
    p = parse_policy(source)
    source["bands"]["auto_max"] = 5
    source["lockdown_exempt"].clear()
    d = evaluate(p, "demo.act", attrs(reversibility=3), recent_unapproved=0, lockdown=True)
    assert d.tier == "auto_notify"


# ---------------------------------------------------------------- policy refusals
def _drop(key):
    return lambda p: p.pop(key)


def _set(key, value):
    return lambda p: p.__setitem__(key, value)


ONE = {"action": "demo.act", "band": "auto", "why": "x"}


@pytest.mark.parametrize(
    "change, needle",
    [
        (_drop("weights"), "weights"),
        (_drop("hard_deny"), "hard_deny"),
        (_drop("rate"), "rate"),
        (_drop("lockdown_exempt"), "lockdown_exempt"),
        (_set("mode", "off"), "mode"),
        (_set("surprise", 1), "surprise"),
        (
            _set("weights", {"reversibility": -1, "blast_radius": 1, "sensitivity": 1, "reach": 1}),
            "weights",
        ),
        (_set("bands", {"auto_max": 2, "notify_max": 6, "approve_max": 8}), "notify_max"),
        (_set("bands", {"auto_max": 2, "notify_max": 5, "approve_max": 9}), "approve_max"),
        (_set("bands", {"auto_max": 5, "notify_max": 5, "approve_max": 8}), "increase"),
        (_set("bands", {"auto_max": 2, "notify_max": 5, "approve_max": 5}), "increase"),
        (_set("overrides", [{"action": "demo.act", "band": "auto"}]), "why"),
        (_set("overrides", [{**ONE, "why": "   "}]), "why"),
        (_set("overrides", [ONE, ONE]), "overrides: demo.act is listed twice"),
        (_set("hard_deny", [{"action": "demo.act"}]), "why"),
        (
            _set("hard_deny", [{"action": "demo.act", "why": "a"}] * 2),
            "hard_deny",
        ),
        (
            lambda p: p.update(overrides=[ONE], hard_deny=[{"action": "demo.act", "why": "a"}]),
            "also on the hard-deny list",
        ),
        (
            _set("target_floors", [{"target": "svc:a", "band": "approve", "why": "w"}] * 2),
            "target_floors",
        ),
        (
            _set("attribute_floors", [{"attribute": "reach", "at_least": 4, "band": "approve"}]),
            "attribute_floors",
        ),
        (
            _set("attribute_floors", [{"attribute": "reach", "at_least": 3, "band": "auto"}]),
            "attribute_floors",
        ),
        (_set("rate", {"max_unapproved_per_action_per_hour": -1, "actions": {}}), "rate"),
    ],
)
def test_a_bad_policy_is_refused_naming_the_problem(change, needle):
    p = doc()
    change(p)
    with pytest.raises(PolicyError) as info:
        parse_policy(p)
    assert needle in "\n".join(info.value.problems), info.value.problems
    assert needle in str(info.value)


def test_a_policy_that_is_not_a_mapping_is_refused():
    with pytest.raises(PolicyError):
        parse_policy(["nope"])


@pytest.mark.parametrize(
    "name, text",
    [
        ("missing.yml", None),
        ("broken.yml", "a: [1,\n"),
        ("twice.yml", "mode: shadow\nmode: enforce\n"),
        ("list.yml", "- a\n"),
        ("binary.yml", b"\xff\xfe: x\n"),
    ],
)
def test_an_unreadable_policy_file_is_a_policy_error(tmp_path, name, text):
    path = tmp_path / name
    if isinstance(text, bytes):
        path.write_bytes(text)
    elif text is not None:
        path.write_text(text, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


# ---------------------------------------------------------------- the worked example (ADR-0054)
#: action -> (score, tier)
WORKED = {
    "case.open": (2, "auto"),
    "notify.page": (3, "auto"),
    "container.restart": (2, "auto"),
    "service.restart": (4, "auto_notify"),
    "firewall.block-ip": (6, "needs_approval"),
    "user.disable": (6, "needs_approval"),
    "host.isolate": (5, "needs_approval"),
    "alert.close": (2, "auto"),
    "data.delete-records": (4, "needs_approval"),
    "data.delete-protected": (9, "operator_only"),
    "host.power-off": (9, "operator_only"),
}


def _declared():
    return risk.load_declarations(DECLARATIONS)


def _run(action, **kwargs):
    entry = _declared()[action]
    kwargs.setdefault("recent_unapproved", 0)
    kwargs.setdefault("lockdown", False)
    return evaluate(
        load_policy(POLICY),
        action,
        entry["risk"],
        broker_tier=entry["tier"],
        requires_approval=entry["requires_approval"],
        **kwargs,
    )


def test_the_example_declares_exactly_the_worked_actions():
    assert set(_declared()) == set(WORKED)


@pytest.mark.parametrize("action", sorted(WORKED))
def test_every_worked_action_lands_in_its_tier(action):
    d = _run(action)
    assert (d.score, d.tier) == WORKED[action]
    assert d.shadow is True and d.blocks is False  # the example ships in shadow


def test_the_example_holds_a_restart_of_the_secret_store():
    assert _run("service.restart", target="svc:secrets").tier == "needs_approval"


def test_in_lockdown_the_example_still_pages_and_opens_cases():
    ran = {a for a in WORKED if _run(a, lockdown=True).tier in ("auto", "auto_notify")}
    assert ran == {"case.open", "notify.page"}


def test_host_isolation_waits_even_without_the_manifest_facts():
    d = evaluate(
        load_policy(POLICY),
        "host.isolate",
        _declared()["host.isolate"]["risk"],
        recent_unapproved=0,
        lockdown=False,
    )
    assert d.tier == "needs_approval"


@pytest.mark.parametrize(
    "text",
    [
        "- a\n",
        "declarations: {}\n",
        "declarations: [1]\n",
        "declarations: [{tier: read}]\n",
        "declarations: [{action: a.b}, {action: a.b}]\n",
        "a: [1,\n",
    ],
)
def test_a_bad_declarations_file_is_refused(tmp_path, text):
    (tmp_path / "d.yml").write_text(text, encoding="utf-8")
    with pytest.raises(PolicyError):
        risk.load_declarations(tmp_path / "d.yml")


# ---------------------------------------------------------------- hnx broker gate eval
def _eval(*args):
    return main(["gate", "eval", "--policy", str(POLICY), *args])


def test_cli_evaluates_a_declared_action(capsys):
    files = ["--policy", str(POLICY), "--declarations", str(DECLARATIONS)]
    rc = hnx(["broker", "gate", "eval", *files, "firewall.block-ip"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("firewall.block-ip: needs_approval (score 6) [shadow: nothing is held]\n")
    assert "  sensitivity=2: accounts, firewall, secrets\n" in out


def test_cli_prints_the_record_as_json(capsys):
    assert _eval("--attributes", "1", "0", "1", "0", "--json", "demo.act") == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["score"], out["tier"], out["shadow"]) == (2, "auto", True)


def test_cli_passes_the_run_time_facts_to_the_engine(capsys):
    base = ["--declarations", str(DECLARATIONS), "--json", "service.restart"]
    for extra in (["--target", "svc:secrets"], ["--recent", "6"], ["--lockdown", "on"]):
        assert _eval(*extra, *base) == 0
        assert json.loads(capsys.readouterr().out)["tier"] == "needs_approval", extra
    assert _eval("--lockdown", "unknown", *base) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "needs_approval"
    assert _eval("--lockdown", "on", "--lane-write", *base) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "auto_notify"


def test_cli_an_action_nothing_declares_is_operator_only(capsys):
    assert _eval("--declarations", str(DECLARATIONS), "made.up") == 0
    assert capsys.readouterr().out.startswith("made.up: operator_only (score -)")
    assert _eval("made.up") == 0
    assert "risk-undeclared" in capsys.readouterr().out


def test_cli_enforce_mode_has_no_shadow_note(tmp_path, capsys):
    path = tmp_path / "p.json"
    path.write_text(json.dumps(doc()), encoding="utf-8")
    assert main(["gate", "eval", "--policy", str(path), "--attributes", *"0000", "a.b"]) == 0
    assert capsys.readouterr().out.startswith("a.b: auto (score 0)\n")


@pytest.mark.parametrize(
    "args",
    [
        ["--policy", "missing.yml", "a.b"],
        ["--policy", str(POLICY), "--declarations", "missing.yml", "a.b"],
        ["--policy", str(POLICY), "--recent", "-1", "a.b"],
    ],
)
def test_cli_exit_2_on_bad_input(args, capsys):
    assert main(["gate", "eval", *args]) == 2
    assert capsys.readouterr().err.startswith("hnx broker gate: ")


def test_cli_refuses_both_ways_of_declaring(capsys):
    with pytest.raises(SystemExit) as info:
        _eval("--declarations", str(DECLARATIONS), "--attributes", *"0000", "a.b")
    assert info.value.code == 2
    capsys.readouterr()


def test_the_schema_example_is_a_policy():
    for path in sorted((ROOT / "schemas" / "broker" / "examples").glob("risk_policy.*")):
        load_policy(path)


def test_the_module_does_not_change_its_input():
    source = doc()
    before = copy.deepcopy(source)
    parse_policy(source)
    assert source == before
