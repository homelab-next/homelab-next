# SPDX-License-Identifier: Apache-2.0
"""``GroundedTier``: an answer citing what the evidence lacks abstains, so the item escalates."""

import json
from pathlib import Path

import jsonschema
import pytest
import schema_check as sc
from decide_support import abstain, fixed, spec, spec_doc

from homelabnext.decide import (
    CallableTier,
    Cascade,
    FaultyTier,
    GroundedTier,
    Item,
    TierAnswer,
    parse_spec,
)
from homelabnext.decide.grounded import SAFETY_LABELS

ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = jsonschema.Draft202012Validator(
    json.loads((ROOT / "schemas/platform/ai_answer.schema.json").read_text()),
    registry=sc.build_registry(ROOT),
)
ITEM = Item("i-1", "connection from 198.51.100.7 to host app.example.com, CVE-2024-12345")


def says(rationale, label="accept", conf=0.95, impact=None):
    return CallableTier("small", lambda i: TierAnswer(label, conf, impact, rationale))


def run(small, **over):
    tiers = {"floor": abstain("floor"), "small": small, "large": abstain("large")}
    d = Cascade(spec(**over), tiers).decide(ITEM)
    assert not list(VALIDATOR.iter_errors(d.to_dict()["ai_answer"])), d.to_dict()["ai_answer"]
    return d


def test_ungrounded_answer_abstains_and_ends_at_a_person():
    d = run(GroundedTier(says("seen from 192.0.2.99")))
    assert d.verdict == "human" and d.escalated and not d.acted
    step = d.trace[1]
    assert step.outcome == "abstained" and "not in evidence" in step.detail
    assert step.grounding["outcome"] == "review" and step.grounding["kinds_not_found"] == ["ipv4"]


def test_one_missing_indicator_is_enough_among_true_ones():
    d = run(GroundedTier(says("198.51.100.7 and app.example.com and CVE-2023-99999")))
    assert d.verdict == "human" and d.trace[1].outcome == "abstained"
    assert d.trace[1].grounding["cited"] == 3 and d.trace[1].grounding["grounded"] == 2


def test_ungrounded_answer_falls_through_to_a_later_tier():
    tiers = {"floor": abstain("floor"), "small": GroundedTier(says("see 192.0.2.99")),
             "large": fixed("large", "reject", 0.95)}  # fmt: skip
    d = Cascade(spec(), tiers).decide(ITEM)
    assert (d.verdict, d.tier) == ("reject", "large")
    assert d.trace[1].outcome == "abstained"


def test_grounded_answer_passes_unchanged():
    plain = says("198.51.100.7 contacted app.example.com")
    d = run(GroundedTier(plain))
    assert (d.verdict, d.tier, d.confidence) == ("accept", "small", 0.95)
    assert d.trace[1].outcome == "answered"
    assert d.trace[1].grounding["outcome"] == "grounded"
    assert d.to_dict()["ai_answer"]["grounding"] == {
        "outcome": "grounded", "cited": 2, "grounded": 2, "kinds_not_found": []
    }  # fmt: skip


def test_answer_citing_nothing_passes_and_is_not_marked_grounded():
    d = run(GroundedTier(says("looks routine")))
    assert d.verdict == "accept"
    assert d.to_dict()["ai_answer"]["grounding"]["outcome"] == "no-claims"


def test_a_fault_in_the_check_abstains_the_same_way():
    def boom(item):
        raise RuntimeError("evidence store down")

    d = run(GroundedTier(says("198.51.100.7"), evidence=boom))
    assert d.verdict == "human" and not d.acted
    assert d.trace[1].outcome == "abstained" and d.trace[1].grounding["outcome"] == "error"


def test_no_evidence_abstains():
    d = run(GroundedTier(says("198.51.100.7"), evidence=lambda i: ""))
    assert d.verdict == "human" and d.trace[1].grounding["outcome"] == "error"


def test_the_evidence_can_be_more_than_the_item_text():
    g = GroundedTier(says("seen from 192.0.2.99"), evidence=lambda i: [i.text, "tool: 192.0.2.99"])
    assert run(g).verdict == "accept"


def test_known_names_are_checked():
    g = GroundedTier(says("host web-01 is affected"), known=["web-01"])
    d = run(g)
    assert d.verdict == "human" and d.trace[1].grounding["kinds_not_found"] == ["name"]


def test_there_is_no_score_floor_in_the_acting_path():
    # 9 of 10 grounded would clear any floor; one invented indicator still holds the answer
    ok = " ".join(f"198.51.100.{n}" for n in range(1, 10))
    item = Item("i-2", ok)
    t = GroundedTier(says(ok + " 192.0.2.1"))
    assert t.decide(item).label is None


def test_already_abstaining_tier_is_untouched():
    t = GroundedTier(abstain("small"))
    assert t.decide(ITEM) == TierAnswer(None) and t.name == "small"


SAFETY = spec_doc(id="safety-spec", safety=True)


def test_a_safety_raise_is_still_applied_when_ungrounded():
    s = parse_spec(SAFETY)
    raiser = says("192.0.2.99", label="raise", conf=0.5, impact="high")
    tiers = {"floor": abstain("floor"),
             "small": GroundedTier(raiser, safe_labels=SAFETY_LABELS),
             "large": abstain("large")}  # fmt: skip
    d = Cascade(s, tiers).decide(ITEM)
    assert d.impact == "high" and d.trace[1].outcome == "below-threshold"
    assert d.trace[1].grounding["outcome"] == "review"
    assert not d.acted


def test_a_safety_spec_still_never_approves_through_a_grounded_tier():
    s = parse_spec(SAFETY)
    tiers = {"floor": abstain("floor"), "small": GroundedTier(says("ok", label="accept")),
             "large": abstain("large")}  # fmt: skip
    d = Cascade(s, tiers).decide(ITEM)
    assert d.verdict == "human" and d.trace[1].outcome == "invalid"


def test_the_record_for_an_escalation_carries_the_grounding_outcome():
    d = run(GroundedTier(says("seen from 192.0.2.99")))
    r = d.to_dict()["ai_answer"]
    assert r["source"] == "human"
    assert r["grounding"]["outcome"] == "review"
    assert {"tier": "small", "outcome": "abstained"} in r["why"]


def test_the_record_holds_no_indicator_value_or_rationale():
    d = run(GroundedTier(says("seen from 192.0.2.99 SECRET-RATIONALE")))
    blob = json.dumps(d.to_dict()["ai_answer"])
    assert "192.0.2.99" not in blob and "SECRET-RATIONALE" not in blob


def test_an_ungrounded_decision_has_no_grounding_key():
    d = run(fixed("small", "accept", 0.95))
    assert "grounding" not in d.to_dict()["ai_answer"]
    assert all("grounding" not in s for s in d.to_dict()["trace"])


# K-06 still holds with a grounded tier in the chain
@pytest.mark.parametrize("mode", ["error", "timeout", "garbage", "bad_confidence"])
def test_k06_faulty_wrapped_tier_escalates_never_answers(mode):
    bad = GroundedTier(FaultyTier(says("198.51.100.7"), mode))
    d = run(bad)
    assert d.verdict == "human" and d.escalated and not d.acted
    assert d.trace[1].outcome in ("error", "timeout", "invalid")


def test_k06_real_deadline_still_fires_through_the_wrapper():
    s = parse_spec(
        spec_doc(
            tiers=[{"name": "floor"}, {"name": "small", "model_role": "mdl:a", "timeout_ms": 50}]
        )
    )
    slow = GroundedTier(FaultyTier(says("198.51.100.7"), "hang", hang_s=0.4))
    d = Cascade(s, {"floor": abstain("floor"), "small": slow}).decide(ITEM)
    assert d.verdict == "human" and d.trace[1].outcome == "timeout"
