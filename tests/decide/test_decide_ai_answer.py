# SPDX-License-Identifier: Apache-2.0
"""The ``ai_answer`` record derived from a cascade decision (ADR-0061, slice 3)."""

import json
from pathlib import Path

import jsonschema
import pytest
import schema_check as sc
from decide_support import abstain, fixed, spec

from homelabnext import provenance
from homelabnext.decide import CallableTier, Cascade, Item, TierAnswer
from homelabnext.decide.adapter import handle_decide

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas/platform/ai_answer.schema.json"
VALIDATOR = jsonschema.Draft202012Validator(
    json.loads(SCHEMA_PATH.read_text()), registry=sc.build_registry(ROOT)
)
ITEM = Item("i-1", "a plain change")
SECRET = "SECRET-RATIONALE-TEXT"


def record(tiers, **over):
    d = Cascade(spec(**over), tiers).decide(ITEM).to_dict()
    assert not list(VALIDATOR.iter_errors(d["ai_answer"])), d["ai_answer"]
    return d["ai_answer"]


def test_floor_answer_is_code_with_no_model_fields():
    r = record({"floor": fixed("floor", "accept", 1.0), "small": abstain("small"),
                "large": abstain("large")})  # fmt: skip
    assert r == {"source": "code", "producer": "floor", "why": []}


def test_model_answer_names_the_role_and_one_why_per_cheaper_tier():
    r = record({"floor": abstain("floor"), "small": fixed("small", "accept", 0.5),
                "large": fixed("large", "accept", 0.95)})  # fmt: skip
    assert r["source"] == "model"
    assert r["producer"] == "large"
    assert r["model_role"] == "mdl:main-reasoner"
    assert r["why"] == [
        {"tier": "floor", "outcome": "abstained"},
        {"tier": "small", "outcome": "below-threshold"},
    ]
    assert not {"model", "request_id", "provider"} & set(r)


@pytest.mark.parametrize(
    "fn, outcome",
    [
        (lambda i: TierAnswer("not-a-label", 0.9), "invalid"),
        (lambda i: TierAnswer("escalate", 0.9), "abstained"),
        (lambda i: 1 / 0, "error"),
    ],
)
def test_each_tier_outcome_maps_to_the_why_vocabulary(fn, outcome):
    r = record({"floor": CallableTier("floor", fn), "small": fixed("small", "accept", 0.95),
                "large": abstain("large")})  # fmt: skip
    assert r["why"] == [{"tier": "floor", "outcome": outcome}]


def test_escalation_is_human_with_the_full_why():
    r = record({"floor": abstain("floor"), "small": fixed("small", "accept", 0.1),
                "large": CallableTier("large", lambda i: 1 / 0)})  # fmt: skip
    assert r["source"] == "human" and r["producer"] == "human"
    assert r["why"] == [
        {"tier": "floor", "outcome": "abstained"},
        {"tier": "small", "outcome": "below-threshold"},
        {"tier": "large", "outcome": "error"},
    ]
    assert not {"model_role", "model", "request_id", "provider"} & set(r)


def test_budget_outcome_is_recorded():
    clock = iter([0.0, 10.0, 10.0, 10.0, 10.0]).__next__
    d = Cascade(spec(), {"floor": abstain("floor"), "small": abstain("small"),
                         "large": abstain("large")}, clock=clock).decide(ITEM)  # fmt: skip
    assert d.to_dict()["ai_answer"]["why"][0] == {"tier": "floor", "outcome": "budget"}


def test_the_impact_scan_line_is_not_a_cheaper_path():
    from homelabnext.decide import ImpactScanner

    scanner = ImpactScanner({"high": ["production"]})
    d = Cascade(spec(), {"floor": fixed("floor", "accept", 1.0), "small": abstain("small"),
                         "large": abstain("large")}, scanner=scanner)  # fmt: skip
    dd = d.decide(Item("i-2", "touches production")).to_dict()
    assert any(s["tier"] == "impact-scan" for s in dd["trace"])
    assert dd["ai_answer"]["why"] == []


def test_no_free_text_from_the_item_or_a_rationale_is_in_the_record():
    bad = CallableTier("floor", lambda i: TierAnswer(None, rationale=SECRET))
    broken = CallableTier("small", lambda i: (_ for _ in ()).throw(ValueError(SECRET)))
    item = Item("i-3", f"item text {SECRET}")
    d = Cascade(spec(), {"floor": bad, "small": broken, "large": abstain("large")}).decide(item)
    full = d.to_dict()
    assert SECRET in json.dumps(full["trace"])  # the trace keeps its detail ...
    assert SECRET not in json.dumps(full["ai_answer"])  # ... the record never does


def test_decision_document_is_additive_and_adapter_carries_the_record():
    d = Cascade(spec(), {"floor": fixed("floor", "accept", 1.0), "small": abstain("small"),
                         "large": abstain("large")}).decide(ITEM).to_dict()  # fmt: skip
    for key in ("item_id", "verdict", "tier", "confidence", "impact", "base_impact", "escalated",
                "acted", "interim", "audit", "trace"):  # fmt: skip
        assert key in d
    c = Cascade(spec(), {"floor": fixed("floor", "accept", 1.0), "small": abstain("small"),
                         "large": abstain("large")})  # fmt: skip
    code, body = handle_decide({"unit-spec": c}, {"spec": "unit-spec", "id": "x", "text": "t"})
    assert code == 200 and body["decision"]["ai_answer"]["source"] == "code"


def test_from_decision_without_a_role_map_still_reads_the_decision():
    d = Cascade(spec(), {"floor": abstain("floor"), "small": fixed("small", "accept", 0.9),
                         "large": abstain("large")}).decide(ITEM)  # fmt: skip
    assert provenance.from_decision(d)["model_role"] == "mdl:fast-classifier"


@pytest.mark.parametrize(
    "doc",
    [
        {"source": "model", "producer": "small", "why": []},  # a model answer names a role
        {"source": "code", "producer": "floor", "why": [], "model_role": "mdl:fast-classifier"},
        {"source": "human", "producer": "human", "why": [], "request_id": "r-1"},
        {"source": "human", "producer": "human", "why": [{"tier": "a", "outcome": "x"}]},
        {"source": "human", "producer": "human", "why": [], "note": "free text"},
    ],
)
def test_the_schema_refuses_what_it_should(doc):
    assert list(VALIDATOR.iter_errors(doc))


def test_the_schema_is_a_draft_naming_the_adr():
    assert "ADR-0061" in json.loads(SCHEMA_PATH.read_text())["x-draft"]
