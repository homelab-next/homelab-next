# SPDX-License-Identifier: Apache-2.0
"""The decision-question registry (ADR-0055): every shipped question is valid, the schema refuses
what it must, and the live question keeps the live caller's wording."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from homelabnext.decide.question_eval import load_items
from homelabnext.decide.questions import (
    QUESTIONS_DIR,
    QuestionError,
    load_question,
    load_registry,
    parse_question,
)

ROOT = Path(__file__).resolve().parents[2]


def _doc(qid: str = "vault-overlap") -> dict:
    return yaml.safe_load((QUESTIONS_DIR / f"{qid}.yml").read_text(encoding="utf-8"))


def test_registry_loads_and_ships_the_two_named_questions():
    reg = load_registry()
    assert reg["vault-overlap"].status == "live-unvalidated"
    assert reg["hostile-content"].status == "draft"
    for qid in ("phishing-email", "malicious-url", "alert-triage"):
        assert reg[qid].status == "draft"


def test_every_question_fixture_exists_and_uses_its_labels():
    for q in load_registry().values():
        fx = q.eval_set.get("fixture")
        assert fx, f"{q.id}: ship a synthetic fixture"
        items = load_items(ROOT / fx)
        assert items
        assert {it["gold"] for it in items} <= set(q.label_ids), q.id
        assert {it["gold"] for it in items} >= {q.positive_label}, q.id


def test_vault_overlap_keeps_the_live_wording():
    q = load_registry()["vault-overlap"]
    body = q.systemone_question()
    assert body["type"] == "choice"
    assert body["instructions"] == "How does Proposal B relate to Proposal A?"
    assert list(body["criteria"]) == ["duplicate_or_subsumes", "related_but_distinct", "unrelated"]
    assert body["criteria"]["unrelated"] == "no meaningful overlap"
    assert q.fail_direction == "open" and q.headline["metric"] == "missed-duplicate-rate"


def test_hostile_content_is_a_fail_closed_noul_question():
    q = load_registry()["hostile-content"]
    assert q.systemone_question() == {"type": "noul", "instructions": q.instructions}
    assert q.label_ids[0] == q.positive_label == "hostile"
    assert q.fail_direction == "closed"


def test_dga_domain_records_a_public_benchmark_with_licence_and_citation():
    q = load_registry()["dga-domain"]
    pb = q.public_benchmark
    assert pb and pb["licence"] and pb["citation"] and pb["holdout"]
    assert pb["pass_bar"]["label_recall_min"] == {"legit": 0.98}
    assert q.status == "draft"  # a public benchmark alone never makes a question live
    assert q.fail_direction == "open"  # a detection: an error is a miss


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda pb: pb.pop("citation"), "citation"),
        (lambda pb: pb.update(data="/abs/test.jsonl"), "public_benchmark.data"),
        (lambda pb: pb.pop("pass_bar"), "public_benchmark.pass_bar"),
        (lambda pb: pb["pass_bar"].update(label_recall_min={"nope": 0.9}), "not a label"),
        (lambda pb: pb["pass_bar"].update(label_recall_min={"legit": 2}), "label_recall_min"),
        (lambda pb: pb.update(extra=1), "unknown keys"),
    ],
)
def test_public_benchmark_schema_refuses(mutate, needle):
    d = _doc("dga-domain")
    mutate(d["eval_set"]["public_benchmark"])
    with pytest.raises(QuestionError) as ei:
        parse_question(d)
    assert any(needle in p for p in ei.value.problems), ei.value.problems


def test_public_sources_carry_a_licence_verdict():
    for q in load_registry().values():
        for s in q.training_sources:
            if s["kind"] == "public":
                assert s["licence"] and s["use"] in ("yes", "research-only", "no", "unknown")


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda d: d.pop("pass_bar"), "missing keys"),
        (lambda d: d.update(status="shipped"), "status"),
        (lambda d: d.update(serving="gpu"), "serving"),
        (lambda d: d.update(serving="small-lora"), "adapter"),
        (lambda d: d.update(adapter="x-v1"), "only a small-lora"),
        (lambda d: d.update(model_role="fast-classifier"), "model_role"),
        (lambda d: d.update(fail_direction="sideways"), "fail_direction"),
        (lambda d: d.update(min_confidence=1.5), "min_confidence"),
        (
            lambda d: d["labels"].append({"id": "unrelated", "definition": "a second copy here"}),
            "unique",
        ),
        (lambda d: d["labels"][0].update(definition="dup"), "written definition"),
        (lambda d: d["headline"].update(positive_label="nope"), "positive_label"),
        (lambda d: d["eval_set"].update(gold="/abs/gold.jsonl"), "eval_set.gold"),
        (lambda d: d["eval_set"].update(gold="../up/gold.jsonl"), "eval_set.gold"),
        (lambda d: d["pass_bar"].update(headline_max=2), "headline_max"),
        (lambda d: d["pass_bar"].pop("max_error_rate"), "pass_bar"),
        (lambda d: d.update(extra=1), "unknown keys"),
        (lambda d: d["input"].update(state="list"), "input.state"),
        (
            lambda d: d["training_sources"].append({"kind": "public", "name": "x", "url": "u"}),
            "licence",
        ),
        (
            lambda d: d["training_sources"].append(
                {
                    "kind": "public",
                    "name": "x",
                    "url": "u",
                    "licence": "CC0",
                    "use": "yes",
                    "in_gold": True,
                }
            ),
            "gold set",
        ),
        (lambda d: d["training_sources"].append({"kind": "teacher", "name": "t"}), "teacher"),
    ],
)
def test_schema_refuses(mutate, needle):
    d = copy.deepcopy(_doc())
    mutate(d)
    with pytest.raises(QuestionError) as ei:
        parse_question(d)
    assert any(needle in p for p in ei.value.problems), ei.value.problems


def test_noul_needs_exactly_two_labels():
    d = _doc("hostile-content")
    d["labels"].append({"id": "maybe", "definition": "neither one nor the other"})
    with pytest.raises(QuestionError, match="exactly two labels"):
        parse_question(d)


def test_eval_and_live_questions_record_their_sources():
    d = _doc()
    d.pop("training_sources")
    d["status"] = "live"
    with pytest.raises(QuestionError, match="training_sources"):
        parse_question(d)


def test_file_name_must_match_id_and_ids_are_unique(tmp_path):
    d = _doc()
    (tmp_path / "other.yml").write_text(yaml.safe_dump(d), encoding="utf-8")
    with pytest.raises(QuestionError, match="file name"):
        load_question(tmp_path / "other.yml")
    with pytest.raises(QuestionError, match="file name"):
        load_registry(tmp_path)
