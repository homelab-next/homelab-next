# SPDX-License-Identifier: Apache-2.0
"""Gold sets are frozen, hashed and kept apart from training data (ADR-0055 decisions 3 and 5)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from homelabnext.decide import goldset
from homelabnext.decide.cli import main as decide_main
from homelabnext.decide.goldset import GoldError
from homelabnext.decide.question_eval import Answer, evaluate, load_items
from homelabnext.decide.questions import (
    QUESTIONS_DIR,
    QuestionError,
    load_registry,
    parse_question,
    wording_hash,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "evals" / "decide-questions" / "vault-overlap.fixture.jsonl"
SHA = "a" * 64


@pytest.fixture
def q():
    return load_registry()["vault-overlap"]


def _write(path: Path, rows: list[dict]) -> Path:
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _gold(tmp_path) -> Path:
    gold = tmp_path / "gold.jsonl"
    gold.write_bytes(FIXTURE.read_bytes())
    return gold


class CountingAsk:
    """Stands in for the endpoint asker; counts calls so a refusal can be shown to precede them."""

    calls = 0

    def __call__(self, state):
        CountingAsk.calls += 1
        return Answer("unrelated", 0.9, 10.0)


@pytest.fixture
def asker(monkeypatch):
    CountingAsk.calls = 0
    monkeypatch.setattr(
        "homelabnext.decide.question_eval.make_asker", lambda *a, **k: CountingAsk()
    )
    return CountingAsk


# ------------------------------------------------------------------ freeze and verify
def test_freeze_writes_the_hash_and_verify_returns_it(tmp_path):
    gold = _gold(tmp_path)
    side = goldset.freeze(gold)
    assert side.name == "gold.jsonl.sha256"
    assert side.read_text().split()[0] == goldset.file_sha256(gold)
    assert goldset.verify(gold) == goldset.file_sha256(gold)


def test_freeze_refuses_to_overwrite_a_side_file(tmp_path):
    gold = _gold(tmp_path)
    goldset.freeze(gold)
    with pytest.raises(GoldError, match="never re-frozen"):
        goldset.freeze(gold)


def test_verify_refuses_an_unfrozen_or_changed_file(tmp_path):
    gold = _gold(tmp_path)
    with pytest.raises(GoldError, match="not frozen"):
        goldset.verify(gold)
    goldset.freeze(gold)
    gold.write_bytes(gold.read_bytes() + b" ")  # one byte
    with pytest.raises(GoldError, match="changed since"):
        goldset.verify(gold)


def test_data_root_is_a_setting(tmp_path, q):
    assert goldset.data_root({}) is None
    with pytest.raises(GoldError, match="HNX_DECIDE_DATA"):
        goldset.gold_path(q, {})
    path = goldset.gold_path(q, {"HNX_DECIDE_DATA": str(tmp_path)})
    assert path == tmp_path / "vault-overlap" / "gold.jsonl"


# ------------------------------------------------------------------ eval through the CLI
def _eval(gold, *extra):
    return decide_main(
        [
            "questions",
            "eval",
            "vault-overlap",
            "--data",
            str(gold),
            "--base-url",
            "http://x",
            *extra,
        ]
    )


def test_eval_report_carries_the_hash(tmp_path, asker, capsys):
    gold = _gold(tmp_path)
    goldset.freeze(gold)
    _eval(gold)
    assert json.loads(capsys.readouterr().out)["gold_sha256"] == goldset.file_sha256(gold)
    assert asker.calls > 0


def test_eval_refuses_a_changed_file_before_any_call(tmp_path, asker, capsys):
    gold = _gold(tmp_path)
    goldset.freeze(gold)
    gold.write_bytes(gold.read_bytes() + b"\n")
    assert _eval(gold) == 1
    assert "changed since" in capsys.readouterr().err
    assert asker.calls == 0


def test_eval_refuses_an_unfrozen_file_but_silver_may_measure(tmp_path, asker, capsys):
    gold = _gold(tmp_path)
    assert _eval(gold) == 1 and asker.calls == 0
    assert "not frozen" in capsys.readouterr().err
    _eval(gold, "--allow-silver")
    assert json.loads(capsys.readouterr().out)["gold_sha256"] is None
    assert asker.calls > 0


def test_eval_finds_the_gold_under_the_data_setting(tmp_path, asker, capsys, monkeypatch):
    folder = tmp_path / "vault-overlap"
    folder.mkdir()
    goldset.freeze(_gold(folder).rename(folder / "gold.jsonl"))
    monkeypatch.setenv("HNX_DECIDE_DATA", str(tmp_path))
    rc = decide_main(["questions", "eval", "vault-overlap", "--base-url", "http://x"])
    assert rc in (0, 1) and json.loads(capsys.readouterr().out)["gold_sha256"]


def test_eval_refuses_any_overlap_with_the_training_pool(tmp_path, asker, capsys):
    gold = _gold(tmp_path)
    goldset.freeze(gold)
    pool = _write(tmp_path / "pool.jsonl", [{"id": "p1", "source": "vo-fx-01", "state": "x"}])
    assert _eval(gold, "--train-pool", str(pool)) == 1
    assert "vo-fx-01" in capsys.readouterr().err
    assert asker.calls == 0
    clean = _write(tmp_path / "clean.jsonl", [{"id": "p2", "state": "x"}])
    _eval(gold, "--train-pool", str(clean))
    assert asker.calls > 0


def test_evaluate_copies_the_hash_into_the_report(q):
    report, _ = evaluate(q, [], lambda s: Answer("unrelated"), gold_sha256=SHA)
    assert report["gold_sha256"] == SHA


# ------------------------------------------------------------------ overlap and sampling
def test_overlap_uses_source_before_id():
    gold = [{"id": "g1", "source": "rec-1"}, {"id": "g2"}]
    pool = [{"id": "p1", "source": "rec-1"}, {"id": "g2", "source": "rec-9"}, {"id": "g1"}]
    assert goldset.overlap(gold, pool) == [
        "rec-1"
    ]  # the source wins: gold g1's key is rec-1, not g1


def test_stratified_sample_is_deterministic_and_balanced():
    items = [{"id": f"i{n}", "label": "a" if n % 3 else "b"} for n in range(60)]
    one = goldset.stratified_sample(items, "label", 5, seed=1)
    assert one == goldset.stratified_sample(list(reversed(items)), "label", 5, seed=1)
    assert [i["label"] for i in one].count("a") == 5 and [i["label"] for i in one].count("b") == 5
    assert one != goldset.stratified_sample(items, "label", 5, seed=2)


# ------------------------------------------------------------------ sheet
def test_sheet_hides_the_teacher_label_and_only_checked_rows_become_gold(q):
    items = [
        {"id": "a", "state": {"body": "PROPOSAL A TITLE: one"}, "label": "unrelated"},
        {"id": "b", "state": {"body": "PROPOSAL A TITLE: two"}, "teacher": {"label": "unrelated"}},
        {"id": "c", "state": {"body": "PROPOSAL A TITLE: three"}},
    ]
    sheet = goldset.to_sheet(q, items)
    assert "PROPOSAL A TITLE: one" in sheet
    assert sheet.count("unrelated") == 1  # only the instruction line naming the labels
    doc = yaml.safe_load(sheet)
    assert [r["checked"] for r in doc["items"]] == [False, False, False]
    doc["items"][0].update(gold="unrelated", checked=True)
    doc["items"][1].update(gold="unrelated")  # filled in but never checked
    gold = goldset.apply_sheet(q, items, yaml.safe_dump(doc))
    assert [g["id"] for g in gold] == ["a"]
    assert gold[0]["gold"] == "unrelated" and "label" not in gold[0]


def test_sheet_refuses_an_unknown_label_and_a_foreign_row(q):
    items = [{"id": "a", "state": "x"}]
    doc = yaml.safe_load(goldset.to_sheet(q, items))
    doc["items"][0].update(gold="maybe", checked=True)
    with pytest.raises(GoldError, match="not a label"):
        goldset.apply_sheet(q, items, yaml.safe_dump(doc))
    doc["items"][0]["id"] = "zzz"
    with pytest.raises(GoldError, match="not an item"):
        goldset.apply_sheet(q, items, yaml.safe_dump(doc))


def test_cli_makes_a_gold_set_end_to_end(tmp_path, capsys):
    pool = tmp_path / "pool.jsonl"
    pool.write_bytes(FIXTURE.read_bytes())
    sample, sheet, gold = tmp_path / "s.jsonl", tmp_path / "s.yml", tmp_path / "g.jsonl"
    base = ["questions"]
    assert (
        decide_main(
            [
                *base,
                "sample",
                "vault-overlap",
                "--data",
                str(pool),
                "--out",
                str(sample),
                "--by",
                "gold",
                "--per-stratum",
                "1",
            ]
        )
        == 0
    )
    assert (
        decide_main([*base, "sheet", "vault-overlap", "--data", str(sample), "--out", str(sheet)])
        == 0
    )
    doc = yaml.safe_load(sheet.read_text())
    doc["items"][0].update(gold="unrelated", checked=True)
    sheet.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert (
        decide_main(
            [
                *base,
                "apply-sheet",
                "vault-overlap",
                "--data",
                str(sample),
                "--sheet",
                str(sheet),
                "--out",
                str(gold),
            ]
        )
        == 0
    )
    assert len(load_items(gold)) == 1
    assert decide_main([*base, "freeze", "vault-overlap", "--data", str(gold)]) == 0
    assert decide_main([*base, "freeze", "vault-overlap", "--data", str(gold)]) == 1  # no re-freeze
    assert "never re-frozen" in capsys.readouterr().err


# ------------------------------------------------------------------ the registry rules
def _doc(qid: str = "vault-overlap") -> dict:
    return yaml.safe_load((QUESTIONS_DIR / f"{qid}.yml").read_text(encoding="utf-8"))


def test_eval_status_needs_a_gold_hash():
    doc = _doc("dga-domain")
    doc["status"] = "eval"
    doc["training_sources"] = doc.get("training_sources") or [
        {"kind": "teacher", "name": "t", "role": "mdl:big"}
    ]
    with pytest.raises(QuestionError, match="gold_sha256"):
        parse_question(copy.deepcopy(doc))
    doc["eval_set"]["gold_sha256"] = SHA
    assert parse_question(doc).status == "eval"


def test_live_needs_a_measured_block_that_names_the_same_hash():
    doc = _doc("dga-domain")
    doc["status"] = "live"
    doc["eval_set"]["gold_sha256"] = SHA
    doc["training_sources"] = doc.get("training_sources") or [
        {"kind": "teacher", "name": "t", "role": "mdl:big"}
    ]
    with pytest.raises(QuestionError, match="measured"):
        parse_question(copy.deepcopy(doc))
    doc["measured"] = {
        "wording": wording_hash(load_registry()["dga-domain"]),
        "date": "2026-12-20",
        "gold_sha256": "b" * 64,
        "served_by": "fast",
        "version": 1,
        "items": 100000,
        "headline": 0.0,
        "macro_f1": 1.0,
        "latency_p95_ms": 1,
        "error_rate": 0.0,
        "label_recall": {"dga": 1.0, "legit": 1.0},
    }
    with pytest.raises(QuestionError, match=r"must equal eval_set\.gold_sha256"):
        parse_question(copy.deepcopy(doc))
    doc["measured"]["gold_sha256"] = SHA
    assert parse_question(doc).measured["macro_f1"] == 1.0


def test_a_bad_hash_is_refused():
    doc = _doc()
    doc["eval_set"]["gold_sha256"] = "not-a-hash"
    with pytest.raises(QuestionError, match="64 lower-case hex"):
        parse_question(doc)


def test_the_shipped_questions_still_load_without_a_hash():
    reg = load_registry()
    assert len(reg) == 7 and all(r.measured is None for r in reg.values())
