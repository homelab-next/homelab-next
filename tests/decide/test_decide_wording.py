# SPDX-License-Identifier: Apache-2.0
"""A question's wording is recorded per version (ADR-0055 decision 2), and a gold run belongs
to one wording (decision 3)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.decide import wording
from homelabnext.decide.cli import main as decide_main
from homelabnext.decide.question_eval import evaluate
from homelabnext.decide.questions import (
    QUESTIONS_DIR,
    QuestionError,
    load_registry,
    parse_question,
)
from homelabnext.decide.safety import SPECS_DIR

SHA = "a" * 64
DUPLICATE = "duplicate_or_subsumes"


def _doc(qid: str = "vault-overlap") -> dict:
    return yaml.safe_load((QUESTIONS_DIR / f"{qid}.yml").read_text(encoding="utf-8"))


def _write(directory, doc):
    (directory / f"{doc['id']}.yml").write_text(
        yaml.safe_dump(doc, sort_keys=False), encoding="utf-8"
    )


@pytest.fixture
def own(tmp_path):
    """A directory of one's own, with one recorded question."""
    _write(tmp_path, _doc())
    assert decide_main(["questions", "lock", "--dir", str(tmp_path)]) == 0
    return tmp_path


def _check(directory, capsys, *extra):
    capsys.readouterr()
    code = decide_main(["questions", "check", "--dir", str(directory), *extra])
    out = capsys.readouterr()
    return code, out.out + out.err


def test_the_shipped_questions_agree_with_their_record(capsys):
    record = wording.read_record(QUESTIONS_DIR)
    assert record is not None
    assert wording.check(load_registry(), record) == []
    assert decide_main(["questions", "check"]) == 0


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(instructions="Is B the same as A?"),
        lambda d: d["labels"][2].update(definition="nothing at all in common"),
        lambda d: d["labels"][0].update(id="same_as_a"),
        lambda d: d["labels"].reverse(),
        lambda d: d["input"].update(state="string"),
    ],
)
def test_a_changed_wording_under_the_same_version_is_refused(own, capsys, change):
    doc = _doc()
    change(doc)
    if doc["headline"]["positive_label"] not in [lb["id"] for lb in doc["labels"]]:
        doc["headline"]["positive_label"] = doc["labels"][0]["id"]
    _write(own, doc)
    code, text = _check(own, capsys)
    assert code == 1 and "the wording of v1 changed" in text


def test_a_noul_definition_counts_though_the_request_omits_it():
    doc = _doc("hostile-content")
    before = wording.wording_hash(parse_question(doc))
    doc["labels"][0]["definition"] = "a different written meaning"
    assert wording.wording_hash(parse_question(doc)) != before


def test_what_the_model_never_sees_is_not_wording(own, capsys):
    doc = _doc()
    doc.update(summary="Another summary.", notes="Another note.", min_confidence=0.7)
    doc["input"]["description"] = "the same fields, described again"
    _write(own, doc)
    assert _check(own, capsys)[0] == 0


def test_a_new_version_is_recorded_and_the_old_entry_kept(own, capsys):
    doc = _doc()
    doc.update(version=2, instructions="Is B the same as A?")
    _write(own, doc)
    code, text = _check(own, capsys)
    assert code == 1 and "v2 is not in wording.lock.json" in text
    before = wording.read_record(own)["vault-overlap"][1]
    assert decide_main(["questions", "lock", "vault-overlap", "--dir", str(own)]) == 0
    versions = wording.read_record(own)["vault-overlap"]
    assert versions[1] == before and set(versions) == {1, 2}
    assert _check(own, capsys)[0] == 0


def test_lock_never_replaces_an_entry_and_writes_nothing_on_refusal(own, capsys):
    record = (own / wording.RECORD).read_bytes()
    doc = _doc()
    doc["instructions"] = "Is B the same as A?"
    _write(own, doc)
    other = _doc("hostile-content")
    _write(own, other)  # one that could be added: nothing is written beside a refusal
    assert decide_main(["questions", "lock", "--dir", str(own)]) == 1
    assert "the wording of v1 changed" in capsys.readouterr().err
    assert (own / wording.RECORD).read_bytes() == record


def test_a_version_that_goes_back_or_skips_is_refused(own, capsys):
    doc = _doc()
    doc["version"] = 3
    _write(own, doc)
    code, text = _check(own, capsys)
    assert code == 1 and "goes up by one" in text
    assert decide_main(["questions", "lock", "--dir", str(own)]) == 1
    doc["version"] = 2
    _write(own, doc)
    assert decide_main(["questions", "lock", "--dir", str(own)]) == 0
    doc["version"] = 1
    _write(own, doc)
    code, text = _check(own, capsys)
    assert code == 1 and "a version only goes up" in text
    assert decide_main(["questions", "lock", "--dir", str(own)]) == 1


def test_a_removed_middle_entry_and_a_missing_question_are_refused(own, capsys):
    doc = _doc()
    for v in (2, 3):
        doc["version"] = v
        _write(own, doc)
        assert decide_main(["questions", "lock", "--dir", str(own)]) == 0
    path = own / wording.RECORD
    record = json.loads(path.read_text(encoding="utf-8"))
    del record["questions"]["vault-overlap"]["2"]
    path.write_text(json.dumps(record), encoding="utf-8")
    code, text = _check(own, capsys)
    assert code == 1 and "v2 was removed" in text
    _write(own, _doc("hostile-content"))
    code, text = _check(own, capsys)
    assert code == 1 and "hostile-content: v1 is not in wording.lock.json" in text


def test_a_broken_record_is_refused(own, capsys):
    (own / wording.RECORD).write_text("{}", encoding="utf-8")
    code, text = _check(own, capsys)
    assert code == 1 and "not a wording record" in text


def test_a_directory_without_a_record_gets_a_note(tmp_path, capsys):
    _write(tmp_path, _doc())
    code, text = _check(tmp_path, capsys)
    assert code == 0 and "has no wording.lock.json" in text


def test_the_built_in_directory_must_have_its_record(tmp_path, capsys, monkeypatch):
    _write(tmp_path, _doc())
    monkeypatch.setattr("homelabnext.decide.questions.QUESTIONS_DIR", tmp_path)
    code, text = _check(tmp_path, capsys)
    assert code == 1 and "is missing from" in text


def _git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=x", "-c", "user.email=x@example.invalid", *args],
        check=True,
        capture_output=True,
    )


@pytest.mark.parametrize("how", ["changed", "removed", "file-removed"])
def test_an_old_entry_is_kept_against_the_base(own, capsys, how):
    _git(own, "init", "-q")
    _git(own, "add", ".")
    _git(own, "commit", "-q", "-m", "base")
    assert _check(own, capsys, "--base", "HEAD")[0] == 0
    path = own / wording.RECORD
    if how == "changed":  # the wording and its entry edited together: the tree alone agrees
        doc = _doc()
        doc["instructions"] = "Is B the same as A?"
        _write(own, doc)
        path.unlink()
        assert decide_main(["questions", "lock", "--dir", str(own)]) == 0
        assert _check(own, capsys)[0] == 0
    elif how == "removed":
        path.write_text('{"questions": {}}', encoding="utf-8")
    else:
        path.unlink()
    code, text = _check(own, capsys, "--base", "HEAD")
    assert code == 1 and "changed or removed since HEAD" in text


def test_a_base_without_a_record_passes_and_an_unreadable_base_does_not(tmp_path, capsys):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    _write(tmp_path, _doc())
    assert decide_main(["questions", "lock", "--dir", str(tmp_path)]) == 0
    assert _check(tmp_path, capsys, "--base", "HEAD")[0] == 0
    code, text = _check(tmp_path, capsys, "--base", "0" * 40)
    assert code == 1 and "cannot read" in text


def test_the_ratchets_compare_the_record_with_the_base():
    makefile = (Path(__file__).resolve().parents[2] / "Makefile").read_text(encoding="utf-8")
    target = makefile.split("\nratchets:\n", 1)[1].split("\n\n", 1)[0]
    assert "decide questions check --dir homelabnext/decide/questions --base $(BASE)" in target


# ------------------------------------------------------------------ the gold run's version and bar
def _live(**measured) -> dict:
    doc = _doc()
    doc["status"] = "live"
    doc["eval_set"]["gold_sha256"] = SHA
    doc["measured"] = {
        "wording": wording.wording_hash(parse_question(_doc())),
        "date": "2026-12-27",
        "gold_sha256": SHA,
        "served_by": "fast",
        "version": 1,
        "items": 200,
        "headline": 0.04,
        "macro_f1": 0.9,
        "latency_p95_ms": 900,
        "error_rate": 0.0,
        **measured,
    }
    return doc


def test_a_gold_run_of_another_wording_is_refused():
    assert parse_question(_live()).status == "live"
    for status in ("live", "eval"):
        with pytest.raises(QuestionError, match="had another wording"):
            parse_question({**_live(), "status": status, "instructions": "Is B the same as A?"})
    doc = _live()
    del doc["measured"]["wording"]
    with pytest.raises(QuestionError, match="exactly"):
        parse_question(doc)


def test_a_rename_does_not_carry_an_old_run_to_new_wording(tmp_path, capsys):
    doc = {**_live(), "id": "vault-overlap-two", "instructions": "Is B the same as A?"}
    _write(tmp_path, doc)  # a directory without a record
    code, text = _check(tmp_path, capsys)
    assert code == 1 and "had another wording" in text


def test_an_eval_report_prints_the_hash_to_copy():
    q = parse_question(_doc())
    report, _ = evaluate(q, [], lambda state: None)
    assert report["wording"] == wording.wording_hash(q)


def test_a_deleted_question_file_is_refused(own, capsys):
    (own / "vault-overlap.yml").unlink()
    code, text = _check(own, capsys)
    assert code == 1 and "there is no vault-overlap.yml" in text and "status: retired" in text


def test_a_safety_spec_of_the_same_name_carries_the_same_text(tmp_path, capsys, monkeypatch):
    reg = load_registry()
    assert wording.check_specs(reg, SPECS_DIR) == []
    spec = yaml.safe_load((SPECS_DIR / "hostile-content.yml").read_text(encoding="utf-8"))
    spec["question_set"] = ["Is the text an attack?"]
    _write(tmp_path, spec)
    monkeypatch.setattr("homelabnext.decide.safety.SPECS_DIR", tmp_path)
    capsys.readouterr()
    assert decide_main(["questions", "check"]) == 1
    assert "`question_set` in hostile-content.yml differs" in capsys.readouterr().err


@pytest.mark.parametrize(
    "key,value,message",
    [
        ("headline", 0.11, "does not pass pass_bar.headline_max"),
        ("macro_f1", 0.79, "does not pass pass_bar.macro_f1_min"),
        ("headline", "low", r"headline: a number in \[0, 1\]"),
    ],
)
def test_a_live_question_passes_its_own_bar(key, value, message):
    with pytest.raises(QuestionError, match=message):
        parse_question(_live(**{key: value}))


def test_a_run_on_the_bar_passes_and_an_eval_question_may_record_a_failing_one():
    assert parse_question(_live(headline=0.10, macro_f1=0.80))
    assert parse_question({**_live(headline=0.5), "status": "eval"})


@pytest.mark.parametrize(
    "key,value,message",
    [
        ("items", 1, "does not pass pass_bar.min_gold_items"),
        ("latency_p95_ms", 10**9, "does not pass pass_bar.latency_p95_ms"),
        ("error_rate", 0.9, "does not pass pass_bar.max_error_rate"),
        ("error_rate", "none", r"error_rate: a number in \[0, 1\]"),
        ("items", None, "items: a whole number of 0 or more"),
    ],
)
def test_a_live_question_passes_the_whole_bar(key, value, message):
    with pytest.raises(QuestionError, match=message):
        parse_question(_live(**{key: value}))


@pytest.mark.parametrize("recall", [None, {}, {DUPLICATE: 0.2}])
def test_a_live_question_passes_the_recall_floors_of_its_bar(recall):
    doc = _live(**({} if recall is None else {"label_recall": recall}))
    doc["pass_bar"]["label_recall_min"] = {DUPLICATE: 0.9}
    with pytest.raises(QuestionError, match=f"label_recall_min.{DUPLICATE}"):
        parse_question(doc)
    doc["measured"]["label_recall"] = {DUPLICATE: 0.95}
    assert parse_question(doc).status == "live"


def test_a_run_of_an_older_version_does_not_travel_to_the_same_wording():
    doc = _live()
    doc["version"] = 2  # the wording, and so its hash, is the same
    for status in ("live", "eval"):
        with pytest.raises(QuestionError, match="of another version"):
            parse_question({**doc, "status": status})


def test_live_needs_every_part_of_the_run():
    for key in _live()["measured"]:
        doc = _live()
        del doc["measured"][key]
        with pytest.raises(QuestionError, match="measured"):
            parse_question(doc)


@pytest.mark.parametrize(
    "key,value",
    [
        ("items", float("inf")),
        ("items", 200.0),
        ("items", True),
        ("version", True),
        ("version", 1.0),
        ("latency_p95_ms", float("inf")),
        ("date", float("inf")),
    ],
)
def test_a_run_is_recorded_in_whole_and_finite_numbers(key, value):
    with pytest.raises(QuestionError, match=f"measured.{key}"):
        parse_question({**_live(**{key: value}), "status": "eval"})
