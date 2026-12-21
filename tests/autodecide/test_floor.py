# SPDX-License-Identifier: Apache-2.0
"""The severity floor (question set v4): each of the three questions as yes, unsure and no, from
each of the three sources, disagreement, a missing field, an old verdict, the policy that cannot
weaken it, and the Clef-2 question shapes.  Every fixture is synthetic."""

from __future__ import annotations

import copy

import pytest

from homelabnext.autodecide import PolicyError, evaluate, floor, load_policy, parse_policy
from tests.autodecide.test_evaluate import (
    CLEF_NO,
    DET_NAME,
    NO3,
    SAMPLE,
    detection,
    policy,
    proposal,
    run,
    verdict,
)

Q = floor.FLOOR_FIELDS


# ---- the pure floor --------------------------------------------------------------------------
def test_three_questions_and_three_sources():
    assert Q == ("modifies_access", "deletes_existing", "affects_other_systems")
    assert floor.SOURCES == ("filer", "validator", "clef")
    assert floor.SEVERITY_FLOOR == "high"


def test_all_no_from_all_three_sources_has_no_floor():
    a = floor.assess(NO3, NO3, floor.clef_answers(CLEF_NO))
    assert (a.floor, a.auto_ok, a.missing, a.disagree, a.reasons) == (None, True, (), (), ())


@pytest.mark.parametrize("q", Q)
@pytest.mark.parametrize("source", floor.SOURCES)
@pytest.mark.parametrize("answer", ["yes", "unsure"])
def test_yes_or_unsure_from_any_source_on_any_question_is_high(q, source, answer):
    given = {s: dict(NO3) for s in floor.SOURCES}
    given[source][q] = answer
    a = floor.assess(given["filer"], given["validator"], given["clef"])
    assert (a.floor, a.auto_ok) == ("high", False)
    assert a.disagree == (q,)
    assert a.answers[q][source] == answer


@pytest.mark.parametrize("q", Q)
@pytest.mark.parametrize("source", floor.SOURCES)
def test_a_missing_field_is_unsure_and_high(q, source):
    given = {s: dict(NO3) for s in floor.SOURCES}
    del given[source][q]
    a = floor.assess(given["filer"], given["validator"], given["clef"])
    assert (a.floor, a.auto_ok, a.missing) == ("high", False, (f"{source}.{q}",))
    assert a.answers[q][source] == "unsure"


def test_an_old_verdict_and_a_silent_clef_are_unsure_in_every_question():
    a = floor.assess(NO3, {"verdict": "VALIDATED"}, None)
    assert a.floor == "high" and len(a.missing) == 6
    assert all(
        row["validator"] == "unsure" and row["clef"] == "unsure" for row in a.answers.values()
    )


def test_everyone_agreeing_on_yes_is_still_high_and_not_a_disagreement():
    yes = dict.fromkeys(Q, "yes")
    a = floor.assess(yes, yes, yes)
    assert (a.floor, a.auto_ok, a.disagree) == ("high", False, ())


@pytest.mark.parametrize(
    "value, expected",
    [
        ("no", "no"), (" No ", "no"), ("false", "no"), (False, "no"),
        ("yes", "yes"), ("TRUE", "yes"), (True, "yes"),
        ("unsure", "unsure"), ("maybe", "unsure"), ("", "unsure"), (None, "unsure"),
        (0, "unsure"), ([], "unsure"),
    ],
)  # fmt: skip
def test_normalize_fails_closed(value, expected):
    assert floor.normalize(value) == expected


@pytest.mark.parametrize(
    "p, expected",
    [(0.0, "no"), (0.3, "no"), (0.31, "unsure"), (0.69, "unsure"), (0.7, "yes"), (1.0, "yes"),
     (None, "unsure"), (True, "unsure"), ("0.1", "unsure")],
)  # fmt: skip
def test_clef_probabilities_are_banded_0_3_and_0_7(p, expected):
    assert floor.answer_from_probability(p) == expected


def test_clef_answers_take_probabilities_objects_and_words_and_skip_absent_ones():
    raw = {"modifies_access": {"noul": 0.9}, "deletes_existing": "no", "other": 0.9}
    assert floor.clef_answers(raw) == {"modifies_access": "yes", "deletes_existing": "no"}
    assert floor.clef_answers(None) == {}


def test_the_clef_questions_are_noul_with_both_criteria_and_exclude_own_temp_files():
    qs = floor.clef_questions()
    assert list(qs) == list(Q)
    for q in qs.values():
        assert q["type"] == "noul" and set(q["criteria"]) == {"true", "false"} and q["instructions"]
    assert "emporary files" in qs["deletes_existing"]["instructions"]
    qs["modifies_access"]["type"] = "x"
    assert floor.clef_questions()["modifies_access"]["type"] == "noul"  # a fresh copy


# ---- in the evaluator ------------------------------------------------------------------------
def test_all_nine_no_leaves_the_decision_to_the_rules():
    p = detection()
    d = run(p, verdict(p), name=DET_NAME)
    assert (d.decision, d.rule, d.severity_floor) == ("approve", "approve-detection", None)
    assert d.floor_detail["auto_ok"] is True


@pytest.mark.parametrize("q", Q)
@pytest.mark.parametrize("who", ["filer", "validator", "clef"])
@pytest.mark.parametrize("answer", ["yes", "unsure"])
def test_a_yes_or_unsure_holds_an_approval_for_a_person(q, who, answer):
    extra = {q: answer}
    clef = dict(CLEF_NO, **({q: answer} if who == "clef" else {}))
    p = detection(**(extra if who == "filer" else {}))
    v = verdict(p, **(extra if who == "validator" else {}))
    d = run(p, v, name=DET_NAME, clef=clef)
    assert (d.decision, d.code, d.severity_floor) == ("person", "floor-high", "high")
    assert d.underlying == "approve" and d.rule == "approve-detection" and not d.enforceable
    assert d.note == "" and any(q in r for r in d.reasons)


def test_a_denial_is_held_too():
    p = proposal()
    v = verdict(p, "STALE", deletes_existing="yes")
    d = run(p, v)
    assert (d.decision, d.code, d.underlying) == ("person", "floor-high", "deny")


def test_a_missing_field_in_the_proposal_or_the_verdict_or_no_clef_is_a_person():
    p = detection()
    assert run(p, verdict(p), name=DET_NAME).decision == "approve"
    held = [
        run(
            detection(modifies_access=None), verdict(detection(modifies_access=None)), name=DET_NAME
        ),
        run(p, verdict(p, deletes_existing=None), name=DET_NAME),
        run(p, verdict(p), name=DET_NAME, clef=None),
        run(p, verdict(p), name=DET_NAME, clef={"modifies_access": 0.1}),
    ]
    assert [(d.decision, d.code) for d in held] == [("person", "floor-high")] * 4
    assert held[2].floor_detail["missing"] == ["clef.modifies_access", "clef.deletes_existing",
                                               "clef.affects_other_systems"]  # fmt: skip


def test_an_old_verdict_without_the_fields_is_high_and_the_backtest_waiver_is_explicit():
    p = detection()
    old = verdict(p, modifies_access=None, deletes_existing=None, affects_other_systems=None)
    d = run(p, old, name=DET_NAME)
    assert (d.decision, d.code, d.severity_floor) == ("person", "floor-high", "high")
    waived = run(p, old, name=DET_NAME, clef=None, floor="waive")
    assert (waived.decision, waived.severity_floor, waived.floor_detail) == ("approve", None, None)
    with pytest.raises(ValueError, match="floor must be"):
        run(p, old, name=DET_NAME, floor="skip")


def test_yaml_booleans_for_no_are_read_as_no():
    p = detection(modifies_access="no", deletes_existing="false")  # unquoted: YAML false
    assert run(p, verdict(p), name=DET_NAME).decision == "approve"


def test_a_person_result_keeps_its_own_code_and_gains_the_floor_detail():
    p = detection()
    d = run(p, verdict(p, "CONTRADICTED"), name=DET_NAME, clef=None)
    assert (d.decision, d.code) == ("person", "no-rule")  # not rewritten
    assert d.severity_floor == "high"


def test_hard_never_keeps_its_code_and_carries_the_floor():
    p = proposal(body="Disable MFA for the user.\n")
    d = run(p, verdict(p))
    assert (d.code, d.severity_floor) == ("hard-never", None)
    d = run(p, verdict(p), clef=None)
    assert (d.code, d.severity_floor) == ("hard-never", "high")


def test_the_policy_file_cannot_switch_the_floor_off():
    doc = load_policy(SAMPLE)
    for key in ("floor", "severity_floor", "waive_floor", "floor_high"):
        bad = copy.deepcopy(doc)
        bad[key] = False
        with pytest.raises(PolicyError):  # the schema refuses an unknown key
            parse_policy(bad)
    pol = policy()  # enforce, every group on
    p = detection()
    d = evaluate(pol, p, verdict(p, modifies_access="yes"), proposal_name=DET_NAME, clef=CLEF_NO)
    assert (d.decision, d.enforceable) == ("person", False)


def test_the_result_serialises():
    p = detection()
    d = run(p, verdict(p, deletes_existing="yes"), name=DET_NAME).to_dict()
    assert d["severity_floor"] == "high" and d["floor_detail"]["answers"]["deletes_existing"] == {
        "filer": "no", "validator": "yes", "clef": "no",
    }  # fmt: skip
