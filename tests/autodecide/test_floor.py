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


# ---- findings of the pre-push review --------------------------------------------------------
@pytest.mark.parametrize("p", [-1, -0.5, 1.5, 2, float("nan"), float("inf"), -float("inf")])
def test_a_probability_outside_zero_one_is_unsure_never_no(p):
    assert floor.answer_from_probability(p) == "unsure"
    assert floor.clef_answers({"modifies_access": p})["modifies_access"] == "unsure"


def test_a_later_block_cannot_hide_a_yes_even_if_the_policy_drops_the_block_check():
    p = detection()
    two = p.replace("---\n\n", "---\n---\nmodifies_access: yes\n---\n\n", 1)
    pol = policy()
    pol["never_auto"] = {"front_matter": []}  # the policy switches its own block checks off
    d = run(two, verdict(p), pol=pol, name=DET_NAME)
    assert d.decision == "person" and d.severity_floor == "high"
    v = verdict(p)
    v2 = v.replace("---\n\n", "---\n---\ndeletes_existing: yes\n---\n\n", 1)
    d = run(p, v2, pol=pol, name=DET_NAME)
    assert d.severity_floor == "high" and d.decision == "person"


def test_a_waived_floor_is_never_enforceable():
    p = detection()
    d = run(p, verdict(p), name=DET_NAME, clef=None, floor="waive")
    assert (d.decision, d.enforceable) == ("approve", False)
    assert run(p, verdict(p, "CONTRADICTED"), name=DET_NAME, floor="waive").decision == "person"


# ---- findings of the test-coverage review -----------------------------------------------------
@pytest.mark.parametrize("bad", [[], "yes", 5, None])
def test_a_clef_value_that_is_not_an_object_answers_nothing_so_it_is_unsure(bad):
    assert floor.clef_answers(bad) == {}
    p = detection()
    d = run(p, verdict(p), name=DET_NAME, clef=bad)
    assert (d.decision, d.code) == ("person", "floor-high")


@pytest.mark.parametrize(
    "blocks, q, expected",
    [
        ([{"modifies_access": "no"}, {"modifies_access": "yes"}], "modifies_access", "yes"),
        ([{"modifies_access": "yes"}, {"modifies_access": "no"}], "modifies_access", "yes"),
        ([{"modifies_access": "no"}, {}], "modifies_access", "unsure"),
        ([{}, {}], "modifies_access", "unsure"),
        ([], "modifies_access", "unsure"),
        ([{"modifies_access": ""}], "modifies_access", "unsure"),
        ([{"modifies_access": 0}], "modifies_access", "unsure"),
        ([{"modifies_access": "no"}, {"modifies_access": False}], "modifies_access", "no"),
        ([{"modifies_access": "no"}, {"modifies_access": "false"}], "modifies_access", "no"),
        ([{"modifies_access": "unsure"}, {"modifies_access": "yes"}], "modifies_access", "unsure"),
    ],
)
def test_merge_blocks_never_turns_a_non_no_into_no(blocks, q, expected):
    assert floor.normalize(floor.merge_blocks(blocks)[q]) == expected


def test_a_second_block_without_the_fields_holds_a_note_for_a_person():
    # intended: two blocks that differ are never decided automatically (also a body that opens with ---)
    p = detection()
    two = p.replace("---\n\n", "---\n---\ntitle: other\n---\n\n", 1)
    assert run(two, verdict(p), name=DET_NAME).decision == "person"


def test_unreadable_front_matter_is_hard_never_and_carries_the_floor():
    bad = "---\n: : [\n---\n\nbody\n"
    d = run(bad, verdict(bad), name=DET_NAME)
    assert (d.code, d.hard_never, d.severity_floor) == ("hard-never", "<unreadable>", "high")
    assert d.floor_detail is not None
    w = run(bad, verdict(bad), name=DET_NAME, floor="waive")
    assert (w.code, w.severity_floor, w.floor_detail) == ("hard-never", None, None)


def test_waived_results_are_marked_and_a_person_keeps_its_own_code():
    p = detection()
    deny = run(proposal(), verdict(proposal(), "STALE"), floor="waive")
    assert (deny.decision, deny.enforceable, deny.code) == ("deny", False, "floor-waived")
    approve = run(p, verdict(p), pol=policy(), name=DET_NAME, floor="waive")
    assert (approve.decision, approve.enforceable) == ("approve", False)
    person = run(p, verdict(p, "CONTRADICTED"), name=DET_NAME, floor="waive")
    assert person.code == "no-rule"


@pytest.mark.parametrize("prob, held", [(0.1, False), (0.3, False), (0.5, True), (0.7, True)])
def test_clef_probabilities_are_banded_through_the_evaluator(prob, held):
    p = detection()
    d = run(p, verdict(p), name=DET_NAME, clef=dict(CLEF_NO, modifies_access=prob))
    assert (d.decision == "person") is held
