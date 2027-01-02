# SPDX-License-Identifier: Apache-2.0
"""The questions to the owner, ``questions.yml``, read only: in the phone app's data, on the page
``/kanban`` and in the app (docs/status.md, "Questions for the owner").  Synthetic data only."""

from __future__ import annotations

import html

import pytest
import yaml
from test_app import APPROVER, AUTHORIZED, BOTH, Rig
from test_app_projects import board, project, step
from test_app_script import drive, edit, in_jsdom, one, told, usual_day

from homelabnext.status.app import HOME, PROJECTS, REQUESTS
from homelabnext.status.questions import ANSWER_LATER, NO_QUESTION

AT_LIST = "/app/requests"
FIELDS = {"questions", "questions_why", "questions_unread", "question_counts", "no_question"}


def question(qid="Q-101", about="PRJ-009.2", **kw):
    base = {
        "id": qid,
        "asked": "2026-09-01",
        "about": about,
        "kind": "decide",
        "ask": "Which day may the share be off?",
        "why": "The copy needs the share to stand still. Only you know the quiet day.",
        "facts": {"Machine": "files.example.com"},
        "holds": "The copy of the data.",
        "options": [
            {"label": "Saturday", "then": "We copy on Saturday.", "hard_to_undo": False},
            {"label": "Delete the old one", "then": "It is gone.", "hard_to_undo": True},
        ],
        "pick": {"option": "Saturday", "because": "Nobody works then."},
        "state": "open",
    }
    return {**base, **kw}


def deliver(r, *questions):
    text = yaml.safe_dump({"without_question": [], "questions": list(questions)})
    (r.registers_dir / "questions.yml").write_text(text, encoding="utf-8")


def usual_board(r):
    mine = {"waits_on": "operator"}
    board(
        r,
        project(
            step(1, "done"),
            step(2, short="Pick a day", **mine, question="Q-101"),
            step(3, short="Type a password", **mine),
            short="Move the share",
        ),
        {"id": "C-007", "title": "Renew the key", "column": "todo", **mine},
    )


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    yield r
    r.close()


def page(r, path="/kanban", headers=BOTH):
    code, _head, body = r.raw(path, headers)
    assert code == 200
    return body.decode()


def test_without_the_file_every_answer_and_page_is_as_before(rig):
    usual_board(rig)
    projects, home = rig.get(PROJECTS), rig.get(HOME)
    assert not FIELDS & set(projects) and "decide" not in home and "questions" not in home
    rows = projects["projects"] + projects["tasks"]
    assert not any({"questions", "no_question"} & set(x) for x in rows)
    assert not any({"question", "no_question"} & set(s) for s in projects["projects"][0]["steps"])
    before = page(rig)
    assert "Questions for you" not in before and NO_QUESTION not in before
    # an address with a question is the board, and no link on it carries the word on
    assert page(rig, "/kanban?question=Q-101") == before


def test_every_open_question_goes_to_the_phone_also_one_of_a_later_step(rig):
    usual_board(rig)
    deliver(
        rig,
        question(),
        question("Q-102", "the shared shelf", asked="2026-08-01", kind="tell"),
        question("Q-103", state="done", result="Done.", done_at="2026-09-02"),
    )
    doc = rig.get(PROJECTS)
    first, second = doc["questions"]
    assert (first["id"], first["about"], first["about_in"]) == ("Q-102", "the shared shelf", None)
    assert (second["about"], second["about_in"]) == ("Pick a day", "Move the share")
    assert (second["since"], second["kind_said"]) == ("2026-09-01", "Decide")
    assert [o["hard_to_undo"] for o in second["options"]] == [False, True]
    assert second["facts"] == [["Machine", "files.example.com"]]
    assert doc["question_counts"] == {
        "open": 2, "decide": 1, "tell": 1, "do": 0, "no_question": 2}  # fmt: skip
    (p,) = doc["projects"]
    assert p["questions"] == ["Q-101"] and "no_question" not in p
    assert p["steps"][1]["question"] == "Q-101" and p["steps"][2]["no_question"] is True
    (t,) = doc["tasks"]
    assert t["no_question"] is True and "questions" not in t
    assert [(u["short"], u["in"], u["project"]) for u in doc["no_question"]] == [
        ("Type a password", "Move the share", "PRJ-009"),
        ("Renew the key", None, None),
    ]


def test_a_question_of_a_hidden_step_is_on_its_project(rig):
    board(rig, project(step(1), step(2, waits_on="operator", question="Q-101")))
    deliver(rig, question())
    (p,) = rig.get(PROJECTS)["projects"]
    assert (p["waits_on"], p["questions"]) == (None, ["Q-101"])


def test_a_question_being_worked_on_is_neither_open_nor_missing(rig):
    usual_board(rig)
    deliver(rig, question(state="picked_up", answer="Saturday", picked_up_at="2026-09-02"))
    doc = rig.get(PROJECTS)
    assert doc["questions"] == [] and "no_question" not in doc["projects"][0]
    assert "no_question" not in doc["projects"][0]["steps"][1]


@pytest.mark.parametrize("broken", ["questions: [", "questions: 7", "[1]", ""])
def test_a_broken_file_says_so_and_is_no_empty_list(rig, broken):
    usual_board(rig)
    (rig.registers_dir / "questions.yml").write_text(broken, encoding="utf-8")
    doc = rig.get(PROJECTS)
    assert doc["questions"] is None and doc["questions_why"].startswith("questions.yml")
    assert doc["question_counts"] is None and doc["no_question"] is None and doc["projects"]
    home = rig.get(HOME)
    assert (home["questions"], home["decide"]) == (None, None)
    assert home["decide_said"] == "Could not count the decisions"
    assert "The questions could not be counted." in home["decide_parts"]
    for path in ("/kanban", "/kanban?question=Q-101"):
        shown = page(rig, path)
        assert "cannot be" in shown and "No open question" not in shown


def test_bad_entries_and_unknown_fields_are_counted_and_crash_nothing(rig):
    usual_board(rig)
    odd = question("Q-104", new_field={"x": 1}, kind=["?"], options=[7, {"label": "A"}], facts=3)
    odd.update(pick="Saturday", how="no list", asked=None, about=None)
    deliver(rig, question(), 7, {"id": "Q-105"}, question(), question("Q-106", state="?"), odd)
    doc = rig.get(PROJECTS)
    assert [q["id"] for q in doc["questions"]] == ["Q-104", "Q-101"]
    assert doc["questions_unread"] == 4
    got = doc["questions"][0]
    assert got["partly_unread"] is True and got["kind_said"] == "Question"
    # what does not plainly say it can be undone is warned about
    assert got["options"] == [{"label": "A", "then": "", "hard_to_undo": True}]
    assert rig.get(HOME)["decide"] is None
    assert "4 entries of the question list could not be read" in page(rig)
    assert "Part of this question could not be read" in page(rig, "/kanban?question=Q-104")
    # Q-101 appeared twice in the list: both are partly unread
    assert doc["questions"][1]["partly_unread"] is True
    assert "Part of this question could not be read" in page(rig, "/kanban?question=Q-101")


def test_a_gone_card_step_of_c_or_prj_says_it_is_no_longer_on_the_board(rig):
    card_with_step = {
        "id": "C-11",
        "title": "Card with steps",
        "column": "todo",
        "steps": [step(1, short="Live step")],
    }
    board(rig, card_with_step)
    deliver(
        rig,
        question("Q-201", about="C-12.1", asked="2026-09-01"),
        question("Q-202", about="PRJ-99.1", asked="2026-09-02"),
        question("Q-203", about="C-11.1", asked="2026-09-03"),
    )
    first, second, third = rig.get(PROJECTS)["questions"]
    assert first["about"] == "something no longer on the board" and first["about_in"] is None
    assert second["about"] == "something no longer on the board" and second["about_in"] is None
    assert (third["about"], third["about_in"]) == ("Live step", "Card with steps")
    assert "About: something no longer on the board" in page(rig, "/kanban?question=Q-201")


def test_the_number_on_now_counts_both(rig):
    usual_board(rig)
    deliver(rig, question())
    home = rig.get(HOME)
    n = home["requests"]
    assert (home["questions"], home["decide"]) == (1, 1 + n)
    assert home["decide_parts"] == f"1 question and {n} request{'' if n == 1 else 's'}"
    assert home["decide_said"].endswith("for you")
    assert rig.get(HOME, AUTHORIZED)["decide_said"].endswith("for the operator")


def test_the_page_lists_them_and_has_a_page_for_each_with_no_form(rig):
    usual_board(rig)
    deliver(rig, question(), question("Q-103", state="done", result="Moved.", done_at="2026-09-02"))
    shown = page(rig)
    assert "Questions for you (1)" in shown and '<a href="/kanban?question=Q-101">' in shown
    assert f"{NO_QUESTION} (2)" in shown
    one_ = page(rig, "/kanban?question=Q-101")
    order = ["About: Pick a day", "Which day may", "stand still", "files.example.com",
             "What waits for it", "Saturday", "Hard to undo", ANSWER_LATER]  # fmt: skip
    body = html.unescape(one_[one_.index("<h2>Question</h2>") :])
    assert [body.index(x) for x in order] == sorted(body.index(x) for x in order)
    assert not any(x in body for x in ("<form", "<input", "<textarea", "<button"))
    assert "Moved." in page(rig, "/kanban?question=Q-103")
    assert "not on the list" in page(rig, "/kanban?question=Q-999")


def test_hostile_words_stay_words(rig):
    usual_board(rig)
    bad = '<img src=x onerror=alert(1)> <a href="https://x.example">go</a>'
    deliver(rig, question(ask=bad, why=bad, facts={bad: bad}, holds=bad))
    assert rig.get(PROJECTS)["questions"][0]["ask"] == bad
    for path in ("/kanban", "/kanban?question=Q-101"):
        assert "<img src=x" not in page(rig, path) and "&lt;img src=x" in page(rig, path)


def test_who_may_not_see_the_board_gets_nothing_of_them(rig):
    usual_board(rig)
    deliver(rig, question())
    for headers in ({}, APPROVER):
        for path in ("/kanban", "/kanban?question=Q-101", PROJECTS, HOME, "/app/projects"):
            code, _head, body = rig.raw(path, headers)
            assert code == 403 and b"Which day" not in body
    # the approver outside the viewer group still has the requests, and nothing of the questions
    assert b"Which day" not in rig.raw(REQUESTS, APPROVER)[2]


# ---------------------------------------------------------------- the app
@pytest.fixture
def lab(tmp_path):
    r = usual_day(tmp_path)
    usual_board(r)
    deliver(r, question())
    yield r
    r.close()


@in_jsdom
def test_decide_lists_questions_and_requests_and_now_counts_both(lab):
    answers = told(lab)
    home = answers[HOME]["doc"]
    seen = one(answers)
    assert home["decide_said"] in seen["view"] and home["decide_parts"] in seen["view"]
    assert seen["badge"] == f"{home['decide']} waiting"
    listed = one(answers, url=AT_LIST)
    assert listed["h1"] == ["Decide"] == listed["current"]
    assert listed["headings"][:3] == ["Questions1", f"{NO_QUESTION}2", "Requests1"]
    assert "Which day may the share be off?" in listed["view"]
    assert "/app/projects?question=Q-101" in [h for h, _ in listed["links"]]
    assert listed["badge"] == seen["badge"]


@in_jsdom
def test_a_question_page_has_its_parts_in_order_and_takes_no_input(lab):
    answers = told(lab)
    seen = drive(answers, ["click", "Which day"], "look", url=AT_LIST)[-1]
    assert seen["path"] == "/app/projects?question=Q-101" and seen["current"] == ["Decide"]
    text = seen["view"]
    order = ["About: Pick a day", "Which day may", "stand still", "files.example.com",
             "Waits for it", "Saturday", "Hard to undo", ANSWER_LATER]  # fmt: skip
    assert [text.index(x) for x in order] == sorted(text.index(x) for x in order)
    assert seen["buttons"] == [] and seen["fields"] == {} and seen["posted"] == []


@in_jsdom
def test_a_project_shows_its_question_in_place_of_next(lab):
    answers = told(lab)
    seen = one(answers, url="/app/projects")
    (card,) = [c for c in seen["cards"] if "Move the share" in c]
    assert "Question: Which day may" in card and "Next:" not in card
    opened = one(answers, url="/app/projects?project=PRJ-009")
    assert "A question waits" in opened["view"] and NO_QUESTION in opened["view"]
    assert "/app/projects?question=Q-101" in [h for h, _ in opened["links"]]


@in_jsdom
def test_an_approver_without_the_board_still_has_the_requests(lab):
    answers = told(lab, REQUESTS)
    answers[PROJECTS] = {"status": 403, "text": "forbidden"}
    seen = drive(answers, ["tick", 65000], "look", url=AT_LIST)[-1]
    assert seen["h1"] == ["Decide"] and "Questions" not in seen["view"]
    assert seen["asked"].count(PROJECTS) == 1  # refused once, not asked every round


@in_jsdom
def test_a_broken_file_is_said_in_the_app(lab):
    (lab.registers_dir / "questions.yml").write_text("questions: [", encoding="utf-8")
    answers = told(lab)
    listed = one(answers, url=AT_LIST)
    assert "The questions could not be read" in listed["view"]
    assert "No open question" not in listed["view"] and listed["badge"] is not None
    now = one(edit(answers, HOME))
    assert "Could not count the decisions" in now["view"]
