# SPDX-License-Identifier: Apache-2.0
"""An answer to a written question (ADR-0072 part 1; docs/status.md, "Answering a question"): the
write through the hub's door, the append-only table, the file the lab reads, the message about an
answer that is hard to undo, the website and the app.  Synthetic data only."""

from __future__ import annotations

import ast
import email.message
import hashlib
import html
import json
import re
import sqlite3
import threading
import urllib.parse
from argparse import Namespace

import pytest
from agent_helpers import request
from status_helpers import ROOT, T0
from test_app import APPROVER, AUTHORIZED, BOTH, Rig
from test_app_questions import board, deliver, project, question, step, usual_board
from test_app_script import drive, in_jsdom, one, told
from test_hub_messages import collect_args

from homelabnext.agent.schemas import schema_errors
from homelabnext.notify import CeilingSender
from homelabnext.notify.ceiling import ceiling_from_flag
from homelabnext.status import answers as A
from homelabnext.status import cli, door
from homelabnext.status.app import HOME, PROJECTS, REQUESTS
from homelabnext.status.model import iso
from homelabnext.status.person_store import PersonStore
from homelabnext.status.serve import make_server

FORM = "application/x-www-form-urlencoded"
#: markup, shell, YAML and a hidden character, and a line break
HOSTILE = '<b onclick="x">$(reboot)</b>; `id` | rm -f x\n- {a: !!python/object:os.system}\u202e'
EVE = {**BOTH, "X-Auth-Request-Preferred-Username": "second"}
JSON = "application/json"


class AnswerRig(Rig):
    """The usual hub, given ``--answers``."""

    def __init__(self, tmp_path, *, limits=None, hard_ok=True, tells=True, **kw):
        super().__init__(tmp_path, **kw)
        self.srv.shutdown()
        self.srv.server_close()
        self.file = tmp_path / "answers.json"
        self.store = A.AnswerStore(tmp_path / "person.sqlite", clock=self.lab.clock)
        self.answers = A.AnswerSite(
            self.approvals, self.registers, self.store, self.file, limits=limits, hard_ok=hard_ok,
            tells=tells)  # fmt: skip
        self.answers.start()
        self.srv = make_server(
            self.document,
            agents=self.site_of_agents(tmp_path),
            hud=self.lab.site,
            approvals=self.approvals,
            brief=self.brief,
            registers=self.registers,
            app=self.app,
            answers=self.answers,
        )
        threading.Thread(target=self.srv.serve_forever, args=(0.005,), daemon=True).start()
        self.base = "http://{}:{}".format(*self.srv.server_address[:2])

    def site_of_agents(self, tmp_path):
        from test_app import ActivityStore, AgentSite, front_door

        return AgentSite(
            ActivityStore(tmp_path / "activity2.db", clock=self.lab.clock),
            front_door=front_door(tmp_path),
            clock=self.lab.clock,
        )

    def post(self, fields, headers=BOTH, *, origin="same", accept=JSON):
        h = {**headers, "Content-Type": FORM, "Accept": accept}
        if origin is not None:
            h["Origin"] = self.base if origin == "same" else origin
        body = fields if isinstance(fields, bytes) else urllib.parse.urlencode(fields).encode()
        return request(self.base, door.ANSWER, method="POST", headers=h, body=body)

    def shown(self, qid="Q-101"):
        """The question as the app has it."""
        doc = self.get(PROJECTS)
        return next(q for q in doc["questions"] + doc["answered"] if q["id"] == qid)

    def fields(self, qid="Q-101", **change):
        box = self.shown(qid)["reply"]
        out = {"token": box["token"], "question": qid, "digest": box["digest"]}
        return {**out, "options": "1", "text": "", "mode": "answer", **change}

    def table(self):
        return [r for rows in self.store.rows().values() for r in rows]

    def filed(self):
        return json.loads(self.file.read_text(encoding="utf-8"))

    def messages(self):
        return self.store.untold()

    def log(self):
        return [json.loads(x) for x in self.log_path.read_text().splitlines()]


@pytest.fixture
def rig(tmp_path):
    r = AnswerRig(tmp_path)
    usual_board(r)
    deliver(r, question())
    yield r
    r.close()


def page(r, path="/kanban?question=Q-101", headers=BOTH):
    code, _head, body = r.raw(path, headers)
    assert code == 200
    return body.decode()


def inputs(body):
    return dict(re.findall(r'<input type="hidden" name="([a-z]+)" value="([^"]*)">', body))


# ---------------------------------------------------------------- the write and what it leaves
def test_an_answer_is_one_row_one_file_and_one_log_line(rig):
    code, _head, body = rig.post(rig.fields(text="after the backup\r\nplease"))
    assert code == 200 and json.loads(body) == {"ok": True, "said": "Recorded.", "seq": 1}
    (row,) = rig.table()
    assert len(row.pop("asked")) == 64  # kept in the table, not in the file
    assert row == {
        "seq": 1, "at": iso(T0), "by": "operator", "question": "Q-101", "digest": row["digest"],
        "mode": "answer", "options": ["Saturday"], "hard": False,
        "text": "after the backup\nplease", "then": "open"}  # fmt: skip
    doc = rig.filed()
    assert schema_errors("status", "answers", doc) == []
    assert doc["schema"] == "homelabnext.answers/1" and doc["left_out"] == 0
    (entry,) = doc["questions"]
    assert entry["answer"] == {**row, "not_before": iso(T0)}
    assert (entry["question"], entry["earlier"], entry["messages"]) == ("Q-101", [], [])
    assert rig.file.stat().st_mode & 0o777 == 0o640
    line = rig.log()[-1]
    assert (line["view"], line["outcome"], line["question"]) == ("question-answer", "ok", "Q-101")
    assert rig.messages() == [] and "after the backup" not in rig.log_path.read_text()


def test_the_answer_shows_as_recorded_then_picked_up_then_finished(rig):
    rig.post(rig.fields())
    assert rig.shown()["recorded"]["said"] == "Recorded"
    assert "Recorded" in page(rig) and rig.get(HOME)["questions"] == 0
    deliver(rig, question(state="picked_up", answer="Saturday", answer_seq=1))
    got = rig.shown()
    assert (got["recorded"]["said"], got["recorded"]["note"]) == ("Picked up", None)
    assert got["reply"]["text_only"] is True
    assert "Answered (1)" in page(rig, "/kanban") and "Picked up" in page(rig)
    deliver(rig, question(state="done", answer="Saturday", answer_seq=1, result="Copied."))
    got = rig.shown()
    assert got["recorded"]["said"] == "Finished" and got["reply"] is None
    shown = page(rig)
    assert "Finished" in shown and "Copied." in shown and "<form" not in shown


def test_an_answer_nobody_picks_up_says_so_after_four_hours_and_nothing_is_sent(rig):
    rig.post(rig.fields())
    rig.lab.clock.advance(4 * 3600 - 1)
    assert rig.shown()["recorded"]["note"] is None
    rig.lab.clock.advance(1)
    assert rig.shown()["recorded"]["note"] == "Nobody picked it up yet."
    assert rig.messages() == []


def test_a_change_before_pick_up_is_a_second_row_and_the_latest_is_the_answer(rig):
    rig.post(rig.fields())
    assert rig.post(rig.fields(options="", text="", mode="explain"))[0] == 200
    (entry,) = rig.filed()["questions"]
    assert entry["answer"]["seq"] == 2 and entry["earlier"] == [1]
    assert entry["answer"]["mode"] == "explain"
    assert [r["seq"] for r in rig.table()] == [1, 2]


def test_after_pick_up_only_a_message_in_words(rig):
    rig.post(rig.fields())
    deliver(rig, question(state="picked_up", answer="Saturday", answer_seq=1))
    for change in (
        {"options": "2", "text": "x"},
        {"options": ""},
        {"options": "", "mode": "explain"},
    ):
        assert rig.post(rig.fields(**change))[0] == 400, change
    assert rig.post(rig.fields(options="", text="Not this week."))[0] == 200
    (entry,) = rig.filed()["questions"]
    assert entry["answer"]["seq"] == 1
    assert [(m["then"], m["text"]) for m in entry["messages"]] == [("picked_up", "Not this week.")]
    assert rig.shown()["messages"] == [{"at": iso(T0), "text": "Not this week."}]


def test_a_finished_question_leaves_the_file_and_not_the_table(rig):
    rig.post(rig.fields())
    deliver(rig, question(state="done", result="Done."), question("Q-102"))
    rig.post(rig.fields("Q-102"))
    assert [e["question"] for e in rig.filed()["questions"]] == ["Q-102"]
    assert len(rig.table()) == 2


def test_the_file_leaves_out_the_oldest_and_says_how_many(rig, monkeypatch):
    deliver(rig, question(), question("Q-102"), question("Q-103"))
    for qid in ("Q-101", "Q-102", "Q-103"):
        rig.post(rig.fields(qid, text="x" * 1000))
    monkeypatch.setattr(A, "MAX_FILE_BYTES", rig.file.stat().st_size - 500)
    assert rig.answers.export()
    doc = rig.filed()
    assert doc["left_out"] == 1 and [e["question"] for e in doc["questions"]] == ["Q-103", "Q-102"]
    assert rig.file.stat().st_size <= A.MAX_FILE_BYTES


def test_questions_that_still_stand_stay_ahead_of_changed_ones_at_the_size_limit(rig, monkeypatch):
    deliver(rig, question(), question("Q-102"), question("Q-103"))
    for qid in ("Q-101", "Q-102", "Q-103"):
        rig.post(rig.fields(qid, text="x" * 1000))
    deliver(rig, question(), question("Q-102"), question("Q-103", why="Changed."))
    monkeypatch.setattr(A, "MAX_FILE_BYTES", rig.file.stat().st_size - 500)
    assert rig.answers.export()
    doc = rig.filed()
    assert doc["left_out"] == 1 and [e["question"] for e in doc["questions"]] == ["Q-102", "Q-101"]


def test_a_file_that_could_not_be_written_is_written_at_the_next_look(rig):
    rig.answers.path = str(rig.file.parent / "nowhere" / "answers.json")
    fields = rig.fields()
    code, _head, body = rig.post(fields)
    assert code == 503 and len(rig.table()) == 1
    assert json.loads(body) == {"ok": False, "saved": True, "said": A.BEHIND, "seq": 1}
    assert rig.shown()["recorded"]["note"] == A.BEHIND
    assert A.BEHIND in page(rig)
    # the same answer again while behind tries the export again and still tells the truth
    code, _head, body = rig.post(fields)
    assert code == 503 and json.loads(body)["saved"] is True and len(rig.table()) == 1
    rig.answers.path = str(rig.file)
    rig.get(PROJECTS)
    assert rig.filed()["questions"][0]["answer"]["seq"] == 1
    assert rig.shown()["recorded"]["note"] is None


def test_the_website_says_when_the_export_is_behind_and_a_failing_log_keeps_it(rig, monkeypatch):
    rig.answers.path = str(rig.file.parent / "nowhere" / "answers.json")
    shown = page(rig)
    form = {**inputs(shown), "options": "1", "mode": "answer"}
    code, head, _ = rig.post(form, accept="text/html")
    assert code == 303 and "said=saved" in head["Location"]
    landed = page(rig, head["Location"])
    assert A.BEHIND in landed and "Recorded." not in landed
    rig.answers.path = str(rig.file)
    assert "Recorded." in page(rig, head["Location"])
    deliver(rig, question("Q-101"), question("Q-102"))

    def broken_log(*_a, **_kw):
        raise OSError("disk full")

    monkeypatch.setattr(rig.approvals.access_log, "append", broken_log)
    assert rig.post(rig.fields("Q-102"))[0] == 200
    assert {e["question"] for e in rig.filed()["questions"]} == {"Q-101", "Q-102"}

    def crashed_log(*_a, **_kw):
        assert rig.answers._behind is True
        raise RuntimeError("boom")

    deliver(rig, question("Q-101"), question("Q-102"), question("Q-103"))
    monkeypatch.setattr(rig.approvals.access_log, "append", crashed_log)
    rig.file.unlink()
    with pytest.raises(RuntimeError):
        rig.answers.write(
            next(iter(rig.approvals.front_door.trusted)),
            _message_headers(rig, body := urllib.parse.urlencode(rig.fields("Q-103")).encode()),
            lambda n: body[:n],
            document=rig.document,
        )
    assert rig.answers._behind is True
    rig.get(PROJECTS)
    assert {e["question"] for e in rig.filed()["questions"]} == {"Q-101", "Q-102", "Q-103"}


def _message_headers(r, body, *, length=None):
    msg = email.message.Message()
    raw = {
        **BOTH,
        "Host": urllib.parse.urlsplit(r.base).netloc,
        "Origin": r.base,
        "Content-Type": FORM,
        "Accept": JSON,
        "Content-Length": str(len(body) if length is None else length),
    }
    for k, v in raw.items():
        msg[k] = v
    return msg


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE question_answers SET text = 'x'",
        "DELETE FROM question_answers",
        "INSERT OR REPLACE INTO question_answers SELECT * FROM question_answers",
    ],
)
def test_the_table_is_append_only(rig, sql):
    rig.post(rig.fields())
    with sqlite3.connect(rig.store.path) as db, pytest.raises(sqlite3.DatabaseError):
        db.execute(sql)
    assert len(rig.table()) == 1


# ---------------------------------------------------------------- what a person saw
@pytest.mark.parametrize(
    "change",
    [
        {"ask": "Which day may the share be on?"},
        {"why": "Another reason."},
        {"facts": {"Machine": "other.example.com"}},
        {"holds": "nothing"},
        {
            "options": [
                {"label": "Saturday", "then": "We copy on Sunday.", "hard_to_undo": False},
                {"label": "Delete the old one", "then": "It is gone.", "hard_to_undo": True},
            ]
        },
        {
            "options": [
                {"label": "Saturday", "then": "We copy on Saturday.", "hard_to_undo": True},
                {"label": "Delete the old one", "then": "It is gone.", "hard_to_undo": True},
            ]
        },
        {"pick": None},
        {"state": "withdrawn", "result": "Not needed."},
    ],
)
def test_a_question_changed_after_it_was_read_is_409_and_no_row(rig, change):
    fields = rig.fields()
    deliver(rig, question(**change))
    code, _head, body = rig.post(fields)
    assert code == 409 and body.startswith(b"refused: ") and rig.table() == []


def test_the_website_gets_the_question_anew_with_a_409(rig):
    fields = rig.fields()
    deliver(rig, question(ask="Which day now?"))
    code, _head, body = rig.post(fields, accept="text/html")
    assert code == 409 and b"Which day now?" in body and b"Nothing was recorded" in body
    assert inputs(body.decode())["digest"] != fields["digest"] and rig.table() == []


def test_the_second_tab_is_409_and_the_same_post_twice_is_one_row(rig):
    first, second = rig.fields(), rig.fields(options="", text="", mode="explain")
    assert rig.post(first)[0] == 200
    code, _head, body = rig.post(first)
    assert code == 200 and json.loads(body)["said"] == "Already recorded."
    assert rig.post(second)[0] == 409
    assert rig.post({**first, "text": "another"})[0] == 409
    assert len(rig.table()) == 1


def test_a_question_read_in_part_or_finished_gets_no_token(rig):
    deliver(rig, question("Q-101", facts=3), question("Q-102", state="done", result="Done."))
    assert rig.shown()["reply"] is None
    assert "<form" not in page(rig) and "<form" not in page(rig, "/kanban?question=Q-102")


@pytest.mark.parametrize(
    "bad",
    [
        {"why": ["not text"]},
        {"why": {"a": 1}},
        {"why": True},
        {"holds": ["not text"]},
        {"holds": False},
        {"about": ["PRJ-009.2"]},
        {"about": True},
        {"options": [{"label": "Saturday", "then": ["list"], "hard_to_undo": False}]},
        {"options": [{"label": "Saturday", "then": True, "hard_to_undo": False}]},
        {"options": [{"label": True, "then": "ok", "hard_to_undo": False}]},
        {"options": [{"label": {"a": 1}, "then": "ok", "hard_to_undo": False}]},
        {"pick": {"option": "Saturday", "because": ["list"]}},
        {"pick": {"option": "Saturday", "because": True}},
        {"kind": "decide", "options": [], "pick": None},
        {"kind": "decide", "options": None, "pick": None},
        {
            "pick": None,
            "options": [
                {"label": "Saturday", "then": "First.", "hard_to_undo": False},
                {"label": "  saturday  ", "then": "Second.", "hard_to_undo": False},
            ],
        },
    ],
)
def test_unreadable_fields_empty_decide_and_duplicate_labels_cannot_be_answered(rig, bad):
    q, board = rig.answers._find("Q-101")
    stale_digest = A.digest_of(q, board.about(q), [])
    token = rig.approvals.door().item_token(door.ANSWER, "Q-101", stale_digest, "operator")
    deliver(rig, question(**bad))
    assert rig.shown()["partly_unread"] is True and rig.shown()["reply"] is None
    shown = page(rig)
    assert "Part of this question could not be read." in shown and "<form" not in shown
    post = {"token": token, "question": "Q-101", "digest": stale_digest, "options": "1",
            "text": "", "mode": "answer"}  # fmt: skip
    assert rig.post(post)[0] == 409 and rig.table() == []


def test_duplicate_question_ids_mark_the_question_partly_unread_and_keep_the_count(rig):
    deliver(rig, question("Q-101", ask="First?"), question("Q-101", ask="Second?"))
    doc = rig.get(PROJECTS)
    assert doc["questions_unread"] == 1
    assert doc["questions"][0]["partly_unread"] is True and doc["questions"][0]["reply"] is None
    shown = page(rig)
    assert "Part of this question could not be read." in shown and "<form" not in shown


def test_the_limits_answer_429_and_write_nothing(tmp_path):
    r = AnswerRig(tmp_path, limits=A.Limits(per_question=2, per_day=3))
    try:
        usual_board(r)
        deliver(r, question(), question("Q-102"))
        for text in ("a", "b"):
            assert r.post(r.fields(text=text))[0] == 200
        assert r.post(r.fields(text="c"))[0] == 429
        assert r.post(r.fields("Q-102", text="d"))[0] == 200
        assert r.post(r.fields("Q-102", text="e"))[0] == 429
        assert len(r.table()) == 3
        assert r.post(r.fields("Q-102", text="e"), EVE)[0] == 403  # the token is the person's
        r.lab.clock.advance(86400)
        assert r.post(r.fields("Q-102", text="e"))[0] == 200
    finally:
        r.close()


def test_a_waiting_hard_answer_can_be_changed_up_to_five_times_past_the_limits(tmp_path):
    three = [
        {"label": "Saturday", "then": "Easy.", "hard_to_undo": False},
        {"label": "Delete one", "then": "Hard one.", "hard_to_undo": True},
        {"label": "Delete two", "then": "Hard two.", "hard_to_undo": True},
    ]
    r = AnswerRig(tmp_path, limits=A.Limits(per_question=1, per_day=2, wait_s=600), tells=False)
    try:
        usual_board(r)
        deliver(r, question(options=three), question("Q-102", options=three))
        assert r.post(r.fields(options="2"))[0] == 200  # reaches per_question=1 on Q-101
        # keeping the same hard option and only editing text is refused
        assert r.post(r.fields(options="2", text="more words"))[0] == 429
        for pick in ("3", "2", "3", "2", "3"):  # 5 changes past per_question
            assert r.post(r.fields(options=pick))[0] == 200
        assert r.post(r.fields(options="", mode="explain"))[0] == 429  # 6th past the limit
        # after changing to an easy option or explain, further changes past the limit are refused
        r.lab.clock.advance(86400)
        assert r.post(r.fields("Q-102", options="2"))[0] == 200  # reaches per_question=1 on Q-102
        assert r.post(r.fields("Q-102", options="1"))[0] == 200  # 1st past limit, now easy
        assert r.post(r.fields("Q-102", options="2"))[0] == 429
    finally:
        r.close()


def test_a_waiting_hard_answer_past_per_day_and_not_after_its_wait(tmp_path):
    three = [
        {"label": "Saturday", "then": "Easy.", "hard_to_undo": False},
        {"label": "Delete one", "then": "Hard one.", "hard_to_undo": True},
        {"label": "Delete two", "then": "Hard two.", "hard_to_undo": True},
    ]
    r = AnswerRig(tmp_path, limits=A.Limits(per_question=20, per_day=2, wait_s=600), tells=True)
    try:
        usual_board(r)
        deliver(r, question(options=three), question("Q-102", options=three))
        assert r.post(r.fields("Q-102", options="1"))[0] == 200
        assert r.post(r.fields("Q-101", options="2"))[0] == 200  # reaches per_day=2, message queued
        for pick in ("3", "2", "3", "2"):
            assert r.post(r.fields("Q-101", options=pick))[0] == 200
        # 5th change beyond per_day: to "I can't answer this yet"
        assert r.post(r.fields("Q-101", options="", mode="explain"))[0] == 200
        assert r.post(r.fields("Q-101", options="1"))[0] == 429
        # once the message has gone out and wait_s has passed, it cannot bypass a limit
        r.lab.clock.advance(86400)
        for seq, _ in r.messages():
            r.store.told(seq)
        assert r.post(r.fields("Q-101", options="1", text="new day"))[0] == 200
        assert r.post(r.fields("Q-102", options="2"))[0] == 200  # reaches per_day=2 on Q-102
        ((msg_seq, _),) = r.messages()
        r.store.told(msg_seq)
        r.lab.clock.advance(599)
        assert r.post(r.fields("Q-102", options="3"))[0] == 200  # still inside wait_s
        ((msg_seq, _),) = r.messages()
        r.store.told(msg_seq)
        r.lab.clock.advance(600)
        assert r.post(r.fields("Q-102", options="", mode="explain"))[0] == 429
    finally:
        r.close()


def test_per_day_limit_ignores_rows_dated_in_the_future(tmp_path):
    r = AnswerRig(tmp_path, limits=A.Limits(per_question=20, per_day=1))
    try:
        usual_board(r)
        deliver(r, question(), question("Q-102"))
        r.lab.clock.advance(3600)
        assert r.post(r.fields("Q-102"))[0] == 200
        r.lab.clock.advance(-3600)  # the clock was set back: Q-102's row now lies in the future
        assert r.post(r.fields("Q-101"))[0] == 200
        assert r.post(r.fields("Q-101", text="second today"))[0] == 429
    finally:
        r.close()


# ---------------------------------------------------------------- the door and the values
@pytest.mark.parametrize(
    "headers, origin, code",
    [
        (AUTHORIZED, "same", 403),
        ({}, "same", 403),
        ({**BOTH, "X-Auth-Request-Preferred-Username": "Operator"}, "same", 403),
        (BOTH, None, 403),
        (BOTH, "https://evil.example.org", 403),
        ({**BOTH, "Sec-Fetch-Site": "cross-site"}, "same", 403),
    ],
)
def test_who_the_door_refuses(rig, headers, origin, code):
    fields = rig.fields()
    assert rig.post(fields, headers, origin=origin)[0] == code and rig.table() == []


def test_a_missing_foreign_and_old_token(rig):
    fields = rig.fields()
    without = {k: v for k, v in fields.items() if k != "token"}
    assert rig.post(without)[0] == 400
    assert rig.post({**fields, "token": "1.0"})[0] == 403
    assert rig.post(fields, EVE)[0] == 403
    rig.lab.clock.advance(door.TOKEN_TTL_S + 1)
    code, _head, body = rig.post(fields)
    assert code == 403 and b"reload" in body and rig.table() == []


@pytest.mark.parametrize(
    "change",
    [
        {"question": "Q 1"},
        {"mode": "approve"},
        {"digest": "x"},
        {"options": "Saturday"},
        {"options": "1,1"},
        {"options": "0"},
        {"options": "3"},
        {"options": ""},
        {"options": "1,2"},
        {"mode": "done"},
        {"mode": "explain"},
        {"text": "x" * 1001},
        {"text": "a\tb"},
        {"text": "a\x00b"},
        {"text": "a\rb"},
        {"extra": "1"},
    ],
)
def test_values_that_are_no_answer_are_400(rig, change):
    assert rig.post(rig.fields(**change))[0] == 400 and rig.table() == []


def test_a_repeated_field_is_400_and_a_large_body_413(rig):
    body = urllib.parse.urlencode(rig.fields()).encode()
    assert rig.post(body + b"&options=2")[0] == 400
    assert rig.post(body + b"&text=" + b"x" * A.MAX_FORM_BYTES)[0] == 413
    assert rig.table() == []


def test_a_cut_form_is_refused_before_decoding(rig):
    client = next(iter(rig.approvals.front_door.trusted))
    body = urllib.parse.urlencode(rig.fields(text="whole")).encode()
    code, _, out, _ = rig.answers.write(
        client,
        _message_headers(rig, body[:-1], length=len(body)),
        lambda n: body[:-1],
        document=rig.document,
    )
    assert code == 400 and out == b"refused: the form did not arrive whole\n"
    # cut mid-UTF-8: still "did not arrive whole", never "malformed form"
    cut_utf8 = b"text=\xc3"
    code, _, out, _ = rig.answers.write(
        client,
        _message_headers(rig, cut_utf8, length=20),
        lambda n: cut_utf8,
        document=rig.document,
    )
    assert code == 400 and out == b"refused: the form did not arrive whole\n"
    assert rig.table() == []


@pytest.mark.parametrize(
    "kind, change, code",
    [
        ("tell", {"options": "1,2"}, 200),
        ("tell", {"options": "1, 2"}, 200),
        ("tell", {"options": "", "text": "words"}, 200),
        ("tell", {"options": "", "text": "  "}, 400),
        ("do", {"options": "", "mode": "done"}, 200),
        ("do", {"options": "", "text": "x"}, 400),
    ],
)
def test_what_each_kind_takes(rig, kind, change, code):
    more = {"how": ["Do it."], "options": None, "pick": None} if kind == "do" else {}
    deliver(rig, question(kind=kind, **more))
    assert rig.post(rig.fields(**change))[0] == code


def test_a_get_of_the_write_is_405(rig):
    assert rig.raw(door.ANSWER, BOTH)[0] == 405


def test_without_the_setting_there_is_no_form_no_token_and_no_write(tmp_path):
    r = Rig(tmp_path)
    try:
        usual_board(r)
        deliver(r, question())
        doc = r.get(PROJECTS)
        assert not {"answering", "answered"} & set(doc)
        assert not {"reply", "recorded", "messages"} & set(doc["questions"][0])
        assert "<form" not in r.raw("/kanban?question=Q-101", BOTH)[2].decode()
        h = {**BOTH, "Content-Type": FORM, "Origin": r.base}
        assert request(r.base, door.ANSWER, method="POST", headers=h, body=b"")[0] == 405
    finally:
        r.close()


# ---------------------------------------------------------------- hard to undo
def test_a_hard_answer_makes_one_message_and_is_not_due_before_the_wait(rig):
    assert rig.post(rig.fields(options="2", text="secret words"))[0] == 200
    ((_, said),) = rig.messages()
    assert "Which day may the share be off?" in said and "Delete the old one" in said
    assert "secret words" not in said
    (entry,) = rig.filed()["questions"]
    assert entry["answer"]["hard"] and entry["answer"]["not_before"] is None  # nobody was told yet
    assert "until the message about it has gone" in rig.shown()["recorded"]["note"]
    assert schema_errors("status", "answers", rig.filed()) == []
    sent = []
    views = {"messages": {"change_category": "c", "categories": {"c": {"level": "off"}}}}

    class Sender:
        def send(self, message):
            sent.append(message)

    class Broken:
        def send(self, message):
            raise OSError("down")

    with pytest.raises(OSError):
        A.announce(rig.store, views, Broken())
    assert len(rig.messages()) == 1  # marked told only after it went
    assert (
        A.announce(rig.store, views, Sender()) == 1 and A.announce(rig.store, views, Sender()) == 0
    )
    assert (sent[0].priority, sent[0].topic, sent[0].body) == (4, "hub-c", said)


def test_the_website_asks_a_second_time_for_a_hard_answer(rig):
    fields = rig.fields(options="2", text=HOSTILE)
    code, head, body = rig.post(fields, accept="text/html")
    body = body.decode()
    assert code == 200 and "Delete the old one" in body and "Yes, send this answer" in body
    assert rig.table() == [] and rig.messages() == []
    again = inputs(body)
    assert set(again) == A.FIELDS and again["token"] != fields["token"]
    # the second token is for exactly what was shown
    assert rig.post({**again, "text": "other"}, accept="text/html")[0] == 403
    sent = {k: html.unescape(v) for k, v in again.items()}
    code, head, _ = rig.post(sent, accept="text/html")
    assert code == 303 and head["Location"] == "/kanban?question=Q-101&said=recorded"
    assert rig.table()[0]["text"] == fields["text"] and len(rig.messages()) == 1


def test_confirm_shows_the_options_by_the_positions_pressed_not_by_label(rig):
    q = question(
        kind="tell",
        pick=None,
        options=[
            {"label": "Same", "then": "First consequence.", "hard_to_undo": True},
            {"label": "Same", "then": "Second consequence.", "hard_to_undo": True},
        ],
    )
    _, _, body, _ = rig.answers._confirm(rig.document(), q, {"text": ""}, [2])
    shown = body.decode()
    assert "Second consequence." in shown and "First consequence." not in shown


def test_picked_up_and_finished_say_which_answer_the_lab_used(rig):
    # no answer given here at all: the sentence says so, "The lab has your answer" is absent,
    # and the message form stays as it is today
    deliver(rig, question("Q-102", state="picked_up", answer="In chat."))
    q2, b2 = rig.answers._find("Q-102")
    assert rig.answers.recorded(q2, b2, []) is None
    shown = page(rig, "/kanban?question=Q-102")
    assert "The lab took this question up without an answer given here." in shown
    assert "The lab has your answer" not in shown and 'name="text"' in shown
    assert rig.post({**inputs(shown), "mode": "answer", "text": "Hold on."})[0] == 200
    assert rig.shown("Q-102")["recorded"] is None
    assert "The lab took this question up without an answer given here." in page(
        rig, "/kanban?question=Q-102"
    )
    deliver(rig, question("Q-102", state="done", answer="In chat.", result="Done."))
    assert "The lab took this question up without an answer given here." in page(
        rig, "/kanban?question=Q-102"
    )

    # two answers on Q-101: seq 2 ("Saturday" at T0), then seq 3 ("Delete the old one" at T0+300)
    deliver(rig, question())
    _, _, first_body = rig.post(rig.fields(options="1"))
    seq1 = json.loads(first_body)["seq"]
    rig.lab.clock.advance(300)
    _, _, second_body = rig.post(rig.fields(options="2"))
    seq2 = json.loads(second_body)["seq"]

    # answer_seq missing on picked_up and done
    deliver(rig, question(state="picked_up", answer="Saturday"))
    rec = rig.shown()["recorded"]
    assert (rec["state"], rec["said"]) == ("recorded", "Recorded")
    assert rec["note"] == "The lab took this question up; it did not say which answer it used."
    shown = page(rig)
    assert rec["note"] in shown and "The lab has your answer" not in shown and "<form" in shown
    deliver(rig, question(state="done", answer="Saturday", result="Copied."))
    assert rig.shown()["recorded"]["said"] == "Recorded"
    assert rig.shown()["recorded"]["note"] == rec["note"]

    # answer_seq names the earlier answer (seq1)
    deliver(rig, question(state="picked_up", answer="Saturday", answer_seq=seq1))
    rec = rig.shown()["recorded"]
    assert (rec["state"], rec["said"]) == ("recorded", "Recorded")
    assert "earlier answer" in rec["note"]
    assert "Saturday" in rec["note"] and A._clock_words(iso(T0)) in rec["note"]
    shown = page(rig)
    assert rec["note"] in shown and "The lab has your answer" not in shown and "<form" in shown

    # answer_seq names the shown answer (seq2)
    deliver(rig, question(state="picked_up", answer="Delete the old one", answer_seq=seq2))
    assert rig.shown()["recorded"]["said"] == "Picked up"
    assert "The lab has your answer" in page(rig)
    deliver(
        rig,
        question(
            state="done",
            answer="Delete the old one",
            answer_seq=seq2,
            result="Gone.",
        ),
    )
    rec = rig.shown()["recorded"]
    assert (rec["said"], rec["stands"], rec["note"]) == ("Finished", True, None)


def test_the_website_sends_an_easy_answer_at_once(rig):
    shown = page(rig)
    assert f'action="{door.ANSWER}"' in shown and 'name="mode" value="explain"' in shown
    fields = {**inputs(shown), "options": "1", "mode": "answer"}
    code, head, _ = rig.post(fields, accept="text/html")
    assert code == 303 and len(rig.table()) == 1
    assert "Recorded." in page(rig, head["Location"])
    assert rig.raw("/kanban?question=Q-101", BOTH)[1]["Referrer-Policy"] == "same-origin"


def test_who_may_not_decide_sees_the_answer_and_no_form(rig):
    rig.post(rig.fields())
    viewer = {**AUTHORIZED, "X-Auth-Request-Groups": "hub-private-viewers"}
    shown = page(rig, headers=viewer)
    assert "Your answer" in shown and "<form" not in shown
    doc = rig.get(PROJECTS, viewer)
    assert doc["questions"][0]["reply"] is None
    code, _head, body = rig.raw("/kanban?question=Q-101", APPROVER)
    assert code == 403 and b"Which day" not in body


# ---------------------------------------------------------------- an answer is not an approval
def test_typed_text_comes_back_unchanged_and_starts_nothing(rig):
    rig.broker.calls.clear()
    asked = rig.asked
    assert rig.post(rig.fields(text=HOSTILE))[0] == 200
    assert rig.filed()["questions"][0]["answer"]["text"] == HOSTILE
    assert rig.broker.calls == [] and rig.asked == asked
    assert "<b onclick" not in page(rig) and "&lt;b onclick" in page(rig)
    assert "$(reboot)" not in rig.log_path.read_text()


def test_nothing_of_the_broker_reads_the_table_and_the_answers_call_no_broker():
    broker = sorted((ROOT / "homelabnext" / "broker").rglob("*.py"))
    assert broker
    for path in broker:
        text = path.read_text(encoding="utf-8")
        assert not re.search(
            r"question_answers|answer_messages|status\.answers|answers\.json", text
        )
    tree = ast.parse((ROOT / "homelabnext" / "status" / "answers.py").read_text(encoding="utf-8"))
    imported = {
        name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for name in [getattr(node, "module", None) or "", *(a.name for a in node.names)]
    }
    assert not any(re.search(r"broker|dispatch|subprocess|sender|socket", n) for n in imported)


def test_the_command_line_needs_its_three_parts(capsys):
    args = Namespace(answers="answers.json", person_store=None)
    assert cli._answer_site(args, object(), object(), lambda: T0) is None
    assert "--answers: nothing can be answered" in capsys.readouterr().err
    assert cli._answer_site(Namespace(answers=None), None, None, lambda: T0) is None


# ---------------------------------------------------------------- the app
AT = "/app/projects?question=Q-101"


@pytest.fixture
def lab(tmp_path):
    r = AnswerRig(tmp_path)
    r.fill()
    usual_board(r)
    deliver(r, question())
    yield r
    r.close()


def answers_of(lab, *, recorded=False):
    if recorded:
        assert lab.post(lab.fields())[0] == 200
    return told(lab, HOME, REQUESTS, PROJECTS)


def reply(said="Recorded."):
    return {"status": 200, "doc": {"ok": True, "said": said, "seq": 1}}


@in_jsdom
def test_the_app_picks_an_option_and_sends_the_closed_form(lab):
    answers = answers_of(lab)
    box = answers[PROJECTS]["doc"]["questions"][0]["reply"]
    answers[door.ANSWER] = reply()
    seen = drive(answers, "look", ["click", "Saturday"], ["type", ["answertext", "then"]],
                 ["click", "Send my answer"], "look", url=AT)  # fmt: skip
    assert "I can't answer this yet" in seen[0]["buttons"] and seen[0]["posted"] == []
    (post,) = seen[-1]["posted"]
    assert post["to"] == door.ANSWER and post["fields"] == {
        "token": box["token"], "question": "Q-101", "digest": box["digest"], "options": "1",
        "text": "then", "mode": "answer"}  # fmt: skip
    assert "Recorded." in seen[-1]["status"]


@in_jsdom
def test_the_app_asks_to_hold_for_an_answer_that_is_hard_to_undo(lab):
    answers = answers_of(lab)
    answers[door.ANSWER] = reply()
    seen = drive(
        answers,
        ["click", "Delete the old one"],
        "look",
        ["tap", "Hold to send"],
        ["down", "Keep holding"],
        ["tick", 800],
        "up",
        "look",
        ["down", "Keep holding"],
        ["tick", 900],
        "look",
        url=AT,
    )
    assert seen[0]["hold"]["said"] == "Hold to send this answer" and not seen[0]["hold"]["off"]
    assert seen[1]["posted"] == []
    (post,) = seen[2]["posted"]
    assert post["fields"]["options"] == "2"


@in_jsdom
def test_the_app_asks_for_a_better_question(lab):
    answers = answers_of(lab)
    answers[door.ANSWER] = reply()
    seen = drive(answers, ["click", "I can't answer this yet"], "look", url=AT)
    (post,) = seen[-1]["posted"]
    assert (post["fields"]["mode"], post["fields"]["options"]) == ("explain", "")


@in_jsdom
def test_the_app_says_a_refusal_and_keeps_the_words(lab):
    answers = answers_of(lab)
    answers[door.ANSWER] = {"status": 429, "text": "refused: that is enough\n"}
    seen = one(answers, ["click", "Saturday"], ["type", ["answertext", "then"]],
               ["click", "Send my answer"], url=AT)  # fmt: skip
    assert "Nothing was recorded: that is enough." in seen["status"]
    assert seen["fields"]["answertext"] == "then"


@in_jsdom
def test_the_app_shows_what_was_recorded_and_offers_a_change(lab):
    answers = answers_of(lab, recorded=True)
    seen = one(answers, url=AT)
    assert all(word in seen["view"] for word in ("Recorded", "Picked up", "Finished", "Saturday"))
    assert "Change my answer" in seen["buttons"] and seen["fields"] == {}
    changed = one(answers, ["click", "Change my answer"], url=AT)
    assert "answertext" in changed["fields"]
    listed = one(answers, url="/app/requests")
    assert "Answered1" in listed["headings"] and "Your answer: Recorded" in listed["view"]
    assert "Questions0" in listed["headings"]


# ---------------------------------------------------------------- messages not on
BOTH_HARD = [
    {"label": "Saturday", "then": "We copy on Saturday.", "hard_to_undo": True},
    {"label": "Delete the old one", "then": "It is gone.", "hard_to_undo": True},
]


@pytest.fixture
def quiet(tmp_path):
    r = AnswerRig(tmp_path, hard_ok=False)
    r.fill()
    usual_board(r)
    deliver(r, question())
    yield r
    r.close()


@pytest.fixture
def unspoken(tmp_path):
    r = AnswerRig(tmp_path, hard_ok=True, tells=False)
    usual_board(r)
    deliver(r, question(options=BOTH_HARD))
    yield r
    r.close()


def test_a_hard_option_is_taken_with_messages_off_after_the_second_page(unspoken):
    """The messages are off, but the site says such an option may be taken (``tells=False``)."""
    code, head, body = unspoken.post(unspoken.fields(options="2"), accept="text/html")
    assert code == 200 and b"This is hard to undo. Send it?" in body  # the second page stays
    assert unspoken.table() == []
    again = {k: html.unescape(v) for k, v in inputs(body.decode()).items()}
    code, head, _ = unspoken.post(again, accept="text/html")
    assert code == 303 and head["Location"] == "/kanban?question=Q-101&said=recorded"
    assert unspoken.messages() == []  # no row in answer_messages, so nothing goes out later
    (entry,) = unspoken.filed()["questions"]
    assert entry["answer"]["hard"] and entry["answer"]["not_before"] == iso(T0 + 600)


def test_with_messages_on_the_hard_answer_is_not_due_until_its_message(unspoken):
    unspoken.answers.tells = True  # messages on again: as before, the wait waits for the message
    assert unspoken.post(unspoken.fields(options="2"))[0] == 200
    assert len(unspoken.messages()) == 1
    (entry,) = unspoken.filed()["questions"]
    assert entry["answer"]["not_before"] is None
    assert "until the message about it has gone" in unspoken.shown()["recorded"]["note"]


def test_without_messages_a_hand_made_post_of_a_hard_option_is_refused(quiet):
    for headers, accept in ((BOTH, JSON), (BOTH, "text/html")):
        code, _head, body = quiet.post(quiet.fields(options="2"), headers, accept=accept)
        assert code == 400 and A.HARD_IN_CHAT.encode() in body
    assert quiet.table() == [] and quiet.messages() == []
    assert quiet.post(quiet.fields())[0] == 200  # the other option is taken


def test_without_messages_a_hard_option_among_several_is_refused(quiet):
    deliver(quiet, question(kind="tell"))
    assert quiet.post(quiet.fields(options="1,2", text="both"))[0] == 400
    assert quiet.table() == []


def test_without_messages_a_choice_of_only_hard_options_gets_no_form_and_no_answer(quiet):
    deliver(quiet, question(options=BOTH_HARD))
    got = quiet.shown()
    assert got["reply"] is None and got["hard_in_chat"] is True
    shown = page(quiet)
    assert "<form" not in shown and A.HARD_IN_CHAT in shown and "Delete the old one" in shown
    # a token made by hand, which no page hands out
    q, board = quiet.answers._find("Q-101")
    digest = A.digest_of(q, board.about(q), [])
    token = quiet.approvals.door().item_token(door.ANSWER, "Q-101", digest, "operator")
    base = {"token": token, "question": "Q-101", "digest": digest, "options": "", "mode": "explain"}
    for change in ({}, {"options": "1", "mode": "answer"}, {"mode": "answer", "text": "yes"}):
        assert quiet.post({**base, **change})[0] == 400, change
    assert quiet.table() == []


def test_without_messages_the_website_shows_a_hard_option_it_cannot_pick(quiet):
    shown = page(quiet)
    assert 'value="2" disabled>' in shown and 'value="1">' in shown and A.HARD_IN_CHAT in shown


def test_with_messages_on_the_same_question_takes_the_hard_option(tmp_path):
    r = AnswerRig(tmp_path)
    try:
        usual_board(r)
        deliver(r, question(options=BOTH_HARD))
        assert r.shown()["hard_in_chat"] is False and r.shown()["reply"]
        shown = page(r)
        assert "disabled" not in shown.split("<form", 1)[1] and A.HARD_IN_CHAT not in shown
        assert r.post(r.fields(options="2"))[0] == 200 and len(r.messages()) == 1
    finally:
        r.close()


@in_jsdom
def test_the_app_shows_a_hard_option_it_cannot_pick(quiet):
    answers = answers_of(quiet)
    seen = one(answers, url=AT)
    assert A.HARD_IN_CHAT in seen["view"] and "Delete the old one" in seen["view"]
    held = drive(answers, ["click", "Delete the old one"], "look", url=AT)
    assert "Hold to send this answer" not in held[-1]["buttons"] and held[-1]["posted"] == []


@in_jsdom
def test_the_app_gives_no_form_where_every_option_is_hard(quiet):
    deliver(quiet, question(options=BOTH_HARD))
    seen = one(answers_of(quiet), url=AT)
    assert A.HARD_IN_CHAT in seen["view"] and seen["fields"] == {}
    assert "Send my answer" not in seen["buttons"] and "Only an approver" not in seen["view"]


def test_the_collector_tells_a_hard_answer_only_where_messages_are_on(
    tmp_path, clock, registry, specs, make_hub, monkeypatch
):
    store = A.AnswerStore(tmp_path / "p.sqlite", clock=clock)
    new = {"by": "operator", "question": "Q-101", "digest": "0" * 64, "mode": "answer",
           "options": ["Delete the old one"], "hard": True, "text": "", "then": "open",
           "asked": "0" * 64}  # fmt: skip
    store.add(new, lambda rows: False, limits=A.Limits(), message="An answer.")
    hub = make_hub(specs)
    args = collect_args(tmp_path, registry, specs)
    assert cli._messages(args, registry, specs, hub, clock) == 0
    assert store.untold() == [(1, "An answer.")]
    sent = []
    monkeypatch.setattr(cli, "_topic_sender", lambda reg, topic: Namespace(send=sent.append))
    args = collect_args(tmp_path, registry, specs, messages="on", notify_topic="t")
    assert cli._messages(args, registry, specs, hub, clock) == 0
    assert store.untold() == [] and "A hard-to-undo answer" in [m.title for m in sent]


@pytest.mark.parametrize(
    "mode, hard_ok, flag, tells",
    [
        ("on", True, False, True),
        ("shadow", False, False, False),
        ("off", False, False, False),
        ("off", True, True, False),  # messages off, the site says the option may be taken
        ("on", True, True, True),
    ],
)
def test_serve_takes_hard_options_only_where_it_may(rig, mode, hard_ok, flag, tells):
    args = Namespace(
        answers=str(rig.file), person_store=rig.store.path, messages=mode,
        notify_ceiling=ceiling_from_flag("red"), answers_hard_without_messages=flag,
        answers_per_question=20, answers_per_day=200, answers_wait_minutes=10, answers_late_hours=4)  # fmt: skip
    views = {"messages": {"change_category": "c"}}
    site = cli._answer_site(args, rig.registers, rig.approvals, rig.lab.clock, views)
    assert site.hard_ok is hard_ok and site.tells is tells


# ---------------------------------------------------------------- a question changed after its answer
def refreshed(r):
    assert A.refresh(r.registers, r.store, r.file, wait_s=600)
    return {e["question"]: e["changed"] for e in r.filed()["questions"]}


def test_the_file_says_when_the_question_changed_after_the_answer(rig):
    rig.post(rig.fields())
    rig.post(rig.fields(text="and again"))  # the number of rows is not the question
    assert refreshed(rig) == {"Q-101": False}
    deliver(rig, question(state="picked_up", answer="Saturday", answer_seq=2))
    assert refreshed(rig) == {"Q-101": False}
    deliver(rig, question(why="Another reason."))
    assert refreshed(rig) == {"Q-101": True}
    assert schema_errors("status", "answers", rig.filed()) == []
    deliver(rig, question())
    assert refreshed(rig) == {"Q-101": False}


def project_board(r, *, name="Move the share", names=None):
    """One project; with ``names``, its step names that question."""
    waits = {"waits_on": "operator", **({"question": names} if names else {})}
    board(r, project(step(2, short="Pick a day", **waits), short=name))


def stands(r):
    """The answer is unchanged in the file and on both pages."""
    assert refreshed(r) == {"Q-101": False}
    assert r.shown()["recorded"]["stands"] is True
    assert "The question changed after this answer" not in page(r)


def test_a_card_linked_after_the_answer_marks_the_question_changed(rig):
    deliver(rig, question(about="the share"))
    project_board(rig)
    rig.post(rig.fields())
    assert rig.shown()["about_in"] is None
    project_board(rig, names="Q-101")
    assert rig.shown()["about_in"] == "Pick a day"
    assert refreshed(rig) == {"Q-101": True}
    assert rig.shown()["recorded"]["stands"] is False


def test_a_card_renamed_after_the_answer_does_not_change_the_question(rig):
    rig.post(rig.fields())
    project_board(rig, name="Move the files", names="Q-101")
    assert rig.shown()["about_in"] == "Move the files"
    stands(rig)
    # renaming the step's own title keeps the same id, so the answer still stands
    board(
        rig,
        project(
            step(2, short="Choose a quiet day", waits_on="operator", question="Q-101"),
            short="Move the files",
        ),
    )
    assert rig.shown()["about"] == "Choose a quiet day"
    stands(rig)


def test_moving_the_question_to_another_card_or_step_marks_it_changed(rig):
    rig.post(rig.fields())
    # register's own about moves to another step
    deliver(rig, question(about="PRJ-009.3"))
    assert refreshed(rig) == {"Q-101": True}
    deliver(rig, question(about="PRJ-009.2"))
    stands(rig)
    # the step that names it moves, even with the same short title
    board(
        rig,
        project(
            step(2, short="Pick a day", waits_on="operator"),
            step(3, short="Pick a day", waits_on="operator", question="Q-101"),
            short="Move the share",
        ),
    )
    assert refreshed(rig) == {"Q-101": True}


@pytest.mark.parametrize(
    "change",
    [
        {"ask": "Which day may the share be on?"},
        {"options": [{"label": "Sunday", "then": "We copy on Sunday.", "hard_to_undo": False}]},
    ],
)
def test_other_words_after_the_answer_still_change_the_question(rig, change):
    rig.post(rig.fields())
    deliver(rig, question(**{"pick": None, **change}))
    assert refreshed(rig) == {"Q-101": True}


def test_a_stored_fingerprint_of_a_question_without_a_card_still_counts(rig):
    deliver(rig, question(about="the share"))
    project_board(rig)
    (read,) = rig.registers.questions()[0]
    # the form the table already holds: the question as read but for its state, [about, no card]
    asked = {k: v for k, v in read.items() if k not in ("state", "answer", "answer_seq", "result")}
    seen = json.dumps([asked, ["the share", None]], sort_keys=True, ensure_ascii=True)
    new = {"by": "operator", "question": "Q-101", "digest": "0" * 64, "mode": "answer",
           "options": ["Saturday"], "hard": False, "text": "", "then": "open",
           "asked": hashlib.sha256(seen.encode("ascii")).hexdigest()}  # fmt: skip
    rig.store.add(new, lambda rows: False, limits=A.Limits(), message=None)
    stands(rig)


def test_a_stored_old_fingerprint_on_a_board_step_does_not_turn_stale_at_update(rig):
    (read,) = rig.registers.questions()[0]
    q_board = A.Q.Board([read], rig.registers.cards())
    asked = {k: v for k, v in read.items() if k not in ("state", "answer", "answer_seq", "result")}
    seen = json.dumps([asked, [q_board.about(read)[0], None]], sort_keys=True, ensure_ascii=True)
    new = {"by": "operator", "question": "Q-101", "digest": "0" * 64, "mode": "answer",
           "options": ["Saturday"], "hard": False, "text": "", "then": "open",
           "asked": hashlib.sha256(seen.encode("ascii")).hexdigest()}  # fmt: skip
    rig.store.add(new, lambda rows: False, limits=A.Limits(), message=None)
    stands(rig)


@pytest.mark.parametrize("text", ["questions: [", ""])
def test_a_register_that_cannot_tell_marks_the_answer_changed(rig, text):
    rig.post(rig.fields())
    (rig.registers_dir / "questions.yml").write_text(text, encoding="utf-8")
    assert refreshed(rig) == {"Q-101": True}


def test_a_question_removed_from_the_register_leaves_the_file_when_read_cleanly(rig):
    deliver(rig, question(), question("Q-102"))
    rig.post(rig.fields("Q-101"))
    rig.post(rig.fields("Q-102"))
    deliver(rig, question("Q-102"))
    assert refreshed(rig) == {"Q-102": False} and rig.filed()["left_out"] == 0
    (rig.registers_dir / "questions.yml").write_text("questions: []\n", encoding="utf-8")
    assert refreshed(rig) == {} and len(rig.table()) == 2
    # when the register cannot be read (missing or holding an unread entry), nothing is left out
    deliver(rig, 7, question("Q-102"))
    assert refreshed(rig) == {"Q-101": True, "Q-102": False}
    (rig.registers_dir / "questions.yml").unlink()
    assert refreshed(rig) == {"Q-101": True, "Q-102": True}


def test_the_collectors_pass_leaves_a_file_that_says_the_same(rig):
    rig.post(rig.fields())
    before = (rig.file.stat().st_ino, rig.filed()["written"])
    rig.lab.clock.advance(60)
    assert refreshed(rig) == {"Q-101": False}
    assert (rig.file.stat().st_ino, rig.filed()["written"]) == before


def test_the_collect_command_makes_the_file_anew(rig, tmp_path, monkeypatch):
    from test_status_views_preview import REGISTRY

    from homelabnext.status.scheduler import Scheduler

    monkeypatch.setattr(Scheduler, "run", lambda self, todo, ctx: [])
    rig.post(rig.fields())
    deliver(rig, question(why="Another reason."))
    argv = ["collect", "--registry", str(REGISTRY), "--state", str(tmp_path / "state.json"),
            "--answers", str(rig.file), "--person-store", str(rig.store.path),
            "--registers", str(rig.registers_dir)]  # fmt: skip
    assert cli.main(argv, clock=rig.lab.clock) == 0
    assert rig.filed()["questions"][0]["changed"] is True


def test_answers_alone_make_a_person_store_the_settings_can_be_read_from(tmp_path, clock):
    A.AnswerStore(tmp_path / "p.sqlite", clock=clock).prepare()
    assert PersonStore(tmp_path / "p.sqlite", clock=clock).people() == []


# ---------------------------------------------------------------- what the message names
def test_the_message_names_the_hard_option_first_and_shortens_the_question(rig):
    ask = (
        "Which of these is to be done with the share now that the copy has ended and nobody "
        "has said what becomes of it, then?"
    )
    ask = (ask + " x" * 60)[:119] + "?"
    deliver(
        rig,
        question(
            kind="tell",
            ask=ask,
            pick=None,
            options=[
                {
                    "label": "Keep a second copy on the spare disk for a month",
                    "then": "t",
                    "hard_to_undo": False,
                },
                {
                    "label": "Delete the old share and everything that is on it",
                    "then": "t",
                    "hard_to_undo": True,
                },
            ],
        ),
    )
    assert len(ask) == 120
    assert rig.post(rig.fields(options="1,2"))[0] == 200
    ((_, said),) = rig.messages()
    assert said.startswith("Delete the old share and everything that is on it")
    assert "Which of these" in said and len(said) <= 180


def test_a_very_long_hard_label_is_cut_and_the_others_are_counted(rig):
    long = "Delete " + "the old share " * 40
    deliver(
        rig,
        question(
            kind="tell",
            pick=None,
            options=[
                {"label": "Keep it", "then": "t", "hard_to_undo": False},
                {"label": long, "then": "t", "hard_to_undo": True},
            ],
        ),
    )
    assert rig.post(rig.fields(options="1,2"))[0] == 200
    ((_, said),) = rig.messages()
    assert said.startswith("Delete the old share") and "... and 1 more. Question: " in said
    assert "Which day" in said and len(said) <= 180


@pytest.mark.parametrize(
    "hard, others", [(["a" * 200, "b" * 200], ["c"]), (["a"] * 60, []), (["a"], [])]
)
def test_the_message_always_fits(hard, others):
    said = A.message_body("Why? " * 40, hard, others)
    assert len(said) <= 180 and said.startswith("a") and "Question: Why?" in said


# ---------------------------------------------------------------- a ceiling that would withhold it
def test_a_message_the_ceiling_withholds_is_not_told(rig):
    rig.post(rig.fields(options="2"))
    sent = []
    views = {"messages": {"change_category": "c", "categories": {"c": {"level": "off"}}}}
    low = CeilingSender(Namespace(send=sent.append), ceiling_from_flag("amber"))
    assert A.announce(rig.store, views, low) == 0
    assert sent == [] and len(rig.messages()) == 1
    red = CeilingSender(Namespace(send=sent.append), ceiling_from_flag("red"))
    assert A.announce(rig.store, views, red) == 1 and sent[0].title == "A hard-to-undo answer"


@pytest.mark.parametrize(
    "ceiling, hard_ok",
    [("red", True), ("amber", False), (None, False)],
)
def test_serve_takes_hard_options_only_under_a_ceiling_that_admits_them(rig, ceiling, hard_ok):
    args = Namespace(
        answers=str(rig.file), person_store=rig.store.path, messages="on", notify_ceiling=ceiling,
        answers_hard_without_messages=False,
        answers_per_question=20, answers_per_day=200, answers_wait_minutes=10, answers_late_hours=4)  # fmt: skip
    views = {"messages": {"change_category": "c"}}
    args.notify_ceiling = None if ceiling is None else ceiling_from_flag(ceiling)
    site = cli._answer_site(args, rig.registers, rig.approvals, rig.lab.clock, views)
    assert site.hard_ok is hard_ok


# ---------------------------------------------------------------- how old the file may grow
def test_the_collector_renews_checked_and_leaves_written(rig):
    rig.post(rig.fields())
    first = rig.filed()
    assert first["checked"] == first["written"] == iso(T0)
    rig.lab.clock.advance(A.RECHECK_S - 1)
    refreshed(rig)
    assert rig.filed()["checked"] == iso(T0)
    rig.lab.clock.advance(1)
    refreshed(rig)
    assert rig.filed() == {**first, "checked": iso(T0 + A.RECHECK_S)}
    assert A.RECHECK_S <= 540  # a pass a minute renews it within ten minutes
    # a checked time in the future (the clock was set back) is renewed like an old one
    rig.lab.clock.advance(-60)
    refreshed(rig)
    assert rig.filed() == {**first, "checked": iso(T0 + A.RECHECK_S - 60)}


@in_jsdom
def test_the_app_says_the_refusal_when_the_question_is_gone(lab):
    answers = answers_of(lab)
    deliver(lab, question(state="withdrawn", result="Not needed."))
    after = lab.get(PROJECTS)
    refusal = {"status": 409, "text": "refused: the question changed or was already answered\n"}
    refusal["then"] = {PROJECTS: {"status": 200, "doc": after}}
    answers[door.ANSWER] = refusal
    seen = one(answers, ["click", "Saturday"], ["click", "Send my answer"], url=AT)
    assert "Not on the list of open questions" in seen["view"]
    assert any(x.startswith("Nothing was recorded: the question changed") for x in seen["status"])
