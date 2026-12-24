# SPDX-License-Identifier: Apache-2.0
"""Sending an agent from the phone app: its script in jsdom (``fixtures/app_drive.js``), on answers
the hub gave over HTTP.  The button, the confirm step, one POST and never a second one, and what is
said after an answer, after a refusal and after a lost answer."""

from __future__ import annotations

import json

import pytest
from test_app_script import HOME, drive, hostile, in_jsdom
from test_hub_send import AGENT, APPROVER, CONFIRM, ITEM_ID, SOURCE, make, rig, short  # noqa: F401

READING = f"/app/reading.json?source={SOURCE}&item={ITEM_ID}"
VIEW = f"/app/reading?source={SOURCE}&item={ITEM_ID}"
DISPATCH = "/item/dispatch"
SEND = f"Send {AGENT}"
OK = {"status": 200, "doc": {"ok": True, "code": "sent", "said": "The agent has the job."}}


def answers(rig):  # noqa: F811
    out = {}
    for path in (HOME, READING):
        code, _head, body = rig.get(path, APPROVER)
        assert code == 200
        out[path] = {"status": 200, "doc": json.loads(body)}
    return out


def before_and_after(rig):  # noqa: F811
    before = answers(rig)
    rig.send()
    return before, answers(rig)


def on_the_step(*more):
    return (["click", "=Send an agent"], "look", ["tick", 700], *more)


@in_jsdom
def test_the_card_has_the_button_and_the_step_says_what_happens(rig):  # noqa: F811
    home, step, typed = drive(
        answers(rig), "look", *on_the_step(["type", ["agentnote", "hi"]], "look")
    )[-3:]
    assert "Send an agent" in home["buttons"] and home["posted"] == []
    assert step["path"] == VIEW and step["h1"] == ["Send an agent"]
    assert CONFIRM in step["view"] and "Who goes" in step["view"] and AGENT in step["view"]
    assert step["buttons"][-2:] == ["Cancel", SEND]
    assert typed["fields"] == {"agentnote": "hi"} and typed["posted"] == []


@in_jsdom
def test_one_press_posts_the_four_fields_once_and_the_reading_says_who_is_on_it(rig):  # noqa: F811
    before, after = before_and_after(rig)
    given = {**before, DISPATCH: {**OK, "then": after}}
    seen = drive(given, "look", *on_the_step(["type", ["agentnote", "look at the cable"]],
                 ["click", SEND], ["tick", 700], "look"))[-1]  # fmt: skip
    (post,) = seen["posted"]
    ask = before[READING]["doc"]["readings"][0]["send"]["ask"]
    assert post["to"] == DISPATCH and post["fields"] == {
        "token": ask["token"],
        "item": ask["item"],
        "occurrence": ask["occurrence"],
        "note": "look at the cable",
    }
    assert f"{AGENT} is on it. Sent by operator" in seen["view"]
    assert "Send an agent" not in seen["buttons"] and SEND not in seen["buttons"]


@in_jsdom
def test_the_button_takes_no_press_right_after_it_appeared(rig):  # noqa: F811
    seen = drive(
        {**answers(rig), DISPATCH: OK}, ["click", "=Send an agent"], ["click", SEND], "look"
    )
    assert seen[-1]["posted"] == []


@in_jsdom
def test_an_address_never_opens_the_step(rig):  # noqa: F811
    given = answers(rig)
    seen = drive(given, "look", ["click", "=Send an agent"], "reload", "look", url=VIEW)[-1]
    assert seen["h1"] == ["Reading"] and SEND not in seen["buttons"] and seen["posted"] == []


@in_jsdom
@pytest.mark.parametrize("lost", [{"fail": True}, {"hang": True}, {"status": 502, "text": "bad"}])
def test_after_a_lost_answer_it_says_what_is_recorded_and_never_retries(rig, lost):  # noqa: F811
    before, after = before_and_after(rig)
    for recorded, said in (
        (after, "The answer was lost. What the lab has recorded is below."),
        (before, "The answer was lost. The lab has nothing recorded for this."),
    ):
        given = {**before, DISPATCH: {**lost, "then": recorded}}
        seen = drive(given, *on_the_step(["click", SEND], ["tick", 60000], "look"), url=VIEW)[-1]
        assert said in seen["view"] and len(seen["posted"]) == 1
        assert (f"{AGENT} is on it" in seen["view"]) == (recorded is after)


@in_jsdom
def test_a_refusal_and_a_sender_that_said_no_are_said(rig):  # noqa: F811
    before = answers(rig)
    for answer, said in (
        ({"status": 405, "text": "The service that sends agents did not answer, nothing was sent.\n"},
         "The service that sends agents did not answer, nothing was sent."),
        ({"status": 403, "text": "refused: this page is out of date\n"},
         "Nothing was sent: this page is out of date."),
        ({"status": 200, "doc": {"ok": False, "code": "cap", "said": "The limit is reached."}},
         "The limit is reached."),
    ):  # fmt: skip
        given = {**before, DISPATCH: answer}
        seen = drive(given, *on_the_step(["click", SEND], ["tick", 700], "look"), url=VIEW)[-1]
        assert said in seen["view"] and len(seen["posted"]) == 1
        assert "Send an agent" in seen["buttons"]  # the person decides whether to ask again


@in_jsdom
def test_hostile_words_stay_text(rig):  # noqa: F811
    given = hostile(answers(rig))
    # the words the app acts on stay: what it does with a hostile sentence is the test
    for url in ("/app", VIEW):
        seen = drive(given, "look", url=url)[-1]
        assert seen["pwned"] is None and "script" not in seen["tags"] and "img" not in seen["tags"]


@in_jsdom
def test_a_lost_network_does_not_forget_the_press(rig):  # noqa: F811
    before = answers(rig)
    gone = {path: {"fail": True} for path in (HOME, READING)}
    given = {**before, DISPATCH: {"fail": True, "then": gone}}
    seen = drive(given, *on_the_step(["click", SEND], ["tick", 5000], ["answers", before],
                 ["click", "Try again"], ["tick", 700], "look"), url=VIEW)[-1]  # fmt: skip
    assert "The answer was lost." in seen["view"] and len(seen["posted"]) == 1
