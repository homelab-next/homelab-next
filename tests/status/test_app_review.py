# SPDX-License-Identifier: Apache-2.0
"""The phone app where what a person sees and what is sent could part: a kept draft that arrives
late, another person at the same phone, two quick taps, and values shown otherwise than on the
page (docs/status.md, "The phone app")."""

from __future__ import annotations

import html
import json
import re

import pytest
from test_app import proposal_row
from test_app_card import page_card, read_as, row
from test_app_decide import (
    DROPPED,
    HOLD,
    LONG_TEXT,
    SEEN,
    SIGNED_OUT,
    UNREAD,
    WITH_CHANGES,
    changed,
    drawn_as,
    held_down,
    rated,
    with_reply,
)
from test_app_script import (
    AT_REQUEST,
    HOME,
    REQUEST,
    REQUESTS,
    drive,
    edit,
    in_jsdom,
    lab,
    one,
    squeeze,
    told,
)
from test_approvals import RID
from test_approvals_every_param import BRIDGE

from homelabnext.status import approvals as A
from homelabnext.status import appshell, mdsafe

__all__ = ["lab"]  # the fixture

CSS = appshell.STATIC / "app.css"
DENY = "Deny this request"
CHECKING = "Checking who is signed in"
MINE = "Rotate the keys on sensor-9.example.com, as I wrote it."
SAID_DENY = ["click", "=Deny"], ["tick", 600]
GONE = dict.fromkeys((HOME, REQUESTS, REQUEST), SIGNED_OUT)


def keys(answers):
    r = answers[REQUEST]["doc"]["request"]
    return f"hubapp-draft:{r['id']} {r['digest']}"


def draft(answers, user=None, **typed):
    who = user or answers[HOME]["doc"]["user"]
    return {keys(answers): json.dumps({"user": who, "mode": "", "note": "", "edit": None, **typed})}


def late(answers, ms=2000):
    return {**answers, HOME: {**answers[HOME], "late": ms}}


def as_user(answers, name):
    return edit(answers, HOME, user=name)


def posted(seen):
    return [s["fields"] for s in seen["posted"]]


def back_again(answers):
    """The app out of sight, somebody signs in elsewhere, and it is looked at again."""
    return ["hide"], ["answers", answers], ["show"]


# ---------------------------------------------------------------- 1, 5: a draft that comes late
@in_jsdom
def test_no_box_opens_before_it_is_known_who_is_signed_in(lab):
    before = rated(lab)
    kept = draft(before, edit=MINE, mode="")
    waiting, opened, sent = drive(
        late(before), ["click", "=Edit"], "look", ["tick", 2000], "look", ["tick", 3000],
        *held_down(WITH_CHANGES), ["tick", 2000], "look", url=AT_REQUEST, session=kept,
    )  # fmt: skip
    assert waiting["fields"] == {} and CHECKING in waiting["bar"]
    assert waiting["hold"]["off"] is True
    assert opened["fields"] == {"edit": MINE}
    assert [p["modified_text"] for p in posted(sent)] == [MINE]


@in_jsdom
def test_the_reason_box_waits_too_and_a_letter_typed_early_costs_nothing(lab):
    before = rated(lab)
    kept = draft(before, note="not tonight")
    waiting, opened, sent = drive(
        late(before), *SAID_DENY, "look", ["tick", 2000], ["tick", 600], "look",
        ["click", DENY], ["tick", 2000], "look", url=AT_REQUEST, session=kept,
    )  # fmt: skip
    assert waiting["fields"] == {} and CHECKING in waiting["bar"] and DENY not in waiting["bar"]
    assert opened["fields"] == {"note": "not tonight"}
    assert [p["note"] for p in posted(sent)] == ["not tonight"]


@in_jsdom
@pytest.mark.parametrize("mode", ["deny", "edit"])
def test_a_box_that_does_not_show_what_would_be_sent_sends_nothing(lab, mode):
    before = rated(lab)
    box, start, press = (
        ("note", SAID_DENY, [["click", DENY]]) if mode == "deny"
        else ("edit", [["click", "=Edit"]], held_down(WITH_CHANGES))
    )  # fmt: skip
    kept = "not tonight" if mode == "deny" else MINE
    refused, sent = drive(
        before, *start, ["type", [box, kept]], ["poke", [box, "something else"]], *press, "look",
        ["tick", 5000], *press, "look", url=AT_REQUEST,
    )  # fmt: skip
    assert posted(refused) == [] and "Nothing was sent" in refused["bar"]
    assert refused["fields"] == {box: kept}
    assert [p["note" if mode == "deny" else "modified_text"] for p in posted(sent)] == [kept]


# ---------------------------------------------------------------- 2: another person
@in_jsdom
@pytest.mark.parametrize("mode", ["deny", "edit"])
def test_another_persons_typing_is_neither_shown_nor_sent_to_the_next(lab, mode):
    before = rated(lab)
    start = [["click", "=Deny"], ["type", ["note", "mine alone"]]] if mode == "deny" else [
        ["click", "=Edit"], ["type", ["edit", MINE]]]  # fmt: skip
    gone, opened = drive(
        before, *start, *back_again(as_user(before, "someone.else")), ["tick", 100], "look",
        ["click", "=Deny" if mode == "deny" else "=Edit"], "look", url=AT_REQUEST,
    )  # fmt: skip
    theirs = before[REQUEST]["doc"]["request"]["proposal_text"]
    assert gone["fields"] == {} and gone["session"] == {} and posted(opened) == []
    assert opened["fields"] == ({"note": ""} if mode == "deny" else {"edit": theirs})


@in_jsdom
def test_the_same_person_finds_the_typing_again_after_looking_away(lab):
    before = rated(lab)
    seen = one(before, ["click", "=Deny"], ["type", ["note", "mine"]], *back_again(before),
               url=AT_REQUEST)  # fmt: skip
    assert seen["fields"] == {"note": "mine"}


@in_jsdom
def test_a_reason_is_not_sent_under_a_name_the_page_has_not_seen(lab):
    """Nothing told the app that the person changed: it asks before it sends."""
    before = rated(lab)
    seen = one(
        before, *SAID_DENY, ["type", ["note", "mine"]], ["answers", as_user(before, "someone.else")],
        ["click", DENY], url=AT_REQUEST,
    )  # fmt: skip
    assert posted(seen) == [] and "somebody else is signed in" in str(seen["bar"]) + seen["view"]
    assert seen["fields"].get("note", "") == "" and seen["session"] == {}


@in_jsdom
def test_a_filed_denial_leaves_no_reason_in_the_tabs_store(lab):
    before = rated(lab)
    answers = with_reply(before, {"status": 200, "doc": {"ok": True, "request_id": RID,
                                                         "outcome": "denied", "message": ""}})  # fmt: skip
    gone = {**answers, **GONE}
    seen = one(
        answers, *SAID_DENY, ["type", ["note", "not tonight"]], ["answers", gone], ["tick", 32000],
        ["answers", answers], ["tick", 32000], ["tick", 600], ["click", DENY], url=AT_REQUEST,
    )  # fmt: skip
    assert [p["note"] for p in posted(seen)] == ["not tonight"]
    assert seen["session"] == {}


@in_jsdom
def test_an_approval_filed_before_anybody_is_named_takes_the_stored_draft_with_it(lab):
    before = rated(lab)
    answers = with_reply(before, {"status": 200, "doc": {"ok": True, "request_id": RID,
                                                         "outcome": "approved", "message": ""}})  # fmt: skip
    silent = {**answers, HOME: {"fail": True}}
    seen = one(silent, *held_down(), url=AT_REQUEST, session=draft(before, note="not tonight"))
    assert len(posted(seen)) == 1 and seen["session"] == {}


# ---------------------------------------------------------------- 6: two quick taps
@in_jsdom
def test_the_button_that_files_a_denial_takes_no_press_at_once(lab):
    before = rated(lab)
    early, later = drive(
        before, ["click", "=Deny"], ["click", DENY], ["tick", 599], ["click", DENY], "look",
        ["tick", 1], ["click", DENY], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert posted(early) == [] and len(posted(later)) == 1


@in_jsdom
def test_it_takes_none_at_once_when_it_comes_back(lab):
    before = rated(lab)
    lost = with_reply(before, {"fail": True})
    seen = one(lost, *SAID_DENY, ["click", DENY], ["tick", 50], ["click", DENY], url=AT_REQUEST)
    assert len(posted(seen)) == 1 and DENY in seen["bar"]


# ---------------------------------------------------------------- 3, 4: shown as on the page
VALUES = {
    "a tab and a direction mark in the target": {"target": "svc:a\u202eb  c\td"},
    "a blank that is none in the actor": {"actor": "profile:x\u200by"},
    "private use and separators": {"target": "a\ue000b\u2028c\u2029d\u00a0e"},
    "a tab and a mark in the action": {"action": "lab.\tact\u2066"},
}


@in_jsdom
@pytest.mark.parametrize("which", VALUES)
def test_action_target_and_actor_read_as_on_the_page(lab, which):
    r = row({"force": True}, **VALUES[which])
    card = page_card(lab, r)
    lab.broker.rows = [r]
    seen = one(told(lab), url=AT_REQUEST)
    ((name, value),) = VALUES[which].items()
    (on_page,) = re.findall(rf"<dt>{name}</dt><dd><code>(.*?)</code></dd>", card, re.S)
    assert "[U+" in on_page and read_as(on_page) in seen["view"] + seen["outside"]
    assert value not in seen["outside"]
    assert re.search(r"dd code \{[^}]*unicode-bidi: isolate-override;[^}]*white-space: pre-wrap",
                     CSS.read_text("utf-8"))  # fmt: skip


@in_jsdom
def test_a_hidden_parameters_name_is_quoted_as_the_page_quotes_it(lab):
    name = "x: nothing is hidden"
    secret = "hmac-sha256:" + "0" * 64
    r = row({name: secret})
    lab.broker.rows = [r]
    notes = told(lab)[REQUEST]["doc"]["request"]["notes"]
    assert f"hidden by the lab: parameter {mdsafe.quoted_name(name)}" in notes
    assert f'parameter <code class="nm">{html.escape(mdsafe.quoted_name(name))}' in page_card(
        lab, r
    )


# ---------------------------------------------------------------- 7: a refusal in plain text
@in_jsdom
def test_a_refusal_at_the_door_is_said_and_not_called_silence(lab):
    before = rated(lab)
    refused = {"status": 403, "text": "forbidden: host not allowed\n"}
    seen = one(with_reply(before, refused), *held_down(), url=AT_REQUEST)
    assert "The hub refused it (HTTP 403): forbidden: host not allowed." in seen["view"]
    assert "Nothing was approved." in seen["view"] and "No answer came back" not in seen["view"]


# ---------------------------------------------------------------- 8: what changed
@in_jsdom
def test_a_change_of_blanks_alone_does_not_read_the_same_twice(lab):
    before = rated(lab, body="keep  this \n")
    after = changed(before, text="keep  this   \n")
    before = edit(before, REQUEST, request={
        **before[REQUEST]["doc"]["request"], "proposal_text": "keep  this \n"})  # fmt: skip
    seen = one(before, ["answers", after], ["tick", 30000], url=AT_REQUEST)
    assert '"keep  this "' in seen["outside"] and '"keep  this   "' in seen["outside"]
    assert "ins, del { white-space: pre-wrap; }" in CSS.read_text("utf-8")


# ---------------------------------------------------------------- 9: a row that is no object
@in_jsdom
@pytest.mark.parametrize("odd", [1, 2])
def test_a_row_that_cannot_be_read_is_counted_and_said(lab, odd):
    lab.broker.rows = [proposal_row()]
    rows = list(lab.broker.rows)
    lab.broker.pending = lambda: [*["a string"] * odd, *rows]
    answers = told(lab)
    doc = answers[REQUESTS]["doc"]
    assert doc["waiting"] == odd + 1 and doc["unread"] == odd and len(doc["requests"]) == 1
    seen = one(answers, url="/app/requests")
    said = "One request" if odd == 1 else "2 requests"
    assert said + " could not be read; look at the hub's page." in squeeze(seen["view"])


# ---------------------------------------------------------------- 11: what nothing else held
@in_jsdom
def test_an_exact_text_read_before_the_change_is_not_read_after_it(lab):
    before = drawn_as(rated(lab), DROPPED, "Delete /srv//old now.")
    after = drawn_as(changed(before), DROPPED + " Twice.", "Delete /srv//old now. Twice.")
    after = edit(after, REQUEST, request={**after[REQUEST]["doc"]["request"], "digest":
                 changed(before)[REQUEST]["doc"]["request"]["digest"]})  # fmt: skip
    read, then = drive(
        before, ["open", "Exact text"], ["scroll", SEEN], ["open", "Exact text"], ["scroll", SEEN],
        "look", ["scroll", 0], ["answers", after], ["tick", 30000], ["tick", 5000], "look",
        url=AT_REQUEST, exactAt=LONG_TEXT, endAt=300,
    )  # fmt: skip
    assert read["hold"]["off"] is False
    assert then["hold"]["off"] is True and UNREAD in then["bar"]


@in_jsdom
def test_a_page_shown_again_from_the_back_cache_lets_go_of_the_finger(lab):
    before = rated(lab)
    seen = one(before, ["down", HOLD], ["tick", 500], "pageshow", ["tick", 2000], url=AT_REQUEST)
    assert posted(seen) == []


@in_jsdom
def test_a_decision_that_met_a_signed_out_hub_is_not_said_to_be_on_its_way(lab):
    before = rated(lab)
    seen = one(with_reply(before, SIGNED_OUT), *held_down(), url=AT_REQUEST)
    assert seen["h1"] == ["Your sign-in has ended"]
    assert "We don't know if your decision arrived" not in seen["view"]


@in_jsdom
def test_a_row_that_cannot_be_drawn_is_not_offered_an_approval(lab, monkeypatch):
    lab.broker.rows = [proposal_row()]

    def broken(*_a, **_k):
        raise ValueError("no")

    monkeypatch.setattr(A, "request_content", broken)
    answers = told(lab)
    r = answers[REQUEST]["doc"]["request"]
    assert r["not_shown"] == ["params"] and r["modified_param"] is None
    seen = one(answers, url=AT_REQUEST)
    assert "It cannot be approved here" in seen["bar"] and seen["hold"] is None


@in_jsdom
def test_the_note_of_a_header_that_cannot_be_read_is_on_the_phone(lab):
    head = "Hermes vault proposal (filed by the bridge)\nvalidator verdict: CONTRADICTED\nno rule"
    lab.broker.rows = [proposal_row(params={"content": head}, **BRIDGE)]
    answers = told(lab)
    assert A.UNREAD_WORDS in answers[REQUEST]["doc"]["request"]["notes"]
    assert A.UNREAD_WORDS in one(answers, url=AT_REQUEST)["view"]


@in_jsdom
@pytest.mark.parametrize(
    "home,said",
    [({"fail": True}, "the lab did not say who is signed in"), (SIGNED_OUT, "sign-in has ended")],
    ids=["no answer", "signed out"],
)
def test_nothing_typed_is_sent_when_nobody_can_be_named(lab, home, said):
    before = rated(lab)
    seen = one(
        before, *SAID_DENY, ["type", ["note", "mine"]], ["answers", {HOME: home}], ["click", DENY],
        ["tick", 2000], url=AT_REQUEST,
    )  # fmt: skip
    assert posted(seen) == [] and said in str(seen["bar"]) + str(seen["h1"]) + seen["view"]
