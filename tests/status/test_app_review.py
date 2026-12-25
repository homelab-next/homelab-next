# SPDX-License-Identifier: Apache-2.0
"""The phone app where what a person sees and what is sent could part: a kept draft that arrives
late, another person at the same phone, two quick taps, and values shown otherwise than on the
page (docs/status.md, "The phone app")."""

from __future__ import annotations

import html
import inspect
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
    form_of,
    held_down,
    rated,
    send,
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
from test_approvals import RID, FakeBroker
from test_approvals_every_param import BRIDGE

from homelabnext.broker.client import BrokerClient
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


# ---------------------------------------------------------------- while it goes out
SENDING = "Sending this text"
SCRIPT = "#!/bin/sh\nrm -r /srv/backup\n"
TYPED = {
    "deny": ("note", "not tonight", [*SAID_DENY], [["click", DENY]]),
    "edit": ("edit", MINE, [["click", "=Edit"]], held_down(WITH_CHANGES)),
}


def sent_text(seen):
    return [p.get("note", p.get("modified_text")) for p in posted(seen)]


@in_jsdom
@pytest.mark.parametrize("mode", TYPED)
def test_while_a_text_goes_out_no_box_is_open_and_no_button(lab, mode):
    box, text, start, press = TYPED[mode]
    before = rated(lab)
    going, gone = drive(
        before, *start, ["type", [box, text]], ["answers", late(before)], *press, "look",
        ["tick", 2000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert going["fields"] == {} and going["buttons"] == [] and posted(going) == []
    assert SENDING in going["view"] and text in going["view"]
    assert sent_text(gone) == [text]


@in_jsdom
@pytest.mark.parametrize("mode", TYPED)
def test_what_goes_out_is_what_stands_there_and_after_nothing_was_sent_one_press_sends_once(
    lab, mode
):
    box, text, start, press = TYPED[mode]
    before = rated(lab)
    not_sent, sent = drive(
        before, *start, ["type", [box, text]], ["answers", late(before)], *press,
        ["scrawl", ["pre.sending", "something else"]], ["tick", 2000], "look",
        ["answers", before], ["tick", 5000], *press, ["tick", 2000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert posted(not_sent) == [] and "Nothing was sent" in not_sent["bar"]
    assert not_sent["fields"] == {box: text}
    assert sent_text(sent) == [text]


#: the statuses with which the hub's own home document can come without a person's name
NAMELESS = {"500": 500, "404": 404, "no user": 200}


def nameless(answers, which):
    """``home.json`` as the hub words it when it has nobody to name."""
    return {HOME: {**as_user(answers, None)[HOME], "status": NAMELESS[which]}}


@in_jsdom
@pytest.mark.parametrize("which", NAMELESS)
def test_a_home_that_names_nobody_lets_nothing_typed_out(lab, which):
    before = rated(lab)
    seen = one(
        before, *SAID_DENY, ["type", ["note", "mine"]], ["answers", nameless(before, which)], ["click", DENY],
        url=AT_REQUEST,
    )  # fmt: skip
    assert posted(seen) == [] and "did not say who is signed in" in seen["bar"]
    assert seen["fields"] == {"note": "mine"}


@in_jsdom
def test_a_text_typed_before_anybody_was_named_is_not_sent_by_that_press(lab):
    before = rated(lab)
    silent = {**before, HOME: {"fail": True}}
    first, second = drive(
        silent, *SAID_DENY, ["type", ["note", "mine"]], ["answers", before], ["click", DENY], "look",
        ["tick", 600], ["click", DENY], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert posted(first) == [] and "had not said who you are" in first["bar"]
    assert sent_text(second) == ["mine"]


@in_jsdom
def test_an_answer_asked_before_the_person_looked_away_names_nobody(lab):
    before = rated(lab)
    seen = one(
        before, *SAID_DENY, ["type", ["note", "mine"]], ["answers", late(before)], ["click", DENY],
        "hide", "show", ["tick", 2000], url=AT_REQUEST,
    )  # fmt: skip
    assert posted(seen) == [] and "did not say who is signed in" in str(seen["bar"])


# ---------------------------------------------------------------- a person can always say no
@in_jsdom
def test_a_denial_without_a_reason_needs_no_name(lab):
    before = rated(lab)
    offered, done = drive(
        before, ["answers", nameless(before, "500")], "hide", "show", ["click", "=Deny"], "look",
        ["click", "Deny without a reason"], ["tick", 600], ["click", "Deny without a reason"], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert "Deny without a reason" in offered["buttons"] and offered["fields"] == {}
    assert "The box for a reason opens once the lab has said it." in offered["bar"]
    assert posted(done) == [form_of(before, "deny")]


# ---------------------------------------------------------------- what is lost is said
@in_jsdom
def test_a_reason_dropped_because_nobody_had_been_named_is_said_to_be_dropped(lab):
    before = rated(lab)
    silent = {**before, HOME: {"fail": True}}
    seen = one(
        silent, *SAID_DENY, ["type", ["note", "mine"]], ["tick", 2000], "hide", ["answers", before],
        "show", ["tick", 2000],
        url=AT_REQUEST,
    )  # fmt: skip
    assert "was not kept" in str(seen["bar"]) + seen["view"]


@in_jsdom
@pytest.mark.parametrize("named", [True, False])
def test_signed_out_it_says_kept_only_of_what_was_kept(lab, named):
    before = rated(lab)
    start = before if named else {**before, HOME: {"fail": True}}
    seen = one(
        start, *SAID_DENY, ["type", ["note", "mine"]], ["answers", GONE], ["tick", 32000],
        url=AT_REQUEST,
    )  # fmt: skip
    assert seen["h1"] == ["Your sign-in has ended"]
    assert ("What you typed is kept." in seen["view"]) is named
    assert ("will be gone" in seen["view"]) is not named
    assert bool(seen["session"]) is named


@in_jsdom
def test_a_reason_not_sent_after_the_person_left_is_said_where_they_are(lab):
    before = rated(lab)
    slow = {HOME: {"status": 500, "text": "x", "late": 2000}}
    seen = one(
        before, ["click", "Rotate keys"], *SAID_DENY, ["type", ["note", "mine"]], ["answers", slow],
        ["click", DENY], "back", ["tick", 2000], url="/app/requests",
    )  # fmt: skip
    assert seen["h1"] == ["Approvals"] and posted(seen) == []
    assert "Nothing was sent" in seen["view"]
    assert [AT_REQUEST, "Open the request"] in seen["links"]


# ---------------------------------------------------------------- everything that goes out is there
def with_script(lab, risk, shown=SCRIPT):
    answers = rated(lab, risk)
    r = answers[REQUEST]["doc"]["request"]
    others = [{"name": "script", "text": SCRIPT, "text_html": mdsafe.literal(shown)}]
    return edit(answers, REQUEST, request={**r, "others": others})


@in_jsdom
def test_the_edit_view_has_every_further_text(lab):
    seen = one(with_script(lab, "low"), ["click", "=Edit"], url=AT_REQUEST)
    assert "rm -r /srv/backup" in seen["outside"] and "parameter script" in seen["view"]
    assert ["Exact text: script", False] in seen["opens"]


@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
@pytest.mark.parametrize("shown,sent", [(SCRIPT, 1), ("#!/bin/sh\n", 0)], ids=["whole", "in part"])
def test_only_a_further_text_not_drawn_whole_is_read_before_an_approval_with_changes(
    lab, risk, shown, sent
):
    answers = with_script(lab, risk, shown)
    typed, done = drive(
        with_reply(answers, {"fail": True}), ["click", "=Edit"], ["type", ["edit", MINE]], "look",
        *held_down(WITH_CHANGES), "look", url=AT_REQUEST, exactAt=LONG_TEXT, endAt=LONG_TEXT + 1,
    )  # fmt: skip
    assert "rm -r /srv/backup" in typed["outside"] and typed["hold"]["off"] is not bool(sent)
    assert typed["about"].endswith(" There is more text below.")  # it goes out with the change
    assert ("Cancel, then read the exact text to approve." in typed["bar"]) is not bool(sent)
    assert len(posted(done)) == sent


# ---------------------------------------------------------------- what the app says of it
TITLE = "Rotate keys"
NOTHING = TITLE + ": Nothing was sent"


def refused_at_send(before, *more, **kw):
    """A reason whose send met a home.json that names nobody, from the list and the request."""
    return [before, ["click", TITLE], *SAID_DENY, ["type", ["note", "mine"]],
            ["answers", nameless(before, "500")], ["click", DENY], *more]  # fmt: skip


@in_jsdom
def test_with_no_name_to_be_had_a_bare_denial_stands_beside_and_leaves_the_reason_out(lab):
    before = rated(lab)
    offered, done = drive(
        *refused_at_send(before), ["click", "Deny without a reason"], "look", ["tick", 600],
        ["click", "Deny without a reason"], "look", url="/app/requests",
    )  # fmt: skip
    assert offered["buttons"][-3:] == ["Go back", DENY, "Deny without a reason"]
    assert posted(offered) == []  # it came where a press was: not at once
    assert "Deny without a reason leaves out what you typed." in offered["bar"]
    assert NOTHING in offered["bar"] and offered["fields"] == {"note": "mine"}
    assert posted(done) == [form_of(before, "deny")]


@in_jsdom
def test_the_bare_denial_of_a_waiting_box_says_the_reason_stays_and_waits_again_as_the_other(lab):
    before = rated(lab)
    bare, full = drive(
        before, *SAID_DENY, ["type", ["note", "mine"]], ["answers", nameless(before, "500")], "hide",
        "show", ["tick", 600], "look", ["answers", before], "hide", "show", ["click", DENY], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert "Deny without a reason leaves out what you typed." in bare["bar"]
    assert full["fields"] == {"note": "mine"} and posted(full) == []


@in_jsdom
def test_who_is_signed_in_is_said_at_the_boxes(lab):
    before = rated(lab)
    name = before[HOME]["doc"]["user"]
    deny, edited = drive(
        before, ["click", "=Deny"], "look", ["click", "Go back"], ["click", "=Edit"], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert f"You are signed in as {name}" in deny["bar"]
    assert f"You are signed in as {name}" in edited["bar"]


@in_jsdom
def test_a_text_on_its_way_is_not_shown_while_it_is_in_doubt_who_is_there(lab):
    before = rated(lab)
    seen = one(
        before, *SAID_DENY, ["type", ["note", "mine alone"]], ["answers", late(before)],
        ["click", DENY], "hide", "show", url=AT_REQUEST,
    )  # fmt: skip
    assert "mine alone" not in seen["outside"] and SENDING not in seen["view"]


@in_jsdom
def test_a_request_that_cannot_be_approved_says_in_its_bar_what_was_not_kept(lab):
    before = rated(lab)
    r = before[REQUEST]["doc"]["request"]
    locked = edit(before, REQUEST, request={**r, "not_shown": ["params"], "not_shown_why": "no"})
    silent = {**locked, HOME: {"fail": True}}
    seen = one(
        silent, *SAID_DENY, ["type", ["note", "mine"]], ["tick", 2000], "hide", ["answers", locked],
        "show", ["tick", 2000], url=AT_REQUEST,
    )  # fmt: skip
    assert "It cannot be approved here" in seen["bar"]
    assert TITLE + ": What you had typed was not kept" in seen["bar"]


@in_jsdom
def test_each_request_has_its_own_notice_with_its_title(lab):
    before = rated(lab)
    lab.broker.rows.append({**lab.broker.rows[0], "request_id": "req-second"})
    rows = told(lab)[REQUESTS]["doc"]["requests"]
    second = {**rows[1], "title": "Another thing"}
    both = edit(before, REQUESTS, requests=[rows[0], second], waiting=2)
    other = "/app/request.json?request=req-second"
    r = before[REQUEST]["doc"]["request"]
    both[other] = {"status": 200, "doc": {**before[REQUEST]["doc"],
                                          "request": {**r, "id": "req-second", "title": "Another thing"}}}  # fmt: skip
    one_refused = [*SAID_DENY, ["type", ["note", "mine"]], ["answers", nameless(both, "500")],
                   ["click", DENY], ["answers", {HOME: both[HOME]}]]  # fmt: skip
    listed, second_view = drive(
        both, ["click", TITLE], *one_refused, "back", ["click", "Another thing"], *one_refused,
        "back", "look", ["click", "Another thing"], "look", url="/app/requests",
    )  # fmt: skip
    assert NOTHING in listed["view"] and "Another thing: Nothing was sent" in listed["view"]
    assert "Another thing: Nothing was sent" in second_view["bar"]
    assert (
        NOTHING in second_view["view"] and [AT_REQUEST, "Open the request"] in second_view["links"]
    )


@in_jsdom
@pytest.mark.parametrize(
    "stayed,there", [(2000, True), (3000, False)], ids=["left at once", "read"]
)
def test_a_notice_goes_once_it_was_on_a_view_long_enough_and_the_view_is_left(lab, stayed, there):
    before = rated(lab)
    seen = one(
        *refused_at_send(before), "back", ["tick", stayed], ["click", "More"], ["click", "Approvals"],
        url="/app/requests",
    )  # fmt: skip
    assert (NOTHING in seen["view"]) is there


@in_jsdom
def test_a_store_that_takes_nothing_is_not_said_to_have_kept(lab):
    before = rated(lab)
    seen = one(
        before, "full", *SAID_DENY, ["type", ["note", "mine"]], ["answers", GONE], ["tick", 32000],
        url=AT_REQUEST,
    )  # fmt: skip
    assert "will be gone" in seen["view"] and "What you typed is kept." not in seen["view"]


# ---------------------------------------------------------------- approve with changes, and after
TEXT_ONLY = "refused: bad or expired form token\n"
BY_HUB = {"ok": False, "outcome": "refused", "message": "broker: approval-invalid"}
#: what can lead back to "Edit, then approve": the answer to the press, and the words then
BACK_TO_EDIT = {
    "a 502 of the way": ({"status": 502, "text": "x"}, "No answer came back."),
    "no answer at all": ({"fail": True}, "No answer came back."),
    "the form token ran out": ({"status": 403, "text": TEXT_ONLY}, "bad or expired form token"),
    "refused at the door": (
        {"status": 403, "text": "forbidden: host not allowed\n"},
        "host not allowed",
    ),
    "refused by the broker": ({"status": 403, "doc": BY_HUB}, "broker: approval-invalid"),
}
CHANGES = [["click", "=Edit"], ["type", ["edit", MINE]]]


def on_the_edit_view(seen):
    assert seen["h1"] == ["Edit, then approve"] and seen["fields"] == {"edit": MINE}


@in_jsdom
@pytest.mark.parametrize("which", BACK_TO_EDIT)
def test_the_edit_view_says_what_became_of_the_press_and_keeps_the_text(lab, which):
    reply, words = BACK_TO_EDIT[which]
    before = rated(lab)
    seen, later = drive(
        with_reply(before, reply), *CHANGES, ["scroll", 500], *held_down(WITH_CHANGES), "look",
        ["tick", 6000], "look", url=AT_REQUEST,
    )  # fmt: skip
    for each in (seen, later):
        on_the_edit_view(each)
        assert words in each["view"]
    assert seen["scroll"] == 0  # the line stands at the top, and the reader is there


@in_jsdom
def test_an_approval_that_ended_unused_is_said_on_the_edit_view(lab):
    before = rated(lab)
    r = before[REQUEST]["doc"]["request"]
    ended = {"kind": "lapsed", "said": "Approved, and nothing used it", "why": None}
    after = edit(before, REQUEST, request={**r, "approval": ended})
    seen = one(
        with_reply(before, BACK_TO_EDIT["refused by the broker"][0], after), *CHANGES,
        *held_down(WITH_CHANGES), url=AT_REQUEST,
    )  # fmt: skip
    on_the_edit_view(seen)
    assert "This is what is recorded:" in seen["view"]


@in_jsdom
def test_every_view_of_a_request_says_what_became_of_the_press(lab):
    before = rated(lab)
    lost = with_reply(before, {"fail": True})
    r = before[REQUEST]["doc"]["request"]
    gone = {"status": 404, "doc": {**before[REQUEST]["doc"], "request": None, "why": "Gone."}}
    unmeasured = {"status": 502, "doc": {**gone["doc"], "why": "The broker is silent."}}
    changed_to = {**before[REQUESTS], "doc": {**before[REQUESTS]["doc"], "requests": []}}
    seen = drive(
        lost, *CHANGES, *held_down(WITH_CHANGES), "look",  # the edit view
        ["answers", nameless(before, "500")], "hide", "show", "look",  # it, waiting for a name
        ["click", "Cancel"], "look",  # the request's own
        ["answers", {REQUEST: unmeasured, REQUESTS: changed_to, HOME: before[HOME]}],
        ["tick", 32000], "look",
        ["answers", {REQUEST: gone}], ["tick", 32000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert r and len({(s["h1"][0], "edit" in s["fields"]) for s in seen}) >= 3
    for each in seen:
        assert "No answer came back." in each["view"], each["h1"]


@in_jsdom
def test_the_stand_in_takes_an_approval_with_changes_as_the_real_broker_does(lab):
    for name in ("approve", "deny"):
        real = inspect.signature(getattr(BrokerClient, name)).parameters
        fake = inspect.signature(getattr(FakeBroker, name)).parameters
        assert [(p.name, p.kind) for p in real.values()][4:] == [
            (p.name, p.kind) for p in fake.values()
        ][4:]
        assert len(real) == len(fake)
    before = rated(lab)
    fields = form_of(before, "modify", modified_text=MINE, modified_param="content")
    assert send(lab, fields)["status"] == 200
    assert lab.broker.changes == [(RID, "content", MINE)]
    for text, param, digest, reason in (
        (" ", "content", None, "modified-text-invalid"),
        (MINE, "no such", None, "modified-param-invalid"),
        (MINE, "content", "sha256:" + "0" * 64, "modified-digest-mismatch"),
    ):
        rated(lab)  # the request waits again
        with pytest.raises(RuntimeError, match=reason):
            lab.broker.approve(RID, "sso", "operator", modified_text=text, modified_param=param,
                               modified_digest=digest)  # fmt: skip
