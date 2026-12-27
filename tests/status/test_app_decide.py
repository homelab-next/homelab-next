# SPDX-License-Identifier: Apache-2.0
"""Deciding in the phone app (docs/status.md, "The phone app"): the script of ``static/app/app.js``
in jsdom (``fixtures/app_drive.js``), on answers the hub gave over HTTP, and its form posted to the
hub as the script built it.  jsdom draws nothing: where the text ends and where the finger is come
from the driver.  A real finger and a real layout are ``tests/browser/test_app_browser.py``."""

from __future__ import annotations

import copy
import json
import urllib.parse

import pytest
from test_app import BOTH, proposal_row
from test_app_script import (
    AT_REQUEST,
    HOME,
    REQUEST,
    REQUESTS,
    drive,
    edit,
    hostile,
    in_jsdom,
    lab,
    one,
    squeeze,
    told,
    worker,
)
from test_approvals import DIGEST, OTHER_DIGEST, RID, VIEWER, _post
from test_approvals_grounding import PROPOSAL, _content

from homelabnext.broker import modified_text_digest
from homelabnext.status import mdsafe
from homelabnext.status.approvals import FORM_FIELDS, ON_FILE, TOKEN_TTL_S

__all__ = ["lab"]  # the fixture

DECIDE = "/approvals/decide"
HOLD = "Hold to approve"
WITH_CHANGES = "Hold to approve with changes"
LONG_TEXT = 3000  # the end of a text, in px below the start of the view
SEEN = 2500  # scrolled to here, that end is on the screen
UNSURE = "We don't know if it arrived. Check again."
SIGNED_OUT = {"status": 401, "text": ""}


def held_down(label=HOLD, ms=900):
    return [["down", label], ["tick", ms], "up"]


def rated(lab, risk="low", body=PROPOSAL):
    """The request on the hub with this risk (None: none that can be read)."""
    row = proposal_row()
    content = _content("Checked CVE-2026-0001 and CVE-2026-9999.", body=body)
    row["params"] = {"name": "a.md", "content": content, **({"risk": risk} if risk else {})}
    lab.broker.rows = [row]
    return told(lab)


NEW_TEXT = "Rotate the keys on sensor-2.example.com instead."


def changed(answers, digest=OTHER_DIGEST, text=NEW_TEXT):
    """The same request with another text, as the hub would say it."""
    r = answers[REQUEST]["doc"]["request"]
    new = {**r, "digest": digest, "proposal_text": text, "proposal_html": f"<p>{text}</p>"}
    out = edit(answers, REQUEST, request=new)
    (row,) = out[REQUESTS]["doc"]["requests"]
    return edit(out, REQUESTS, requests=[{**row, "digest": digest}])


def form_of(answers, decision, **more):
    r = answers[REQUEST]["doc"]["request"]
    return {"request_id": r["id"], "digest": r["digest"], "decision": decision,
            "token": r["token"], **more}  # fmt: skip


def send(lab, fields):
    """The form posted to the hub, and the hub's answer as the driver takes it."""
    headers = {**BOTH, "Accept": "application/json"}
    code, _head, body = _post(lab.base, urllib.parse.urlencode(fields), headers)
    text = body.decode()
    if text.startswith("{"):
        return {"status": code, "doc": json.loads(text)}
    return {"status": code, "text": text}


def filed(lab, decision="approve", **more):
    """What the hub answers to this decision, and what it says from then on."""
    reply = send(lab, form_of(told(lab), decision, **more))
    assert reply["status"] == 200, reply
    return reply, told(lab)


def with_reply(before, reply, after=None):
    return {**before, DECIDE: {**reply, **({"then": after} if after else {})}}


def approving(lab, risk="low"):
    before = rated(lab, risk)
    return before, with_reply(before, *filed(lab))


def never_claims_nothing_changed(seen):
    assert "nothing was changed" not in seen["view"].lower() + str(seen["bar"]).lower()


# ---------------------------------------------------------------- the hold
@in_jsdom
def test_a_hold_of_900_ms_approves_and_a_tap_or_800_ms_does_not(lab):
    before, answers = approving(lab)
    tapped, short, done = drive(
        answers, ["tap", HOLD], ["tick", 2000], "look", *held_down("Keep holding", ms=800), ["tick", 2000], "look",
        *held_down("Keep holding"), "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert tapped["posted"] == [] and short["posted"] == []
    assert short["hold"] == {"said": "Keep holding to approve", "off": False, "on": False}
    (sent,) = done["posted"]
    assert sent["to"] == DECIDE and sent["fields"] == form_of(before, "approve")
    assert set(sent["fields"]) <= FORM_FIELDS
    how = sent["how"]
    assert (how["method"], how["redirect"], how["cache"]) == ("POST", "manual", "no-store")
    assert how["headers"]["Accept"] == "application/json"
    assert how["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert "Your approval is recorded." in done["view"]
    assert "Waiting for the lab to apply it" in done["view"] and "Approved by" in done["view"]
    assert done["hold"] is None and done["bar"] == "All requests" and done["buttons"] == []
    assert done["kept"] == {} and done["session"] == {}


@in_jsdom
@pytest.mark.parametrize(
    "away",
    [
        ["move", [300, 10]],
        ["move", [10, 80]],
        "cancel",
        "second",
        "blur",
        "hide",
        "up",
        ["click", "=Back"],
    ],
)
def test_anything_that_takes_the_finger_or_the_page_away_cancels_the_hold(lab, away):
    _before, answers = approving(lab)
    seen = one(
        answers, ["down", HOLD], ["tick", 400], away, ["tick", 2000], url=AT_REQUEST
    )  # fmt: skip
    assert seen["posted"] == []


@in_jsdom
def test_a_move_that_stays_on_the_button_holds_on(lab):
    _before, answers = approving(lab)
    seen = one(answers, ["down", HOLD], ["tick", 400], ["move", [190, 45]], ["tick", 500],
               url=AT_REQUEST)  # fmt: skip
    assert len(seen["posted"]) == 1


@in_jsdom
def test_a_keyboard_presses_twice_within_five_seconds(lab):
    _before, answers = approving(lab)
    armed, late, again, done = drive(
        answers, ["click", HOLD], "look", ["tick", 5000], "look",
        ["click", HOLD], ["tick", 5001], ["click", HOLD], "look",
        ["tick", 4900], ["click", "Press again to approve"], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert armed["hold"]["said"] == "Press again to approve" and armed["posted"] == []
    assert "Press again within 5 seconds to approve." in armed["status"]
    assert late["hold"]["said"] == HOLD and late["posted"] == []
    assert again["posted"] == []  # the press after the five seconds is a first press
    assert len(done["posted"]) == 1


@in_jsdom
def test_a_key_held_down_and_a_page_left_do_not_count_as_the_second_press(lab):
    _before, answers = approving(lab)
    repeated, seen = drive(
        answers, ["click", HOLD], ["repeat", "Press again"], "blur", ["click", HOLD], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert repeated == {"prevented": True}
    assert seen["posted"] == [] and seen["hold"]["said"] == "Press again to approve"


# ---------------------------------------------------------------- from the top, whatever the risk
MORE = " There is more text below."
SWAPPED = "The text has just changed. Approve opens in a moment."
RISKS = [
    ("critical", "Critical risk."), ("high", "High risk."), (None, "Risk not rated."),
    ("odd", "Risk not rated."), ("medium", "Medium risk, the filer's own word."),
    ("low", "Low risk, the filer's own word."), ("info", "Info risk, the filer's own word."),
]  # fmt: skip


@in_jsdom
@pytest.mark.parametrize("risk,said", RISKS)
def test_a_long_text_is_approved_from_the_top_whatever_the_risk(lab, risk, said):
    answers = with_reply(rated(lab, risk), {"fail": True})
    first, tapped, held = drive(
        answers, "look", ["tap", HOLD], ["tick", 2000], "look", *held_down("Keep holding"), "look",
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert first["buttons"][-3:] == ["Deny", "Edit", HOLD] and first["scroll"] == 0
    assert first["hold"] == {"said": HOLD, "off": False, "on": False}
    assert first["about"] == said + MORE and "scroll" not in first["bar"]
    assert tapped["posted"] == [] and len(held["posted"]) == 1  # a hold, never a tap


@in_jsdom
@pytest.mark.parametrize("risk,said", RISKS)
def test_the_keyboard_and_a_screen_reader_approve_from_the_top(lab, risk, said):
    answers = with_reply(rated(lab, risk), {"fail": True})
    first, armed, done = drive(
        answers, "look", ["click", HOLD], "look", ["tick", 3000], ["click", "Press again"], "look",
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    # the button is heard with the risk, that there is more, and how to press it
    assert first["described"] == [
        said + MORE, "With a keyboard or a screen reader, press twice within 5 seconds."
    ]  # fmt: skip
    assert armed["posted"] == [] and len(done["posted"]) == 1


@in_jsdom
def test_a_risk_the_broker_judged_is_said_without_whose_word_it_is(lab):
    before = rated(lab, "low")
    r = before[REQUEST]["doc"]["request"]
    judged = edit(before, REQUEST, request={**r, "broker": {**r["broker"], "risk_by": "broker"}})
    assert one(judged, url=AT_REQUEST, endAt=400)["about"] == "Low risk."


@in_jsdom
def test_more_text_below_is_said_until_its_end_was_on_the_screen(lab):
    before = rated(lab, "high")
    assert one(before, url=AT_REQUEST, endAt=400)["about"] == "High risk."  # it fits the screen
    part, end, back = drive(
        before, ["scroll", 1000], "look", ["scroll", SEEN], "look", ["scroll", 0], "look",
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert [s["about"] for s in (part, end, back)] == ["High risk." + MORE, *["High risk."] * 2]
    assert [s["hold"]["off"] for s in (part, end, back)] == [False] * 3
    # what goes by while the app is not looked at was not on the screen
    seen = one(before, "hide", ["scroll", SEEN], url=AT_REQUEST, endAt=LONG_TEXT)
    assert seen["about"] == "High risk." + MORE


# ---------------------------------------------------------------- a text that changed
@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
def test_another_text_is_shown_marked_and_approved_only_a_moment_later(lab, risk):
    before = rated(lab, risk)
    new = changed(before)
    read, after, later = drive(
        before, ["scroll", SEEN], "look", ["answers", new], ["tick", 30000], "look",
        ["tick", 3000], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert read["hold"]["off"] is False and MORE not in read["about"]
    assert after["hold"]["off"] is True and after["scroll"] == 0 and after["posted"] == []
    assert SWAPPED in after["bar"] and after["about"].endswith(MORE)
    assert (
        "Nothing was approved or denied. This request changed since you read it." in after["view"]
    )
    assert "New: Rotate the keys on sensor-2.example.com instead." in after["view"]
    assert "Gone: " in after["view"] and {"ins", "del"} <= set(after["tags"])
    assert later["hold"]["off"] is False and later["scroll"] == 0 and SWAPPED not in later["bar"]


@in_jsdom
def test_a_text_that_changes_under_the_finger_is_not_approved(lab):
    before = rated(lab)
    new = changed(before)
    seen = one(
        with_reply(before, {"fail": True}), ["tick", 29500], ["answers", new], ["down", HOLD],
        ["tick", 900], "up", url=AT_REQUEST,
    )  # fmt: skip
    assert seen["posted"] == [] and "Nothing was approved or denied" in seen["view"]


@in_jsdom
def test_a_409_reads_again_shows_the_new_text_and_approves_nothing(lab):
    before = rated(lab, "high")
    lab.broker.rows[0]["digest"] = OTHER_DIGEST
    reply = send(lab, form_of(before, "approve"))
    assert reply["status"] == 409 and lab.broker.calls == []
    answers = with_reply(before, reply, changed(before))
    seen = one(answers, *held_down(), url=AT_REQUEST)
    assert len(seen["posted"]) == 1 and "Nothing was approved or denied" in seen["view"]
    assert NEW_TEXT in seen["view"] and "What changed" in seen["view"]


@in_jsdom
def test_a_409_with_the_same_text_says_why_and_starts_at_the_top_again(lab):
    before = rated(lab, "low")
    reply = {"status": 409, "text": "refused: not awaiting approval\n"}
    seen = one(with_reply(before, reply), ["scroll", SEEN], *held_down(), url=AT_REQUEST,
               endAt=LONG_TEXT)  # fmt: skip
    assert (
        "Nothing was approved. The hub refused it (HTTP 409): not awaiting approval."
        in seen["view"]
    )
    assert seen["scroll"] == 0 and seen["about"].endswith(MORE) and len(seen["posted"]) == 1
    assert seen["hold"] == {"said": HOLD, "off": False, "on": False}  # a new hold, or none


# ---------------------------------------------------------------- the answer that does not come
LOST = {
    "no connection": {"fail": True},
    "never ends": {"deaf": True},
    "a gateway": {"status": 502, "text": "<h1>Bad gateway</h1>"},
    "the hub does not know": {"status": 502, "doc": {"ok": False, "outcome": "unknown",
                                                     "request_id": RID, "message": "?"}},
}  # fmt: skip


@in_jsdom
@pytest.mark.parametrize("how", LOST)
def test_an_answer_lost_before_the_hub_filed_it_says_nothing_is_recorded(lab, how):
    answers = with_reply(rated(lab), LOST[how])
    seen = one(answers, *held_down(), ["tick", 16000], url=AT_REQUEST)
    assert "No answer came back. The lab was asked again: no decision on this request is recorded" in (
        seen["view"])  # fmt: skip
    assert "Approved by" not in seen["view"] and seen["hold"]["off"] is False
    assert len(seen["posted"]) == 1 and REQUEST in seen["asked"][1:]
    never_claims_nothing_changed(seen)


@in_jsdom
@pytest.mark.parametrize("how", LOST)
def test_an_answer_lost_after_the_hub_filed_it_says_what_is_recorded(lab, how):
    before = rated(lab)
    _reply, after = filed(lab)
    seen = one(with_reply(before, LOST[how], after), *held_down(), ["tick", 16000], url=AT_REQUEST)
    assert "This is what is recorded:" in seen["view"] and "No answer came back" not in seen["view"]
    assert "Approved by sso:operator" in seen["view"] and seen["hold"] is None
    assert "Waiting for the lab to apply it" in seen["view"] and len(seen["posted"]) == 1
    never_claims_nothing_changed(seen)


@in_jsdom
def test_a_denial_whose_answer_is_lost_is_read_from_the_decisions(lab):
    before = rated(lab)
    _reply, after = filed(lab, "deny")
    assert after[REQUEST]["status"] == 404 and after[REQUEST]["doc"]["became"]["kind"] == "denied"
    seen = one(with_reply(before, {"fail": True}, after), ["click", "=Deny"],
               ["tick", 600], ["click", "Deny this request"], ["tick", 2000], url=AT_REQUEST)  # fmt: skip
    assert "Denied by sso:operator" in seen["view"] and seen["hold"] is None


@in_jsdom
def test_when_the_read_fails_too_the_app_says_it_does_not_know(lab):
    before = rated(lab)
    _reply, after = filed(lab)
    broken = {**after, REQUEST: {"fail": True}}
    unsure, checked = drive(
        with_reply(before, {"fail": True}, broken), *held_down(), ["tick", 2000], "look",
        ["answers", after], ["click", "Check again"], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert unsure["bar"] == UNSURE + "Check again" and unsure["hold"] is None
    assert unsure["buttons"] == ["Check again"] and "Approved by" not in unsure["view"]
    never_claims_nothing_changed(unsure)
    assert "Approved by sso:operator" in checked["view"] and checked["bar"] == "All requests"
    assert len(checked["posted"]) == 1  # read again, never sent again


@in_jsdom
def test_a_later_round_tells_what_the_read_after_the_press_could_not(lab):
    before = rated(lab)
    _reply, after = filed(lab)
    broken = {**after, REQUEST: {"fail": True}}
    seen = one(with_reply(before, {"fail": True}, broken), *held_down(), ["tick", 2000],
               ["answers", after], ["tick", 90000], url=AT_REQUEST)  # fmt: skip
    assert "Approved by sso:operator" in seen["view"] and UNSURE not in str(seen["bar"])
    assert len(seen["posted"]) == 1


@in_jsdom
def test_a_yes_of_the_hub_that_cannot_be_read_back_is_still_a_yes(lab):
    before = rated(lab)
    reply, after = filed(lab)
    broken = {**after, REQUEST: {"status": 502, "doc": {**after[REQUEST]["doc"], "request": None,
              "why": "The broker did not answer."}}}  # fmt: skip
    seen = one(with_reply(before, reply, broken), *held_down(), ["tick", 2000], url=AT_REQUEST)
    assert "Your decision is recorded. The lab could not be read to show it." in seen["bar"]
    assert seen["hold"] is None


@in_jsdom
def test_a_lab_out_of_reach_after_a_press_says_that_nothing_is_known(lab):
    before = rated(lab)
    gone = {path: {"fail": True} for path in (HOME, REQUESTS, REQUEST)}
    _reply, after = filed(lab)
    lost, back = drive(
        with_reply(before, {"fail": True}, gone), *held_down(), ["tick", 40000], "look",
        ["answers", after], ["tick", 40000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert lost["h1"] == ["The phone can't reach the lab"]
    assert "We don't know if your decision arrived" in lost["view"]
    assert "Approved by sso:operator" in back["view"] and len(back["posted"]) == 1


# ---------------------------------------------------------------- once
@in_jsdom
def test_one_request_is_in_flight_and_a_second_press_files_nothing(lab):
    before = rated(lab)
    reply, after = filed(lab)
    answers = with_reply(before, {**reply, "late": 5000}, after)
    between, done = drive(
        answers, ["down", HOLD], ["tick", 900], "up", "forget", ["tick", 100], "look",
        ["tick", 6000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert between["bar"] == "Checking with the lab\u2026" and between["buttons"] == []
    assert between["asked"] == []
    assert len(done["posted"]) == 1 and "Your approval is recorded." in done["view"]


@in_jsdom
def test_leaving_and_coming_back_while_it_is_in_flight_offers_no_second_press(lab):
    before = rated(lab)
    reply, after = filed(lab)
    answers = with_reply(before, {**reply, "late": 9000}, after)
    seen = one(answers, *held_down(), ["click", "=Back"], "back", ["tick", 1000], url=AT_REQUEST)
    assert seen["hold"] is None and seen["bar"] == "Checking with the lab\u2026"
    assert len(seen["posted"]) == 1


# ---------------------------------------------------------------- deny, edit
@in_jsdom
def test_deny_asks_for_a_reason_in_place_and_then_a_second_button(lab):
    before = rated(lab, "high")
    reply, after = filed(lab, "deny", note="not tonight")
    opened, back, done = drive(
        with_reply(before, reply, after), ["click", "=Deny"], "look", ["type", ["note", "not tonight"]],
        ["click", "Go back"], "look", ["click", "=Deny"], ["tick", 600], ["click", "Deny this request"], "look",
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert (
        opened["posted"] == [] and opened["focus"] == "INPUT " and opened["fields"] == {"note": ""}
    )
    assert opened["buttons"] == ["Go back", "Deny this request"]
    assert back["buttons"] == ["Deny", "Edit", HOLD] and back["posted"] == []
    (sent,) = done["posted"]
    assert sent["fields"] == form_of(before, "deny", note="not tonight")
    assert "Your denial is recorded. It will not be applied." in done["view"]


@in_jsdom
def test_a_reason_is_at_most_500_characters_and_may_be_empty(lab):
    answers = with_reply(rated(lab), {"fail": True})
    empty, long = drive(
        answers, ["click", "=Deny"], ["tick", 600], ["click", "Deny this request"], ["tick", 2000], "look",
        ["type", ["note", "x" * 600]], ["tick", 600], ["click", "Deny this request"], ["tick", 2000], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert "note" not in empty["posted"][0]["fields"]
    assert long["posted"][1]["fields"]["note"] == "x" * 500


@in_jsdom
def test_edit_changes_the_proposal_text_only_and_holds_to_approve(lab):
    before = rated(lab)
    r = before[REQUEST]["doc"]["request"]
    text = r["proposal_text"] + "\nAnd tell the owner."
    approve = lab.broker.approve

    def modified(rid, issuer, subject, *, note=None, modified_text, **kw):
        out = approve(rid, issuer, subject, note=note)
        lab.broker.audit_rows[-1]["modified_digest"] = modified_text_digest(modified_text)
        return out

    lab.broker.approve = modified
    reply, after = filed(lab, "modify", modified_text=text, modified_param=r["modified_param"])
    opened, same, typed, done = drive(
        with_reply(before, reply, after), ["click", "=Edit"], "look", *held_down(WITH_CHANGES), "look",
        ["type", ["edit", text]], "look", *held_down(WITH_CHANGES), "look", url=AT_REQUEST,
    )  # fmt: skip
    assert opened["h1"] == ["Edit, then approve"] and opened["fields"] == {
        "edit": r["proposal_text"]
    }
    assert opened["buttons"] == ["Cancel", WITH_CHANGES] and opened["hold"]["off"] is True
    assert "Change the text first." in same["bar"] and same["posted"] == []
    assert typed["hold"]["off"] is False
    (sent,) = done["posted"]
    assert sent["fields"] == form_of(
        before, "modify", modified_text=text, modified_param=r["modified_param"]
    )
    assert "Your approval with changes is recorded." in done["view"]
    assert "Approved with changes by sso:operator" in done["view"]


@in_jsdom
@pytest.mark.parametrize("beside", [True, False])
def test_an_edit_of_a_high_risk_is_approved_without_a_scroll_too(lab, beside):
    before = rated(lab, "high")
    r = before[REQUEST]["doc"]["request"]
    assert r["also"]  # what is approved with the text of the box stands under it
    if not beside:
        before = edit(before, REQUEST, request={**r, "also": [], "others": [], "notes": []})
    answers = with_reply(before, {"fail": True})
    typed, done = drive(
        answers, ["click", "=Edit"], ["type", ["edit", "another text"]], "look",
        *held_down(WITH_CHANGES), "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert typed["hold"]["off"] is False
    assert typed["about"] == "High risk." + (" There is more text below." if beside else "")
    assert done["posted"][0]["fields"]["modified_text"] == "another text"


@in_jsdom
def test_a_request_without_a_text_to_edit_has_no_edit_button(lab):
    before = rated(lab)
    r = {**before[REQUEST]["doc"]["request"], "modified_param": None}
    seen = one(edit(before, REQUEST, request=r), url=AT_REQUEST)
    assert seen["buttons"] == ["Deny", HOLD]


# ---------------------------------------------------------------- how old the text is
@in_jsdom
def test_a_text_that_can_be_decided_is_read_again_after_a_minute(lab):
    before = rated(lab)
    early, later = drive(before, "forget", ["tick", 59000], "look", "forget", ["tick", 2000], "look",
                         url=AT_REQUEST)  # fmt: skip
    assert REQUEST not in early["asked"] and later["asked"].count(REQUEST) == 1


@in_jsdom
def test_on_return_the_text_is_read_again_before_approve_is_offered(lab):
    before = rated(lab)
    slow = {**before, REQUEST: {**before[REQUEST], "late": 4000}}
    waiting, read = drive(
        before, ["answers", slow], "hide", "show", "look", *held_down(), ["tick", 5000], "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert waiting["hold"]["off"] is True and "Reading the newest text" in waiting["bar"]
    assert read["hold"]["off"] is False and read["posted"] == []


@in_jsdom
def test_a_copy_that_could_not_be_read_again_keeps_approve_off(lab):
    before = rated(lab)
    deaf = {**before, REQUEST: {"deaf": True}}
    seen = one(before, ["answers", deaf], ["tick", 61000], *held_down(), url=AT_REQUEST)
    assert seen["posted"] == [] and seen["hold"]["off"] is True


@in_jsdom
def test_an_expired_form_token_is_renewed_by_reading_never_by_sending_twice(lab):
    before = rated(lab)
    lab.lab.clock.advance(TOKEN_TTL_S + 100)
    refused = send(lab, form_of(before, "approve"))
    assert refused == {"status": 403, "text": "refused: bad or expired form token\n"}
    fresh = told(lab, REQUEST, REQUESTS)
    token = fresh[REQUEST]["doc"]["request"]["token"]
    assert token != before[REQUEST]["doc"]["request"]["token"]
    first, second = drive(
        with_reply(before, refused, fresh), *held_down(), "look", *held_down(), "look",
        url=AT_REQUEST,
    )  # fmt: skip
    assert "The hub refused it (HTTP 403): bad or expired form token." in first["view"]
    assert len(first["posted"]) == 1 and first["hold"]["off"] is False
    assert second["posted"][1]["fields"]["token"] == token


# ---------------------------------------------------------------- after a decision
@in_jsdom
def test_an_approval_that_ended_unused_says_who_and_when_and_offers_the_form(lab):
    _before, answers = approving(lab)
    lab.broker.rows[0].update(approved=False, approval_state="expired")
    lab.lab.clock.advance(960)
    lapsed = told(lab)
    seen = one(answers, *held_down(), ["answers", lapsed], ["tick", 70000], url=AT_REQUEST)
    assert "Approved by sso:operator 16m ago" in seen["view"]
    assert "nothing used that approval before it ended" in seen["view"]
    assert "Your approval is recorded." not in seen["view"]
    assert seen["buttons"] == ["Deny", "Edit", HOLD] and seen["hold"]["off"] is False


@in_jsdom
def test_who_may_only_read_gets_no_button_and_no_token(lab):
    rated(lab)
    answers = {**told(lab), **told(lab, REQUESTS, REQUEST, headers=VIEWER)}
    assert answers[REQUEST]["doc"]["request"]["token"] is None
    seen = one(answers, url=AT_REQUEST)
    assert seen["buttons"] == [] and seen["hold"] is None and seen["posted"] == []
    assert "You can read this request but not decide it." in seen["view"]


@in_jsdom
@pytest.mark.parametrize(
    "url", [AT_REQUEST + "&do=approve", AT_REQUEST + "&decision=deny#approve", "/app/requests"]
)
def test_no_address_and_nothing_without_a_press_decides(lab, url):
    seen = one(rated(lab), ["tick", 60000], url=url)
    assert seen["posted"] == []


# ---------------------------------------------------------------- the trip to the sign-in
def _user(answers):
    return answers[HOME]["doc"]["user"]


def _draft(answers, note, user=None):
    return json.dumps({"user": user or _user(answers), "mode": "deny", "note": note, "edit": None})


def _kept(seen):
    return {k: json.loads(v) for k, v in seen["session"].items()}


@in_jsdom
@pytest.mark.parametrize("out", [SIGNED_OUT, {"redirect": True}])
def test_signed_out_on_the_press_keeps_the_note_for_the_return_and_nothing_else(lab, out):
    before = rated(lab)
    lost, back = drive(
        with_reply(before, out), ["click", "=Deny"], ["type", ["note", "not tonight"]],
        ["tick", 600], ["click", "Deny this request"], "look", "reload", "look", url=AT_REQUEST,
    )  # fmt: skip
    assert lost["h1"] == ["Your sign-in has ended"] and "What you typed is kept." in lost["view"]
    assert "sensor-1" not in lost["outside"] and "Rotate keys" not in lost["outside"]
    assert lost["fields"] == {} and lost["bar"] is None
    assert _kept(lost) == {f"hubapp-draft:{RID} {DIGEST}": {"user": _user(before), "mode": "deny",
                                                         "note": "not tonight", "edit": None}}  # fmt: skip
    assert lost["kept"] == {}
    assert back["fields"] == {"note": "not tonight"} and back["session"] == {}
    assert len(lost["posted"]) == 1


@in_jsdom
def test_signed_out_by_a_round_keeps_an_edited_text(lab):
    before = rated(lab)
    gone = dict.fromkeys((HOME, REQUESTS, REQUEST), SIGNED_OUT)
    lost, back = drive(
        before, ["click", "=Edit"], ["type", ["edit", "my own words"]], ["answers", gone],
        ["tick", 32000], "look", ["answers", before], "reload", "look", url=AT_REQUEST,
    )  # fmt: skip
    assert _kept(lost)[f"hubapp-draft:{RID} {DIGEST}"]["edit"] == "my own words"
    assert "my own words" not in lost["outside"]
    assert back["fields"] == {"edit": "my own words"} and back["session"] == {}


@in_jsdom
def test_signed_out_without_having_typed_keeps_nothing(lab):
    before = rated(lab)
    gone = dict.fromkeys((HOME, REQUESTS, REQUEST), SIGNED_OUT)
    seen = one(before, ["click", "=Edit"], ["click", "Cancel"], ["answers", gone], ["tick", 32000],
               url=AT_REQUEST)  # fmt: skip
    assert seen["session"] == {} and "What you typed is kept." not in seen["view"]


@in_jsdom
@pytest.mark.parametrize("end", ["changed", "decided"])
def test_what_was_typed_goes_with_the_text_it_was_about(lab, end):
    before = rated(lab)
    if end == "changed":
        new = changed(before)
    else:
        _reply, new = filed(lab)
    seen = one(
        before, ["click", "=Deny"], ["type", ["note", "not tonight"]], ["answers", new],
        ["tick", 30000], url=AT_REQUEST,
    )  # fmt: skip
    assert seen["fields"] == {} and seen["session"] == {}
    if end == "changed":
        assert "What you had typed about the earlier text was not kept." in seen["view"]


@in_jsdom
def test_a_note_for_another_text_is_dropped_on_return(lab):
    before = rated(lab)
    stale = {f"hubapp-draft:{RID} {OTHER_DIGEST}": _draft(before, "old")}
    seen = one(before, url=AT_REQUEST, session=stale)
    assert seen["fields"] == {} and seen["session"] == {}
    assert "Nothing was approved or denied." in seen["view"] and "not kept" in seen["view"]


# ---------------------------------------------------------------- no answer at all
@in_jsdom
@pytest.mark.parametrize(
    "answer", [{"fail": True}, {"status": 502, "text": "x"}, {"status": 403, "text": "x"}]
)
def test_a_stop_screen_drops_everything_of_the_request(lab, answer):
    before = rated(lab, "high")
    gone = dict.fromkeys((HOME, REQUESTS, REQUEST), answer)
    stopped, back = drive(
        before, ["scroll", SEEN], ["answers", changed(before)], ["tick", 30000],
        ["answers", gone], ["tick", 32000], "look", ["answers", changed(before)], ["tick", 47000],
        "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    for word in ("sensor-", "Rotate keys", "j7-lead", "CVE-2026", "What changed"):
        assert word not in stopped["outside"], word
    assert stopped["hold"] is None and stopped["fields"] == {} and stopped["bar"] is None
    # back with the newest text, from its start: nothing of it counts as seen
    assert NEW_TEXT in back["view"] and back["scroll"] == 0 and back["about"].endswith(MORE)


# ---------------------------------------------------------------- hostile words, and the worker
@in_jsdom
def test_hostile_words_of_the_request_and_of_the_hub_stay_text_through_a_decision(lab):
    before = rated(lab)
    bad = "<img src=x onerror='window.pwned=1'><script>window.pwned=1</script>"
    r = before[REQUEST]["doc"]["request"]
    evil = hostile(copy.deepcopy(r))
    evil.update(id=RID, digest=DIGEST, risk="low", can_decide=True, token=r["token"])
    evil["modified_param"] = "content"
    answers = edit(before, REQUEST, request=evil)
    new = copy.deepcopy(answers)
    new[REQUEST]["doc"]["request"].update(digest=OTHER_DIGEST, proposal_text=bad)
    new[REQUESTS]["doc"]["requests"][0]["digest"] = OTHER_DIGEST
    refused = {"status": 403, "text": "refused: broker: " + bad}
    said, edited, marked = drive(
        with_reply(answers, refused), *held_down(), "look", ["click", "=Edit"], "look",
        ["click", "Cancel"], ["answers", new], ["tick", 90000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert squeeze(bad) in said["view"] and said["pwned"] is None
    assert edited["fields"]["edit"] == evil["proposal_text"] and edited["pwned"] is None
    assert squeeze(bad) in marked["view"] and marked["pwned"] is None
    for seen in (said, edited, marked):
        assert not {"img", "script", "iframe", "form", "style"} & set(seen["tags"])


def test_the_worker_never_answers_a_decision():
    got = worker([(DECIDE, "cors", "POST"), (DECIDE, "same-origin", "POST"), (DECIDE, "navigate")])
    assert got["got"] == [None, None, None]


# ---------------------------------------------------------------- the exact text beside the rendered one
def with_text(answers, text, **more):
    r = answers[REQUEST]["doc"]["request"]
    new = {**r, "proposal_text": text, "proposal_html": mdsafe.literal(text), **more}
    return edit(answers, REQUEST, request=new)


WHOLE = """---
title: "Rotate keys"
hosts:
- alpha
- beta
---

## What to do

1. Stop the job.
2. Rotate the **key**, see [the page](https://docs.example.com/a).

| host | step |
|------|------|
| alpha | one |

```
systemctl restart sensor
```

> and *tell* the owner
"""
DROPPED = "Delete /srv/*/old now."


def drawn_as(answers, text, shown):
    """The request with this text, and a rendering that draws ``shown`` in its place."""
    return with_text(answers, text, proposal_html=mdsafe.literal(shown))


LOSSY = {
    "a star": ("Delete /srv/*/old now.", "Delete /srv//old now."),
    "a blank": ("rm -rf /srv /old", "rm -rf /srv/old"),
    "a line break": ("keep\nthis", "keepthis"),
    "another order": ("a then b", "b then a"),
    "a character more": ("do not stop", "do not  stop"),
    "a mark of markdown": ("| a | b |", "a  b"),
    "cut short": ("word " * 40 + "then wipe the disk", "word " * 40),
}
UNREAD = "Parts of this text are not shown above. Read the exact text to approve."


@in_jsdom
@pytest.mark.parametrize(
    "text",
    [
        WHOLE,
        "1. one\n\n2. two\n\n```sh and more\nls\n``` closing words",
        "---\nhost: every-host\nhost: alpha\n# a comment\n---\n| h |\n|---|\n| a | more |",
        "\nstarts with a break, has\ta tab, a CR\r\nand a bare one\rhere",
        "hidden \u202e \u200b \ufe0f \u00a0 \U000e0041 marks, and [U+202E] written out",
        "word " * 50000,
    ],
    ids=["markdown", "fences", "front matter", "breaks", "hidden", "past the limit"],
)
def test_what_the_hubs_renderer_draws_is_the_text_and_no_exact_text_opens(lab, text):
    seen = one(with_text(rated(lab), text), url=AT_REQUEST, exactAt=LONG_TEXT)
    assert seen["opens"] == [["Exact text", False]] and seen["hold"]["off"] is False


@in_jsdom
@pytest.mark.parametrize("how", LOSSY)
def test_a_rendering_that_is_not_the_text_shows_the_exact_text_open(lab, how):
    text, shown = LOSSY[how]
    seen = one(drawn_as(rated(lab), text, shown), url=AT_REQUEST, exactAt=LONG_TEXT)
    ((summary, opened),) = seen["opens"]
    assert opened is True and summary.startswith("Exact text") and seen["endLast"] is True
    assert squeeze(text) in seen["exacts"][summary]
    assert seen["hold"]["off"] is True and UNREAD in seen["bar"]


@in_jsdom
@pytest.mark.parametrize("risk", ["low", "medium", "high"])
def test_what_the_rendering_drops_is_read_to_its_end_before_approve(lab, risk):
    answers = with_reply(
        drawn_as(rated(lab, risk), DROPPED, "Delete /srv//old now."), {"fail": True}
    )
    first, folded, opened, read = drive(
        answers, *held_down(), "look", ["open", "Exact text"], ["scroll", SEEN], "look",
        ["scroll", 0], ["open", "Exact text"], "look", ["scroll", SEEN], "look",
        url=AT_REQUEST, exactAt=LONG_TEXT, endAt=LONG_TEXT + 1,
    )  # fmt: skip
    assert first["posted"] == [] and first["hold"]["off"] is True
    assert folded["hold"]["off"] is True and UNREAD in folded["bar"]  # folded away is not read
    assert opened["hold"]["off"] is True  # nor is opened alone
    assert read["hold"]["off"] is False and UNREAD not in read["bar"]


@in_jsdom
def test_every_further_text_has_its_exact_text_and_a_closed_one_stays_closed(lab):
    before = rated(lab)
    r = before[REQUEST]["doc"]["request"]
    others = [{"name": "plan", "text": DROPPED, "text_html": mdsafe.literal("Delete now.")}]
    answers = edit(before, REQUEST, request={**r, "others": others})
    first, later = drive(answers, "look", ["open", "Exact text: plan"], ["tick", 90000], "look",
                         url=AT_REQUEST)  # fmt: skip
    assert [o for _s, o in first["opens"]] == [False, True]
    assert [o for _s, o in later["opens"]] == [False, False]


# ---------------------------------------------------------------- what is recorded, and no more
@in_jsdom
def test_a_409_over_a_decision_on_record_says_nothing_about_the_press(lab):
    before = rated(lab)
    _reply, after = filed(lab)
    reply = {"status": 409, "text": "refused: not awaiting approval\n"}
    seen = one(with_reply(before, reply, after), *held_down(), url=AT_REQUEST)
    assert "This is what is recorded:" in seen["view"] and "Approved by" in seen["view"]
    for words in ("by this press", "Nothing was", "refused it"):
        assert words not in seen["view"], words


@in_jsdom
def test_an_approval_that_ended_unused_is_on_record_after_a_lost_answer(lab):
    before = rated(lab)
    filed(lab)
    lab.broker.rows[0].update(approved=False, approval_state="expired")
    lab.lab.clock.advance(960)
    seen = one(with_reply(before, {"fail": True}, told(lab)), *held_down(), ["tick", 2000],
               url=AT_REQUEST)  # fmt: skip
    assert (
        "This is what is recorded:" in seen["view"] and "nothing used that approval" in seen["view"]
    )
    assert "no decision on this request is recorded" not in seen["view"]
    assert seen["buttons"] == ["Deny", "Edit", HOLD]


@in_jsdom
def test_the_hubs_word_of_a_deny_button_is_not_said_without_one(lab):
    before = rated(lab)
    filed(lab)  # somebody approved it as it was
    r = before[REQUEST]["doc"]["request"]
    reply = send(lab, form_of(before, "modify", modified_text="mine",
                              modified_param=r["modified_param"]))  # fmt: skip
    said = json.dumps(reply)
    assert reply["status"] == 409 and ON_FILE in said
    # fails when the hub words it differently: the app's cut has to follow
    assert (
        "Denying it with the Deny button on this card stops it only if it has not run yet." in said
    )
    seen = one(with_reply(before, reply, told(lab)), ["click", "=Edit"], ["type", ["edit", "mine"]],
               *held_down(WITH_CHANGES), url=AT_REQUEST)  # fmt: skip
    assert ON_FILE + "without your changes" in seen["view"]
    assert "Deny button" not in seen["view"] and "This is what is recorded:" in seen["view"]


@in_jsdom
@pytest.mark.parametrize(
    "reply",
    [
        {"status": 200, "text": "<h1>Welcome</h1>"},
        {"status": 200, "doc": {"ok": False, "request_id": RID, "outcome": "?", "message": "?"}},
        {"status": 200, "doc": {"ok": True, "request_id": "another", "outcome": "approved"}},
    ],
    ids=["not json", "not ok", "another request"],
)
def test_only_the_hubs_yes_for_this_request_is_a_yes(lab, reply):
    seen = one(with_reply(rated(lab), reply), *held_down(), ["tick", 2000], url=AT_REQUEST)
    assert "Your approval is recorded" not in seen["view"]
    assert "no decision on this request is recorded" in seen["view"] and seen["hold"] is not None


# ---------------------------------------------------------------- the read after the press is refused
@in_jsdom
@pytest.mark.parametrize(
    "status,title",
    [(401, "Your sign-in has ended"), (403, "This account may not read the hub")],
)
@pytest.mark.parametrize("yes", [True, False])
def test_a_refused_read_after_the_press_says_what_is_known(lab, status, title, yes):
    before = rated(lab)
    reply, after = filed(lab)
    broken = {**after, REQUEST: {"status": status, "text": ""}}
    seen = one(with_reply(before, reply if yes else {"fail": True}, broken), *held_down(),
               ["tick", 2000], url=AT_REQUEST)  # fmt: skip
    assert seen["h1"] == [title]
    assert ("Your decision is recorded" in seen["view"]) is yes
    assert ("We don't know if your decision arrived" in seen["view"]) is not yes


@in_jsdom
def test_a_lab_out_of_reach_after_a_yes_says_it_is_recorded(lab):
    before = rated(lab)
    reply, _after = filed(lab)
    gone = {path: {"fail": True} for path in (HOME, REQUESTS, REQUEST)}
    seen = one(with_reply(before, reply, gone), *held_down(), ["tick", 40000], url=AT_REQUEST)
    assert seen["h1"] == ["The phone can't reach the lab"]
    assert "Your decision is recorded" in seen["view"] and "don't know" not in seen["view"]


# ---------------------------------------------------------------- a swapped text
@in_jsdom
def test_a_text_changed_while_away_is_shown_from_its_start_and_opens_a_moment_later(lab):
    before = rated(lab, "low")
    away, back, later = drive(
        with_reply(before, {"fail": True}), ["scroll", SEEN], ["click", "=Back"],
        ["answers", changed(before)], ["tick", 90000], "look", "back", *held_down(), "look",
        ["tick", 3000], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert away["path"] == "/app/requests"
    assert "This request changed since you read it" in back["view"] and back["posted"] == []
    assert back["scroll"] == 0 and back["hold"]["off"] is True and SWAPPED in back["bar"]
    assert later["hold"]["off"] is False and later["about"].endswith(MORE)


@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
def test_who_leaves_a_text_that_just_changed_finds_the_notice_and_the_wait_again(lab, risk):
    before = rated(lab, risk)
    title = before[REQUEST]["doc"]["request"]["title"]
    again = [["click", "=Back"], ["click", title]]
    first, twice, later, seen = drive(
        with_reply(before, {"fail": True}), ["scroll", SEEN], ["answers", changed(before)],
        ["tick", 30000], *again, *held_down(), "look",  # left as soon as it changed
        ["tick", 1000], *again, *held_down(), "look",
        ["tick", 3000], "look", *again, "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    for back in (first, twice):
        assert "This request changed since you read it" in back["view"] and back["posted"] == []
        assert "New: " + NEW_TEXT in back["view"]
        assert back["hold"]["off"] is True and SWAPPED in back["bar"] and back["scroll"] == 0
    assert "This request changed" in later["view"] and later["hold"]["off"] is False
    # it stood there for three seconds: seen, and not said again
    assert "This request changed" not in seen["view"] and seen["hold"]["off"] is False


@in_jsdom
def test_a_change_that_was_left_unseen_keeps_no_text_behind_a_stop_screen(lab):
    before = rated(lab, "high")
    title = before[REQUEST]["doc"]["request"]["title"]
    new = changed(before)
    gone = {url: {"status": 502, "text": "x"} for url in (HOME, REQUESTS, REQUEST)}
    seen = one(
        before, ["answers", new], ["tick", 30000], ["click", "=Back"], ["answers", {**new, **gone}],
        ["tick", 32000], ["answers", new], ["tick", 47000], ["click", title],
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert "This request changed since you read it" in seen["view"]
    assert "The earlier text is not kept here" in seen["view"] and "Gone: " not in seen["view"]


# An approval needs the changed text to have stood before this person, in this view, for 3 s.
AWAY = {url: {"status": 502, "text": "x"} for url in (HOME, REQUESTS, REQUEST)}
# what takes a changed text off the screen before it stood there long enough, and brings it back
TAKEN = {
    "hidden": (["hide"], ["tick", 60000], ["show"]),
    "hidden and shown twice": (["hide"], ["show"], ["tick", 2900], ["hide"], ["show"]),
    "a clock put forward": (["jump", {"wall": 30000}], ["blur"]),
    "from the browser's own store": (["tick", 2900], ["pageshow"]),
    "behind a stop screen": (["answers", AWAY], ["hide"], ["show"], ["tick", 20000],
                             ["answers", "new"], ["click", "Try again"]),
    "edited and back": (["click", "=Edit"], ["tick", 2900], ["click", "=Cancel"]),
}  # fmt: skip


@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
@pytest.mark.parametrize("how", TAKEN)
def test_the_wait_counts_only_while_the_changed_text_is_on_the_screen(lab, how, risk):
    before = with_reply(rated(lab, risk), {"fail": True})
    new = changed(before)
    away = [["answers", new] if step == ["answers", "new"] else step for step in TAKEN[how]]
    soon, still, later = drive(
        before, ["answers", new], ["tick", 30000], *away, *held_down(), "look",
        ["tick", 1000], *held_down(), "look", ["tick", 300], "look",
        url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    for early in (soon, still):
        assert "This request changed since you read it" in early["view"] and early["posted"] == []
        assert early["hold"]["off"] is True and SWAPPED in early["bar"]
    assert later["posted"] == [] and later["hold"]["off"] is False


@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
def test_a_change_that_came_while_nobody_looked_waits_for_the_first_look(lab, risk):
    before = with_reply(rated(lab, risk), {"fail": True})
    new = changed(before)
    slow = {url: {**new[url], "late": 1000} for url in (REQUESTS, REQUEST)}
    soon, later = drive(
        before, ["answers", slow], ["tick", 30500], "hide", ["tick", 60000], ["answers", new],
        "show", *held_down(), "look", ["tick", 2100], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert "This request changed since you read it" in soon["view"] and soon["posted"] == []
    assert soon["hold"]["off"] is True and SWAPPED in soon["bar"]
    assert later["hold"]["off"] is False


@in_jsdom
def test_a_text_that_stood_long_enough_opens_at_once_after_a_look_elsewhere(lab):
    before = with_reply(rated(lab, "high"), {"fail": True})
    seen = one(
        before, ["answers", changed(before)], ["tick", 30000], ["tick", 3000], "hide",
        ["tick", 60000], "show", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert seen["hold"]["off"] is False and SWAPPED not in seen["bar"]


@in_jsdom
def test_an_edit_of_a_text_that_just_changed_shows_the_notice_and_waits_too(lab):
    before = with_reply(rated(lab, "high"), {"fail": True})
    title = before[REQUEST]["doc"]["request"]["title"]
    typed, opened, back, again = drive(
        before, ["answers", changed(before)], ["tick", 30000], ["tick", 2000], ["click", "=Edit"],
        ["type", ["edit", "another text"]], ["tick", 2900], *held_down(WITH_CHANGES)[:1], "look",
        ["tick", 100], "up", "look", ["click", "=Cancel"], "look",
        ["click", "=Back"], ["click", title], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert "This request changed since you read it" in typed["view"]
    assert typed["hold"]["off"] is True and SWAPPED in typed["bar"]
    assert opened["hold"]["off"] is False and opened["posted"] == []
    # the notice stood there, over the box: seen, on this view and on the next
    assert back["hold"]["off"] is False and again["hold"]["off"] is False
    assert "This request changed" not in again["view"]


@in_jsdom
def test_what_one_person_read_does_not_count_for_the_next(lab):
    before = drawn_as(rated(lab, "high"), DROPPED, "Delete /srv//old now.")
    other = edit(before, HOME, user="someone.else")
    read, same, taken, reading, done = drive(
        with_reply(before, {"fail": True}),
        ["click", "=Deny"], ["tick", 100], ["click", "=Go back"],  # now the app knows the name
        ["scroll", SEEN], "look", "hide", "show", "pageshow", "look",
        "hide", ["answers", other], "show", "pageshow", *held_down(), "look",
        ["scroll", SEEN], "look", ["tick", 2100], "look",
        url=AT_REQUEST, exactAt=LONG_TEXT, endAt=LONG_TEXT + 1,
    )  # fmt: skip
    assert read["hold"]["off"] is False and same["hold"]["off"] is False
    assert taken["posted"] == [] and taken["hold"]["off"] is True and UNREAD in taken["bar"]
    assert taken["about"].endswith(MORE) and taken["scroll"] == 0
    # read to its end now, by the one who is here, and before them for three seconds
    assert reading["hold"]["off"] is True and "Approve opens in a moment." in reading["bar"]
    assert "just changed" not in reading["bar"]
    assert done["hold"]["off"] is False


@in_jsdom
def test_no_hold_for_three_seconds_after_the_text_was_swapped(lab):
    before = rated(lab)
    new = changed(before)
    soon, later = drive(
        with_reply(before, {"fail": True}), ["answers", new], ["tick", 30000], *held_down(), "look",
        ["tick", 2100], *held_down(), ["tick", 2000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert soon["posted"] == [] and soon["hold"]["off"] is True
    assert SWAPPED in soon["bar"]
    assert len(later["posted"]) == 1


# ---------------------------------------------------------------- whose draft
@in_jsdom
def test_a_draft_goes_to_nobody_but_who_typed_it(lab):
    before = rated(lab)
    key = f"hubapp-draft:{RID} {DIGEST}"
    seen = one(before, url=AT_REQUEST, session={key: _draft(before, "mine", user="somebody else")})
    assert seen["fields"] == {} and seen["session"] == {} and "mine" not in seen["outside"]
    own = one(before, url=AT_REQUEST, session={key: _draft(before, "mine")})
    assert own["fields"] == {"note": "mine"} and own["session"] == {}


# ---------------------------------------------------------------- focus, hidden characters, wide tables
@in_jsdom
def test_focus_is_not_left_on_the_page_body(lab):
    _before, answers = approving(lab)
    back, done = drive(answers, ["click", "=Deny"], ["click", "Go back"], "look", *held_down(),
                       "look", url=AT_REQUEST)  # fmt: skip
    assert back["focus"] == "H1 Request"
    assert done["focus"] == "DIV Your approval is recorded."


@in_jsdom
def test_hidden_characters_are_drawn_as_marks_and_sent_as_they_are(lab):
    hidden = "a\u202eb\u2066c\u200bd\ufeffe\u0007f\tg\r\nh"
    before = with_text(rated(lab), hidden, title="t\u202e", others=[])
    reading, editing, done = drive(
        with_reply(before, {"fail": True}), "look", ["click", "=Edit"], "look",
        ["type", ["edit", hidden + "!"]], *held_down(WITH_CHANGES), "look", url=AT_REQUEST,
    )  # fmt: skip
    for code in ("202E", "2066", "200B", "FEFF", "0007"):
        assert f"[U+{code}]" in reading["marks"], code
    for code in ("0009", "000A", "000D"):
        assert f"[U+{code}]" not in reading["marks"], code
    assert not set("\u202e\u2066\u200b\ufeff\u0007") & set(reading["outside"])
    assert "hidden characters" in editing["view"] and "U+202E" in editing["view"]
    assert "\u202e" in editing["fields"]["edit"]
    assert "\u202e" in done["posted"][0]["fields"]["modified_text"]


# ---------------------------------------------------------------- guards the review broke unseen
@in_jsdom
def test_an_edit_typed_back_to_the_text_is_not_sent(lab):
    before = rated(lab)
    text = before[REQUEST]["doc"]["request"]["proposal_text"]
    seen = one(with_reply(before, {"fail": True}), ["click", "=Edit"], ["type", ["edit", "other"]],
               ["down", WITH_CHANGES], ["type", ["edit", text]], ["tick", 900], "up",
               *held_down(WITH_CHANGES), url=AT_REQUEST)  # fmt: skip
    assert seen["posted"] == [] and seen["hold"]["off"] is True


@in_jsdom
def test_what_was_read_is_forgotten_behind_a_screen_without_an_answer(lab):
    before = rated(lab, "high")
    gone = {path: {"status": 502, "text": "x"} for path in (HOME, REQUESTS, REQUEST)}
    seen = one(before, ["scroll", SEEN], ["answers", gone], ["tick", 32000], ["endAt", 9000],
               ["answers", before], ["tick", 47000], url=AT_REQUEST, endAt=LONG_TEXT)  # fmt: skip
    assert seen["about"] == "High risk." + MORE


@in_jsdom
def test_only_the_first_finger_holds(lab):
    _before, answers = approving(lab)
    seen = one(answers, ["other", HOLD], ["tick", 2000], url=AT_REQUEST)
    assert seen["posted"] == []


@in_jsdom
def test_a_copy_that_goes_stale_during_a_hold_is_not_approved(lab):
    before = rated(lab)
    deaf = {**before, REQUEST: {"deaf": True}}
    seen = one(before, ["tick", 59500], ["answers", deaf], ["down", HOLD], ["tick", 900], "up",
               url=AT_REQUEST)  # fmt: skip
    assert seen["posted"] == []


# ---------------------------------------------------------------- from the card in the list
AT_LIST = "/app/requests"
RECORDED = "Your approval is recorded."


def two_waiting(lab):
    """Two requests on the hub, each with an id of its own."""
    first = proposal_row()
    second = proposal_row(request_id="req-two", digest=OTHER_DIGEST)
    second["created"] = first["created"]
    lab.broker.rows = [first, second]
    answers = told(lab)
    answers["/app/request.json?request=req-two"] = told(lab, "/app/request.json?request=req-two")[
        "/app/request.json?request=req-two"
    ]
    return answers


def listed(answers, **change):
    """The list's answer with its requests changed."""
    rows = [{**r, **change} for r in answers[REQUESTS]["doc"]["requests"]]
    return edit(answers, REQUESTS, requests=rows)


@in_jsdom
def test_a_hold_on_a_card_approves_exactly_that_request(lab):
    answers = two_waiting(lab)
    said = {"ok": True, "outcome": "approved", "message": "", "request_id": "req-two"}
    answers = {**answers, DECIDE: {"status": 200, "doc": said}}
    seen = one(answers, *held_down("@2 " + HOLD), url=AT_LIST)
    (sent,) = seen["posted"]
    row = answers[REQUESTS]["doc"]["requests"][1]
    assert sent["to"] == DECIDE and sent["fields"] == {
        "request_id": "req-two",
        "digest": row["digest"],
        "decision": "approve",
        "token": row["token"],
    }
    assert seen["buttons"].count(HOLD) == 1 and seen["buttons"].count("Deny") == 1  # the other's
    assert len([c for c in seen["cards"] if "Read all of it" in c]) == 2  # both stand


@in_jsdom
def test_on_a_card_a_tap_a_short_press_and_a_scroll_approve_nothing(lab):
    answers = two_waiting(lab)
    for steps in (
        [["tap", HOLD]],
        held_down("@1 " + HOLD, ms=500),
        [["down", HOLD], ["tick", 300], ["scroll", 60]],
        [["down", HOLD], ["tick", 300], ["move", [10, 30]]],  # the finger starts to pan
        [["down", HOLD], ["tick", 300], "cancel"],
    ):
        assert one(answers, *steps, ["tick", 2000], url=AT_LIST)["posted"] == [], steps


@in_jsdom
def test_two_cards_are_approved_one_after_the_other(lab):
    answers = two_waiting(lab)
    reply = {"status": 200, "doc": {"ok": True, "outcome": "approved", "message": ""}}
    replies = [{**reply, "doc": {**reply["doc"], "request_id": rid}} for rid in (RID, "req-two")]
    seen = one(
        {**answers, DECIDE: replies[0]},
        *held_down("@1 " + HOLD),
        ["answers", {DECIDE: replies[1]}],
        *held_down(HOLD),
        url=AT_LIST,
    )
    assert [p["fields"]["request_id"] for p in seen["posted"]] == [RID, "req-two"]
    assert seen["view"].count(RECORDED) == 2 and HOLD not in seen["buttons"]


@in_jsdom
def test_a_recorded_card_stays_until_the_next_refresh(lab):
    answers = two_waiting(lab)
    left = [answers[REQUESTS]["doc"]["requests"][1]]
    after = edit(answers, REQUESTS, requests=left, waiting=1)
    reply = {
        "status": 200,
        "doc": {"ok": True, "outcome": "approved", "message": "", "request_id": RID},
        "then": {
            REQUESTS: after[REQUESTS],
            REQUEST: {
                "status": 404,
                "doc": {**answers[REQUEST]["doc"], "request": None, "why": "not waiting"},
            },
        },
    }
    at_once, later = drive(
        {**answers, DECIDE: reply},
        *held_down("@1 " + HOLD),
        "look",
        ["tick", 31000],
        "look",
        url=AT_LIST,
    )
    assert RECORDED in at_once["view"] and len(at_once["cards"]) == 2
    assert RECORDED not in later["view"] and len(later["cards"]) == 1


@in_jsdom
def test_a_digest_that_changed_before_the_hold_ends_approves_nothing_and_says_so(lab):
    answers = two_waiting(lab)
    rows = answers[REQUESTS]["doc"]["requests"]
    new = edit(answers, REQUESTS, requests=[{**rows[0], "digest": "sha256:" + "e" * 64}, rows[1]])
    seen = one(
        answers,
        ["tick", 29500],
        ["answers", {REQUESTS: new[REQUESTS]}],
        ["down", "@1 " + HOLD],
        ["tick", 900],
        "up",
        url=AT_LIST,
    )
    assert seen["posted"] == []
    assert "This request changed since you read it" in seen["view"]
    assert "Approve opens in a moment" in seen["view"]
    after = one(
        answers,
        ["tick", 29500],
        ["answers", {REQUESTS: new[REQUESTS]}],
        ["tick", 4000],
        *held_down("@1 " + HOLD),
        url=AT_LIST,
    )
    assert [p["fields"]["digest"] for p in after["posted"]] == ["sha256:" + "e" * 64]


@in_jsdom
def test_a_card_denies_with_a_reason_typed_on_it(lab):
    answers = two_waiting(lab)
    opened, seen = drive(
        answers,
        ["click", "@2 =Deny"],
        "look",
        ["type", ["note-req-two", "not tonight"]],
        ["tick", 600],
        ["click", "Deny this request"],
        ["tick", 100],
        "look",
        url=AT_LIST,
    )
    assert list(opened["fields"]) == ["note-req-two"] and opened["posted"] == []
    (sent,) = seen["posted"]
    assert (sent["fields"]["request_id"], sent["fields"]["decision"], sent["fields"]["note"]) == (
        "req-two",
        "deny",
        "not tonight",
    )


@in_jsdom
def test_who_may_not_decide_sees_no_button_on_a_card(lab):
    answers = two_waiting(lab)
    viewer = listed(answers, can_decide=False, token=None)
    seen = one(edit(viewer, REQUESTS, can_decide=False), url=AT_LIST)
    assert len(seen["cards"]) == 2 and seen["hold"] is None
    assert not {"Deny", HOLD} & set(seen["buttons"])


@in_jsdom
def test_a_card_that_cannot_be_shown_whole_has_only_deny_and_the_reason(lab):
    answers = two_waiting(lab)
    part = listed(answers, not_shown=["params"], not_shown_why="a parameter is not shown")
    seen = one(part, url=AT_LIST)
    assert seen["hold"] is None and seen["buttons"].count("Deny") == 2
    assert "A parameter is not shown. It cannot be approved here" in seen["view"]


@in_jsdom
def test_an_old_list_is_read_again_before_a_card_approves(lab):
    answers = two_waiting(lab)
    seen = one(
        answers,
        "hide",
        ["answers", {REQUESTS: {"hang": True}}],
        "show",
        *held_down("@1 " + HOLD),
        url=AT_LIST,
    )
    assert seen["posted"] == []


@in_jsdom
def test_a_lost_answer_keeps_the_card_and_asks_again(lab):
    answers = two_waiting(lab)
    lost = {**answers, DECIDE: {"fail": True, "then": {REQUEST: {"fail": True}}}}
    at_once, later = drive(
        lost, *held_down("@1 " + HOLD), ["tick", 5000], "look",
        ["answers", {REQUESTS: edit(answers, REQUESTS, requests=[])[REQUESTS]}],
        ["tick", 31000], "look", url=AT_LIST,
    )  # fmt: skip
    for seen in (at_once, later):
        assert len(seen["posted"]) == 1 and UNSURE in " ".join(seen["status"])
        assert "Check again" in seen["buttons"]
    assert any("Rotate keys" in c for c in later["cards"])


@in_jsdom
def test_what_kept_a_press_on_a_card_from_being_sent_is_said_once(lab):
    answers = two_waiting(lab)
    home = told(lab, HOME)[HOME]
    other = {**home, "doc": {**home["doc"], "user": "somebody@example.com"}}
    seen = one(
        answers, ["click", "@1 =Deny"], ["type", ["note-" + RID, "not tonight"]], ["tick", 600],
        ["answers", {HOME: other}], ["click", "Deny this request"], ["tick", 100], url=AT_LIST,
    )  # fmt: skip
    assert seen["posted"] == [] and seen["view"].count("Nothing was sent") == 1


@in_jsdom
def test_a_card_that_moved_under_the_finger_approves_nothing(lab):
    answers = two_waiting(lab)
    steps = [["down", "@1 " + HOLD], ["tick", 400]]
    assert one(answers, *steps, ["slide", 40], ["tick", 600], "up", url=AT_LIST)["posted"] == []
    assert len(one(answers, *steps, ["slide", 8], ["tick", 600], "up", url=AT_LIST)["posted"]) == 1


@in_jsdom
@pytest.mark.parametrize(
    "target,said", [("db01", "stop \u00b7 db01"), (None, "stop \u00b7 no target")]
)
def test_a_card_says_the_action_and_target_whatever_the_title_holds(lab, target, said):
    answers = listed(
        two_waiting(lab),
        title="Routine check of db01: nothing to stop",
        action="stop",
        target=target,
    )
    seen = one(answers, url=AT_LIST)
    assert all(said in card for card in seen["cards"]) and len(seen["cards"]) == 2


def denied(lab):
    """The first request denied: the hub's reply, with the list still as it was before."""
    reply = {"ok": True, "outcome": "denied", "message": "", "request_id": RID}
    return {**two_waiting(lab), DECIDE: {"status": 200, "doc": reply}}


DENY_ON_CARD = [["click", "@1 =Deny"], ["tick", 700], ["click", "Deny this request"], ["tick", 100]]


@in_jsdom
@pytest.mark.parametrize(
    "away",
    [
        [["click", "@1 Rotate keys"], ["tick", 100], ["click", "=Deny"], ["tick", 700],
         ["click", "Deny this request"], ["tick", 100], ["answers", {REQUESTS: {"hang": True}}],
         ["click", "Back"]],
        [*DENY_ON_CARD, ["answers", {REQUESTS: {"hang": True}}], ["click", "Projects"],
         ["tick", 100], ["click", "Approvals"]],
    ],
    ids=["from the view and back", "on the card, by a tab and back"],
)  # fmt: skip
def test_what_was_decided_stays_decided_until_a_later_list_says_otherwise(lab, away):
    answers = denied(lab)
    old = drive(answers, *away, ["tick", 100], "look", url=AT_LIST)[-1]
    assert "Your denial is recorded." in old["view"] and old["buttons"].count(HOLD) == 1
    assert len(old["posted"]) == 1
    later = drive(
        answers, *away, ["answers", {REQUESTS: answers[REQUESTS]}], ["tick", 65000], "look",
        url=AT_LIST,
    )[-1]  # fmt: skip
    assert later["buttons"].count(HOLD) == 2  # the hub still has it waiting


CHANGED_SAID = "This request changed since you read it"
LEAVE = [["click", "Projects"], ["tick", 100]]
BACK = [["click", "Approvals"], ["tick", 100]]


def with_digest(answers, n, digest="sha256:" + "e" * 64):
    rows = list(answers[REQUESTS]["doc"]["requests"])
    rows[n] = {**rows[n], "digest": digest}
    return edit(answers, REQUESTS, requests=rows)


@in_jsdom
@pytest.mark.parametrize(
    "seen_first", [True, False], ids=["warned, then left", "changed while away"]
)
def test_a_changed_card_keeps_its_warning_and_wait_when_the_tab_is_left(lab, seen_first):
    answers = two_waiting(lab)
    new = {REQUESTS: with_digest(answers, 0)[REQUESTS]}
    before = (
        [["answers", new], ["tick", 31000], *LEAVE]
        if seen_first  # and away long enough for the old list to be dropped
        else [*LEAVE, ["answers", new], ["tick", 125000]]
    )
    at_once, after = drive(
        answers, *before, *BACK, *held_down("@1 " + HOLD), "look", ["tick", 4000],
        *held_down("@1 " + HOLD), "look", url=AT_LIST,
    )  # fmt: skip
    assert at_once["posted"] == [] and CHANGED_SAID in at_once["view"]
    assert [p["fields"]["digest"] for p in after["posted"]] == ["sha256:" + "e" * 64]


@in_jsdom
def test_the_wait_of_a_card_that_a_filter_hides_does_not_run(lab):
    answers = two_waiting(lab)
    rows = answers[REQUESTS]["doc"]["requests"]
    rows = [{**rows[0], "risk": "high"}, {**rows[1], "risk": "low"}]
    answers = edit(answers, REQUESTS, requests=rows)
    new = {REQUESTS: with_digest(answers, 1)[REQUESTS]}
    at_once, after = drive(
        answers, ["click", "=high 1"], ["answers", new], ["tick", 31000], ["tick", 5000],
        ["click", "=All 2"], *held_down("@2 " + HOLD), "look", ["tick", 4000],
        *held_down("@2 " + HOLD), "look", url=AT_LIST,
    )  # fmt: skip
    assert at_once["posted"] == [] and len(after["posted"]) == 1
