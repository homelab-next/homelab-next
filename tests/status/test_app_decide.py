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
from homelabnext.status import appshell, mdsafe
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


def changed(answers, digest=OTHER_DIGEST, text="Rotate the keys on sensor-2.example.com instead."):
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


# ---------------------------------------------------------------- the lock
@in_jsdom
@pytest.mark.parametrize(
    "risk,locks", [("high", True), ("critical", True), (None, True), ("odd", True),
                   ("medium", False), ("low", False), ("info", False)]
)  # fmt: skip
def test_a_long_text_locks_approve_for_a_high_or_unreadable_risk(lab, risk, locks):
    before = rated(lab, risk)
    answers = with_reply(before, {"fail": True})
    first, tried, after = drive(
        answers, "look", *held_down(), ["click", HOLD], ["click", "Press again" if not locks else HOLD],
        "look", ["scroll", SEEN], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert first["hold"]["off"] is locks
    assert ("scroll to the end of the text to approve" in first["bar"]) is locks
    assert bool(tried["posted"]) is not locks
    if locks:
        assert after["hold"] == {"said": HOLD, "off": False, "on": False}
        assert "scroll to the end" not in after["bar"] and after["posted"] == []


@in_jsdom
def test_a_text_shorter_than_the_screen_is_read_at_once(lab):
    seen = one(rated(lab, "high"), url=AT_REQUEST, endAt=400)
    assert seen["hold"]["off"] is False and "scroll to the end" not in seen["bar"]


@in_jsdom
def test_an_end_that_is_not_on_the_screen_unlocks_nothing(lab):
    seen = one(rated(lab, "high"), ["scroll", 1000], url=AT_REQUEST, endAt=LONG_TEXT)
    assert seen["hold"]["off"] is True
    # nor while the app is not looked at
    seen = one(rated(lab, "high"), "hide", ["scroll", SEEN], url=AT_REQUEST, endAt=LONG_TEXT)
    assert seen["hold"]["off"] is True


# ---------------------------------------------------------------- a text that changed
@in_jsdom
@pytest.mark.parametrize("risk", ["high", "low"])
def test_another_text_is_shown_marked_and_locked_again(lab, risk):
    before = rated(lab, risk)
    new = changed(before)
    read, after, scrolled = drive(
        before, ["scroll", SEEN], "look", ["answers", new], ["tick", 30000], "look",
        ["tick", 3000], ["scroll", SEEN], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert read["hold"]["off"] is False
    assert after["hold"]["off"] is True and after["scroll"] == 0 and after["posted"] == []
    assert (
        "Nothing was approved or denied. This request changed since you read it." in after["view"]
    )
    assert "New: Rotate the keys on sensor-2.example.com instead." in after["view"]
    assert "Gone: " in after["view"] and {"ins", "del"} <= set(after["tags"])
    assert scrolled["hold"]["off"] is False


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
    assert "sensor-2.example.com" in seen["view"] and "What changed" in seen["view"]


@in_jsdom
def test_a_409_with_the_same_text_says_why_and_wants_it_read_again(lab):
    before = rated(lab, "low")
    reply = {"status": 409, "text": "refused: not awaiting approval\n"}
    seen = one(with_reply(before, reply), ["scroll", SEEN], *held_down(), url=AT_REQUEST,
               endAt=LONG_TEXT)  # fmt: skip
    assert (
        "Nothing was approved. The hub refused it (HTTP 409): not awaiting approval."
        in seen["view"]
    )
    assert seen["hold"]["off"] is True and seen["scroll"] == 0 and len(seen["posted"]) == 1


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
               ["click", "Deny this request"], ["tick", 2000], url=AT_REQUEST)  # fmt: skip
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
        ["click", "Go back"], "look", ["click", "=Deny"], ["click", "Deny this request"], "look",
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
        answers, ["click", "=Deny"], ["click", "Deny this request"], ["tick", 2000], "look",
        ["type", ["note", "x" * 600]], ["click", "Deny this request"], ["tick", 2000], "look",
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
def test_editing_is_no_way_round_the_lock(lab):
    seen = one(rated(lab, "high"), ["click", "=Edit"], ["type", ["edit", "another text"]],
               ["scroll", SEEN], url=AT_REQUEST, endAt=LONG_TEXT)  # fmt: skip
    assert seen["hold"]["off"] is True and "cancel, then scroll to the end" in seen["bar"]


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
def test_no_address_and_no_list_decides_anything(lab, url):
    seen = one(rated(lab), ["tick", 60000], url=url)
    assert seen["posted"] == []
    if url == "/app/requests":
        assert seen["hold"] is None and seen["buttons"] == []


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
        ["click", "Deny this request"], "look", "reload", "look", url=AT_REQUEST,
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
    # back with the newest text, locked again: the end has to be seen once more
    assert "sensor-2.example.com" in back["view"] and back["hold"]["off"] is True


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
    new = {**r, "proposal_text": text, "proposal_html": mdsafe.render(text), **more}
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
SPACED = "1. one\n\n2. two\n\n3. three\n\n```bash\nls\n```\n\n~~~yaml\na: b\n~~~"
DROPPED = "| host |\n|---|\n| alpha | then wipe the disk |"
LOSSY = {
    "a cell beyond the header": DROPPED,
    "a word on the fence line": "```sh and-wipe\nls\n```",
    "a word on the closing line": "```\nls\n``` then wipe",
    "a comment in the front matter": "---\ntitle: a\n# then wipe the disk\n---\nbody",
    "the first of two equal keys": "---\nhost: every-host\nhost: alpha\n---\nbody",
    "more than is drawn": "word " * 40001 + "then wipe the disk",
}
UNREAD = "Parts of this text are not shown above. Read the exact text to approve."


@in_jsdom
def test_a_text_drawn_whole_has_its_exact_text_folded(lab):
    seen = one(with_text(rated(lab), WHOLE), url=AT_REQUEST)
    assert seen["opens"] == [["Exact text", False]] and seen["endLast"] is True
    assert "systemctl restart sensor" in seen["exacts"]["Exact text"]
    assert seen["hold"]["off"] is False


@in_jsdom
@pytest.mark.parametrize("how", LOSSY)
def test_a_text_the_rendering_loses_words_of_shows_the_exact_text_open(lab, how):
    seen = one(with_text(rated(lab), LOSSY[how]), url=AT_REQUEST, exactAt=LONG_TEXT)
    ((summary, opened),) = seen["opens"]
    assert opened is True and summary.startswith("Exact text") and seen["endLast"] is True
    assert ("wipe" if "wipe" in LOSSY[how] else "every-host") in seen["exacts"][summary]
    assert "see the raw text" not in seen["view"]
    assert seen["hold"]["off"] is True and UNREAD in seen["bar"]


@in_jsdom
@pytest.mark.parametrize("risk", ["low", "medium", "high"])
def test_what_the_rendering_drops_is_read_to_its_end_before_approve(lab, risk):
    answers = with_reply(with_text(rated(lab, risk), DROPPED), {"fail": True})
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
    others = [{"name": "plan", "text": DROPPED, "text_html": mdsafe.render(DROPPED)}]
    answers = edit(before, REQUEST, request={**r, "others": others})
    first, later = drive(answers, "look", ["open", "Exact text: plan"], ["tick", 90000], "look",
                         url=AT_REQUEST)  # fmt: skip
    assert [o for _s, o in first["opens"]] == [False, True]
    assert [o for _s, o in later["opens"]] == [False, False]


@in_jsdom
def test_a_cut_validator_answer_does_not_name_a_raw_text_the_app_does_not_have(lab):
    before = rated(lab)
    r = before[REQUEST]["doc"]["request"]
    long = mdsafe.render("word " * 40001)
    seen = one(edit(before, REQUEST, request={**r, "review_html": long}), url=AT_REQUEST)
    assert "see the raw text" not in seen["view"]
    assert "The rest of the validator's answer is not in the app." in seen["view"]


@in_jsdom
def test_list_numbers_and_the_name_of_a_language_are_no_lost_words(lab):
    seen = one(with_text(rated(lab), SPACED), url=AT_REQUEST, exactAt=LONG_TEXT)
    assert seen["opens"] == [["Exact text", False]] and seen["hold"]["off"] is False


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
def test_a_text_changed_while_away_is_locked_and_read_from_its_start(lab):
    before = rated(lab, "low")
    away, back = drive(
        before, ["scroll", SEEN], ["click", "=Back"], ["answers", changed(before)], ["tick", 90000],
        "look", "back", ["tick", 3000], "look", url=AT_REQUEST, endAt=LONG_TEXT,
    )  # fmt: skip
    assert away["path"] == "/app/requests"
    assert "This request changed since you read it" in back["view"]
    assert back["scroll"] == 0 and back["hold"]["off"] is True


@in_jsdom
def test_no_hold_for_three_seconds_after_the_text_was_swapped(lab):
    before = rated(lab)
    new = changed(before)
    soon, later = drive(
        with_reply(before, {"fail": True}), ["answers", new], ["tick", 30000], *held_down(), "look",
        ["tick", 2100], *held_down(), ["tick", 2000], "look", url=AT_REQUEST,
    )  # fmt: skip
    assert soon["posted"] == [] and soon["hold"]["off"] is True
    assert "The text has just changed." in soon["bar"]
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
        assert f"\u27e8U+{code}\u27e9" in reading["marks"], code
    for code in ("0009", "000A", "000D"):
        assert f"\u27e8U+{code}\u27e9" not in reading["marks"], code
    assert not set("\u202e\u2066\u200b\ufeff\u0007") & set(reading["outside"])
    assert "hidden characters" in editing["view"] and "U+202E" in editing["view"]
    assert "\u202e" in editing["fields"]["edit"]
    assert "\u202e" in done["posted"][0]["fields"]["modified_text"]


@in_jsdom
def test_a_table_wider_than_the_screen_is_marked_as_going_on(lab):
    answers = with_text(rated(lab), WHOLE)
    assert one(answers, url=AT_REQUEST, wide=True)["wide"] == 2
    assert one(answers, url=AT_REQUEST)["wide"] == 0
    assert ".frame.wide::before" in appshell.cached("app.css").decode()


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
    assert seen["hold"]["off"] is True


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
