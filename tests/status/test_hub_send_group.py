# SPDX-License-Identifier: Apache-2.0
"""Send an agent from a card that stands for more than one reading, or for a source that cannot be
read: the card's page, the route, the one card while the agent works, and the phone app."""

from __future__ import annotations

import html
import json
import re
from dataclasses import replace

import pytest
import yaml
from test_app_script import HOME, drive, in_jsdom
from test_hub_send import (  # noqa: F401
    AGENT,
    APPROVER,
    CONFIRM,
    ITEM_ID,
    SOURCE,
    VIEWER,
    make,
    rig,
    short,
)
from test_hud import d, text_of

from homelabnext.agent.schemas import schema_errors
from homelabnext.status import door, hud
from homelabnext.status.found import FILE, Answers
from homelabnext.status.model import iso

OTHER = "dataflow-status"
IDS = [ITEM_ID, *[f"INV-00{n}" for n in range(2, 8)]]
SEND = f"Send {AGENT}"
NO_AGENT = "No agent is named for this source."


def seven(rig):  # noqa: F811
    """Seven failed checks of one source: one card."""
    rig.lab.rec(SOURCE, *[d(i, "fail", "it is broken") for i in IDS])
    return rig


def named(rig, sid, agent):  # noqa: F811
    """Name the agent of a source for the hub and for the sender."""
    words = rig.lab.views["words"]["sources"]
    words.setdefault(sid, {})["agent"] = agent
    (rig.tmp / "sender-views.yml").write_text(yaml.safe_dump({"words": {"sources": words}}))


def home(rig, headers=APPROVER):  # noqa: F811
    doc = json.loads(rig.get(HOME, headers)[2])
    assert schema_errors("status", "app_home", doc) == []
    return doc


def cards(rig, source=SOURCE, headers=APPROVER):  # noqa: F811
    """The cards of the phone's home page that are about ``source``."""
    out = []
    for lane in home(rig, headers)["lanes"]:
        for i in lane["items"]:
            members = i.get("members") or []
            of = [m["reading"]["source"] for m in members if m["reading"]]
            if source in of or (i["reading"] or {}).get("source") == source:
                out.append({**i, "lane": lane["id"]})
    return out


def card_page(rig, ident, more="", headers=APPROVER):  # noqa: F811
    code, _head, body = rig.get(f"/hud/list?card={ident}{more}", headers)
    assert code == 200
    return body


def fields(page):
    step = re.search(rf'<form method="post" action="{door.DISPATCH}".*?</form>', page, re.S)
    return {
        n: html.unescape(v)
        for n, v in re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', step[0])
    }


def the_form(rig):  # noqa: F811
    (card,) = cards(rig)
    return fields(card_page(rig, card["id"], "&send=1")), card


def told_tasks(rig):  # noqa: F811
    return [j["task_description"] for j in rig.queue.asked]


# ---------------------------------------------------------------- the card and its page
def test_the_card_of_many_has_the_button_and_a_page_with_every_reading(rig):  # noqa: F811
    seven(rig)
    (card,) = cards(rig)
    assert card["kind"] == "group" and card["stands_for"] == 7
    assert sorted(m["reading"]["item"] for m in card["members"]) == IDS
    ask = card["send"]["ask"]
    assert ask["item"] == card["id"] and ask["confirm"] == CONFIRM
    link = f'href="/hud/list?card={card["id"]}&amp;send=1">Send an agent</a>'
    assert link in rig.now_page()
    plain = card_page(rig, card["id"])
    assert link in plain and door.DISPATCH not in plain
    assert all(f"item={i}" in plain for i in IDS)
    step = card_page(rig, card["id"], "&send=1")
    assert CONFIRM in text_of(step) and f">{SEND}</button>" in step
    assert fields(step)["occurrence"] == ask["occurrence"]
    assert door.DISPATCH not in card_page(rig, card["id"], "&send=1", VIEWER)
    assert "send" not in cards(rig, headers=VIEWER)[0]
    assert rig.queue.asked == []


@pytest.mark.parametrize("items", [False, True])
def test_one_press_sends_one_agent_and_the_card_stays_one(make, items):  # noqa: F811
    r = seven(make(items=items))
    form, before = the_form(r)
    code, head, body = r.post({**form, "note": "one cause?"})
    assert code == 303, body
    (task,) = told_tasks(r)
    assert all(i in task for i in IDS)
    (card,) = cards(r)
    assert (card["kind"], card["lane"], card["stands_for"]) == ("group", "lab", 7)
    assert card["send"]["said"].startswith(f"{AGENT} is on it. Sent by you")
    assert card["send"]["ask"] is None and card["id"] != before["id"]
    assert head["Location"] == f"/hud/list?card={card['id']}&said=sent"
    page = r.get(head["Location"])[2]
    assert "The agent has the job." in text_of(page) and f"{AGENT} is on it" in page
    # and each reading's own page says who is on it
    assert all(f"{AGENT} is on it" in r.page(item=i) for i in IDS)
    assert door.DISPATCH not in card_page(r, card["id"], "&send=1")


def test_readings_that_change_state_stay_on_the_one_card(rig):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    rig.lab.rec(SOURCE, *[d(i, "warn" if i < "INV-004" else "fail", "still") for i in IDS])
    (card,) = cards(rig)
    assert card["stands_for"] == 7 and card["state"] == "fail"
    rig.lab.rec(SOURCE, *[d(i, "fail" if i == ITEM_ID else "ok", "x") for i in IDS])
    (card,) = cards(rig)
    assert card["kind"] == "status" and AGENT in card["send"]["said"]


@pytest.mark.parametrize(
    "outcome, words",
    [("completed", "it needs your hands."), ("error", "gave up or failed.")],
)
def test_when_it_ends_the_same_card_is_back_with_the_person(rig, outcome, words):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    (at_work,) = cards(rig)
    rig.jobs.append({"run_id": "run-0", "outcome": outcome, "finished_at": "2099-01-01T00:00:00Z"})
    (card,) = cards(rig)
    assert card["id"] == at_work["id"]  # the page a person waits on stays
    assert (card["kind"], card["lane"], card["stands_for"]) == ("group", "now", 7)
    assert card["send"]["said"].startswith(f"{AGENT}") and words in card["send"]["said"]
    assert card["send"]["ask"]["after"] == "run-0"


# ---------------------------------------------------------------- a second send
AGAIN = "Send an agent again"


def end(rig, run="run-0", outcome="error"):  # noqa: F811
    rig.jobs.append({"run_id": run, "outcome": outcome, "finished_at": "2099-01-01T00:00:00Z"})


def test_the_card_of_many_sends_one_more_agent(rig):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    end(rig)
    (card,) = cards(rig)
    link = f'href="/hud/list?card={card["id"]}&amp;send=1">{AGAIN}</a>'
    assert link in rig.now_page() and link in card_page(rig, card["id"])
    step = card_page(rig, card["id"], "&send=1")
    assert f"<b>{AGAIN}</b><p>{AGENT} gave up or failed. Sent by you," in step
    form = fields(step)
    assert form["after"] == "run-0"
    # without the run, or with another one, nothing is sent
    for after in ("", "run-7"):
        token = rig.site.token(card["id"], form["occurrence"], "operator", after, form["agent"])
        other = {**form, "token": token, "after": after}
        if not after:
            del other["after"]
        assert rig.post(other)[1]["Location"].endswith("&said=changed")
    assert len(rig.queue.asked) == 1
    code, head, _body = rig.post(form)
    assert code == 303 and head["Location"].endswith("&said=sent")
    assert "sent for this same failure before: run run-0" in told_tasks(rig)[1]
    (card,) = cards(rig)
    assert card["stands_for"] == 7 and card["send"]["ask"] is None
    assert f"{AGENT} is on it" in card["send"]["said"]
    end(rig, "run-1")
    (card,) = cards(rig)
    assert card["send"]["ask"]["after"] == "run-1"


def test_readings_of_one_card_that_followed_different_runs_have_no_one_button(rig):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    end(rig)
    ctx = rig.lab.ctx()
    ctx.sent, ctx.can_send = rig.site.look(rig.lab.clock(), "operator"), True
    (card,) = [c for c in hud.items(ctx) if c.kind == "group"]
    real = ctx.sent
    ctx.sent = lambda k: replace(real(k), after="run-9") if k.endswith(ITEM_ID) else real(k)
    assert hud.group_pairs(ctx, card) == ([], "")
    sent, _why = hud.card_send(ctx, card)
    assert not sent.offer


def test_a_silent_source_sends_one_more_agent(rig):  # noqa: F811
    silent(rig)
    card = source_card(rig)
    rig.post(fields(card_page(rig, card["id"], f"&send={OTHER}")))
    end(rig)
    card = source_card(rig)
    assert card["send"]["ask"]["after"] == "run-0"
    assert f'send={OTHER}">{AGAIN}</a>' in card_page(rig, card["id"])
    code, head, _body = rig.post(fields(card_page(rig, card["id"], f"&send={OTHER}")))
    assert code == 303 and head["Location"].endswith("&said=sent")
    assert "the source still cannot be read" in told_tasks(rig)[1]


@in_jsdom
def test_the_phone_sends_one_more_agent_from_the_card_of_many(rig):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    end(rig)
    before = answers(rig)
    (card,) = cards(rig)
    ok = {"status": 200, "doc": {"ok": True, "code": "sent", "said": "ok"}}
    _home, page, step, done = drive(
        {**before, "/item/dispatch": ok}, "look", ["click", card["title"]], "look",
        ["click", f"={AGAIN}"], ["tick", 700], "look", ["click", SEND], ["tick", 700], "look",
    )[-4:]  # fmt: skip
    assert AGAIN in page["buttons"]
    assert step["h1"] == [AGAIN] and card["send"]["said"] in step["view"]
    (post,) = done["posted"]
    assert post["fields"]["after"] == "run-0" and post["fields"]["item"] == card["id"]


def test_an_unsure_group_stays_one_card_and_can_be_asked_again(rig):  # noqa: F811
    seven(rig)
    rig.queue.output = {"something": 1}
    rig.post(the_form(rig)[0])
    (card,) = cards(rig)
    assert card["kind"] == "group" and card["stands_for"] == 7
    assert card["send"]["state"] == "unsure" and card["send"]["ask"]["item"] == card["id"]
    rig.queue.output = None
    rig.post(fields(card_page(rig, card["id"], "&send=1")))
    assert len(rig.queue.asked) == 1
    (card,) = cards(rig)
    assert f"{AGENT} is on it" in card["send"]["said"]


@in_jsdom
def test_the_phone_shows_the_one_reading_that_is_left(rig):  # noqa: F811
    seven(rig)
    before = answers(rig)
    (card,) = cards(rig)
    rig.lab.rec(SOURCE, *[d(i, "fail" if i == ITEM_ID else "ok", "x") for i in IDS])
    after = answers(rig)
    (one,) = cards(rig)
    ok = {"status": 200, "doc": {"ok": True, "code": "sent", "said": "ok", "card": one["id"]}}
    done = drive(
        {**before, "/item/dispatch": {**ok, "then": after}}, ["click", card["title"]],
        ["click", "=Send an agent"], ["tick", 700], ["click", SEND], ["tick", 700], "look",
    )[-1]  # fmt: skip
    assert done["path"] == f"/app/group?card={one['id']}" and one["title"] in done["view"]


# ---------------------------------------------------------------- what cannot be posted
def test_a_group_that_changed_is_refused(rig):  # noqa: F811
    seven(rig)
    form, _card = the_form(rig)
    rig.lab.rec(SOURCE, *[d(i, "fail", "it is broken") for i in [*IDS, "INV-008"]])
    code, head, _body = rig.post(form)
    assert code == 303 and head["Location"].endswith("&said=changed")
    assert "This changed, reload the page." in text_of(rig.get(head["Location"])[2])
    assert rig.queue.asked == [] and not rig.ledger.exists()


def test_the_browser_cannot_say_what_the_group_holds(rig):  # noqa: F811
    seven(rig)
    form, _card = the_form(rig)
    for code, post in (
        (400, rig.post({**form, "items": '[["invariants/x/INV-001", "never"]]'})),
        (403, rig.post({**form, "occurrence": "0" * 32})),
        (403, rig.post({**form, "item": "0" * 16})),
        (403, rig.post({**form, "item": f"invariants/invariants/{ITEM_ID}"})),
    ):
        assert post[0] == code, post
    assert rig.queue.asked == []


def test_a_card_whose_sources_name_no_one_agent_says_so(rig):  # noqa: F811
    seven(rig)
    del rig.lab.views["words"]["sources"][SOURCE]["agent"]
    (card,) = cards(rig)
    assert card["send_why"] == NO_AGENT and "send" not in card
    assert NO_AGENT in card_page(rig, card["id"]) and NO_AGENT in rig.now_page()
    assert "send_why" not in cards(rig, headers=VIEWER)[0]
    assert NO_AGENT not in rig.get("/", VIEWER)[2]
    assert NO_AGENT in rig.page() and NO_AGENT not in rig.page(headers=VIEWER)
    assert rig.reading()["send_why"] == NO_AGENT and "send_why" not in rig.reading(VIEWER)


def test_mixed_agents_are_said_on_the_card():
    card = hud.Item(
        "0" * 16, "group", "a/m/x/_same", "fail", "now", "t", "s", "", "", "",
        of=("a/m/x", "b/m/y"),
    )  # fmt: skip
    ctx = hud.Ctx([], [], {}, {}, 0.0, words={"sources": {"a": {"agent": "one"}}})
    ctx.sent, ctx.can_send = lambda key: None, True
    assert hud.card_send(ctx, card) == (None, hud.MIXED)
    assert hud.group_pairs(ctx, card) == ([], "")


# ---------------------------------------------------------------- dismissals
def test_an_agent_on_a_group_does_not_break_its_dismissal(make):  # noqa: F811
    r = seven(make(items=True))
    form, card = the_form(r)
    dismiss = {**card["dismiss"], "how": "worse", "back": "home"}
    assert r.post(dismiss, path="/item/dismiss")[0] == 303
    assert cards(r) == []
    assert r.post(form)[0] == 303  # the form drawn before the dismissal
    assert len(r.queue.asked) == 1 and cards(r) == []  # at work: nothing for this person to do
    r.jobs.append(
        {"run_id": "run-0", "outcome": "completed", "finished_at": "2099-01-01T00:00:00Z"}
    )
    (back,) = cards(r)
    assert back["stands_for"] == 7 and "Back on your list" in back["send"]["said"]


def test_the_card_of_an_agent_at_work_can_be_dismissed(make):  # noqa: F811
    r = seven(make(items=True))
    r.post(the_form(r)[0])
    (card,) = cards(r)
    dismiss = {**card["dismiss"], "how": "1d", "back": "home"}
    assert r.post(dismiss, path="/item/dismiss")[0] == 303
    assert cards(r) == []


# ---------------------------------------------------------------- a source that cannot be read
def silent(rig):  # noqa: F811
    """One source that was read and is not any more, and the rest as they are."""
    rig.lab.rec(OTHER, d("flow-a", "ok"))
    rig.lab.clock.t += 30 * 86400
    rig.lab.rec(SOURCE, d(ITEM_ID, "fail", "it is broken"))
    named(rig, OTHER, AGENT)
    return rig


def source_card(rig):  # noqa: F811
    hits = [
        i
        for lane in home(rig)["lanes"]
        for i in lane["items"]
        if i["kind"] == "source" and i["stands_for"] <= 1 and len(i["members"]) == 1
    ]
    (card,) = hits
    return card


def test_the_card_of_one_source_that_cannot_be_read(rig):  # noqa: F811
    silent(rig)
    card = source_card(rig)
    assert card["send"]["ask"]["item"] == f"{OTHER}/_source"
    link = f'href="/hud/list?card={card["id"]}&amp;send={OTHER}">Send an agent</a>'
    assert link in rig.now_page() and link in card_page(rig, card["id"])
    listed = rig.get(f"/hud/list?source={OTHER}")[2]
    assert f"send={OTHER}" in listed
    step = card_page(rig, card["id"], f"&send={OTHER}")
    code, head, body = rig.post(fields(step))
    assert code == 303, body
    assert head["Location"] == f"/hud/list?source={OTHER}&said=sent"
    (task,) = told_tasks(rig)
    assert "a source that the hub cannot read" in task
    assert f"{AGENT} is on it" in rig.get(head["Location"])[2]
    card = source_card(rig)
    assert card["send"]["said"].startswith(f"{AGENT} is on it") and card["send"]["ask"] is None
    assert f"{AGENT} is on it" in card_page(rig, card["id"])


def test_the_card_of_several_sources_leads_to_a_button_for_each(rig):  # noqa: F811
    named(rig, OTHER, AGENT)
    (card,) = [
        i for lane in home(rig)["lanes"] for i in lane["items"]
        if i["kind"] == "source" and len(i["members"]) > 1
    ]  # fmt: skip
    assert "send" not in card and card["send_why"] == hud.EACH_OWN
    offered = [m for m in card["members"] if "send" in m]
    assert f"{OTHER}/_source" in [m["send"]["ask"]["item"] for m in offered]
    assert all(m["send_why"] == NO_AGENT for m in card["members"] if "send" not in m)
    page = card_page(rig, card["id"])
    assert f"send={OTHER}" in page and NO_AGENT in page
    assert hud.EACH_OWN in rig.now_page()
    _code, _head, body = rig.post(
        fields(card_page(rig, card["id"], f"&send={OTHER}")), accept="application/json"
    )
    doc = json.loads(body)
    assert doc["code"] == "sent" and "- last good read: never" in told_tasks(rig)[0]
    # the source has its own card now, with the agent on it: that is where the app goes
    assert doc["card"] and f"{AGENT} is on it" in card_page(rig, doc["card"])


# ---------------------------------------------------------------- the phone app
def answers(rig):  # noqa: F811
    return {HOME: {"status": 200, "doc": home(rig)}}


def told(rig, tmp_path):  # noqa: F811
    """The run has ended, and the record of what the agent found is there."""
    at = iso(rig.lab.clock())
    rig.jobs.append({"run_id": "run-0", "outcome": "completed", "finished_at": at})
    folder = tmp_path / "agent-answers"
    folder.mkdir()
    rig.site.answers = Answers(folder)
    row = {"run_id": "run-0", "state": "here", "written_at": at, "title": "One fan stood still.",
           "text": "Dust in all of them.", "cut": False}  # fmt: skip
    doc = {"schema": "homelabnext.agent_answers/1", "agent": AGENT, "read_at": at, "answers": [row]}
    (folder / FILE).write_text(json.dumps(doc))


@in_jsdom
def test_what_the_agent_found_stands_on_the_card_it_was_sent_from(rig, tmp_path):  # noqa: F811
    seven(rig)
    rig.post(the_form(rig)[0])
    assert "found" not in cards(rig)[0]  # still at work
    told(rig, tmp_path)
    (card,) = cards(rig)
    assert card["found"]["title"] == "One fan stood still."
    page = card_page(rig, card["id"])
    assert page.count("<b>What it found</b>") == 1 and "Dust in all of them." in page
    seen = drive(answers(rig), ["click", card["title"]], "look")[-1]
    assert "One fan stood still." in seen["view"]


@in_jsdom
def test_what_the_agent_found_stands_on_the_card_of_a_source(rig, tmp_path):  # noqa: F811
    silent(rig)
    rig.post(fields(card_page(rig, source_card(rig)["id"], f"&send={OTHER}")))
    told(rig, tmp_path)
    card = source_card(rig)
    assert card["found"]["title"] == "One fan stood still."
    assert card_page(rig, card["id"]).count("<b>What it found</b>") == 1
    seen = drive(answers(rig), ["click", card["title"]], "look")[-1]
    assert "One fan stood still." in seen["view"]


@in_jsdom
def test_the_phone_sends_one_agent_from_the_card_of_many(rig):  # noqa: F811
    seven(rig)
    before = answers(rig)
    (card,) = cards(rig)
    rig.post(the_form(rig)[0])
    after = answers(rig)
    (now,) = cards(rig)
    ok = {"status": 200, "doc": {"ok": True, "code": "sent", "said": "ok", "card": now["id"]}}
    given = {**before, "/item/dispatch": {**ok, "then": after}}
    first, opened, step, done = drive(
        given, "look", ["click", card["title"]], "look", ["click", "=Send an agent"],
        ["tick", 700], "look", ["click", SEND], ["tick", 700], "look",
    )  # fmt: skip
    assert "Send an agent" in first["buttons"]
    assert opened["path"] == f"/app/group?card={card['id']}"
    assert sum(any(i in row for row in opened["rows"]) for i in IDS) == 7
    assert step["h1"] == ["Send an agent"] and CONFIRM in step["view"]
    assert "One agent for all 7 readings." in step["view"]
    (post,) = done["posted"]
    ask = card["send"]["ask"]
    assert post["fields"] == {
        "token": ask["token"],
        "item": card["id"],
        "occurrence": ask["occurrence"],
        "note": "",
    }
    assert done["path"] == f"/app/group?card={now['id']}"
    assert f"{AGENT} is on it. Sent by you" in done["view"] and SEND not in done["buttons"]
    assert "Send an agent" not in done["buttons"]


@in_jsdom
def test_the_phone_has_the_button_of_a_silent_source_on_its_card(rig):  # noqa: F811
    silent(rig)
    card = source_card(rig)
    step = drive(
        answers(rig), ["click", card["title"]], "look", ["click", "=Send an agent"],
        ["tick", 700], "look",
    )  # fmt: skip
    assert (
        step[0]["path"] == f"/app/group?card={card['id']}" and card["sentence"] in step[0]["view"]
    )
    assert step[-1]["h1"] == ["Send an agent"]
    assert step[-1]["buttons"][-2:] == ["Cancel", SEND] and step[-1]["posted"] == []


@in_jsdom
def test_the_phone_lists_each_silent_source_with_its_own_button(rig):  # noqa: F811
    named(rig, OTHER, AGENT)
    (card,) = [
        i for lane in home(rig)["lanes"] for i in lane["items"]
        if i["kind"] == "source" and len(i["members"]) > 1
    ]  # fmt: skip
    offered = sum("send" in m for m in card["members"])
    opened, step = drive(
        answers(rig), ["click", card["title"]], "look", ["click", "=Send an agent"],
        ["tick", 700], "look",
    )  # fmt: skip
    assert opened["buttons"].count("Send an agent") == offered >= 2
    assert hud.EACH_OWN in opened["view"] and NO_AGENT in opened["view"]
    assert step["h1"] == ["Send an agent"] and step["posted"] == []


def test_a_group_with_recovered_first_reading_redirects_to_working_card(rig):  # noqa: F811
    seven(rig)
    form, _before = the_form(rig)
    real_pairs = hud.SendCards.pairs

    def recover_first(self, card):
        pairs, due = real_pairs(self, card)
        if pairs:
            rig.lab.rec(SOURCE, *[d(i, "ok" if i == IDS[0] else "fail", "x") for i in IDS])
        return pairs, due

    hud.SendCards.pairs = recover_first
    try:
        code, _head, body = rig.post(form, accept="application/json")
    finally:
        hud.SendCards.pairs = real_pairs
    doc = json.loads(body)
    assert code == 200 and doc["ok"] and doc["card"] != form["item"]
    assert f"{AGENT} is on it" in card_page(rig, doc["card"])
