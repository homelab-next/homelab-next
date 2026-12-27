# SPDX-License-Identifier: Apache-2.0
"""A hub with both "Send an agent" and the item store (ADR-0065 decisions 3 and 6): one item that
is dismissed and sent, and the occurrence a send names."""

from __future__ import annotations

import re
import socket

import pytest
from test_hub_send import AGENT, APPROVER, ITEM_ID, SOURCE, job, make, short, text_of  # noqa: F401
from test_hud import d

from homelabnext.status import dismiss
from homelabnext.status.dismiss import Facts, sweep
from homelabnext.status.hud_store import item_id
from homelabnext.status.model import iso
from homelabnext.status.person_store import StoreError

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED: Linux only"
)
ME = APPROVER["X-Auth-Request-Preferred-Username"]


@pytest.fixture
def rig(make):  # noqa: F811
    return make(items=True)


def facts(r):
    return Facts(r.lab.views, r.lab.site.context(r.lab.doc()))


def read(r, state="fail", *more):
    """A minute later the source is read, and the collector runs."""
    r.lab.clock.t += 60
    r.lab.rec(SOURCE, d(ITEM_ID, state, "a check"), *more)
    return sweep(r.store, facts(r))


def press_dismiss(r):
    """Dismiss on the page of the reading, as a browser."""
    page = r.page()
    form = re.search(r'<form method="post" action="/item/dismiss">(.*?)</form>', page, re.S)[1]
    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', form))
    code, _head, body = r.post({**fields, "how": "worse"}, path=dismiss.DISMISS)
    assert code == 303, body


def both(r):
    """What is said of an item that is off the lists and has an agent on it."""
    page = r.page()
    assert f"{AGENT} is on it" in text_of(page) and 'action="/item/undo"' in page
    one = r.reading()
    assert one["send"]["state"] == "working" and one["dismissed"]["undo"]
    assert all(rows == [] for rows in r.lanes().values())
    home = r.now_page()
    assert "Dismissed (1)" in home


@pytest.mark.parametrize("order", ["dismissed, then sent", "sent, then dismissed"])
def test_an_item_that_is_dismissed_and_sent_still_says_what_the_agent_does(rig, order):
    steps = [lambda: press_dismiss(rig), rig.send]
    for step in steps if order.startswith("dismissed") else reversed(steps):
        step()
    both(rig)


def test_the_form_and_the_ledger_name_the_episode_of_the_store(rig):
    form = rig.form()
    assert form["occurrence"] == f"{item_id(rig.key())}.1"
    assert "The agent has the job." in text_of(rig.send(form))
    assert "already sent" in text_of(rig.send(form))
    assert len(rig.queue.asked) == 1


def test_a_short_ok_keeps_the_episode_and_three_reads_of_ok_allow_a_second_send(rig):
    read(rig)
    first = rig.form()
    rig.send(first)
    job(rig, finished_at=iso(rig.lab.clock.t))  # a job that still runs keeps the item
    rig.lab.clock.t += 3600  # past the sender's hold
    for _ in range(2):
        read(rig, "ok")
    read(rig)
    # the same episode: what is offered follows the job that ended, it is no first send
    again = rig.form()
    assert (again["occurrence"], again["after"]) == (first["occurrence"], "run-0")
    assert first["occurrence"].endswith(".1")
    for _ in range(3):
        read(rig, "ok")
    read(rig)
    second = rig.form()
    assert second["occurrence"] == f"{item_id(rig.key())}.2" and "after" not in second
    assert "The agent has the job." in text_of(rig.send(second))
    assert len(rig.queue.asked) == 2


def test_a_page_of_an_older_episode_is_refused_by_the_hub(rig):
    read(rig)
    old = rig.form()
    for _ in range(3):
        read(rig, "ok")
    read(rig)
    assert "This changed, reload the page." in text_of(rig.send(old))
    assert rig.queue.asked == [] and rig.log()[-1]["outcome"] == "changed"


def test_an_item_store_that_cannot_be_read_offers_no_send(rig):
    form = rig.form()

    def broken():
        raise StoreError("unreadable")

    rig.site.episodes = broken
    page = rig.page("&send=1")
    assert "item store cannot be read" in text_of(page) and "/item/dispatch" not in page
    rig.send(form)
    assert rig.queue.asked == [] and rig.log()[-1]["outcome"] == "state-unreadable"


def test_without_the_store_the_occurrence_stays_the_time(rig):
    rig.site.episodes = None
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", rig.form()["occurrence"])


def test_a_folded_card_dismissed_beside_a_sent_reading_is_not_ended_by_the_collector(rig):
    """The collector knows of no send: it folds the sent reading in with the dismissed ones."""
    rows = [d(f"INV-10{n}", "warn", "a check") for n in range(6)]
    rig.lab.rec(SOURCE, d(ITEM_ID, "warn", "a check"), *rows)
    rig.send()
    (card,) = [c for c in facts(rig).cards if c.kind == "group"]
    now = facts(rig)
    assert len(dismiss.members(card)) == 6
    handle = dismiss.Shown(episodes=rig.store.read()[0]).handle(now, card.id, dismiss.members(card))
    fields = rig.lab.site.dismissals.fields(dismiss.DISMISS, handle, ME)
    code, _head, body = rig.post({**fields, "how": "worse", "back": "home"}, path=dismiss.DISMISS)
    assert code == 303, body
    sender, rig.lab.site.sender = rig.lab.site.sender, None  # as the collector reads the hub
    assert read(rig, "warn", *rows) == 0, "no new member joined"
    rig.lab.site.sender = sender
    assert "Dismissed (1)" in rig.now_page()
    beside = [x for x in rig.store.read()[1] if x.beside]
    assert [x.member.rsplit("/", 1)[1] for x in beside] == [ITEM_ID]
    mine = dismiss.view(rig.store, facts(rig), ME)
    assert beside[0].member not in mine.covered, "the sent reading is not dismissed"
