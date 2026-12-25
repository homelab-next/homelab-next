# SPDX-License-Identifier: Apache-2.0
"""What a message of the hub says (docs/status.md, "Messages by category"): the card's words, one
message per card, nothing private and no machine form on a lock screen."""

from __future__ import annotations

import re

import pytest
from status_helpers import spec
from test_hub_messages import Outbox, categorised

from homelabnext.notify import Notifier
from homelabnext.status import hud, messages, products
from homelabnext.status import message_words as mw
from homelabnext.status.mapping import Draft
from homelabnext.status.names import Names
from homelabnext.status.scheduler import SourceResult

SPECS = [
    spec("cases"),
    spec("alerts", mapping={"builtin": products.ALERTS_BUILTIN}),
    spec("checks", mapping={"builtin": "invariants-results"}),
    spec("jobs"),
]
ADDRESS = ".".join(("192", "0", "2", "7"))  # documentation range
PATH = "c:\\users\\jdoe\\documents\\notes.txt"
ISO = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d")
#: what no title and no body holds, whatever its source says
MACHINE = ("want eq", "[exit", "\n", "some_metric_name")


def views(**sources):
    return {
        "messages": {
            "change_category": "alarms",
            "categories": {
                "alarms": {"title": "Alarms", "level": "loud"},
                "security": {"title": "Security alerts", "level": "loud"},
                "checks": {"title": "Checks", "level": "quiet"},
            },
        },
        "sources": {
            "cases": {"category": "security"},
            "alerts": {"category": "alarms", "security": False},
            "checks": {"category": "checks"},
            "jobs": {"category": "checks"},
            **sources,
        },
        "words": {
            "sources": {
                "cases": {
                    "title": "Findings in the queue",
                    "means": "new finding that waits for a look",
                },
                "alerts": {"title": "Rules that fire"},
                "checks": {"title": "Site checks"},
                "jobs": {"title": "Scheduled jobs"},
            }
        },
    }


class World:
    def __init__(self, hub, clock, site, names=None):
        self.hub, self.clock, self.site, self.names = hub, clock, site, names
        self.out = Outbox()
        self.notifier = Notifier(self.out, hub.store, clock=clock, namespace="messages")

    def read(self, sid, *drafts):
        self.hub.record(SourceResult(sid, tuple(drafts)))

    def run(self, muted=()):
        before = len(self.out.sent)
        messages.send(self.hub, self.site, self.notifier, (), muted=muted, names=self.names)
        return self.out.sent[before:]

    def cards(self):
        ctx = messages.cards_context(self.hub, self.site, self.clock(), self.names)
        return [c for c in hud.items(ctx) if c.kind != "source"]


@pytest.fixture
def world(make_hub, clock):
    return World(make_hub(SPECS), clock, views())


def found(n, state="fail", **details):
    return Draft(
        f"Finding-{n}:-{PATH}", state, f"Watched file {n} changed: {PATH}", details=details
    )


def said(message):
    return f"{message.title}\n{message.body}"


# ---------------------------------------------------------------- the card's words
def test_the_title_and_the_sentence_are_the_card_s(world):
    world.read("jobs", Draft("backup", "fail", "the run failed"))
    (card,) = world.cards()
    (m,) = world.run()
    assert m.title == card.title == "Scheduled jobs: backup"
    assert m.body == "the run failed. Open the hub."


def test_a_check_is_told_in_the_words_of_what_is_broken(make_hub, clock):
    names = Names(
        criteria=lambda: {"N-00": "Every widget is painted"},
        broken=lambda: {"N-00": "{n} widget(s) without paint"},
    )
    world = World(make_hub(SPECS), clock, views(), names)
    raw = "fail at 2026-01-01T00:08:03+00:00: max(some_metric_name) = 4 (want eq 0)"
    world.read("checks", Draft("N-00", "fail", raw))
    (card,) = world.cards()
    (m,) = world.run()
    assert m.title == card.title == "4 widgets without paint"
    assert m.body == "Check: Every widget is painted. Open the hub."


@pytest.mark.parametrize(
    "summary",
    [
        "[exit 1] sweep: card said open since 2026-01-01T05:22:03.37+00:00",
        "max(some_metric_name) = 4 (want eq 0) and more",
        "some_metric_name{job=1} fired",
        'answered {"result": "no"}',
    ],
)
def test_a_machine_form_is_left_out_of_the_sentence(world, summary):
    world.read("jobs", Draft("backup", "fail", summary))
    (m,) = world.run()
    assert m.body == "Open the hub."


def test_no_item_key_in_a_title_or_a_body(world):
    world.read("jobs", Draft("vm/101", "fail", "vm/101: no copy"))
    (m,) = world.run()
    assert "vm/101" not in said(m) and "jobs/" not in said(m)
    assert m.title == "Scheduled jobs: needs attention"


def test_text_from_outside_has_no_control_or_bidi_mark_and_is_cut_at_a_word(world):
    world.read("jobs", Draft("backup", "fail", "the\x07 run\u202e failed\n" + "badly " * 60))
    (m,) = world.run()
    assert not re.search("[\x00-\x1f\u202e]", m.title + m.body)
    assert m.body.startswith("the run failed badly ")
    assert len(m.body) <= 180 and m.body.endswith("badly... Open the hub.")
    assert mw.clip("word " * 30, 60) == "word " * 10 + "word..." and len("word " * 11) < 60
    assert len(mw.clip("x" * 200, 60)) <= 60


# ---------------------------------------------------------------- one message per card
def test_seven_alerts_on_one_card_are_one_message(world):
    world.read("cases", *[found(n) for n in range(7)])
    (card,) = world.cards()
    (m,) = world.run()
    assert m.title == card.title == "Findings in the queue: 7 need attention"
    assert world.run() == []


def test_who_joins_a_card_later_is_one_more_message_and_who_leaves_none(world):
    world.read("cases", *[found(n) for n in range(7)])
    assert len(world.run()) == 1
    world.read("cases", *[found(n) for n in range(10)])
    (m,) = world.run()
    assert m.title.endswith(": 10 need attention")
    world.read("cases", *[found(n) for n in range(1, 10)])
    assert world.run() == []
    # the card falls apart into single cards: still nothing, and one message when all are over
    world.read("cases", *[found(n) for n in range(8, 10)])
    assert world.run() == []
    world.read("cases", found(9))
    assert world.run() == []
    world.read("cases")
    (over,) = world.run()
    assert over.title == "Over: Findings in the queue: 10 need attention"
    assert over.body == "It is no longer reported. Open the hub."
    assert world.run() == []


def test_who_was_told_alone_and_is_folded_later_is_over_with_the_card(world):
    world.read("cases", found(0))
    assert len(world.run()) == 1
    world.read("cases", found(0), found(1))
    assert len(world.run()) == 1
    world.read("cases", *[found(n) for n in range(7)])
    assert len(world.run()) == 1
    world.read("cases", found(1))
    assert world.run() == []
    world.read("cases")
    (over,) = world.run()
    assert over.title.startswith("Over: ")


def test_a_card_of_two_categories_is_told_to_both(make_hub, clock):
    world = World(make_hub(SPECS), clock, views(jobs={"category": "alarms"}))
    for sid in ("jobs", "checks"):
        world.read(sid, Draft("backup", "ok", "ran"))
    world.run()
    clock.advance(10_000)
    sent = [m for m in world.run() if m.topic in ("hub-alarms", "hub-checks")]
    assert {m.topic for m in sent} >= {"hub-alarms", "hub-checks"}
    for sid in ("jobs", "checks"):
        world.read(sid, Draft("backup", "ok", "ran"))
    over = {m.topic for m in world.run() if m.title.startswith("Over")}
    assert over >= {"hub-alarms", "hub-checks"}


def test_no_item_key_of_any_member_of_a_folded_card(world):
    # the first member is a plain word; the card's sentence names the others too
    ids = [Draft(f"vm/{n}", "fail", "no copy") for n in range(101, 108)]
    world.read("jobs", Draft("backup", "fail", "no copy"), *ids)
    (m,) = world.run()
    assert "vm/" not in m.title + m.body


def test_a_member_that_is_back_is_told_again(world):
    world.read("cases", *[found(n) for n in range(7)])
    world.run()
    world.read("cases", *[found(n) for n in range(6)])
    assert world.run() == []
    world.read("cases", *[found(n) for n in range(7)])
    assert len(world.run()) == 1


def test_what_was_told_before_there_were_cards_is_not_told_again(world):
    world.read("cases", *[found(n) for n in range(7)])
    for n in range(7):  # the records as the hub wrote them before: one per member, no card
        world.notifier.store.put(
            f"messages/hub-message/cases/svc-a/Finding-{n}:-{PATH}",
            {"state": "problem", "title": "Status item needs attention", "topic": "hub-security"},
        )
    assert world.run() == []
    world.read("cases")
    (over,) = world.run()
    assert over.title == "Over: Findings in the queue: 7 need attention"


def test_a_message_that_could_not_go_is_tried_again(world):
    world.read("cases", *[found(n) for n in range(7)])
    world.out.down = True
    with pytest.raises(OSError):
        world.run()
    world.out.down = False
    assert len(world.run()) == 1
    assert world.run() == []


def test_a_card_everybody_dismissed_says_nothing(world):
    world.read("cases", *[found(n) for n in range(7)])
    keys = [f"cases/svc-a/Finding-{n}:-{PATH}" for n in range(7)]
    assert world.run(muted=keys) == []
    assert len(world.run(muted=keys[:2])) == 1


# ---------------------------------------------------------------- nothing private
def test_a_security_message_has_the_lab_s_words_and_the_machine_and_nothing_else(world):
    world.read(
        "cases",
        found(0, host="desk-01", account="NT\\jdoe", address=ADDRESS, process="x.exe"),
    )
    (m,) = world.run()
    assert m.title == "Findings in the queue"
    assert m.body == "New finding that waits for a look on desk-01. Open the hub."


@pytest.mark.parametrize("host", [PATH, ADDRESS, "jdoe@desk-01", "two words"])
def test_a_machine_that_is_no_host_name_is_not_named(world, host):
    world.read("cases", found(0, host=host))
    (m,) = world.run()
    assert m.body == "New finding that waits for a look. Open the hub."


def test_one_security_member_makes_a_security_card(make_hub, clock):
    """A security finding by the source's ``security`` word, in another category."""
    world = World(make_hub(SPECS), clock, views(jobs={"category": "checks", "security": ["login"]}))
    drafts = [Draft(f"job{n}", "fail", f"failed on {PATH}") for n in range(6)]
    world.read("jobs", *drafts, Draft("login", "fail", f"failed on {PATH}"))
    (m,) = world.run()
    assert PATH not in said(m)
    assert m.title == "Scheduled jobs: 7 need attention"
    assert m.body == "Open the hub."


def test_an_alert_that_is_a_security_finding_is_named_by_its_rule(make_hub, clock):
    world = World(make_hub(SPECS), clock, views(alerts={"category": "alarms", "security": True}))
    world.read("alerts", Draft("NewSighting:/home/jdoe", "fail", f"jdoe opened {PATH}"))
    (m,) = world.run()
    assert (m.title, m.body) == ("New sighting", "Open the hub.")


def test_a_source_that_cannot_be_read_is_named_without_its_error(world):
    world.hub.record(SourceResult("jobs", (Draft("backup", "ok", "ran"),)))
    world.run()
    world.clock.advance(10_000)
    sent = [m for m in world.run() if "Scheduled jobs" in said(m)]
    assert [(m.title, m.body) for m in sent] == [
        ("Scheduled jobs", "No fresh data from Scheduled jobs. Open the hub.")
    ]


# ---------------------------------------------------------------- every source of the example site
@pytest.mark.parametrize("every_source_is_security", [False, True])
def test_no_source_of_the_example_site_sends_a_forbidden_shape(
    tmp_path, registry, specs, make_hub, clock, every_source_is_security
):
    site = categorised(tmp_path, registry, specs)[1]
    if every_source_is_security:
        for entry in site["sources"].values():
            entry["category"] = "security"
    world = World(make_hub(specs), clock, site)
    items = ["N-00", "vm/101", "DiskFull:db1", "timer:scan/run@host-a", PATH]
    wrong = "fail at 2026-01-01T00:08:03+00:00: [exit 1]\nmax(some_metric_name) = 4 (want eq 0)"
    for s in specs:
        world.read(s.id, *[Draft(i, "fail", f"{i}: {wrong} {PATH}") for i in items[:2]])
    first = world.run()
    for s in specs:
        world.read(s.id, *[Draft(i, "fail", f"{i} {wrong}") for i in items])
    later = world.run()
    clock.advance(10**6)
    stale = world.run()
    assert first and later and stale
    for m in (*first, *later, *stale):
        text = said(m)
        assert len(m.title) <= 60 and len(m.body) <= 180
        assert not ISO.search(text) and not any(x in m.title + m.body for x in MACHINE), text
        for s in specs:
            for item in items:
                assert f"{s.id}/{s.module}/{item}" not in text
        for item in ("N-00", "vm/101", "timer:scan/run@host-a"):
            assert item not in text, text
        if every_source_is_security:
            assert "jdoe" not in text and "\\" not in text and "/" not in text, text


# ---------------------------------------------------------------- without categories
def test_without_the_messages_block_nothing_changes(world, clock):
    world.read("jobs", Draft("backup", "fail", f"max(some_metric_name) = 4 (want eq 0) {PATH}"))
    world.site = {k: v for k, v in world.site.items() if k != "messages"}
    assert world.run() == []
    assert not [k for k in world.hub.store.items() if k.startswith("messages")]
    out = Outbox()
    world.hub.notify(Notifier(out, world.hub.store, clock=clock))
    (m,) = out.sent
    assert (m.title, m.body, m.level, m.tags) == (
        "Status item needs attention",
        f"svc-a/backup is fail: max(some_metric_name) = 4 (want eq 0) {PATH}",
        "crit",
        ("status", "svc-a"),
    )
    assert world.hub.store.get(f"notify/{m.key}")["title"] == m.title
