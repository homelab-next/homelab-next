# SPDX-License-Identifier: Apache-2.0
"""What a message of the hub says (docs/status.md, "Messages by category"): the card's words, one
message per card, nothing private and no machine form on a lock screen."""

from __future__ import annotations

import re

import pytest
from status_helpers import REGISTRY, spec
from test_hub_messages import Outbox, categorised

from homelabnext.notify import Notifier
from homelabnext.state import StateStore
from homelabnext.status import StatusHub, cli, hud, messages, products
from homelabnext.status import message_words as mw
from homelabnext.status import names as names_module
from homelabnext.status.mapping import Draft
from homelabnext.status.names import Names
from homelabnext.status.scheduler import SourceResult

PORT = 8000  # in a variable: the examples are no endpoints (tools/no_raw_endpoints.py)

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
        ctx = messages.Reading(self.hub, self.site, names=self.names).ctx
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
    assert m.body == "Scheduled jobs: backup. Open the hub."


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
    over = {m.topic for m in world.run() if m.title.startswith("Can be read again: ")}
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
        ("Cannot be read now: Scheduled jobs", "No fresh data from Scheduled jobs. Open the hub.")
    ]
    world.hub.record(SourceResult("jobs", (Draft("backup", "ok", "ran"),)))
    (over,) = [m for m in world.run() if "Scheduled jobs" in said(m)]
    assert over.title == "Can be read again: Scheduled jobs"


def test_an_unreadable_security_source_does_not_read_like_a_finding(world):
    world.hub.record(SourceResult("cases", ()))
    world.run()
    world.clock.advance(10_000)
    (m,) = [m for m in world.run() if "Findings" in said(m)]
    assert m.title == "Cannot be read now: Findings in the queue"


# ---------------------------------------------------------------- addresses, paths, errors
@pytest.mark.parametrize(
    "summary",
    [
        f"http://host-a.example.test:{PORT}/health: no answer",
        "no answer (URLError: Connection refused)",
        "[Errno 111] Connection refused",
        "/var/log/x/y.json written 0 s ago (bound 300 s)",
        "written to out/result.json 0 s ago",
        "~/state is old",
        "./run.sh failed",
        "../etc/passwd changed",
        "C:\\temp is full",
    ],
)
def test_a_sentence_with_an_address_a_path_or_an_error_is_left_out(world, summary):
    world.read("jobs", Draft("backup", "fail", summary))
    (m,) = world.run()
    assert m.body == "Scheduled jobs: backup. Open the hub."  # something to go by


@pytest.mark.parametrize(
    "title, shown",
    [
        ("https://wiki.example.test/Foo_(bar)/users/jdoe", "wiki"),
        ("(see http://wiki.example.test/a).", "(see wiki)."),
        ("file:///home/jdoe/x", None),
        ("https://jdoe:pa/ss@host.example.test/a", None),
        (f"https://jdoe:{12}/ss@host.example.test/a", None),
        ("https://jdoe:p@ss@host.example.test/x", None),
        ("https://h.example.test;x/home/jdoe", None),
    ],
)
def test_nothing_of_a_url_but_its_host_reaches_a_title(make_hub, clock, title, shown):
    site = views()
    site["words"]["sources"]["jobs"] = {"title": "Web page", "items": {"page": title}}
    world = World(make_hub(SPECS), clock, site)
    world.read("jobs", Draft("page", "fail", "no answer"))
    (m,) = world.run()
    assert m.title == (f"Web page: {shown}" if shown else "Web page: needs attention")
    assert "jdoe" not in said(m)


@pytest.mark.parametrize("summary", ["disk grows 2 %/day", "fills 3%/h", "costs 4 $/month"])
def test_a_rate_is_no_path(world, summary):
    world.read("jobs", Draft("backup", "fail", summary))
    (m,) = world.run()
    assert m.body == f"{summary}. Open the hub."


def test_words_with_a_slash_are_no_path(world):
    world.read("jobs", Draft("backup", "fail", "1/2 copies, n/a and read / write at 3 MB/s"))
    (m,) = world.run()
    assert m.body == "1/2 copies, n/a and read / write at 3 MB/s. Open the hub."


@pytest.mark.parametrize(
    "url, label",
    [
        (f"http://some-service.lab.example.test:{PORT}/health", "some-service"),
        ("https://jdoe@billing.example.test", "billing"),
        ("http://" + ADDRESS + ":8000/x", ADDRESS),
    ],
)
def test_a_url_in_a_title_is_the_name_of_its_host(make_hub, clock, url, label):
    site = views()
    site["words"]["sources"]["jobs"] = {"title": "Web page", "items": {url: url}}
    world = World(make_hub(SPECS), clock, site)
    world.read("jobs", Draft(url, "fail", "no answer"))
    (m,) = world.run()
    assert m.title == f"Web page: {label}"
    assert "://" not in said(m) and "jdoe" not in said(m)


@pytest.mark.parametrize("summary", ["/srv/x failed", ""])
def test_a_title_that_was_cut_is_told_in_full_in_the_body(make_hub, clock, summary):
    long = "the nightly copy of the second archive to the other building"
    site = views()
    site["words"]["sources"]["jobs"]["items"] = {"backup": long}
    world = World(make_hub(SPECS), clock, site)
    world.read("jobs", Draft("backup", "fail", summary or f"Scheduled jobs: {long}"))
    (m,) = world.run()
    assert len(m.title) <= 60 and m.title.endswith("...")
    assert m.body == f"Scheduled jobs: {long}. Open the hub."


def test_a_dropped_sentence_of_a_check_gives_the_criterion(make_hub, clock):
    names = Names(criteria=lambda: {"N-00": "The fast model agrees with the main one on the cards"})
    world = World(make_hub(SPECS), clock, views(), names)
    world.read("checks", Draft("N-00", "fail", "sweep: since 2026-01-01T05:22:03+00:00"))
    (m,) = world.run()
    assert m.title.startswith("Check failed: The fast model") and m.title.endswith("...")
    assert m.body == "Check: The fast model agrees with the main one on the cards. Open the hub."


# ---------------------------------------------------------------- one read per pass
@pytest.mark.parametrize("item_store, reads", [(False, 1), (True, 2)])
def test_a_pass_reads_the_hub_once_after_collecting(
    tmp_path, registry, specs, monkeypatch, item_store, reads
):
    """With the item store one more: the sweep before the reads judges what was there then."""
    hub = StatusHub(specs, StateStore(tmp_path / "state.json"))
    hub.record(SourceResult("invariants", (Draft("N-00", "fail", "it does not hold"),)))
    path = categorised(tmp_path, registry, specs)[0]
    counted = dict.fromkeys(("observations", "sources", "details", "guests", "cards"), 0)

    def count(owner, attr, name):
        real = getattr(owner, attr)

        def wrapped(*a, **k):
            counted[name] += 1
            return real(*a, **k)

        monkeypatch.setattr(owner, attr, wrapped)

    for attr in ("observations", "sources", "details"):
        count(StatusHub, attr, attr)
    count(names_module, "guest_names", "guests")
    count(hud.HudSite, "context", "cards")
    argv = [
        "collect", "--state", str(tmp_path / "state.json"), "--root", str(tmp_path),
        "--registry", str(REGISTRY), "--source", "job-runs", "--views", str(path),
        "--messages", "shadow", "--messages-shadow", str(tmp_path / "shadow.jsonl"),
        "--notify-ceiling", "red",
    ]  # fmt: skip
    if item_store:
        argv += ["--item-store", "--person-store", str(tmp_path / "p.sqlite")]
    assert cli.main(argv) == 0
    assert (tmp_path / "shadow.jsonl").read_text()
    assert counted == {
        "observations": reads,
        "sources": reads,
        "details": reads,
        "guests": 1,
        "cards": reads,
    }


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


# ---------------------------------------------------------------- unreadable, topic by topic
UNREAD = {"a1": "alarms", "a2": "alarms", "c1": "checks", "c2": "checks", "c3": "checks"}


def unread(make_hub, clock):
    site = views(**{sid: {"category": cid} for sid, cid in UNREAD.items()})
    for sid in UNREAD:
        site["words"]["sources"][sid] = {"title": f"Thing {sid}"}
    return World(make_hub([spec(sid) for sid in UNREAD]), clock, site)


def stop(world, *silent):
    """One pass in which the sources of ``silent`` were last read long ago."""
    world.clock.advance(10_000)
    for sid in UNREAD:
        if sid not in silent:
            world.read(sid, Draft("x", "ok", "fine"))
    return world.run()


def readable(world):
    for sid in UNREAD:
        world.read(sid, Draft("x", "ok", "fine"))


def test_each_topic_is_told_its_own_unreadable_sources(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    sent = {m.topic: (m.title, m.body) for m in stop(world, *UNREAD)}
    assert sent == {
        "hub-alarms": (
            "2 sources cannot be read now",
            "No fresh data from Thing a1, Thing a2. Open the hub.",
        ),
        "hub-checks": (
            "3 sources cannot be read now",
            "No fresh data from Thing c1, Thing c2, Thing c3. Open the hub.",
        ),
    }
    assert world.run() == []
    readable(world)
    assert sorted((m.topic, m.title) for m in world.run()) == [
        ("hub-alarms", "Over: 2 sources cannot be read now"),
        ("hub-checks", "Over: 3 sources cannot be read now"),
    ]


def test_a_topic_with_one_unreadable_source_names_it(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    sent = {m.topic: m.title for m in stop(world, "a1", "c1", "c2")}
    assert sent == {
        "hub-alarms": "Cannot be read now: Thing a1",
        "hub-checks": "2 sources cannot be read now",
    }


def test_dismissing_the_card_of_sources_silences_every_topic(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    world.clock.advance(10_000)
    assert world.run(muted=[f"{sid}/_source" for sid in UNREAD]) == []


def test_a_source_that_moves_to_another_topic_is_not_told_twice(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    assert len(stop(world, "a1", "a2", "c1")) == 2
    world.site["sources"]["a2"] = {"category": "checks"}
    assert world.run() == []
    # the topic it came to has its own end, without it
    world.read("c1", Draft("x", "ok", "fine"))
    assert [(m.topic, m.title) for m in world.run()] == [
        ("hub-checks", "Can be read again: Thing c1")
    ]
    world.read("a1", Draft("x", "ok", "fine"))
    assert world.run() == []
    world.read("a2", Draft("x", "ok", "fine"))
    assert [(m.topic, m.title) for m in world.run()] == [
        ("hub-alarms", "Over: 2 sources cannot be read now")
    ]


def test_who_joins_the_topic_a_source_moved_to_leaves_the_old_topic_s_words(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    assert len(stop(world, "a1", "a2", "c1")) == 2
    world.site["sources"]["a2"] = {"category": "checks"}
    assert world.run() == []
    (more,) = stop(world, "a1", "a2", "c1", "c2")
    assert (more.topic, more.title) == ("hub-checks", "3 sources cannot be read now")
    readable(world)
    assert sorted((m.topic, m.title) for m in world.run()) == [
        ("hub-alarms", "Over: 2 sources cannot be read now"),
        ("hub-checks", "Over: 3 sources cannot be read now"),
    ]


# ---------------------------------------------------------------- which thing
def things(make_hub, clock, items=None, mapping=None, **source):
    specs = [spec("disks", mapping=mapping or {"state": "status", "module": "hardware"})]
    site = views(disks={"category": "checks", **source})
    site["words"]["sources"]["disks"] = {"title": "Disks", "items": items or {}}
    return World(make_hub(specs), clock, site)


@pytest.mark.parametrize(
    "item, name",
    [("host-a/dev/sda", "sda on host-a"), ("host-a/tank", "tank on host-a"), ("vm/7", "vm 7")],
)
def test_a_thing_without_a_label_is_named_in_the_body(make_hub, clock, item, name):
    world = things(make_hub, clock)
    world.read("disks", Draft(item, "fail", "failed"))
    (m,) = world.run()
    assert (m.title, m.body) == ("Disks: needs attention", f"{name}: failed. Open the hub.")
    world.read("disks", Draft(item, "ok", "passed"))
    (over,) = world.run()
    assert over.body == f"{name}: it is over. Open the hub."


def test_a_thing_with_a_label_is_named_in_the_title(make_hub, clock):
    world = things(make_hub, clock, {"host-a/dev/sda": "the only disk of host-a"})
    world.read("disks", Draft("host-a/dev/sda", "fail", "failed"))
    (m,) = world.run()
    assert (m.title, m.body) == ("Disks: the only disk of host-a", "failed. Open the hub.")


@pytest.mark.parametrize("kw", [{"security": True}, {"category": "security"}])
def test_a_private_message_names_no_item_of_an_id(make_hub, clock, kw):
    world = things(make_hub, clock, **kw)
    world.read("disks", Draft("host-a/dev/sda", "fail", "failed"))
    (m,) = world.run()
    assert "sda" not in said(m)
    world.read("disks", Draft("host-a/dev/sda", "ok", "passed"))
    (over,) = world.run()
    assert "sda" not in said(over)


@pytest.mark.parametrize(
    "item, mapping",
    [("jdoe/notes", {"state": "status"}), ("a b/dev/sda", None)],
)
def test_an_id_that_is_no_thing_s_name_is_not_taken_apart(make_hub, clock, item, mapping):
    world = things(make_hub, clock, mapping=mapping)
    world.read("disks", Draft(item, "fail", "failed"))
    (m,) = world.run()
    assert m.body == "failed. Open the hub."


@pytest.mark.parametrize(
    "item, summary, title, body",
    [
        (
            "vm/7",
            "3d, over the 2d limit",
            "Copies: needs attention",
            "vm 7, on the first store: 3d, over the 2d limit. Open the hub.",
        ),
        (
            "nightly",
            "3d, over the 2d limit",
            "newest backup of nightly",
            "On the first store: 3d, over the 2d limit. Open the hub.",
        ),
        (
            "nightly",
            "no backup copy exists yet",
            "newest backup of nightly",
            "no backup copy exists yet on the first store. Open the hub.",
        ),
    ],
)
def test_two_copies_of_one_thing_say_where_each_is(make_hub, clock, item, summary, title, body):
    mapping = {"builtin": "backup-snapshot-age", "module": "backups"}
    specs = [spec("copies", mapping=mapping)]
    site = views(copies={"category": "checks"})
    site["words"]["sources"]["copies"] = {"title": "Copies", "place": "on the first store"}
    world = World(make_hub(specs), clock, site)
    world.read("copies", Draft(item, "fail", summary))
    (m,) = world.run()
    assert (m.title, m.body) == (title, body)


# ---------------------------------------------------------------- alone, folded, alone again
def disks(*numbers, state="fail"):
    return [Draft(f"host-a/dev/sd{n}", state, "failed") for n in numbers]


def test_one_told_alone_then_folded_ends_without_a_name(make_hub, clock):
    world = things(make_hub, clock)
    world.read("disks", *disks("a"))
    (alone,) = world.run()
    assert alone.body == "sda on host-a: failed. Open the hub."
    world.read("disks", *disks(*"abcdef"))
    (more,) = world.run()
    assert more.title == "Disks: 6 need attention"
    world.read("disks", *disks(*"abcdef", state="ok"))
    (over,) = world.run()
    assert (over.title, over.body) == (
        "Over: Disks: 6 need attention",
        "It is over. Open the hub.",
    )


@pytest.mark.parametrize("left", ["a", "f"])
def test_a_folded_card_that_shrinks_to_one_ends_without_a_name(make_hub, clock, left):
    world = things(make_hub, clock)
    world.read("disks", *disks(*"abcdef"))
    assert len(world.run()) == 1
    others = [n for n in "abcdef" if n != left]
    world.read("disks", *disks(left), *disks(*others, state="ok"))
    assert world.run() == []
    world.read("disks", *disks(*"abcdef", state="ok"))
    (over,) = world.run()
    assert (over.title, over.body) == (
        "Over: Disks: 6 need attention",
        "It is over. Open the hub.",
    )


def test_one_source_told_alone_then_folded_ends_as_the_card(make_hub, clock):
    world = unread(make_hub, clock)
    readable(world)
    (alone,) = stop(world, "c1")
    assert alone.title == "Cannot be read now: Thing c1"
    (more,) = stop(world, "c1", "c2", "c3")
    assert more.title == "3 sources cannot be read now"
    readable(world)
    (over,) = world.run()
    assert (over.title, over.body) == (
        "Over: 3 sources cannot be read now",
        "It is over. Open the hub.",
    )


@pytest.mark.parametrize("left", ["c1", "c3"])
def test_folded_sources_that_shrink_to_one_end_as_the_card(make_hub, clock, left):
    world = unread(make_hub, clock)
    readable(world)
    assert len(stop(world, "c1", "c2", "c3")) == 1
    assert stop(world, left) == []
    readable(world)
    (over,) = world.run()
    assert (over.title, over.body) == (
        "Over: 3 sources cannot be read now",
        "It is over. Open the hub.",
    )


# ---------------------------------------------------------------- a folded card's things
@pytest.mark.parametrize(
    "items, body",
    [
        (
            [f"host-a/dev/sd{n}" for n in "abcdef"],
            "sda, sdb, sdc on host-a and 3 more. Open the hub.",
        ),
        (
            [f"host-{n}/tank" for n in "abcdef"],
            "tank on host-a, tank on host-b, tank on host-c and 3 more. Open the hub.",
        ),
        ([f"odd one/{n}" for n in range(6)], "Open the hub."),
    ],
)
def test_a_folded_card_names_its_first_things(make_hub, clock, items, body):
    world = things(make_hub, clock)
    world.read("disks", *[Draft(item, "fail", "failed") for item in items])
    (m,) = world.run()
    assert (m.title, m.body) == ("Disks: 6 need attention", body)


# ---------------------------------------------------------------- the names the hub knows
def guests(make_hub, clock, name, items=None):
    """13 guests fail; the hub knows all but the fourth, so the card's own sentence holds an id
    and is not sent: the message names the first three."""
    names = Names(guests={130 + n: name(n) for n in range(13) if n != 3})
    world = things(make_hub, clock, items, mapping={"state": "status", "module": "backups"})
    world.names = names
    world.read("disks", *[Draft(f"vm/{130 + n}", "fail", "failed") for n in range(13)])
    (m,) = world.run()
    return m


def test_a_folded_card_calls_its_things_by_the_names_the_hub_knows(make_hub, clock):
    m = guests(make_hub, clock, lambda n: f"guest-{n}")
    assert m.body == "guest-0, guest-1, guest-2 and 10 more. Open the hub."


def test_the_lab_s_word_for_a_thing_goes_before_its_guest_name(make_hub, clock):
    said = {"vm/130": "the mail server"}
    m = guests(make_hub, clock, lambda n: f"guest-{n}", items=said)
    assert m.body == "the mail server, guest-1, guest-2 and 10 more. Open the hub."


@pytest.mark.parametrize("width, shown", [(48, 3), (60, 2), (90, 1), (200, 0)])
def test_names_that_do_not_fit_are_left_out_and_counted(make_hub, clock, width, shown):
    def name(n):
        return f"g{n}-".ljust(width, "x")

    m = guests(make_hub, clock, name)
    assert len(m.body) <= mw.BODY_MAX
    listed = ", ".join(name(n) for n in range(shown))
    assert m.body == (f"{listed} and {13 - shown} more. Open the hub." if shown else mw.WHERE)
    assert m.title == "Disks: 13 need attention"


def test_a_thing_on_a_known_address_is_named_as_on_its_host(make_hub, clock):
    world = things(make_hub, clock)
    world.names = Names(hosts={ADDRESS: "host-b"})
    # the guests have no name, so the card's own sentence holds an id and is not sent
    ids = [f"{ADDRESS}/dev/sd{n}" for n in "abc"] + ["vm/7", "vm/8", "vm/9"]
    world.read("disks", *[Draft(item, "fail", "failed") for item in ids])
    (m,) = world.run()
    assert m.body == "sda, sdb, sdc on host-b and 3 more. Open the hub."


def test_a_thing_that_is_only_a_known_address_has_the_host_s_name(make_hub, clock):
    world = things(make_hub, clock)
    world.names = Names(hosts={ADDRESS: "host-b"})
    ids = [f"{ADDRESS}:9100", "vm/7", "vm/8", "vm/9", "vm/10", "vm/11"]
    world.read("disks", *[Draft(item, "fail", "failed") for item in ids])
    (m,) = world.run()
    assert m.body == "host-b, vm 10, vm 11 and 3 more. Open the hub."


def test_two_sources_that_copy_one_guest_name_it_once(make_hub, clock):
    mapping = {"builtin": "backup-snapshot-age", "module": "backups"}
    specs = [spec(sid, mapping=mapping) for sid in ("copies-a", "copies-b")]
    site = views(**{s.id: {"category": "checks"} for s in specs})
    names = Names(guests={130 + n: f"guest-{n}" for n in range(8) if n != 3})
    world = World(make_hub(specs), clock, site, names)
    for s in specs:
        drafts = [Draft(f"vm/{130 + n}", "fail", "3d, over the 2d limit") for n in range(8)]
        world.read(s.id, *drafts)
    (m,) = world.run()
    assert m.title.startswith("8 machines")
    assert m.body == "guest-0, guest-1, guest-2 and 5 more. Open the hub."


def test_another_module_s_card_is_not_named_by_titles(make_hub, clock):
    """A check's title says what should hold: listed, it reads as if all were well."""
    items = [f"N-0{n}" for n in range(6)]
    names = Names(criteria=lambda: {i: f"Widget {i} is painted" for i in items})
    world = things(make_hub, clock, mapping={"state": "status", "module": "checks"})
    world.names = names
    world.read("disks", *[Draft(i, "fail", "failed") for i in items])
    (m,) = world.run()
    assert "painted" not in m.body
