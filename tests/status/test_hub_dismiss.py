# SPDX-License-Identifier: Apache-2.0
"""Dismiss and Undo (ADR-0065 decisions 3 and 4): the item store, every end of a dismissal, what a
person's pages say, the two writes and what they refuse.  Synthetic data only."""

from __future__ import annotations

import json
import multiprocessing
import re
import urllib.parse

import pytest
import test_app_script
from agent_helpers import front_door, request
from status_helpers import REGISTRY, T0, VIEWS, spec
from test_app import BOTH, Rig
from test_approvals import APPROVER, KEY, SETTINGS, VIEWER, FakeBroker
from test_hub_messages import categorised
from test_hud import Lab, d, section, text_of

from homelabnext.agent.schemas import schema_errors
from homelabnext.notify import Notifier
from homelabnext.state import StateStore
from homelabnext.status import cli, dismiss, door, messages
from homelabnext.status import hud as H
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.dismiss import DismissSite, Facts, muted, security, sweep
from homelabnext.status.hud_store import Dismissal, HudStore, Thing, ended, item_id
from homelabnext.status.person_store import PersonStore, Settings, StoreError

FLOW = "dataflow-status"  # warns at 10000, fails at 100000: a step is 22500
ALERTS = "metrics-alerts"  # lists only what is wrong
TARGETS = "metrics-targets"
STEP = 22500
ME, OTHER = "operator", "second"
FORM = "application/x-www-form-urlencoded"
FD_SECOND = {**APPROVER, "X-Auth-Request-Preferred-Username": OTHER}


class World:
    """The hub over the example registry with an item store; a *pass* is a read of a source."""

    def __init__(self, tmp_path):
        self.lab = Lab(tmp_path)
        self.store = HudStore(tmp_path / "person.sqlite", clock=self.lab.clock)
        fd = front_door(tmp_path)
        self.approvals = ApprovalsSite(FakeBroker(), SETTINGS, fd, clock=self.lab.clock, key=KEY)
        self.site = DismissSite(self.approvals, self.store, self.lab.site, self.lab.views)
        self.lab.site.dismissals = self.site

    def facts(self):
        return Facts(self.lab.views, self.lab.site.context(self.lab.doc()))

    def collect(self):
        return sweep(self.store, self.facts())

    def read(self, source, *drafts, error=None):
        """A minute later the source is read, and the collector runs."""
        self.lab.clock.t += 60
        self.lab.rec(source, *drafts, error=error)
        return self.collect()

    def flow(self, state="warn", value=20000, name="flow-a"):
        return self.read(FLOW, d(name, state, "items wait", value=value))

    def card(self, needle):
        (card,) = [c for c in self.facts().cards if needle in c.key]
        return card

    def dismiss(self, needle, how="worse", actor=ME):
        facts = self.facts()
        card = self.card(needle)
        of = dismiss.members(card)
        assert facts.dismissable(of)
        now = self.lab.clock.t
        self.store.dismiss(
            actor,
            card.id,
            [facts.thing(m) for m in of],
            {m.split("/")[0]: str(facts.sources[m.split("/")[0]].get("last_ok")) for m in of},
            how=how,
            until=dismiss.stamp(now + dismiss.CHOICES[how][0]),
            tap=f"tap-{actor}-{needle}-{now}",
        )
        return card

    def shown(self, actor=ME):
        return dismiss.view(self.store, self.facts(), actor)

    def hidden(self, actor=ME):
        """The titles of the cards off this person's lists."""
        return sorted(m.card.title for m in self.shown(actor).hidden.values())

    def open_rows(self):
        return self.store.read()[1]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


# ---------------------------------------------------------------- it ends
def test_a_dismissed_card_is_off_the_persons_list_and_nobody_elses(world):
    world.flow()
    world.dismiss("flow-a")
    assert len(world.hidden(ME)) == 1 and world.hidden(OTHER) == []
    world.dismiss("flow-a", actor=OTHER)
    assert len(world.hidden(OTHER)) == 1
    assert len(world.open_rows()) == 2


def test_a_worse_state_ends_it_and_a_better_one_does_not(world):
    world.flow("fail", 150000)
    world.dismiss("flow-a")
    world.flow("warn", 20000)
    assert world.hidden()
    world.flow("ok", 5)
    world.flow("warn", 20000)
    assert world.shown().covered  # the same occurrence
    world.flow("fail", 20000)
    assert world.hidden()  # no worse than at the dismissal


def test_warn_to_fail_brings_it_back(world):
    world.flow("warn")
    world.dismiss("flow-a")
    assert world.flow("fail", 20001) == 1
    assert world.hidden() == [] and world.open_rows() == []


@pytest.mark.parametrize("value, back", [(20000 + STEP - 1, False), (20000 + STEP, True)])
def test_a_value_one_whole_step_further_from_good_ends_it(world, value, back):
    world.flow("warn", 20000)
    world.dismiss("flow-a")
    world.flow("warn", value)
    assert (world.hidden() == []) is back


def test_a_value_that_moved_toward_good_never_ends_it(world):
    world.flow("warn", 90000)
    world.dismiss("flow-a")
    world.flow("warn", 90000 - 2 * STEP)
    assert world.hidden()


@pytest.mark.parametrize(
    "below, value, back",
    [
        (True, 80.0 - 2.5 + 0.1, False),
        (True, 80.0 - 2.5, True),
        (True, 80.0 + 50, False),
        (False, 80.0 + 2.5 - 0.1, False),
        (False, 80.0 + 2.5, True),
        (False, 80.0 - 50, False),
    ],
)
def test_the_step_counts_in_the_direction_of_the_limit(below, value, back):
    was = Dismissal("t", ME, "m", "c", False, 1, "warn", 80.0, 2.5, below, "worse", "", "")
    why = ended(was, Thing("m", "warn", value=value), 1, "2026-01-01T00:00:00Z")
    assert (why is not None) is back


@pytest.mark.parametrize(
    "thresholds, step, below",
    [
        ({"warn": 10, "fail": 30}, 5.0, False),
        ({"warn": 30, "fail": 10, "direction": "below"}, 5.0, True),
        ({"fail": 50}, 5.0, False),
        ({"warn": 40, "direction": "below"}, 4.0, True),
        ({"fail": 0, "direction": "below"}, None, True),
        ({}, None, False),
    ],
)
def test_the_step_is_a_quarter_of_the_gap_or_a_tenth_of_the_only_limit(
    world, thresholds, step, below
):
    one = spec("probe", mapping={"thresholds": thresholds} if thresholds else {})
    ctx = H.Ctx(
        [{"source": "probe", "module": one.module, "item": "a", "state": "warn", "value": 1}],
        [{"id": "probe", "state": "ok", "last_ok": "2026-01-01T00:00:00Z"}],
        {"probe": one},
        {},
        T0,
    )
    thing = Facts({}, ctx).thing(f"probe/{one.module}/a")
    assert (thing.step, thing.below) == (step, below)


@pytest.mark.parametrize("how, lasts", [("worse", 7 * 86400), ("1d", 86400)])
def test_a_dismissal_with_a_time_ends_with_it(world, how, lasts):
    world.flow()
    world.dismiss("flow-a", how)
    start = world.lab.clock.t
    world.lab.clock.t = start + lasts - 1
    world.lab.rec(FLOW, d("flow-a", "warn", "x", value=20000))
    assert world.hidden()
    world.lab.clock.t = start + lasts
    assert world.hidden() == []  # worked out as the page is read: nothing was written
    assert world.open_rows()
    assert world.collect() == 1 and world.open_rows() == []


@pytest.mark.parametrize("state", ["warn", "fail"])
def test_becoming_unreadable_ends_it_even_for_a_red_item(world, state):
    world.flow(state)
    world.dismiss("flow-a")
    member = f"{FLOW}/dataflow/flow-a"
    assert member in world.shown().covered
    world.lab.clock.t += 3600
    assert world.facts().thing(member).state == "stale"
    assert member not in world.shown().covered


def test_an_item_dismissed_while_unreadable_comes_back_when_it_reads_bad_again(world):
    world.flow("warn")
    world.lab.clock.t += 86400
    facts = world.facts()
    member = f"{FLOW}/dataflow/flow-a"
    assert facts.thing(member).state == "stale"
    world.store.dismiss(
        ME, "c" * 16, [facts.thing(member)], {}, how="worse",
        until=dismiss.stamp(world.lab.clock.t + 86400), tap="t",
    )  # fmt: skip
    assert member in world.shown().covered
    world.flow("warn")  # yellow is not "worse" than unreadable, but the state changed
    assert member not in world.shown().covered


def test_a_new_occurrence_needs_three_passes_of_ok(world):
    world.flow()
    world.dismiss("flow-a")
    for _ in range(2):
        world.flow("ok", 1)
    world.flow()
    assert world.hidden(), "two passes keep the occurrence"
    for _ in range(3):
        world.flow("ok", 1)
    world.flow()
    assert world.hidden() == [], "three passes end it"


def test_a_run_of_the_collector_without_a_new_read_is_no_pass(world):
    world.flow()
    world.dismiss("flow-a")
    world.flow("ok", 1)
    for _ in range(10):
        world.lab.clock.t += 1
        world.collect()
    world.flow()
    assert world.hidden()


def test_a_source_that_lists_only_what_is_wrong_counts_reads_without_the_item(world):
    """The record of an item such a source drops is deleted: the store lives through that."""
    world.lab.views["words"] = {"sources": {}}
    world.lab.views["sources"][ALERTS]["security"] = False
    alert = d("DiskFull:node-a", "warn", "disk is filling")
    world.read(ALERTS, alert)
    world.dismiss("DiskFull")
    for _ in range(2):
        world.read(ALERTS)
    world.read(ALERTS, alert)
    assert world.hidden(), "gone for two reads that worked: the same occurrence"
    world.read(ALERTS)
    for _ in range(5):
        world.read(ALERTS, error="timeout")  # a read that failed is no pass
    world.read(ALERTS, alert)
    assert world.hidden()
    for _ in range(3):
        world.read(ALERTS)
    world.read(ALERTS, alert)
    assert world.hidden() == []


@pytest.mark.parametrize("after", ["fail", "warn"])
def test_a_source_that_goes_stale_brings_the_item_back_for_good(world, after):
    world.flow("warn")
    world.dismiss("flow-a")
    world.lab.clock.t += 86400
    facts = world.facts()
    assert facts.thing(dismiss.members(world.card(FLOW))[0]).state == "stale"
    assert world.hidden() == []
    assert world.open_rows(), "a page writes nothing"
    assert world.collect() == 1
    world.flow(after)
    assert world.hidden() == [], "one dismissal returns an item at most once"


def test_an_item_that_was_already_stale_comes_back_when_its_state_changes(world):
    world.flow("warn")
    world.lab.clock.t += 86400
    world.collect()
    (card,) = [c for c in world.facts().cards if c.kind == "source" and c.of == (FLOW,)]
    assert card.state == "stale"
    facts = world.facts()
    world.store.dismiss(
        ME, card.id, [facts.thing(f"{FLOW}/_source")], {}, how="worse", until="", tap="t"
    )
    assert world.hidden()
    world.lab.clock.t += 86400
    assert world.collect() == 0 and world.hidden(), "still stale: still dismissed"


def test_a_return_is_written_once_and_cannot_flap(world):
    world.flow("warn", 20000)
    world.dismiss("flow-a")
    assert world.flow("warn", 20000 + STEP) == 1
    assert world.flow("warn", 20000) == 0
    assert world.hidden() == []


# ---------------------------------------------------------------- a folded card
def nodes(world, names, state="warn"):
    return world.read(FLOW, *(d(n, state, f"{n} waits", value=20000) for n in names))


def test_a_folded_card_is_dismissed_as_what_it_stands_for(world):
    six = [f"flow-{n}" for n in "abcdef"]
    nodes(world, six)
    group = world.card("_group")
    assert len(group.of) == 6
    world.dismiss("_group")
    assert len(world.open_rows()) == 6 and world.hidden()
    nodes(world, six[:5])  # one is gone: the five stand alone and are still dismissed
    assert len(world.hidden()) == 5


def test_a_new_member_brings_a_folded_card_back_and_uses_the_dismissal_up(world):
    six = [f"flow-{n}" for n in "abcdef"]
    nodes(world, six)
    world.dismiss("_group")
    assert nodes(world, [*six, "flow-g"]) == 1
    assert world.hidden() == [] and world.open_rows() == []
    nodes(world, six)
    assert world.hidden() == []


def test_the_page_of_one_reading_of_a_folded_card_offers_no_dismiss_of_its_own(world):
    six = [f"flow-{n}" for n in "abcdef"]
    nodes(world, six)
    assert world.facts().reading_card(f"{FLOW}/dataflow/flow-a") is None
    nodes(world, six[:2])
    assert world.facts().reading_card(f"{FLOW}/dataflow/flow-a")


def test_a_source_marked_security_later_returns_its_dismissals(world):
    world.flow()
    world.dismiss("flow-a")
    world.lab.views.setdefault("sources", {})[FLOW] = {"security": True}
    assert world.hidden() == []
    assert world.collect() == 1 and muted(world.store, world.facts()) == set()


@pytest.mark.parametrize("waiting", [0, 2])
def test_dismissing_never_says_that_nothing_waits(world, waiting):
    world.lab.site.waiting = lambda: waiting
    world.flow("fail", 150000)
    world.dismiss("flow-a")
    calm = world.lab.site.homepage(world.lab.doc(), ME).calm["now"]
    if waiting:
        assert calm.startswith("No reading needs you right now. Decisions:")
        assert calm.endswith("1 dismissed.") and "Nothing else" not in calm
    else:
        assert calm == "Nothing else needs you right now: 1 dismissed."


# ---------------------------------------------------------------- a count, an age
def checked(world, n):
    return world.read("invariants", d("INV-001", "fail", f"fail: probe = {n} (want eq 0)"))


def test_one_more_of_what_a_check_counts_ends_it_and_fewer_do_not(world):
    checked(world, 4)
    world.dismiss("INV-001")
    checked(world, 4)
    checked(world, 3)
    assert world.hidden()
    assert checked(world, 5) == 1 and world.hidden() == []


@pytest.mark.parametrize(
    "text", ["fail: probe = 90 (want max 60)", "fail: probe = 9 (want eq 1)", "3 things wrong"]
)
def test_only_a_count_of_what_is_wrong_is_taken_as_a_value(text):
    assert H.W.found_wrong(text) is None


def test_an_age_that_grows_keeps_the_dismissal_and_a_measure_does_not(world):
    one = spec("probe", mapping={"thresholds": {"warn": 1800, "fail": 3600}})
    row = {"source": "probe", "module": one.module, "item": "a", "state": "warn", "value": 1900}
    src = [{"id": "probe", "state": "ok", "last_ok": "2026-01-01T00:00:00Z"}]
    for unit, step in (("seconds", None), ("count", 450.0)):
        thing = Facts({}, H.Ctx([row], src, {"probe": one}, {"probe": unit}, T0)).thing(
            f"probe/{one.module}/a"
        )
        assert thing.step == step, unit
    was = Dismissal("t", ME, "m", "c", False, 1, "warn", 1900.0, None, False, "worse", "", "")
    assert ended(was, Thing("m", "warn", value=86400.0), 1, "2026-01-01T00:00:00Z") is None


@pytest.mark.parametrize("item", ["Sighting", "Sighting:node-a", "Sighting@0123abcd"])
def test_a_named_alert_has_no_dismiss_and_the_others_keep_theirs(world, item):
    world.lab.views["sources"] = {ALERTS: {"security": ["Sighting"]}}
    world.read(ALERTS, d(item, "warn", "found"), d("SightingOld:node-a", "warn", "full"))
    facts = world.facts()
    module = next(s for s in world.lab.specs if s.id == ALERTS).module
    assert not facts.dismissable((f"{ALERTS}/{module}/{item}",))
    other = f"{ALERTS}/{module}/SightingOld:node-a"
    assert facts.dismissable((other,))
    # a folded card with one such member has none
    assert not facts.dismissable((other, f"{ALERTS}/{module}/{item}"))


def test_a_name_added_later_returns_the_dismissals(world):
    world.lab.views["sources"] = {ALERTS: {"security": False}}
    world.read(ALERTS, d("Sighting:node-a", "warn", "found"))
    world.dismiss("Sighting")
    world.lab.views["sources"] = {ALERTS: {"security": ["Sighting"]}}
    assert world.hidden() == []
    assert world.collect() == 1 and world.open_rows() == []


def test_a_clear_and_a_second_failure_in_one_episode_are_both_in_the_log(world):
    world.flow()
    world.flow("ok", 1)
    world.flow()
    with world.store._db() as db:
        sql = "SELECT action FROM item_events WHERE item_id = ? ORDER BY seq"
        said = [a for (a,) in db.execute(sql, (item_id(f"{FLOW}/dataflow/flow-a"),))]
    assert said == ["appeared", "cleared", "back"]


def test_the_removed_choice_is_refused(rig):
    fields = {**dismiss_fields(rig), "how": "7d"}
    assert post(rig, dismiss.DISMISS, fields)[0] == 400
    assert not rig.items.read()[1]


# ---------------------------------------------------------------- what has no Dismiss
def test_no_dismiss_on_the_cards_of_security_alerts_and_waiting_requests(world):
    world.lab.views.pop("sources")  # no word: a source of alerts counts as security
    world.read(ALERTS, d("Intrusion:node-a", "fail", "someone signed in"))
    world.read("approvals", d("pending-approvals", "warn", "2 requests", value=2))
    facts = world.facts()
    refused = {c.key for c in facts.cards if not facts.dismissable(dismiss.members(c))}
    assert any(k.startswith(ALERTS) for k in refused)
    assert any(k.startswith("approvals/") for k in refused)


@pytest.mark.parametrize("source", ["approvals", "records-lanes"])
def test_what_counts_waiting_requests_has_no_dismiss_whatever_the_views_select(world, source):
    by_id = {s.id: s for s in world.lab.specs}
    (sid,) = [s for s in by_id if by_id[s].id == source] or [
        s for s in by_id if by_id[s].mapping.get("builtin") == source
    ]
    world.read(sid, d("lane", "warn", "2 wait", value=2))
    world.lab.views.pop("hud")
    member = f"{sid}/{by_id[sid].module}/lane"
    assert world.facts().thing(member).state == "warn"
    assert not world.facts().dismissable((member,))


def test_a_source_never_connected_has_no_dismiss_and_one_that_was_read_has(world):
    world.read(FLOW, error="timeout")
    assert not world.facts().dismissable((f"{FLOW}/_source",))
    world.flow()
    world.read(FLOW, error="timeout")
    assert world.facts().dismissable((f"{FLOW}/_source",))


@pytest.mark.parametrize("word, expected", [(None, True), (True, True), (False, False)])
def test_a_source_of_alerts_without_a_word_counts_as_security(world, word, expected):
    views = {
        "sources": {ALERTS: {"category": "alarms"} | ({} if word is None else {"security": word})}
    }
    by_id = {s.id: s for s in world.lab.specs}
    assert security(views, ALERTS, by_id[ALERTS]) is expected
    marked = {"sources": {FLOW: {"category": "alarms", "security": True}}}
    assert security(marked, FLOW, by_id[FLOW]) is True
    assert security({}, FLOW, by_id[FLOW]) is False


def test_the_views_check_wants_the_word_for_a_source_of_alerts(world):
    doc = {"sources": {ALERTS: {"category": "alarms"}}}
    (said,) = messages.security_problems(doc, world.lab.specs)
    assert ALERTS in said and "security" in said
    doc["sources"][ALERTS]["security"] = False
    assert messages.security_problems(doc, world.lab.specs) == []


# ---------------------------------------------------------------- the store
def test_a_store_that_cannot_be_read_shows_every_item_and_says_so(world, tmp_path):
    world.flow()
    world.dismiss("flow-a")
    (tmp_path / "person.sqlite").write_bytes(b"not a database" * 100)
    shown = world.shown()
    assert shown.error and shown.hidden == {}
    html = world.lab.site.root("", world.lab.doc(), ME, actor=ME)[2].decode()
    assert dismiss.UNREADABLE in html and "flow-a" in html and dismiss.DISMISS not in html
    with pytest.raises(StoreError):
        world.collect()


def test_reading_never_creates_the_file_and_settings_alone_are_no_error(tmp_path, clock):
    path = tmp_path / "person.sqlite"
    store = HudStore(path, clock=clock)
    assert store.read() == ({}, []) and not path.exists()
    PersonStore(path, clock=clock).save(ME, Settings(0, {"alarms": "off"}), "changed")
    before = path.read_bytes()
    assert store.read() == ({}, []) and path.read_bytes() == before


def test_the_log_is_append_only_and_records_who(world):
    world.flow()
    world.dismiss("flow-a")
    world.store.undo(ME, [world.open_rows()[0].member], "")
    with world.store._db() as db:
        sql = "SELECT actor, action FROM item_events WHERE item_id = ? ORDER BY seq"
        said = list(db.execute(sql, (item_id(f"{FLOW}/dataflow/flow-a"),)))
    assert said == [("system", "appeared"), (ME, "dismissed"), (ME, "undone")]
    for sql in ("DELETE FROM item_events", "UPDATE item_events SET actor = 'x'"):
        with pytest.raises(StoreError), world.store._db(write=True) as db:
            db.execute(sql)


def test_undo_deletes_only_the_persons_own(world):
    world.flow()
    world.dismiss("flow-a")
    world.dismiss("flow-a", actor=OTHER)
    member = world.open_rows()[0].member
    assert world.store.undo(ME, [member], "") == 1
    assert [r.actor for r in world.open_rows()] == [OTHER]
    assert world.store.undo(ME, [member], "") == 0


def _hammer(path, actor, n):
    store = HudStore(path, clock=lambda: T0)
    for i in range(n):
        store.dismiss(
            actor, "c" * 16, [Thing(f"s/m/{i % 5}", "warn", "t")], {}, how="worse", until="",
            tap=f"{actor}-{i}",
        )  # fmt: skip
        store.sweep([Thing(f"s/m/{i % 5}", "warn", "t")], {}, (), lambda items, rows: {})


def test_two_processes_can_use_one_store(tmp_path):
    path = str(tmp_path / "person.sqlite")
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_hammer, args=(path, a, 25)) for a in (ME, OTHER)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    assert [p.exitcode for p in procs] == [0, 0]
    items, rows = HudStore(path, clock=lambda: T0).read()
    assert len(items) == 5 and len(rows) == 10


# ---------------------------------------------------------------- messages
@pytest.fixture
def outbox():
    class Box:
        def __init__(self):
            self.sent = []

        def send(self, m):
            self.sent.append(m)

    return Box()


def test_a_dismissed_item_sends_nothing_until_it_is_back(world, tmp_path, outbox):
    notifier = Notifier(outbox, StateStore(tmp_path / "n.json"), namespace="messages")
    views = categorised(tmp_path, world.lab.registry, world.lab.specs)[1]

    def run():
        sent = len(outbox.sent)
        messages.send(world.lab.hub, views, notifier, [], muted=muted(world.store, world.facts()))
        return [m for m in outbox.sent[sent:] if "flow-a" in f"{m.title} {m.body}"]

    world.flow("warn")
    world.dismiss("flow-a")
    world.flow("fail")  # worse: back, and told
    assert len(run()) == 1
    world.dismiss("flow-a")
    assert run() == []
    world.flow("ok", 1)
    assert run() == [], "over while dismissed: nothing to the person who dismissed it"
    for _ in range(3):
        world.flow("ok", 1)
    world.flow("fail")
    assert len(run()) == 1, "a new occurrence is told"


def test_an_item_is_quiet_only_when_everyone_the_hub_knows_of_dismissed_it(world, tmp_path):
    world.flow("fail")
    world.read(TARGETS, d("node-a", "fail", "down"))
    world.dismiss("flow-a")
    key = next(m for m in (r.member for r in world.open_rows()))
    assert muted(world.store, world.facts()) == {key}
    PersonStore(tmp_path / "person.sqlite", clock=world.lab.clock).save(
        OTHER, Settings(0, {}), "changed"
    )
    assert muted(world.store, world.facts()) == set(), "the other follows and has not dismissed"
    world.dismiss("flow-a", actor=OTHER)
    assert muted(world.store, world.facts()) == {key}
    world.dismiss("node-a", actor=OTHER)
    assert muted(world.store, world.facts()) == {key}


def collect(tmp_path, *more):
    argv = [
        "collect", "--state", str(tmp_path / "state.json"), "--root", str(tmp_path),
        "--registry", str(REGISTRY), "--source", "job-runs", "--views", str(VIEWS), *more,
    ]  # fmt: skip
    return cli.main(argv)


def test_collect_keeps_the_store_and_a_broken_one_fails_the_run_after_collecting(tmp_path, capsys):
    store = tmp_path / "person.sqlite"
    assert collect(tmp_path, "--item-store") == 2
    assert "--item-store needs --person-store" in capsys.readouterr().err
    assert collect(tmp_path, "--item-store", "--person-store", str(store)) == 0
    assert store.exists() and HudStore(store, clock=lambda: T0).read()[0]
    store.write_bytes(b"not a database" * 100)
    assert collect(tmp_path, "--item-store", "--person-store", str(store)) == 1
    out = capsys.readouterr()
    assert "item store:" in out.err and "collected 1 source(s)" in out.out


def test_after_a_failed_sweep_nothing_is_muted(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "_messages", lambda *a, **kw: seen.append(kw["mute"]) or 0)
    store = ["--item-store", "--person-store", str(tmp_path / "p")]
    shadow = ["--messages", "shadow", "--messages-shadow", str(tmp_path / "shadow.jsonl"),
              "--notify-ceiling", "red"]  # fmt: skip
    assert collect(tmp_path, *store, *shadow) == 0
    monkeypatch.setattr(cli, "_sweep_items", lambda *a: 1)
    assert collect(tmp_path, *store, *shadow) == 1
    assert seen == [True, False]


def test_the_collector_looks_before_it_reads(tmp_path, monkeypatch):
    """What aged out while nobody collected is judged before the reads make it fresh again."""
    seen = []
    monkeypatch.setattr(cli, "_sweep_items", lambda *a: seen.append(a[3].sources()) or 0)
    assert collect(tmp_path, "--item-store", "--person-store", str(tmp_path / "p")) == 0
    before, after = (next(s for s in one if s["id"] == "job-runs") for one in seen)
    assert before["last_attempt"] is None and after["last_attempt"]


# ---------------------------------------------------------------- the pages and the two writes
@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path, items=True)
    r.lab.rec(FLOW, d("flow-a", "fail", "150000 items wait", value=150000))
    r.lab.rec(TARGETS, d("node-a", "fail", "down"))
    yield r
    r.close()


FORMS = re.compile(r'<form method="post" action="([^"]+)">(.*?)</form>', re.S)


def forms(html, action):
    out = []
    for to, inner in FORMS.findall(html):
        if to == action:
            out.append(
                dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', inner))
            )
    return out


def page(rig, path="/", headers=BOTH):
    code, head, body = rig.raw(path, headers)
    assert code == 200, (code, body[:300])
    return body.decode(), head


def post(rig, path, fields, headers=BOTH, **extra):
    head = {
        **headers,
        "Content-Type": FORM,
        "Origin": rig.base,
        **extra,
    }
    return request(
        rig.base, path, method="POST", headers=head,
        body=urllib.parse.urlencode(fields).encode(),
    )  # fmt: skip


def card_of(html, needle):
    (card,) = [c for c in html.split('<div class="hcard ')[1:] if needle in c.split("</form>")[0]]
    return card


def dismiss_fields(rig, needle="flow-a", headers=BOTH):
    html, _ = page(rig, headers=headers)
    (fields,) = forms(card_of(html, needle), dismiss.DISMISS)
    return fields


def test_the_card_has_a_form_that_dismisses_without_a_script(rig):
    html, head = page(rig)
    assert "<script" not in html and "form-action 'self'" in head["Content-Security-Policy"]
    assert head["Referrer-Policy"] == "same-origin"
    assert "With you: 1." in section(html, "Data flowing")
    fields = dismiss_fields(rig)
    assert fields["back"] == "home" and 'name="how" value="worse"' in html
    code, headers, _ = post(rig, dismiss.DISMISS, {**fields, "how": "worse"})
    assert code == 303 and headers["Location"] == f"/?dismissed={fields['item']}"
    after, _ = page(rig, headers["Location"])
    now = after.split("<h3>Needs you now", 1)[1].split("<h3>Dismissed (1)", 1)[0]
    assert "node-a" in now and 'name="item" value="' + fields["item"] not in now.split("Undo")[-1]
    gone = after.split("<h3>Dismissed (1)</h3>", 1)[1]
    assert "Still red. Dismissed by operator at " in gone and "at the latest" in gone
    chip = text_of(section(after, "Data flowing"))
    assert "1 red, 1 dismissed." in " ".join(chip.split()), chip
    assert "ACT" in chip, "the section keeps its state"
    (undo,) = forms(gone, dismiss.UNDO)[:1]
    assert post(rig, dismiss.UNDO, undo)[0] == 303
    assert "Dismissed (" not in page(rig)[0]


def test_another_persons_page_is_unchanged(rig):
    other = {**BOTH, "X-Auth-Request-Preferred-Username": OTHER}
    before = page(rig, headers=other)[0]
    post(rig, dismiss.DISMISS, {**dismiss_fields(rig), "how": "worse"})
    after = page(rig, headers=other)[0]
    strip = lambda h: re.sub(r'value="[0-9]+\.[0-9a-f]{64}"', "", h)  # noqa: E731
    assert strip(before) == strip(after)


def test_who_may_only_read_gets_no_form_and_the_signed_out_page_is_unchanged(rig, tmp_path):
    html, head = page(rig, headers=VIEWER)
    assert "<form" not in html and "form-action 'none'" in head["Content-Security-Policy"]
    with_store = request(rig.base, "/")
    rig.lab.site.dismissals = None
    assert request(rig.base, "/")[2] == with_store[2]


def test_the_reading_page_offers_the_three_choices(rig):
    path = f"/hud/list?source={FLOW}&item=flow-a"
    html, _ = page(rig, path)
    for words in ("Until it gets worse or comes back, 7 days at most", "For one day"):
        assert words in html
    assert "It stays red everywhere else." in html and 'value="worse" checked' in html
    (fields,) = forms(html, dismiss.DISMISS)
    code, headers, _ = post(rig, dismiss.DISMISS, {**fields, "how": "1d"})
    assert code == 303 and headers["Location"] == path
    after, _ = page(rig, path)
    assert "Dismissed by operator" in after and forms(after, dismiss.UNDO)
    assert "150000 items wait" in text_of(after) or "150000" in after


def test_a_get_of_a_write_is_405_and_a_get_writes_nothing(rig, tmp_path):
    post(rig, dismiss.DISMISS, {**dismiss_fields(rig), "how": "worse"})
    path = tmp_path / "person.sqlite"
    before = path.read_bytes()
    for route in (dismiss.DISMISS, dismiss.UNDO):
        assert rig.raw(route)[0] == 405
    for route in (
        "/",
        "/hud/list?lane=now",
        f"/hud/list?source={FLOW}&item=flow-a",
        "/app/home.json",
    ):
        assert rig.raw(route)[0] == 200
    assert path.read_bytes() == before


def test_without_the_item_store_the_two_writes_are_405_and_there_is_no_button(tmp_path):
    r = Rig(tmp_path)
    try:
        r.lab.rec(FLOW, d("flow-a", "fail", "x", value=150000))
        for route in (dismiss.DISMISS, dismiss.UNDO, "/item/dispatch"):
            assert post(r, route, {})[0] == 405
        assert "<form" not in page(r)[0]
    finally:
        r.close()


def refusals(rig):
    return [e for e in rig.log() if e.get("outcome") == "refused"]


@pytest.mark.parametrize(
    "change, headers, extra, code",
    [
        ({}, VIEWER, {}, 403),
        ({}, {}, {}, 403),
        ({}, BOTH, {"Origin": "https://evil.example.com"}, 403),
        ({}, BOTH, {"Content-Type": "application/json"}, 415),
        ({"token": "1.0"}, BOTH, {}, 403),
        ({"item": "0" * 16}, BOTH, {}, 403),
        ({"how": "forever"}, BOTH, {}, 400),
        ({"actor": "x"}, BOTH, {}, 400),
        ({"seen": ""}, BOTH, {}, 400),
    ],
)
def test_what_the_door_refuses(rig, change, headers, extra, code):
    fields = {**dismiss_fields(rig), "how": "worse", **change}
    assert post(rig, dismiss.DISMISS, fields, headers=headers, **extra)[0] == code
    assert not (rig.items.read()[1])
    assert refusals(rig)


def test_a_token_is_the_persons_own_and_its_routes(rig):
    fields = {**dismiss_fields(rig), "how": "worse"}
    other = {**BOTH, "X-Auth-Request-Preferred-Username": OTHER}
    assert post(rig, dismiss.DISMISS, fields, headers=other)[0] == 403
    undo = {k: fields[k] for k in ("token", "item", "occurrence", "back")}
    assert post(rig, dismiss.UNDO, undo)[0] == 403


def test_a_form_from_before_a_restart_says_reload(rig):
    fields = {**dismiss_fields(rig), "how": "worse"}
    rig.approvals._door = None
    rig.approvals._item_key = b"another key of this process, 32 b"
    code, _, body = post(rig, dismiss.DISMISS, fields)
    assert code == 403 and door.STALE_FORM.encode() in body


def test_an_item_that_changed_since_it_was_shown_is_409(rig):
    rig.lab.rec(FLOW, d("flow-a", "warn", "x", value=20000))
    fields = {**dismiss_fields(rig), "how": "worse"}
    rig.lab.rec(FLOW, d("flow-a", "fail", "x", value=150000))
    code, _, body = post(rig, dismiss.DISMISS, fields)
    assert (code, b"this changed, reload" in body) == (409, True)
    assert not rig.items.read()[1]


def test_an_item_that_is_gone_is_404(rig):
    fields = {**dismiss_fields(rig), "how": "worse"}
    rig.lab.rec(FLOW, d("flow-a", "ok", "fine", value=1))
    assert post(rig, dismiss.DISMISS, fields)[0] == 404


def test_a_second_tap_is_already_and_writes_nothing(rig, tmp_path):
    fields = {**dismiss_fields(rig), "how": "worse"}
    assert post(rig, dismiss.DISMISS, fields)[0] == 303
    before = (tmp_path / "person.sqlite").read_bytes()
    assert post(rig, dismiss.DISMISS, fields)[0] == 303
    assert (tmp_path / "person.sqlite").read_bytes() == before
    assert [e["outcome"] for e in rig.log() if e["view"] == "item-dismiss"] == ["ok", "already"]


def test_a_store_that_cannot_be_written_is_503_and_nothing_is_said_saved(rig, tmp_path):
    fields = {**dismiss_fields(rig), "how": "worse"}
    (tmp_path / "person.sqlite").write_bytes(b"not a database" * 100)
    code, _, body = post(rig, dismiss.DISMISS, fields)
    assert code == 503 and b"nothing changed" in body


# ---------------------------------------------------------------- the app's data
def answer(rig, route, query=""):
    code, _, body = rig.raw(route + query)
    assert code == 200, body
    doc = json.loads(body)
    name = route.removeprefix("/app/").removesuffix(".json")
    assert schema_errors("status", f"app_{name}", doc) == []
    return doc


def now_item(doc, needle):
    (lane,) = [lane for lane in doc["lanes"] if lane["id"] == "now"]
    return next(i for i in lane["items"] if needle in i["title"] or needle in i["sentence"])


def test_the_app_gets_the_same_dismiss_and_undo(rig):
    doc = answer(rig, "/app/home.json")
    offer = now_item(doc, "flow-a")["dismiss"]
    assert doc["dismissed"] == [] and set(offer) == {"token", "item", "occurrence", "seen"}
    code, _headers, body = post(
        rig, dismiss.DISMISS, {**offer, "how": "worse", "back": "home"}, Accept="application/json"
    )
    assert (code, json.loads(body)) == (200, {"ok": True, "outcome": "dismissed"})
    doc = answer(rig, "/app/home.json")
    (gone,) = doc["dismissed"]
    assert gone["id"] == offer["item"] and gone["colour"] == "red" and "operator" in gone["said"]
    assert all(i["id"] != offer["item"] for lane in doc["lanes"] for i in lane["items"])
    said = {s["id"]: s["dismissed_said"] for s in doc["sections"]}
    assert said["data"] == "1 red, 1 dismissed"
    reading = answer(rig, "/app/reading.json", f"?source={FLOW}&item=flow-a")["readings"][0]
    assert reading["dismiss"] is None and reading["dismissed"]["undo"]["item"]
    assert reading["state"] == "fail", "the reading keeps its state"
    code, _, body = post(
        rig, dismiss.UNDO, {**gone["undo"], "back": "home"}, Accept="application/json"
    )
    assert json.loads(body) == {"ok": True, "outcome": "undone"}
    reading = answer(rig, "/app/reading.json", f"?source={FLOW}&item=flow-a")["readings"][0]
    assert reading["dismissed"] is None and reading["dismiss"]["seen"]


def test_a_viewer_gets_no_offer_in_the_app(rig):
    body = rig.raw("/app/home.json", VIEWER)[2]
    doc = json.loads(body)
    assert doc["dismissed"] is None
    assert all(i["dismiss"] is None for lane in doc["lanes"] for i in lane["items"])


# ---------------------------------------------------------------- the app's script
AT_FLOW = f"/app/reading?source={FLOW}&item=flow-a"
READING = f"/app/reading.json?source={FLOW}&item=flow-a"
HOME_JSON = "/app/home.json"
in_jsdom = test_app_script.in_jsdom
one = test_app_script.one
told = test_app_script.told
OK = {"status": 200, "doc": {"ok": True, "outcome": "dismissed"}}
LOST = {
    "no connection": {"fail": True},
    "never ends": {"deaf": True},
    "a gateway": {"status": 502, "text": "<h1>Bad gateway</h1>"},
}


def before_and_after(rig, *paths):
    """The hub's answers, and what it says once the card is dismissed."""
    before = told(rig, *paths)
    offer = now_item(before[HOME_JSON]["doc"], "flow-a")["dismiss"]
    post(rig, dismiss.DISMISS, {**offer, "how": "worse", "back": "home"}, Accept="application/json")
    return before, told(rig, *paths), offer


@in_jsdom
def test_one_tap_on_the_card_dismisses_and_offers_undo_in_place(rig):
    before, after, offer = before_and_after(rig, HOME_JSON)
    answers = {**before, dismiss.DISMISS: {**OK, "then": after}}
    seen = one(answers, ["click", "=Dismiss"], ["tick", 100])
    (sent,) = seen["posted"]
    assert sent["to"] == dismiss.DISMISS
    assert sent["fields"] == {**offer, "how": "worse", "back": "home"}
    assert "Dismissed by operator" in seen["view"] and "Undo" in seen["buttons"]
    assert "Dismissed" in " ".join(seen["headings"])


@in_jsdom
def test_dismiss_stands_in_the_card_it_belongs_to(rig):
    home = told(rig, HOME_JSON)
    title = now_item(home[HOME_JSON]["doc"], "flow-a")["title"]
    seen = one(home)
    (card,) = [c for c in seen["cards"] if title in c]
    assert "Dismiss" in card


@in_jsdom
@pytest.mark.parametrize("how", LOST)
def test_a_lost_answer_says_what_is_recorded_and_never_sends_again(rig, how):
    before, after, _offer = before_and_after(rig, HOME_JSON)
    lost = {**before, dismiss.DISMISS: {**LOST[how], "then": after}}
    seen = one(lost, ["click", "=Dismiss"], ["tick", 16000])
    assert "The lab did not answer. It is recorded as dismissed." in seen["view"]
    assert len(seen["posted"]) == 1
    nothing = {**before, dismiss.DISMISS: LOST[how]}
    seen = one(nothing, ["click", "=Dismiss"], ["tick", 16000])
    assert "No dismissal is recorded: it is on your list." in seen["view"]
    assert len(seen["posted"]) == 1


@in_jsdom
def test_the_reading_page_has_the_three_choices_and_sends_the_one_picked(rig):
    answers = told(rig, HOME_JSON, READING)
    steps = [["click", "=Dismiss"], ["click", "=For one day"]]
    seen = one(answers, *steps, url=AT_FLOW)
    for words in ("Until it gets worse or comes back, 7 days at most", "For one day"):
        assert words in seen["buttons"]
    reply = {dismiss.DISMISS: OK}
    seen = one({**answers, **reply}, *steps, ["click", "=Dismiss"], ["tick", 100], url=AT_FLOW)
    assert seen["posted"][0]["fields"]["how"] == "1d"
    assert seen["posted"][0]["fields"]["back"] == "reading"


# ---------------------------------------------------------------- how long a returned one is kept
def kept(world):
    with world.store._db() as db:
        return db.execute("SELECT count(*) FROM dismissals").fetchone()[0]


def logged(world):
    with world.store._db() as db:
        return db.execute("SELECT count(*) FROM item_events").fetchone()[0]


def later(world, days):
    world.lab.clock.t += days * 86400
    world.collect()


def test_a_returned_dismissal_goes_after_thirty_days_and_its_log_stays(world):
    world.flow("warn")
    world.dismiss("flow-a")
    world.flow("ok", 5)
    for _ in range(3):
        world.flow("ok", 5)  # over: the dismissal returns
    assert world.open_rows() == [] and kept(world) == 1
    events = logged(world)
    later(world, 29)
    assert kept(world) == 1
    later(world, 2)
    assert kept(world) == 0 and logged(world) >= events


def test_a_returned_dismissal_of_an_occurrence_that_is_not_over_is_kept(world):
    world.flow("warn")
    world.dismiss("flow-a")
    assert world.flow("fail", 150000) == 1  # returned, and the item is still wrong
    later(world, 31)
    assert kept(world) == 1


def test_an_open_dismissal_is_never_removed_by_age(world):
    world.flow("warn")
    world.dismiss("flow-a")
    with world.store._db(write=True) as db:
        db.execute("UPDATE items SET phase = 'closed'")
    world.lab.clock.t += 400 * 86400
    world.store.sweep([], {}, (), lambda items, rows: {})
    assert len(world.open_rows()) == 1


def test_the_collector_takes_the_days_and_refuses_none(tmp_path, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(cli, "_item_facts", lambda *a: ("store", "facts"))
    monkeypatch.setattr(dismiss, "sweep", lambda *a, **k: seen.append(k["keep_days"]) or 0)
    store = ["--item-store", "--person-store", str(tmp_path / "p")]
    for days in ("0", "36501"):
        assert collect(tmp_path, *store, "--dismissal-retention-days", days) == 2
    assert "1 to 36500" in capsys.readouterr().err
    collect(tmp_path, *store, "--dismissal-retention-days", "7")
    collect(tmp_path, *store)
    assert set(seen) == {7, 30}
