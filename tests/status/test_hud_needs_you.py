# SPDX-License-Identifier: Apache-2.0
"""Whose turn it is on the home page: what needs the person now, what the lab has taken, and what
the person has to do (``words.seats``, ``words.sources.*.seat`` and ``.waits``)."""

from __future__ import annotations

import re

import pytest
from test_hud import Lab, d, section, text_of

from homelabnext.status import hud as H
from homelabnext.status.names import Names
from homelabnext.status.views import words_problems

LAB = "The night shift"
OTHER = "The other desk"
GAP = "What to do: not written down yet"
ALERTS, TARGETS, CHECKS = "metrics-alerts", "metrics-targets", "invariants"
SILENT = "fail: [exit 1] FAIL  census/flowing  2 of 9 log sources are silent: "


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    lab.site.views["words"] = {"seats": {"seat": LAB, "desk-two": OTHER}, "sources": {}}
    return lab


def words(lab, source, **said):
    lab.site.views["words"]["sources"][source] = said


def lanes(lab):
    """``{heading: [the text of each card]}`` of the middle column."""
    middle = lab.root().split("<h3>Needs you now", 1)[1].split("<h3>What is running now", 1)[0]
    out = {}
    for part in ("<h3>Needs you now" + middle).split("<h3>")[1:]:
        name, _, cards = part.partition("</h3>")
        texts = [" ".join(text_of(c).split()) for c in cards.split('<div class="hcard ')[1:]]
        out[re.sub(r" \([0-9]+\)$", "", name)] = texts
        assert name.endswith(f"({len(texts)})")  # the heading counts its own cards
    return out


def yours(lab):
    return lanes(lab)["Needs you now"]


def labs(lab):
    return lanes(lab).get("The lab is on it", [])


# ---------------------------------------------------------------- whose it is
def test_without_an_entry_a_red_reading_is_the_persons_and_the_gap_is_visible(lab):
    lab.rec(TARGETS, d("node-a", "fail", "down"))
    (card,) = yours(lab)
    assert "node-a" in card and GAP in card and "Who:" not in card
    assert "The lab is on it" not in lab.root()


def test_a_seat_without_words_is_the_persons_and_the_views_check_names_it(lab):
    words(lab, TARGETS, title="Machines", seat="seet")
    lab.rec(TARGETS, d("node-a", "fail", "down"))
    assert len(yours(lab)) == 1 and not labs(lab)
    assert words_problems({"words": lab.site.views["words"]}, None) == [
        f"words sources {TARGETS}: seat 'seet' has no words in words.seats"
    ]


@pytest.mark.parametrize("state", ["fail", "stale", "warn", "unknown"])
def test_a_source_of_the_lab_is_never_under_needs_you_now(lab, state):
    words(lab, TARGETS, seat="seat", do="Look at the machine.")
    lab.rec(TARGETS, d("node-a", state, "not well"))
    assert yours(lab) == []
    for card in labs(lab):
        assert f"Who: {LAB}" in card and "What to do" not in card
    assert len(labs(lab)) == (state in ("fail", "stale"))


def test_a_source_that_went_silent_goes_to_who_takes_it(lab):
    words(lab, TARGETS, title="Machines", seat="seat")
    for source in (TARGETS, ALERTS):
        lab.rec(source, d("node-a"))
        lab.rec(source, error="timeout")
    lab.clock.t += 86400
    assert [f"Who: {LAB}" in c for c in labs(lab)] == [True] and "Machines" in labs(lab)[0]
    assert any("cannot be read" in c or "No fresh data" in c for c in yours(lab))


def test_a_check_belongs_to_the_seat_its_register_entry_names(lab):
    lab.site.names = Names(seats=lambda: {"A-01": "seat", "A-02": "desk-two"})
    lab.rec(CHECKS, *(d(f"A-0{n}", "fail", "fail: no") for n in (1, 2, 3)))
    assert ["A-03" in c and GAP in c for c in yours(lab)] == [True]
    assert sorted((LAB in c, OTHER in c) for c in labs(lab)) == [(False, True), (True, False)]


# ---------------------------------------------------------------- what waits for the person
def _waits(name, step=None):
    entry = {"name": name, "waits_for": "owner", "written": "2026-01-02"}
    return {**entry, "step": step} if step else entry


def test_an_alert_that_waits_for_the_person_is_never_lost_in_the_lab(lab):
    words(lab, ALERTS, seat="seat", waits=[_waits("UpsOnBattery", "Look at the breaker.")])
    lab.rec(
        ALERTS,
        d("UpsOnBattery:node-a:9100", "fail", "critical: node-a is on battery"),
        d("UpsOnBatteryTest:node-a:9100", "fail", "critical: a test"),
    )
    (card,) = yours(lab)
    assert "What to do: Look at the breaker." in card
    assert len(labs(lab)) == 1 and "a test" in labs(lab)[0]


def test_the_only_silent_part_waits_for_the_person(lab):
    words(lab, CHECKS, seat="seat", waits=[_waits("store-log", "Switch its log on.")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-log"))
    (card,) = yours(lab)
    assert "What to do: Switch its log on." in card and "This card is about" not in card
    assert not labs(lab)


@pytest.mark.parametrize(
    ("listed", "others"),
    [
        ("store-log, web-log", "web-log"),
        ("/var/log/a.log / json, store-log", "/var/log/a.log / json"),
        ("store-log and 3 more", "3 more"),
        ("a, store-log, b and 3 more", "a, b, 3 more"),
    ],
)
def test_a_check_with_parts_of_both_makes_two_cards(lab, listed, others):
    words(lab, CHECKS, seat="seat", waits=[_waits("store-log", "Switch its log on.")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + listed))
    (mine,), (theirs,) = yours(lab), labs(lab)
    assert "This card is about: store-log." in mine and "Switch its log on." in mine
    assert f"This card is about: {others}." in theirs and f"Who: {LAB}" in theirs
    assert len({i.id for i in H.items(lab.ctx())}) == len(H.items(lab.ctx()))


def test_a_part_nobody_wrote_down_is_the_labs(lab):
    words(lab, CHECKS, seat="seat", waits=[_waits("store-log")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-logs, web-log"))
    assert yours(lab) == [] and len(labs(lab)) == 1


def test_an_entry_without_a_step_says_so(lab):
    words(lab, CHECKS, seat="seat", do="Not for this one.", waits=[_waits("store-log")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-log"))
    (card,) = yours(lab)
    assert GAP in card and "Not for this one" not in card


def test_one_entry_with_a_step_does_not_hide_one_without(lab):
    words(lab, CHECKS, waits=[_waits("store-log", "Switch its log on."), _waits("tv-log")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-log, tv-log"))
    assert "Switch its log on. tv-log: not written down yet." in yours(lab)[0]


@pytest.mark.parametrize(
    ("step", "do", "said"),
    [
        ("Go.", "Look at it.", "Go. web-log: Look at it."),
        ("Go.", None, "Go. web-log: not written down yet."),
        (None, None, "store-log: not written down yet. web-log: not written down yet."),
    ],
)
def test_with_nobody_named_one_card_says_what_to_do_about_every_part(lab, step, do, said):
    words(lab, CHECKS, waits=[_waits("store-log", step)], **({"do": do} if do else {}))
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-log, web-log"))
    (card,) = yours(lab)
    assert f"What to do: {said}" in card


def test_the_readings_own_page_gives_the_step_and_its_day(lab):
    words(lab, CHECKS, seat="seat", do="Not for this one.", waits=[_waits("store-log", "Go.")])
    lab.rec(CHECKS, d("census/flowing", "fail", SILENT + "store-log"))
    key = lab.ctx().of(lab.ctx().obs[0]).key
    href = next(h for h in re.findall(r'href="([^"]*)"', lab.root()) if "item=" in h)
    page = text_of(lab.list(href.replace("&amp;", "&").partition("?")[2]))
    assert key in page and "store-log (written down 2026-01-02)" in page
    assert "Go." in page and "Not for this one" not in page


# ---------------------------------------------------------------- one card, one line
def test_readings_of_one_source_with_different_steps_are_not_folded_together(lab):
    names = [f"Alert{n}" for n in range(H.GROUP_AT + 1)]
    words(lab, ALERTS, seat="seat", waits=[_waits(n, f"Do {n}.") for n in names[:-1]])
    lab.rec(ALERTS, *(d(n, "fail", "critical: x") for n in names))
    assert len(yours(lab)) == len(names) - 1 and len(labs(lab)) == 1


def test_a_folded_card_says_what_to_do_once(lab):
    words(lab, TARGETS, do="Open each one.")
    lab.rec(TARGETS, *(d(f"node-{n}", "fail", "down") for n in range(H.GROUP_AT + 1)))
    (card,) = yours(lab)
    assert card.count("What to do: Open each one.") == 1


def _stores(lab, monkeypatch, nodes, **said):
    """Two backup stores (of one module) that each miss the copies of ``nodes[store]``."""
    monkeypatch.setattr(H, "_THINGS", {"x-age": "machines"})
    for source, missing in zip((TARGETS, ALERTS), nodes, strict=True):
        lab.site.specs[source] = H.replace(lab.site.specs[source], mapping={"builtin": "x-age"})
        words(lab, source, **{k: v.format(source) for k, v in said.items()})
        lab.rec(source, *(d(n, "fail", "no copy yet") for n in missing))


def test_one_machine_without_a_copy_on_two_stores_is_two_cards(lab, monkeypatch):
    _stores(lab, monkeypatch, (["node-a"], ["node-a"]), seat="seat")
    assert len(labs(lab)) == 2 and "machines" not in "".join(labs(lab))


def test_machines_with_different_things_to_do_are_not_one_card(lab, monkeypatch):
    _stores(lab, monkeypatch, (["node-a"], ["node-b"]), do="Look at {}.")
    assert sorted(re.search(r"What to do: Look at ([a-z-]+)\.", c)[1] for c in yours(lab)) == [
        ALERTS,
        TARGETS,
    ]


def test_machines_without_a_copy_are_one_card_from_any_number_of_stores(lab, monkeypatch):
    _stores(lab, monkeypatch, (["node-a"], ["node-b"]), seat="seat")
    cards = labs(lab)
    assert len(cards) == 1 and "2 machines: no copy yet" in cards[0]
    assert "node-a" in cards[0] and "node-b" in cards[0] and "see all 2" in cards[0]


# ---------------------------------------------------------------- the section, the list, the top row
def test_the_cards_of_a_lane_stand_in_a_grid(lab):
    lab.rec(TARGETS, d("node-a", "fail", "down"))
    page = lab.root()
    assert '<div class="hlane"><div class="hcard fail">' in page
    assert ".hlane{display:grid;" in page


def test_the_list_page_knows_the_labs_lane(lab):
    words(lab, TARGETS, seat="seat")
    lab.rec(TARGETS, d("node-a", "fail", "down"))
    lab.rec(ALERTS, d("Broken", "fail", "critical: y"))
    theirs, mine = text_of(lab.list("lane=lab")), text_of(lab.list("lane=now"))
    assert "The lab is on it" in theirs and "node-a" in theirs and "critical: y" not in theirs
    assert "Needs you now" in mine and "node-a" not in mine


def test_the_top_row_says_who_has_the_cards_and_keeps_its_colour(lab):
    words(lab, ALERTS, seat="seat", waits=[_waits("UpsOnBattery", "Look.")])
    lab.rec(ALERTS, d("Broken", "fail", "critical: y"), d("UpsOnBattery", "fail", "critical: z"))
    chip = section(lab.root(), "Alarms")
    assert "With you: 1, with the lab: 1." in text_of(chip) and 'class="hchip fail"' in chip
    lab.rec(ALERTS, d("Broken", "fail", "critical: y"))
    assert "With the lab: 1." in text_of(section(lab.root(), "Alarms"))
    lab.rec(ALERTS, d("Broken", "ok", "fine"))
    assert "With" not in text_of(section(lab.root(), "Alarms"))
