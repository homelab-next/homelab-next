# SPDX-License-Identifier: Apache-2.0
"""A walk over several pages while the platform's list moves underneath it: every attribute is
stored once and gives one sighting, and the watermark never passes one that was not stored."""

from __future__ import annotations

import urllib.error
from collections import Counter

import pytest
from retro_rig import NOW, Clock, FakeEngine, FakeIntel, write_settings

from homelabnext.retro import intake as intake_mod
from homelabnext.retro.intel import IntelError
from homelabnext.retro.run import State, run_once
from homelabnext.retro.settings import load_settings

PAGE = 10


@pytest.fixture(autouse=True)
def _small_pages(monkeypatch):
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", PAGE)


def _name(i, type_="domain"):
    return f"{type_}-{i}.example.com"


class Rig:
    def __init__(self, tmp_path, *, cap=1, types=("domain",)):
        self.types = types
        cfg = write_settings(
            tmp_path,
            retro={"max_pages_per_run": cap},
            intel={
                "url": "https://intel.example.com", "key_file": "k", "ca_file": "c",
                "types": list(types),
            },
        )  # fmt: skip
        self.s, self.eng, self.intel = load_settings(cfg), FakeEngine(), FakeIntel(PAGE)
        for t in types:
            self.intel.add(t, 1, _name(1, t))
        self.run()  # the first install: every watermark is 1

    def add(self, ids, type_="domain"):
        for i in ids:
            self.intel.add(type_, i, _name(i, type_))
            self.eng.dns(NOW, _name(i, type_))

    def run(self):
        return run_once(self.s, engine=self.eng, intel=self.intel, clock=Clock())

    def entry(self, type_="domain"):
        return State(self.s.state_dir).doc["types"][type_]

    def finish(self, runs=60):
        for _ in range(runs):
            out = self.run()
            if not out.intake["types_unfinished"]:
                return out
        raise AssertionError(f"the walk did not finish: {self.entry()}")

    def stored(self):
        return Counter(r["value"] for r in self.eng.rows("indicator"))

    def sighted(self):
        return Counter(r["value"] for r in self.eng.rows("sighting"))

    def once(self, ids, type_="domain"):
        """Each of ``ids`` is one row and one sighting."""
        want = [_name(i, type_) for i in ids]
        rows, seen = self.stored(), self.sighted()
        assert {v: rows[v] for v in want} == dict.fromkeys(want, 1)
        assert {v: seen[v] for v in want} == dict.fromkeys(want, 1)


def test_attributes_added_between_runs_are_not_stored_twice(tmp_path):
    r = Rig(tmp_path)
    r.add(range(2, 32))
    r.run()
    r.add(range(32, 37))  # they shift every older one towards later pages
    r.finish()
    r.once(range(2, 32))
    assert r.entry()["watermark_id"] == 31
    r.finish()  # the next walk takes what arrived after this one began
    r.once(range(2, 37))
    assert r.entry()["watermark_id"] == 36


def test_more_than_a_page_added_between_runs(tmp_path):
    r = Rig(tmp_path)
    r.add(range(2, 32))
    r.run()
    r.add(range(32, 70))
    r.finish()
    r.once(range(2, 32))
    r.finish()
    r.once(range(2, 70))


@pytest.mark.parametrize("gone", [1, 3, 8, 10])
def test_attributes_removed_between_runs_lose_nothing(tmp_path, gone):
    r = Rig(tmp_path)
    r.add(range(2, 42))
    r.run()  # ids 41 to 32
    r.intel.remove("domain", *range(41, 41 - gone, -1))  # every older one moves towards page 1
    r.finish()
    r.once(range(2, 42))
    assert r.entry()["watermark_id"] == 41


def test_many_pages_removed_between_runs_lose_nothing(tmp_path):
    r = Rig(tmp_path)
    r.add(range(2, 102))
    for _ in range(5):
        r.run()
    r.intel.remove("domain", *range(50, 102))  # the saved place is now past the end
    r.finish()
    r.once(range(2, 50))


def test_attributes_removed_between_two_pages_of_one_run_lose_nothing(tmp_path):
    r = Rig(tmp_path, cap=50)
    r.add(range(2, 42))
    start = r.intel.searches

    def shrink(n):
        if n == start + 2:  # before the second page is answered
            r.intel.remove("domain", 41, 40, 39)

    r.intel.before = shrink
    r.finish()
    r.once(range(2, 39))


def test_an_attribute_edited_between_runs_stays_one_row(tmp_path):
    r = Rig(tmp_path)
    r.add(range(2, 32))
    r.run()
    r.intel.edit("domain", 31, "edited.example.com")  # already taken: ids, not times
    r.intel.edit("domain", 5, "edited-early.example.com")  # not yet taken: its new value
    r.finish()
    rows = r.eng.rows("indicator")
    assert Counter(x["attribute_id"] for x in rows) == Counter(range(2, 32))
    assert r.stored()["edited-early.example.com"] == 1 and r.stored()["edited.example.com"] == 0


@pytest.mark.parametrize("arrived", [0, 4])
def test_a_run_cut_between_the_write_and_the_state_repeats_nothing(tmp_path, arrived):
    r = Rig(tmp_path)
    r.add(range(2, 32))
    r.run()
    real = r.eng.query

    def die_after_the_insert(sql, params=None):
        out = real(sql, params)
        if sql.startswith('INSERT INTO "writecat"."retro"."indicator"'):
            raise KeyboardInterrupt
        return out

    r.eng.query = die_after_the_insert
    with pytest.raises(KeyboardInterrupt):
        r.run()
    r.eng.query = real
    r.add(range(32, 32 + arrived))  # so the page read again is not the page that was written
    r.finish()
    r.finish()
    r.once(range(2, 32 + arrived))


def test_an_empty_platform(tmp_path):
    r = Rig(tmp_path)
    r.intel.attrs.clear()
    for _ in range(3):
        out = r.run()
        assert out.intake["read"] == 0 and out.intake["types_unfinished"] == []
    assert r.entry()["watermark_id"] == 1 and r.entry()["in_progress"] is None
    assert r.eng.rows("indicator") == []


@pytest.mark.parametrize(
    "reply",
    [
        urllib.error.HTTPError("https://intel.example.com", 500, "x", {}, None),
        {"errors": "something"},
        {"response": {}},
        {},
    ],
    ids=["http-500", "error-body", "no-list", "empty-object"],
)
def test_an_error_half_way_moves_nothing_past_what_was_stored(tmp_path, reply):
    r = Rig(tmp_path, cap=50)
    r.add(range(2, 32))
    r.intel.broken = (r.intel.searches + 2, reply)
    with pytest.raises(IntelError):
        r.run()
    assert r.entry()["watermark_id"] == 1 and len(r.eng.rows("indicator")) == PAGE
    r.finish()
    r.once(range(2, 32))


def test_a_type_that_got_no_page_is_named_unfinished_and_goes_first_next_time(tmp_path):
    r = Rig(tmp_path, types=("domain", "hostname"))
    r.add(range(2, 32))
    r.add(range(2, 5), "hostname")
    out = r.run()
    assert out.intake["types_unfinished"] == ["domain", "hostname"] and out.status == "waiting"
    assert "page cap" in out.waiting["why"]
    r.run()
    assert r.entry("hostname")["watermark_id"] == 4  # not starved by the longer walk before it


def test_several_types_with_a_small_cap_all_get_through(tmp_path):
    types = ("domain", "hostname", "url")
    r = Rig(tmp_path, cap=2, types=types[:2])
    r.add(range(2, 32))
    r.add(range(2, 25), "hostname")
    for _ in range(30):
        r.run()
    r.once(range(2, 32))
    r.once(range(2, 25), "hostname")
    assert r.entry()["watermark_id"] == 31 and r.entry("hostname")["watermark_id"] == 24


def test_a_state_from_before_resumes_without_losing_or_repeating(tmp_path):
    r = Rig(tmp_path)
    r.add(range(2, 42))
    r.run()  # ids 41 to 32 are stored and swept
    st = State(r.s.state_dir)
    st.doc["types"]["domain"] = {"watermark_id": 1, "in_progress": {"page": 2, "newest_id": 41}}
    st.doc.pop("writing", None)
    st.save()
    r.intel.remove("domain", 41, 40, 39)  # the old page 2 would now skip 31, 30 and 29
    r.finish()
    r.once(range(2, 42))
    assert r.entry()["watermark_id"] == 41


def test_a_search_starts_above_the_place_reached_and_ends_past_it(monkeypatch):
    """At the real page size, anywhere in a list of millions: a little overlap, and new rows.
    Very small pages cannot promise this (no whole page reaches far enough)."""
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", 1000)
    for rank in [*range(1, 5000), *range(5000, 5_000_000, 997)]:
        page, limit = intake_mod._window(rank)
        offset = (page - 1) * limit
        assert limit <= 1000 and offset < rank, rank  # starts above the place reached
        assert offset + limit > rank + 100, rank  # and brings at least a tenth of a page more
