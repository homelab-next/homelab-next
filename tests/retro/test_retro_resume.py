# SPDX-License-Identifier: Apache-2.0
"""A walk over several pages and runs while the platform changes underneath it: every attribute is
stored once and gives one sighting, and the mark never passes one that was not stored."""

from __future__ import annotations

import itertools
import urllib.error
from collections import Counter
from datetime import timedelta

import pytest
from retro_rig import NOW, Clock, FakeEngine, FakeIntel, write_settings

from homelabnext.retro import intake as intake_mod
from homelabnext.retro.intel import IntelError, IntelTimeout
from homelabnext.retro.run import State, run_once, status_doc
from homelabnext.retro.settings import load_settings

PAGE = 10
#: how the attributes of a test lie in time: all in one second, three a second, one a minute
LAYOUTS = {
    "one-second": lambda i: 0,
    "three-a-second": lambda i: i // 3,
    "spread": lambda i: 60 * i,
}


@pytest.fixture(autouse=True)
def _small_pages(monkeypatch):
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", PAGE)


@pytest.fixture(params=LAYOUTS)
def layout(request):
    return LAYOUTS[request.param]


def _name(i, type_="domain"):
    return f"{type_}-{i}.example.com"


def _ts(when):
    return int(when.timestamp())


class Rig:
    """The first run is at NOW; every later one an hour after the one before it."""

    def __init__(self, tmp_path, *, cap=1, types=("domain",), layout=lambda i: 0, **retro):
        self.types, self.layout, self.now = types, layout, NOW
        cfg = write_settings(
            tmp_path,
            retro={"max_pages_per_run": cap, **retro},
            intel={
                "url": "https://intel.example.com", "key_file": "k", "ca_file": "c",
                "types": list(types),
            },
        )  # fmt: skip
        self.s, self.eng, self.intel = load_settings(cfg), FakeEngine(), FakeIntel()
        for t in types:
            self.intel.add(t, 1, _name(1, t))
        for _ in range(0, len(types), cap):  # every type gets its first page
            run_once(self.s, engine=self.eng, intel=self.intel, clock=Clock())
        self.base = NOW + timedelta(minutes=5)

    def add(self, ids, type_="domain", *, at=None):
        """Attributes at ``at``, else laid out from five minutes after the last run."""
        for n, i in enumerate(ids):
            when = at or self.base + timedelta(seconds=self.layout(n))
            self.intel.add(type_, i, _name(i, type_), at=when)
            self.eng.dns(NOW, _name(i, type_))

    def run(self, after=timedelta(hours=1)):
        self.now += after
        self.base = self.now + timedelta(minutes=5)
        return run_once(self.s, engine=self.eng, intel=self.intel, clock=Clock(self.now))

    def entry(self, type_="domain"):
        return State(self.s.state_dir).doc["types"][type_]

    def finish(self, runs=60):
        """Until a run has read everything up to its own beginning, the overlap included."""
        for _ in range(runs):
            out = self.run(after=timedelta(hours=4))
            if not out.intake["types_unfinished"]:
                assert {t: self.entry(t)["read_to"] for t in self.types} == dict.fromkeys(
                    self.types, _ts(self.now)
                )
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


@pytest.mark.parametrize("cap", [1, 3, 50])
def test_every_attribute_is_stored_once_wherever_the_page_borders_fall(tmp_path, layout, cap):
    r = Rig(tmp_path, layout=layout, cap=cap)
    r.add(range(2, 63))
    r.finish()
    r.once(range(2, 63))
    r.finish()  # the overlap brings them all again
    r.once(range(2, 63))


def test_attributes_added_between_runs(tmp_path, layout):
    r = Rig(tmp_path, layout=layout)
    r.add(range(2, 32))
    r.run()
    r.add(range(32, 70))
    r.finish()
    r.once(range(2, 70))


@pytest.mark.parametrize("gone", [1, 3, 8, 10])
def test_attributes_removed_between_runs_lose_nothing(tmp_path, layout, gone):
    r = Rig(tmp_path, layout=layout)
    r.add(range(2, 42))
    r.run()
    stored = set(r.stored())
    r.intel.remove("domain", *range(2, 2 + gone))  # every later one moves towards page 1
    r.finish()
    r.once(range(2 + gone, 42))
    assert stored <= set(r.stored())  # what was read before it went stays


def test_many_pages_removed_between_runs_lose_nothing(tmp_path, layout):
    r = Rig(tmp_path, layout=layout)
    r.add(range(2, 102))
    for _ in range(5):
        r.run()
    r.intel.remove("domain", *range(2, 50))  # the saved place is now past the end of the second
    r.finish()
    r.once(range(50, 102))


def test_attributes_removed_between_two_pages_of_one_run_lose_nothing(tmp_path, layout):
    r = Rig(tmp_path, layout=layout, cap=50)
    r.add(range(2, 42))
    start = r.intel.searches

    def shrink(n):
        if n == start + 2:  # before the second page is answered
            r.intel.remove("domain", 2, 3, 4)

    r.intel.before = shrink
    r.finish()
    r.once(range(5, 42))


def test_an_attribute_that_changes_during_a_walk_is_read_at_its_new_time(tmp_path, layout):
    r = Rig(tmp_path, layout=layout)
    r.add(range(2, 32))
    r.run()
    r.intel.edit("domain", 2, at=r.now)  # taken already, the same value: known when it comes again
    r.intel.edit("domain", 31, at=r.now)  # not yet taken: it left the part still to be read
    r.intel.edit("domain", 3, "edited.example.com", at=r.now)  # a value nobody has looked for
    r.finish()
    r.once(range(2, 32))
    assert r.stored()["edited.example.com"] == 1


@pytest.mark.parametrize("arrived", [0, 4])
def test_a_run_cut_between_the_write_and_the_state_repeats_nothing(tmp_path, layout, arrived):
    r = Rig(tmp_path, layout=layout)
    r.add(range(2, 32))
    r.run()
    real = r.eng.query

    def die_after_the_insert(sql, params=None):
        out = real(sql, params)
        if sql.startswith('INSERT INTO "writecat"."retro"."indicator"') and any(
            str(v).startswith("domain-") for v in params.values()
        ):  # the intake's, not the self-test's own
            raise KeyboardInterrupt
        return out

    r.eng.query = die_after_the_insert
    with pytest.raises(KeyboardInterrupt):
        r.run()
    assert State(r.s.state_dir).doc["writing"]  # named before they were written
    r.eng.query = real
    r.add(range(32, 32 + arrived))
    r.finish()
    r.once(range(2, 32 + arrived))


def test_an_empty_platform(tmp_path):
    r = Rig(tmp_path)
    r.intel.attrs.clear()
    for _ in range(3):
        out = r.run()
        assert out.intake["read"] == 0 and out.intake["types_unfinished"] == []
    assert r.entry()["read_to"] == _ts(r.now) and r.entry()["walk"] is None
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
def test_an_error_half_way_moves_nothing_past_what_was_stored(tmp_path, layout, reply):
    r = Rig(tmp_path, layout=layout, cap=50)
    r.add(range(2, 32))
    r.intel.broken = (r.intel.searches + 2, reply)
    with pytest.raises(IntelError):
        r.run()
    assert r.entry()["read_to"] == _ts(NOW) and len(r.eng.rows("indicator")) == PAGE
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
    assert set(r.stored()) >= {_name(i, "hostname") for i in range(2, 5)}  # not starved


def test_several_types_with_a_small_cap_all_get_through(tmp_path, layout):
    r = Rig(tmp_path, cap=2, types=("domain", "hostname"), layout=layout)
    r.add(range(2, 32))
    r.add(range(2, 25), "hostname")
    r.finish()
    r.once(range(2, 32))
    r.once(range(2, 25), "hostname")


# -- a bulk import


def test_a_bulk_import_is_read_over_several_runs_and_the_summary_says_what_is_left(tmp_path):
    """300 rows in an hour, 3 pages of 10 a run, an overlap that holds all of them: each run gets
    further than the one before it, although the next walk would begin at the overlap again."""
    r = Rig(tmp_path, cap=3, layout=lambda n: 12 * n)
    r.add(range(2, 302))
    left, stored = [], []
    for _ in range(40):
        out = r.run()
        stored.append(len(r.eng.rows("indicator")))
        if r.entry()["read_to"] > _ts(NOW):  # the first walk is at its end
            break
        assert out.status == "waiting" and "page cap" in out.waiting["why"]
        place = out.intake["left"]["domain"]
        left.append(place["read_to"])
        assert place["hours"] == round((_ts(r.now) - r.entry()["walk"]["at"]) / 3600, 1)
    assert left == sorted(set(left)) and stored == sorted(set(stored))  # further every time
    assert len(left) <= 12  # 300 rows, 27 to 30 new ones a run
    r.finish()
    r.once(range(2, 302))


def test_a_late_row_that_comes_in_behind_a_walk_of_several_runs_is_the_next_walks(tmp_path):
    r = Rig(tmp_path, cap=1, layout=lambda n: 60 * n)
    r.add(range(2, 62))
    r.run()
    r.run()  # the walk has passed the first minutes
    passed = NOW + timedelta(minutes=5, seconds=30)
    assert r.entry()["walk"]["at"] > _ts(passed)
    r.add([900], at=passed)
    r.finish()
    r.once([*range(2, 62), 900])


# -- a search that gets no answer


@pytest.mark.parametrize(
    "gone",
    [
        TimeoutError(),
        urllib.error.URLError(TimeoutError("timed out")),
        urllib.error.HTTPError("https://intel.example.com", 504, "x", {}, None),
    ],
    ids=["while-reading", "while-waiting", "proxy-504"],
)
def test_after_a_timeout_the_run_starts_no_other_search(tmp_path, gone):
    r = Rig(tmp_path, cap=50, types=("domain", "hostname"))
    r.add(range(2, 5))
    r.add(range(2, 5), "hostname")
    r.intel.broken = (r.intel.searches + 1, gone)
    before = r.intel.searches
    with pytest.raises(IntelTimeout, match="may still run"):
        r.run()
    assert r.intel.searches == before + 1  # neither again nor for the other type
    assert r.entry("domain")["read_to"] == _ts(NOW)
    r.finish()
    r.once(range(2, 5))
    r.once(range(2, 5), "hostname")


def test_after_timeouts_the_slices_are_shorter_for_a_week(tmp_path):
    r = Rig(tmp_path, cap=500)
    r.add([2], at=NOW + timedelta(hours=1))
    asked = []
    for _ in range(5):  # a stretch of time the platform cannot answer
        r.intel.broken = (r.intel.searches + 1, TimeoutError())
        with pytest.raises(IntelTimeout):
            r.run(after=timedelta(0))
        asked.append(r.entry()["short"]["slice_s"])
    whole, least = intake_mod.SLICE_S, intake_mod.LEAST_SLICE_S
    assert asked == [whole // 4, whole // 16, least, least, least]

    def widths():
        r.intel.calls.clear()
        r.run(after=timedelta(days=1))
        spans = [(since, until) for _, since, until, *_ in r.intel.calls]
        return spans, max(until - since + 1 for since, until in spans)

    spans, widest = widths()
    first = spans[: next(n for n, (_, until) in enumerate(spans) if until == _ts(NOW)) + 1]
    assert first[0][0] == _ts(NOW) - 12 * 3600 and len(first) == 13
    assert all(b[0] == a[1] + 1 for a, b in itertools.pairwise(first))  # no second left out
    assert widest == least  # the walk after it, in the same run, too
    r.once([2])
    assert [widths()[1] for _ in range(6)] == [least] * 6
    assert widths()[1] == 36 * 3600 + 1 and "short" not in r.entry()  # a day and the overlap


def test_what_was_stored_is_swept_although_the_platform_does_not_answer(tmp_path):
    """Else a platform that never answers one search would keep every stored value waiting."""
    r = Rig(tmp_path, cap=50, types=("domain", "hostname"))
    r.add(range(2, 32))
    r.intel.broken = (r.intel.searches + 2, TimeoutError())
    with pytest.raises(IntelTimeout):
        r.run()
    r.once(range(2, 2 + PAGE))  # the first page: stored and searched
    last = status_doc(r.s.state_dir)["last_run"]
    assert last["status"] == "platform not read" and last["sweep"]["sightings"] == PAGE
    assert last["waiting"]["why"] == ["platform not read"]
    assert last["intake"]["types_unfinished"] == ["domain", "hostname"]


def test_a_long_stretch_of_hidden_rows_in_one_second_is_passed(tmp_path):
    """More rows on the platform's allow list than two pages overlap by: the next page cannot begin
    at a row the job has seen, and going back for it would never end."""
    r = Rig(tmp_path, cap=50)
    r.add(range(2, 102))
    r.intel.allowed = {_name(i) for i in range(15, 60)}
    r.finish()
    r.once([*range(2, 15), *range(60, 102)])


def test_a_search_starts_above_the_place_reached_and_ends_past_it(monkeypatch):
    """At the real page size, anywhere in a list of millions: a little overlap, and new rows.
    Very small pages cannot promise this (no whole page reaches far enough)."""
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", 1000)
    for rank in [*range(1, 5000), *range(5000, 5_000_000, 997)]:
        page, limit = intake_mod._window(rank)
        offset = (page - 1) * limit
        assert limit <= 1000 and offset < rank, rank  # starts above the place reached
        assert offset + limit > rank + 100, rank  # and brings at least a tenth of a page more
