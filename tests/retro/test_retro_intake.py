# SPDX-License-Identifier: Apache-2.0
"""Intake: the mark, the first run, what an attribute's time can and cannot say, the checks on a
reply, pages into stored batches, never-searched values.  A walk over several pages: test_retro_resume."""

from __future__ import annotations

import contextlib
import http.client
import itertools
import json
import socket
import threading
import time
from datetime import timedelta

import pytest
from retro_rig import NOW, SHA, Clock, FakeEngine, FakeIntel, Reply, addr, write_settings

from homelabnext.retro import cli as rcli
from homelabnext.retro import intake as intake_mod
from homelabnext.retro import intel as intel_mod
from homelabnext.retro.intel import IntelError, IntelReader, IntelTimeout
from homelabnext.retro.model import RetroError
from homelabnext.retro.run import State, run_once
from homelabnext.retro.settings import load_settings

PUB = addr(
    203, 0, 113, 9
)  # documentation range, but the tests use Indicator-free intake: see below


def _setup(tmp_path, **retro):
    s = load_settings(write_settings(tmp_path, retro=retro))
    return s, FakeEngine(), FakeIntel()


def _go(s, eng, intel, clock=None):
    return run_once(s, engine=eng, intel=intel, clock=clock or Clock())


def _rows(eng):
    return {r["value"]: r for r in eng.rows("indicator")}


def _ts(when):
    return int(when.timestamp())


def test_a_first_run_sets_the_mark_to_now_and_reads_no_history(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 7, "old.example.com", at=NOW - timedelta(days=9))
    intel.add("domain", 9, "older.example.com", at=NOW - timedelta(seconds=1))
    out = _go(s, eng, intel)
    assert out.intake["started_at"]["domain"] == NOW.isoformat() and out.intake["read"] == 0
    assert eng.rows("indicator") == [] and State(s.state_dir).doc["queue"] == []
    entry = State(s.state_dir).doc["types"]["domain"]
    assert entry["read_to"] == _ts(NOW) and entry["walk"] is None
    # one search a type, of this one second: it proves the key and the reply, not a history
    assert [c[1:3] for c in intel.calls] == [(_ts(NOW), _ts(NOW))] * len(s.intel.types)


def test_a_first_run_whose_one_second_fills_a_page_reads_it_to_its_end(tmp_path, monkeypatch):
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", 10)
    s, eng, intel = _setup(tmp_path)
    for i in range(1, 26):
        intel.add("domain", i, f"n{i}.example.com", at=NOW)
    out = _go(s, eng, intel)
    assert len(eng.rows("indicator")) == 25 and out.intake["types_unfinished"] == []


def test_a_first_run_that_cannot_read_the_platform_fails_and_leaves_no_mark(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.broken = (1, {"errors": "no"})
    with pytest.raises(IntelError):
        _go(s, eng, intel)
    assert State(s.state_dir).doc["types"] == {} and intel.searches == 1
    day = NOW + timedelta(days=1)
    out = _go(s, eng, intel, Clock(day))  # this is the first run then
    assert out.intake["started_at"]["domain"] == day.isoformat()


def test_a_first_run_may_read_some_days_back(tmp_path):
    s, eng, intel = _setup(tmp_path, first_days=3)
    intel.add("domain", 1, "history.example.com", at=NOW - timedelta(days=3, seconds=1))
    intel.add("domain", 2, "recent.example.com", at=NOW - timedelta(days=3))
    out = _go(s, eng, intel)
    assert set(_rows(eng)) == {"recent.example.com"}
    assert out.intake["started_at"]["domain"] == (NOW - timedelta(days=3)).isoformat()
    assert State(s.state_dir).doc["types"]["domain"]["read_to"] == _ts(NOW)


def test_only_what_changed_since_the_mark_is_taken_and_only_once(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 9, "old.example.com")
    _go(s, eng, intel)
    later = NOW + timedelta(days=1)
    intel.add("domain", 10, "new-a.example.com", at=NOW + timedelta(hours=13))
    intel.add("domain", 11, "new-b.example.com", at=later)
    out = _go(s, eng, intel, Clock(later))
    assert set(_rows(eng)) == {"new-a.example.com", "new-b.example.com"}
    assert out.intake["search"] == 2 and out.intake["read"] == 2 and out.intake["known"] == 0
    again = _go(s, eng, intel, Clock(later))  # nothing new: the overlap brings them, known
    assert again.intake["read"] == again.intake["known"] == 2 and again.intake["search"] == 0
    assert len(eng.rows("indicator")) == 2 and again.sweep["batches_done"] == 0


def test_no_search_is_without_a_time_bound_or_wider_than_a_slice(tmp_path):
    """The fake platform refuses any other search; a long pause becomes several of them."""
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    intel.calls.clear()
    intel.add("domain", 1, "a.example.com", at=NOW + timedelta(days=5))
    _go(s, eng, intel, Clock(NOW + timedelta(days=9)))
    mine = [(since, until) for t, since, until, *_ in intel.calls if t == "domain"]
    assert mine[0][0] == _ts(NOW) - 12 * 3600 and mine[-1][1] == _ts(NOW + timedelta(days=9))
    assert all(until - since < intake_mod.SLICE_S for since, until in mine) and len(mine) == 5
    assert all(b[0] == a[1] + 1 for a, b in itertools.pairwise(mine))  # no second left out
    assert set(_rows(eng)) == {"a.example.com"}


# -- the time is the platform's, not the arrival's


def test_a_row_that_arrives_with_an_older_time_is_read_inside_the_overlap_only(tmp_path):
    s, eng, intel = _setup(tmp_path, overlap_hours=6)
    _go(s, eng, intel)
    day = NOW + timedelta(days=1)
    _go(s, eng, intel, Clock(day))
    # both come in after that run; a feed kept the source's times
    intel.add("domain", 1, "late.example.com", at=day - timedelta(hours=6))
    intel.add("domain", 2, "too-late.example.com", at=day - timedelta(hours=6, seconds=1))
    _go(s, eng, intel, Clock(day + timedelta(days=1)))
    assert set(_rows(eng)) == {"late.example.com"}  # the other: a person's sweep (docs/retro.md)


def test_a_time_in_the_future_waits_for_its_time_and_does_not_move_the_mark(tmp_path):
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    intel.add("domain", 1, "future.example.com", at=NOW + timedelta(days=2))
    day = NOW + timedelta(days=1)
    intel.add("domain", 2, "now.example.com", at=day)
    _go(s, eng, intel, Clock(day))
    assert set(_rows(eng)) == {"now.example.com"}
    assert State(s.state_dir).doc["types"]["domain"]["read_to"] == _ts(day)
    _go(s, eng, intel, Clock(NOW + timedelta(days=2)))
    assert set(_rows(eng)) == {"now.example.com", "future.example.com"}


def test_a_feed_that_touches_every_attribute_daily_brings_nothing_to_search_twice(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "before-the-job.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "a.example.com", at=NOW + timedelta(hours=1))
    seen = []
    for d in range(1, 4):
        now = NOW + timedelta(days=d)
        for i in (1, 2):
            intel.edit("domain", i, at=now - timedelta(minutes=5))
        out = _go(s, eng, intel, Clock(now))
        seen.append((out.intake["search"], out.intake["known"], out.sweep["batches_done"]))
    # the one older than the first run was never looked for: once, like a new one
    assert seen == [(2, 0, 1), (0, 2, 0), (0, 2, 0)]


def test_a_changed_attribute_is_new_only_when_its_value_is(tmp_path):
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    intel.add("domain", 1, "a.example.com")
    intel.add("domain", 2, "b.example.com")
    _go(s, eng, intel)
    day = NOW + timedelta(days=1)
    intel.edit("domain", 1, at=day)  # a comment, a category
    intel.edit("domain", 2, "b2.example.com", at=day)
    out = _go(s, eng, intel, Clock(day))
    assert out.intake["search"] == 1 and out.intake["known"] == 1
    assert set(_rows(eng)) == {"a.example.com", "b.example.com", "b2.example.com"}


def test_a_value_known_from_another_attribute_or_a_sibling_type_is_not_searched_again(tmp_path):
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    intel.add("domain", 1, "a.example.com")
    _go(s, eng, intel)
    intel.add("domain", 50, "A.example.com")  # listed again in another event
    intel.add("hostname", 51, "a.example.com")
    out = _go(s, eng, intel)
    assert out.intake["search"] == 0 and len(eng.rows("indicator")) == 1


def test_two_batches_of_one_day_never_share_a_name(tmp_path):
    """Writing a batch replaces the rows of its name: attributes that come again with other
    values must not take the place of what they brought before."""
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    for i in (5, 6, 7):
        intel.add("domain", i, f"first-{i}.example.com")
    _go(s, eng, intel)
    for i in (5, 6, 7):
        intel.edit("domain", i, f"second-{i}.example.com")
    _go(s, eng, intel)
    assert set(_rows(eng)) == {
        f"{w}-{i}.example.com" for w in ("first", "second") for i in (5, 6, 7)
    }
    assert len({r["batch_id"] for r in eng.rows("indicator")}) == 2


@pytest.mark.parametrize("first", [True, False])
def test_a_clock_ahead_of_the_platforms_is_refused_and_moves_nothing(tmp_path, first):
    s, eng, intel = _setup(tmp_path)
    if not first:
        _go(s, eng, intel)
    before = State(s.state_dir).doc["types"]
    intel.add("domain", 1, "a.example.com", at=NOW + timedelta(minutes=1))
    intel.clock = NOW + timedelta(hours=1)
    with pytest.raises(RetroError, match=r"this run's clock says .* the platform's"):
        _go(s, eng, intel, Clock(NOW + timedelta(days=400)))
    assert State(s.state_dir).doc["types"] == before and eng.rows("indicator") == []
    out = _go(s, eng, intel, Clock(NOW + timedelta(hours=1)))  # a little apart is allowed
    assert out.status == "ok"
    _go(s, eng, intel, Clock(NOW + timedelta(hours=1, minutes=5)))
    with pytest.raises(RetroError, match="clock"):
        _go(s, eng, intel, Clock(NOW + timedelta(hours=1, minutes=6)))


def test_a_clock_behind_a_mark_or_the_end_of_a_walk_is_refused(tmp_path, monkeypatch):
    s, eng, intel = _small(tmp_path, monkeypatch, max_pages_per_run=6)
    before = State(s.state_dir).path.read_text()
    with pytest.raises(RetroError, match="domain: the platform is read up to"):
        _go(s, eng, intel, Clock(NOW - timedelta(days=30)))
    assert State(s.state_dir).path.read_text() == before  # the mark did not move back
    day = NOW + timedelta(days=1)
    for i in range(1, 91):
        intel.add("domain", i, f"n{i}.example.com", at=NOW + timedelta(minutes=i))
    _go(s, eng, intel, Clock(day))  # cut: the mark is still NOW, the walk ends a day later
    assert State(s.state_dir).doc["types"]["domain"]["walk"]["to"] == _ts(day)
    with pytest.raises(RetroError, match="put the clock right"):
        _go(s, eng, intel, Clock(NOW + timedelta(hours=2)))


def test_a_small_page_that_was_shortened_proves_nothing_about_larger_ones(tmp_path, monkeypatch):
    s, eng, intel = _small(tmp_path, monkeypatch)
    intel.page_size = 4
    for i in range(1, 4):  # three rows and one of them hidden: the role's four are enough here
        intel.add("domain", i, f"n{i}.example.com")
    intel.allowed = {"n3.example.com"}
    for i in range(11, 41):
        intel.add("hostname", i, f"n{i}.example.com")
    with pytest.raises(IntelError, match="at most 4 rows a search"):
        _go(s, eng, intel)
    assert set(_rows(eng)) == {"n1.example.com", "n2.example.com"}


def test_a_value_that_left_the_ignore_list_is_searched_when_it_comes_again(tmp_path):
    s, eng, intel = _setup(tmp_path, ignore_domains=["example.com"])
    _go(s, eng, intel)
    intel.add("domain", 1, "a.example.com")
    assert _go(s, eng, intel).intake["never_searched"] == 1
    assert _go(s, eng, intel).intake["known"] == 1  # as long as nothing has changed
    s = load_settings(write_settings(tmp_path))
    assert _go(s, eng, intel).intake["search"] == 1
    assert _go(s, eng, intel).intake["known"] == 1


# -- the reply is checked, and a short page is not taken for the last one


def _small(tmp_path, monkeypatch, **retro):
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", 10)
    s, eng, intel = _setup(tmp_path, **retro)
    _go(s, eng, intel)
    return s, eng, intel


@pytest.mark.parametrize(
    "hidden", [{4}, {10}, {30}, {29, 30}, {1}, set(range(8, 23)), set(range(1, 31)), set()],
    ids=["middle", "page-border", "last", "last-two", "first", "a-whole-page", "all", "none"],
)  # fmt: skip
@pytest.mark.parametrize("apart", [0, 60])
def test_a_page_the_platform_shortened_neither_ends_the_walk_nor_stops_it(
    tmp_path, monkeypatch, hidden, apart
):
    """Values on the platform's allow list are taken out of a page after it was cut."""
    s, eng, intel = _small(tmp_path, monkeypatch)
    start = NOW - timedelta(hours=1)
    for i in range(1, 31):
        intel.add("domain", i, f"n{i}.example.com", at=start + timedelta(seconds=apart * i))
    intel.allowed = {f"n{i}.example.com" for i in hidden}
    out = _go(s, eng, intel)
    assert set(_rows(eng)) == {f"n{i}.example.com" for i in range(1, 31) if i not in hidden}
    assert out.status == "ok" and out.intake["types_unfinished"] == []


@pytest.mark.parametrize(("rows", "more"), [(5, False), (10, True)])
def test_a_page_whose_last_row_is_hidden_says_rightly_whether_more_follows(rows, more):
    intel = FakeIntel()
    for i in range(1, rows + 3 * more + 1):
        intel.add("domain", i, f"n{i}.example.com")
    intel.allowed = {f"n{rows}.example.com"}
    got = intel.page("domain", since=1, until=_ts(NOW), page=1, limit=10)
    assert (len(got.rows), got.more) == (rows - 1, more)


def test_without_the_platforms_count_a_full_page_tells(tmp_path, monkeypatch):
    s, eng, intel = _small(tmp_path, monkeypatch)
    intel.count_header = False
    for i in range(1, 31):
        intel.add("domain", i, f"n{i}.example.com")
    _go(s, eng, intel)
    assert len(eng.rows("indicator")) == 30


@pytest.mark.parametrize("rows", [5, 30])
def test_a_role_that_allows_less_than_a_page_is_named_and_loses_nothing(
    tmp_path, monkeypatch, rows
):
    s, eng, intel = _small(tmp_path, monkeypatch)
    intel.page_size = 4
    for i in range(1, rows + 1):
        intel.add("domain", i, f"n{i}.example.com", at=NOW - timedelta(minutes=40 - i))
    with pytest.raises(IntelError, match="at most 4 rows a search, and 10 are needed"):
        _go(s, eng, intel)
    intel.page_size = 1000
    _go(s, eng, intel)
    assert len(eng.rows("indicator")) == rows


def _answer(rows, **kw):
    return IntelReader(
        "https://intel.example.com", "k", "ca",
        opener=lambda req, timeout: Reply({"response": {"Attribute": rows}}, **kw),
    )  # fmt: skip


def _raw(id_, at, type_="domain"):
    return {"id": str(id_), "type": type_, "value": "a.example.com", "timestamp": str(at)}


@pytest.mark.parametrize(
    ("rows", "why"),
    [
        ([_raw(2, 100), _raw(1, 100)], "id 2 of 100 followed by id 1 of 100"),
        ([_raw(1, 101), _raw(2, 100)], "id 1 of 101 followed by id 2 of 100"),
        ([_raw(2, 100), _raw(2, 100)], "id 2 of 100 followed by id 2"),
        ([_raw(1, 99)], "asked for the time 100 to 200"),
        ([_raw(1, 201)], "asked for the time 100 to 200"),
        ([_raw(1, 150, "url")], "another type"),
        ([{"id": "1", "type": "domain", "value": "x"}], "lacks an id, type, value or time"),
    ],
)
def test_a_reply_that_is_not_what_was_asked_is_refused(rows, why):
    with pytest.raises(IntelError, match=why):
        _answer(rows).page("domain", since=100, until=200)


@pytest.mark.parametrize(("since", "until"), [(0, 5), (-1, 5), (6, 5)])
def test_a_search_without_a_real_time_bound_is_never_sent(since, until):
    reader = IntelReader("https://intel.example.com", "k", "ca", opener=_never)
    with pytest.raises(IntelError, match="needs a time bound"):
        reader.page("domain", since=since, until=until)


def _never(*a, **k):
    raise AssertionError("a search was sent")


def test_a_platform_that_ignores_the_order_is_refused_and_nothing_moves(tmp_path):
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    before = State(s.state_dir).doc["types"]["domain"]
    intel.add("domain", 1, "a.example.com")
    intel.add("domain", 2, "b.example.com")
    intel.ignore_order = True
    with pytest.raises(IntelError, match=r"domain: asked for Attribute\.timestamp asc"):
        _go(s, eng, intel)
    assert State(s.state_dir).doc["types"]["domain"]["read_to"] == before["read_to"]
    assert eng.rows("indicator") == []


def test_a_slow_reply_is_given_up_at_the_limit_not_at_each_piece():
    """Over a real connection: a body that trickles never trips the socket's own time limit."""
    ours, theirs = socket.socketpair()
    done = threading.Event()

    def trickle():
        with theirs, contextlib.suppress(OSError):
            theirs.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n")
            for _ in range(200):
                theirs.sendall(b" ")
                if done.wait(0.05):
                    return

    def answer(req, timeout):
        ours.settimeout(timeout)
        resp = http.client.HTTPResponse(ours)
        resp.begin()
        return resp

    sender = threading.Thread(target=trickle)
    sender.start()
    reader = IntelReader("https://intel.example.com", "k", "ca", timeout_s=0.5, opener=answer)
    began = time.monotonic()
    try:
        with pytest.raises(IntelTimeout, match=r"did not answer in 0\.5 s"):
            reader.page("domain", since=1, until=2)
        assert time.monotonic() - began < 8  # the whole body takes ten
    finally:
        done.set()
        sender.join()
        ours.close()


def test_the_jobs_time_limit_reaches_every_search(tmp_path, monkeypatch):
    waits = []

    class Opener:
        def open(self, req, timeout=None):
            waits.append(timeout)
            return Reply({"response": {"Attribute": []}})

    monkeypatch.setattr(intel_mod, "credential_opener", lambda ca: Opener())
    key = tmp_path / "key"
    key.write_text("k")
    key.chmod(0o600)
    intel = {
        "url": "https://intel.example.com", "key_file": str(key), "ca_file": "c",
        "types": ["domain"],
    }  # fmt: skip
    for retro, want in (({}, 60), ({"search_timeout_s": 45}, 45)):
        s = load_settings(write_settings(tmp_path, retro=retro, intel=intel))
        rcli._open_intel(s).page("domain", since=1, until=2)
        assert waits.pop() == want


def test_the_id_marks_of_an_earlier_version_are_ignored_and_replaced(tmp_path, capsys):
    s, eng, intel = _setup(tmp_path)
    for i in range(1, 8):
        intel.add("domain", i, f"n{i}.example.com")
    st = State(s.state_dir)
    st.dir.mkdir(parents=True, exist_ok=True)
    st.doc["types"] = {
        "domain": {"watermark_id": 1, "in_progress": {"newest_id": 9, "low_id": 5, "rank": 4}},
        "url": {"watermark_id": 7, "in_progress": None, "read_at": "20261201T000000Z"},
    }
    st.doc["marks"] = 2
    st.save()
    out = _go(s, eng, intel)
    assert out.intake["started_at"]["domain"] == NOW.isoformat() and out.intake["read"] == 0
    assert "(domain, url) are attribute ids, not times" in capsys.readouterr().err
    doc = State(s.state_dir).doc
    assert doc["marks"] == intake_mod.MARKS and "watermark_id" not in doc["types"]["domain"]
    intel.add("domain", 9, "new.example.com")
    assert _go(s, eng, intel).intake["search"] == 1
    assert "attribute ids" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (addr(10, 0, 0, 1), "private or documentation address"),
        (addr(127, 0, 0, 1), "loopback address"),
        (addr(169, 254, 1, 1), "link-local address"),
        (addr(192, 0, 2, 5), "private or documentation address"),
        (addr(198, 51, 100, 5), "private or documentation address"),
    ],
)
def test_private_loopback_link_local_and_documentation_addresses_are_stored_never_searched_with_the_reason(
    tmp_path, raw, reason
):
    s, eng, intel = _setup(tmp_path)
    intel.add("ip-src", 1, addr(93, 184, 216, 34))
    _go(s, eng, intel)
    intel.add("ip-src", 2, raw)
    out = _go(s, eng, intel)
    row = _rows(eng)[raw]
    assert row["status"] == "never_searched" and row["reason"] == reason
    assert row["kind"] == "ip" and row["intel_type"] == "ip-src" and row["attribute_id"] == 2
    assert out.intake["never_searched"] == 1 and out.intake["by_reason"] == {reason: 1}
    assert State(s.state_dir).doc["queue"] == []  # nothing to search, nothing queued


def test_ignore_list_values_are_stored_never_searched_with_the_reason(tmp_path):
    s, eng, intel = _setup(tmp_path, ignore_domains=["ignored.example.com"])
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "www.ignored.example.com")
    intel.add("domain", 3, "bad.example.com")
    _go(s, eng, intel)
    rows = _rows(eng)
    assert rows["www.ignored.example.com"]["reason"] == "on the ignore list"
    assert rows["www.ignored.example.com"]["status"] == "never_searched"
    assert rows["bad.example.com"]["status"] == "search"


# The shape of a flagged attribute is read from the platform's own program (MISP 2.5.44,
# app/Model/Warninglist.php, attachWarninglistToAttributes); the values here are made up.
def _hit(name, category="false_positive"):
    return {
        "value": "a.example.com",
        "match": "example.com",
        "warninglist_id": "83",
        "warninglist_name": name,
        "warninglist_category": category,
    }


def _warned(warnings):
    [a] = _answer([{**_raw(5, 5), "warnings": warnings}]).page("domain", since=1, until=9).rows
    return a.warning


@pytest.mark.parametrize(
    ("hits", "name"),
    [
        ([_hit("List of x")], "List of x"),
        ([{**_hit("List of x"), "comment": "a note"}], "List of x"),
        ([_hit("Second by name"), _hit("First by name")], "Second by name"),
        ([_hit("Known ones", "known")], None),
        ([_hit("Known ones", "known"), _hit("List of x")], "List of x"),
    ],
    ids=["one", "with-comment", "two-takes-the-first", "known", "known-and-false-positive"],
)
def test_a_flagged_attribute_carries_the_name_of_its_first_false_positive_list(hits, name):
    assert _warned(hits) == name


def test_an_attribute_without_warnings_is_not_flagged():
    [a] = _answer([_raw(5, 5)]).page("domain", since=1, until=9).rows
    assert a.warning is None


@pytest.mark.parametrize(
    "warnings",
    [
        None,
        [],
        {},
        "List of x",
        ["List of x"],
        [{"warninglist_category": "false_positive"}],
        [_hit("")],
        [_hit(7)],
        [_hit("List of x", "other")],
        [{k: v for k, v in _hit("x").items() if k != "warninglist_category"}],
        [_hit("List of x"), "more"],
    ],
)
def test_warnings_of_an_unknown_shape_are_refused(warnings):
    with pytest.raises(IntelError, match="warnings of an unknown shape"):
        _warned(warnings)


def test_every_search_asks_for_the_hits_and_does_not_enforce_the_lists():
    sent = []

    def opener(req, timeout):
        sent.append(json.loads(req.data))
        return Reply({"response": {"Attribute": []}})

    IntelReader("https://intel.example.com", "k", "ca", opener=opener).page(
        "domain", since=1, until=2
    )
    assert sent[0]["includeWarninglistHits"] == 1 and sent[0]["enforceWarninglist"] == 0


def test_warning_list_values_are_stored_never_searched_with_the_list_name(tmp_path):
    s, eng, intel = _setup(tmp_path)
    _go(s, eng, intel)
    long_name = "List of " + "x" * 300
    intel.add("domain", 1, "listed.example.com", warning="List of x")
    intel.add("domain", 2, "long.example.com", warning=long_name)
    intel.add("domain", 3, "other.example.com")
    out = _go(s, eng, intel)
    rows = _rows(eng)
    assert rows["listed.example.com"]["status"] == "never_searched"
    assert rows["listed.example.com"]["reason"] == "on a warning list: List of x"
    assert rows["long.example.com"]["reason"] == f"on a warning list: {long_name}"[:200]
    assert rows["other.example.com"]["status"] == "search"
    assert (
        out.as_dict()["warning_lists"] == "2 of 3 values read are on a false-positive warning list"
    )


def test_no_flagged_value_does_not_claim_that_the_lists_are_on(tmp_path):
    s, eng, intel = _setup(tmp_path)
    assert _go(s, eng, intel).as_dict()["warning_lists"] == (
        "0 of 0 values read are on a false-positive warning list"
        " (also when no list is switched on in the platform)"
    )


def test_a_never_searched_value_is_never_in_a_statement(tmp_path):
    s, eng, intel = _setup(tmp_path, ignore_domains=["ignored.example.com"])
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    secret = addr(10, 9, 8, 7)
    intel.add("ip-src", 5, secret)
    intel.add("domain", 6, "x.ignored.example.com")
    intel.add("domain", 7, "bad.example.com")
    eng.statements.clear()
    eng.dns(NOW, "x.ignored.example.com")
    eng.net(NOW, addr(192, 0, 2, 1), secret)
    _go(s, eng, intel)
    for sql, params in eng.statements:
        if sql.startswith("INSERT"):
            continue
        assert secret not in map(str, params.values()) and "ignored.example.com" not in json.dumps(
            list(map(str, params.values()))
        )
    assert eng.rows("sighting") == []  # an event of a never-searched value gives no sighting


def test_the_two_address_types_and_the_two_name_types_map_to_one_kind_each(tmp_path):
    s, eng, intel = _setup(tmp_path)
    for t in ("domain", "hostname", "ip-src", "ip-dst", "sha256", "url"):
        intel.add(t, 1, "seed.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "a.example.com")
    intel.add("hostname", 2, "b.example.com")
    intel.add("ip-src", 2, addr(93, 184, 216, 34))
    intel.add("ip-dst", 2, addr(93, 184, 216, 35))
    intel.add("sha256", 2, SHA)
    intel.add("url", 2, "https://c.example.com/p")
    _go(s, eng, intel)
    kinds = {r["intel_type"]: r["kind"] for r in eng.rows("indicator")}
    assert kinds == {
        "domain": "domain", "hostname": "domain", "ip-src": "ip", "ip-dst": "ip",
        "sha256": "sha256", "url": "url",
    }  # fmt: skip


def test_a_value_that_disagrees_with_its_type_is_not_searched_under_either(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, addr(93, 184, 216, 34))
    _go(s, eng, intel)
    row = _rows(eng)[addr(93, 184, 216, 34)]
    assert row["status"] == "never_searched" and "type says domain" in row["reason"]


def test_an_unmapped_type_in_the_settings_is_refused(tmp_path):
    cfg = write_settings(
        tmp_path,
        intel={
            "url": "https://intel.example.com",
            "key_file": "k",
            "ca_file": "c",
            "types": ["domain|ip", "md5"],
        },
    )
    with pytest.raises(RetroError, match="md5"):
        load_settings(cfg)


def test_a_batch_joins_the_queue_only_after_its_rows_were_written(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "a.example.com")
    eng.fail_on = 'INSERT INTO "writecat"."retro"."indicator"'
    with pytest.raises(Exception, match="cancelled"):
        _go(s, eng, intel)
    st = State(s.state_dir).doc
    assert st["queue"] == [] and st["types"]["domain"]["read_to"] == _ts(NOW)
    eng.fail_on = None
    _go(s, eng, intel)
    assert len(State(s.state_dir).doc["queue"]) == 0  # swept in the same run
    assert set(_rows(eng)) == {"a.example.com"}


def test_the_same_value_twice_in_a_run_is_stored_once(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "Dup.example.com")
    intel.add("hostname", 3, "dup.example.com")
    out = _go(s, eng, intel)
    assert len(eng.rows("indicator")) == 1 and out.intake["search"] == 1


def test_a_lost_state_with_stored_indicators_is_refused(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "a.example.com")
    _go(s, eng, intel)  # one indicator stored today
    assert len(eng.rows("indicator")) == 1
    (tmp_path / "state" / "state.json").unlink()
    intel.calls.clear()
    with pytest.raises(RetroError, match="state was lost"):
        _go(s, eng, intel)
    assert intel.calls == []  # the platform was not read again
    # a first install with nothing stored is not a lost state
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    s2 = load_settings(write_settings(fresh))
    assert _go(s2, FakeEngine(), FakeIntel()).status == "ok"
