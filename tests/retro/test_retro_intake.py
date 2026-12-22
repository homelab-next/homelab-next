# SPDX-License-Identifier: Apache-2.0
"""Intake: the watermark, the first-install start, pages into stored batches, never-searched values."""

from __future__ import annotations

import json

import pytest
from retro_rig import NOW, SHA, Clock, FakeEngine, FakeIntel, addr, write_settings

from homelabnext.retro import intake as intake_mod
from homelabnext.retro.intel import IntelError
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


def test_a_first_install_starts_at_the_highest_id_and_takes_nothing(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 7, "old.example.com")
    intel.add("domain", 9, "older.example.com")
    out = _go(s, eng, intel)
    assert out.intake["started_at_id"]["domain"] == 9 and out.intake["read"] == 0
    assert eng.rows("indicator") == [] and State(s.state_dir).doc["queue"] == []
    assert State(s.state_dir).doc["types"]["domain"] == {"watermark_id": 9, "in_progress": None}
    assert not [c for c in intel.calls if c[0] == "page"]  # no page was read


def test_only_ids_above_the_watermark_are_taken(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 9, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 10, "new-a.example.com")
    intel.add("domain", 11, "new-b.example.com")
    out = _go(s, eng, intel)
    assert set(_rows(eng)) == {"new-a.example.com", "new-b.example.com"}
    assert out.intake["search"] == 2 and out.intake["read"] == 2
    again = _go(s, eng, intel)  # nothing new: nothing taken
    assert again.intake["read"] == 0 and len(eng.rows("indicator")) == 2


def _one_type(tmp_path, monkeypatch):
    """Pages of four, one page a run, one type."""
    monkeypatch.setattr(intake_mod, "PAGE_SIZE", 4)
    cfg = write_settings(
        tmp_path,
        retro={"max_pages_per_run": 1},
        intel={
            "url": "https://intel.example.com",
            "key_file": "k",
            "ca_file": "c",
            "types": ["domain"],
        },
    )
    s, eng, intel = load_settings(cfg), FakeEngine(), FakeIntel()
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    return s, eng, intel


def test_the_watermark_moves_only_when_the_walk_reached_the_old_one(tmp_path, monkeypatch):
    s, eng, intel = _one_type(tmp_path, monkeypatch)
    for i in range(2, 11):
        intel.add("domain", i, f"n{i}.example.com")
    out = _go(s, eng, intel)
    doc = State(s.state_dir).doc["types"]["domain"]
    assert doc["watermark_id"] == 1
    assert doc["in_progress"] == {"newest_id": 10, "low_id": 7, "rank": 4}
    assert out.intake["types_unfinished"] == ["domain"]
    for _ in range(4):
        _go(s, eng, intel)
    doc = State(s.state_dir).doc["types"]["domain"]
    assert doc["watermark_id"] == 10 and doc["in_progress"] is None
    assert set(_rows(eng)) == {f"n{i}.example.com" for i in range(2, 11)}


def test_a_walk_cut_by_the_page_cap_resumes_a_little_above_where_it_stopped(tmp_path, monkeypatch):
    s, eng, intel = _one_type(tmp_path, monkeypatch)
    for i in range(2, 11):
        intel.add("domain", i, f"n{i}.example.com")
    asked = []
    real = intel.page

    def page(type_, number, limit):
        got = real(type_, number, limit)
        asked.append([a.id for a in got])
        return got

    intel.page = page
    _go(s, eng, intel)
    _go(s, eng, intel)
    assert asked == [[10, 9, 8, 7], [7, 6, 5]]  # the second page starts on the last id covered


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


class _Resp:
    def __init__(self, doc):
        self.b = json.dumps(doc).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.b


def _reader(doc):
    from homelabnext.retro.intel import IntelReader

    return IntelReader(
        "https://intel.example.com", "k", "ca", opener=lambda req, timeout: _Resp(doc)
    )


_FLAGGED = {
    "response": {
        "Attribute": [
            {"id": "5", "type": "domain", "value": "a.example.com", "Warninglist": [{"name": "x"}]}
        ]
    }
}


@pytest.mark.xfail(
    strict=True,
    reason="waiting on H1: no recorded reply shows how the platform flags a value, so the reader "
    "returns warning=None and the lists are not read (docs/retro.md); when a real reply is "
    "recorded this test is rewritten to it and the xfail removed",
)
def test_warning_list_values_are_stored_never_searched_with_the_list_name():
    [a] = _reader(_FLAGGED).page("domain", 1)
    assert a.warning == "x"


def test_the_warning_lists_are_not_claimed_to_be_read(tmp_path):
    s, eng, intel = _setup(tmp_path)
    out = _go(s, eng, intel)
    assert out.as_dict()["warning_lists"] == "not read yet"
    [a] = _reader(_FLAGGED).page("domain", 1)
    assert a.warning is None  # the reader does not guess the reply's shape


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
    assert st["queue"] == [] and st["types"]["domain"]["watermark_id"] == 1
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


def test_the_starting_watermark_is_the_highest_id_not_the_lowest(tmp_path):
    intel = FakeIntel()
    for i in (3, 8, 5):
        intel.add("domain", i, f"n{i}.example.com")
    assert intel.highest_id("domain") == 8 and intel.highest_id("url") == 0
    intel.add("url", 4, "https://c.example.com/p")
    assert intel.highest_id("url") == 4
    assert [a.id for a in intel.page("domain", 1)] == [8, 5, 3]


def test_a_platform_that_ignores_the_order_is_refused_and_nothing_moves(tmp_path):
    s, eng, intel = _setup(tmp_path)
    intel.add("domain", 1, "old.example.com")
    _go(s, eng, intel)
    intel.add("domain", 2, "a.example.com")
    intel.ignore_order = True
    with pytest.raises(
        IntelError, match=r"domain: asked for Attribute.id desc.*id 1 followed by id 2"
    ):
        _go(s, eng, intel)
    assert State(s.state_dir).doc["types"]["domain"] == {"watermark_id": 1, "in_progress": None}
    assert eng.rows("indicator") == []


def test_an_id_twice_in_a_page_is_refused():
    intel = FakeIntel()
    intel.add("domain", 2, "a.example.com")
    intel.add("domain", 2, "b.example.com")
    with pytest.raises(IntelError, match="id 2 followed by id 2"):
        intel.page("domain", 1)


def test_watermarks_from_before_the_order_are_replaced_once_by_the_highest_id(tmp_path, capsys):
    s, eng, intel = _setup(tmp_path)
    for i in range(1, 8):
        intel.add("domain", i, f"n{i}.example.com")
    st = State(s.state_dir)
    st.dir.mkdir(parents=True, exist_ok=True)
    st.doc["types"]["domain"] = {"watermark_id": 1, "in_progress": {"page": 3, "newest_id": 1}}
    st.save()
    out = _go(s, eng, intel)
    assert out.intake["started_at_id"]["domain"] == 7 and out.intake["read"] == 0
    assert "watermark 1 is from before the search was ordered" in capsys.readouterr().err
    doc = State(s.state_dir).doc
    assert doc["types"]["domain"]["watermark_id"] == 7 and doc["marks"] == 2
    assert doc["types"]["domain"]["in_progress"] is None
    intel.add("domain", 9, "new.example.com")
    assert _go(s, eng, intel).intake["read"] == 1
    assert "replaced once" not in capsys.readouterr().err


def test_a_starting_id_from_an_answer_in_the_wrong_order_is_refused():
    intel = FakeIntel()
    intel.add("domain", 1, "a.example.com")
    intel.add("domain", 2, "b.example.com")
    intel.ignore_order = True
    with pytest.raises(IntelError, match="id 1 followed by id 2"):
        intel.highest_id("domain")


def test_every_search_over_a_type_may_take_minutes():
    intel, waits = FakeIntel(), []
    answer = intel._open

    def open_(req, timeout=None):
        waits.append(timeout)
        return answer(req, timeout)

    intel._open = open_
    intel.highest_id("domain")
    intel.page("domain", 1)
    assert waits == [900, 900]
