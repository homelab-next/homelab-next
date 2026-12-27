# SPDX-License-Identifier: Apache-2.0
"""The indicator job of the threat-intel provider module: platform to ``threat_intel.indicators``,
on the hand-made stand-in and the in-memory lake."""

from __future__ import annotations

import importlib.machinery
import importlib.util

import pytest

from conformance.fakes.threat_intel_api import RecordedIntel
from conformance.suites._util import ip
from homelabnext.lake.errors import LakeError
from homelabnext.lake.fake import FakeLake
from homelabnext.lake.tables import load_schemas
from homelabnext.state import StateStore
from tests.modules.threat_intel_module import MID, ROLE_DIR, defaults, var

ROLE = ROLE_DIR


def job():
    loader = importlib.machinery.SourceFileLoader(
        "indicator_job", str(ROLE / "files" / f"hnx_{MID}_indicators.py")
    )
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


@pytest.fixture
def platform():
    s = RecordedIntel()
    yield s
    s.close()


@pytest.fixture
def lake():
    return FakeLake(load_schemas(ROLE / "files" / "schemas"))


def rows(lake):
    return lake.query("SELECT * FROM indicators ORDER BY seq, indicator_id")


def test_every_version_is_appended_once_and_a_rerun_adds_nothing(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    first = platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    platform.api.put("ip-dst", ip(7), at=platform.now() - 8, tags=("tlp:clear",))
    clock = lambda: platform.now() + 60  # noqa: E731
    counts = j.ingest(platform, lake, state, clock=clock, limit=2)
    assert counts["written"] == 2 and not counts["more"] and counts["pages"] >= 1
    assert j.ingest(platform, lake, state, clock=clock)["written"] == 0
    platform.api.change(first, at=platform.now() - 1, deleted=True)
    assert j.ingest(platform, lake, state, clock=clock)["written"] == 1
    got = rows(lake)
    assert [(r["value"], r["tlp"]) for r in got] == [
        ("a.example.com", "red"),
        (ip(7), "red"),
        ("a.example.com", "red"),
    ]
    assert len(got) == 3


def test_a_failed_commit_keeps_the_mark_so_nothing_is_lost(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    platform.api.put("domain", "a.example.com", at=platform.now() - 9)

    class Down:
        def query(self, *a, **k):
            return []

        def write_batch(self, *a, **k):
            raise LakeError("down")

    with pytest.raises(LakeError):
        j.ingest(platform, Down(), state, clock=platform.now)
    assert state.get("walk") is None
    assert j.ingest(platform, lake, state, clock=platform.now)["written"] == 1


def test_a_walk_from_the_start_is_due_after_its_days(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    start = platform.now()
    j.ingest(platform, lake, state, clock=lambda: start)
    platform.api.put("domain", "old.example.com", at=start - 90_000)
    assert j.ingest(platform, lake, state, clock=lambda: start + 3600)["written"] == 0
    assert j.ingest(platform, lake, state, clock=lambda: start + 8 * 86400)["written"] == 1


def state_now(lake):
    """What a reader computes: each indicator's row with the highest seq."""
    return {r["indicator_id"]: r for r in rows(lake)}


def run(j, platform, lake, state, at):
    return j.ingest(platform, lake, state, clock=lambda: at, full_walk_days=1)["written"]


@pytest.mark.parametrize(
    "field,first,second",
    [
        ("tags", ["tlp:red"], ["tlp:green"]),
        ("tags", [], ["tlp:amber"]),
        ("sighted", True, False),
    ],
    ids=["red-green-red", "tag-added-removed-added", "sighting-gone-and-back"],
)
def test_a_state_that_returns_is_the_state_again(lake, tmp_path, field, first, second):
    # a source that declares looser than red, so a tag or a sighting shows
    platform = RecordedIntel(declared_tlp="green")
    try:
        _returns(platform, lake, tmp_path, field, first, second)
    finally:
        platform.close()


def _returns(platform, lake, tmp_path, field, first, second):
    j, state = job(), StateStore(tmp_path / "mark.json")
    ident = platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    record = platform.api.rows[1]

    def put(value):
        # the platform changes a tag or a sighting and leaves the record's time: the walk from
        # the start is what sees it
        record.pop("Tag", None)
        record.pop("Sighting", None)
        if field == "tags" and value:
            record["Tag"] = [{"name": t} for t in value]
        if field == "sighted" and value:
            record["Sighting"] = [{"type": "0"}]

    seen = []
    for day, value in enumerate((first, second, first)):
        put(value)
        written = run(j, platform, lake, state, platform.now() + day * 86400 * 2)
        assert written == 1, f"run {day} wrote {written}"
        seen.append(state_now(lake)[f"{ident}:0"]["tlp"])
    assert seen[0] == seen[2] != seen[1], seen


def test_a_page_read_twice_is_stored_once(platform, lake, tmp_path):
    j = job()
    platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    platform.api.put("domain|ip", f"b.example.com|{ip(7)}", at=platform.now() - 9)
    assert run(j, platform, lake, StateStore(tmp_path / "a.json"), platform.now()) == 3
    # the mark is lost: everything is read again
    assert run(j, platform, lake, StateStore(tmp_path / "b.json"), platform.now() + 9) == 0


def test_two_rows_of_one_indicator_in_one_run_are_ordered_by_seq(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    ident = platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    at = platform.now()
    run(j, platform, lake, state, at)
    # the clock stands still, or runs back: the later write still has the higher seq
    for name, when in (("b.example.com", at), ("c.example.com", at - 500)):
        platform.api.change(ident, at=platform.now() - 1, value=name)
        assert run(j, platform, lake, state, when) == 1
    got = [r for r in rows(lake) if r["indicator_id"] == f"{ident}:0"]
    assert [r["value"] for r in got] == ["a.example.com", "b.example.com", "c.example.com"]
    assert len({r["seq"] for r in got}) == 3


def test_a_part_the_attribute_no_longer_has_is_withdrawn(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    ident = platform.api.put("domain|ip", f"a.example.com|{ip(7)}", at=platform.now() - 9)
    run(j, platform, lake, state, platform.now())
    platform.api.change(ident, at=platform.now() - 1, type="domain", value="a.example.com")
    run(j, platform, lake, state, platform.now())
    now = state_now(lake)
    assert now[f"{ident}:1"]["deleted"] and not now[f"{ident}:0"]["deleted"]


def test_new_indicators_do_not_wait_behind_a_walk_from_the_start(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    for n in range(9):
        platform.api.put("domain", f"h{n}.example.com", at=platform.now() - 5000 + n)
    start = platform.now()
    j.ingest(platform, lake, state, clock=lambda: start, limit=3)
    later = start + 8 * 86400
    counts = j.ingest(platform, lake, state, clock=lambda: later, limit=3, max_pages=2)
    assert counts["full_more"], "the walk from the start should still be under way"
    platform.api.put("domain", "new.example.com", at=platform.now() - 1)
    counts = j.ingest(platform, lake, state, clock=lambda: later + 60, limit=3, max_pages=2)
    assert counts["written"] == 1 and counts["full_more"]


def test_a_missing_setting_is_refused_before_anything_is_read(monkeypatch, capsys):
    monkeypatch.delenv("HNX_MI_STATE_DIR", raising=False)
    assert job().main(["run"]) == 2
    assert "HNX_MI_STATE_DIR" in capsys.readouterr().err


def test_the_job_is_off_until_a_site_turns_it_on():
    assert defaults()[var("indicators_enabled")] is False
