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
    return lake.query("SELECT * FROM indicators ORDER BY changed_at, indicator_id")


def test_every_version_is_appended_once_and_a_rerun_adds_nothing(platform, lake, tmp_path):
    j, state = job(), StateStore(tmp_path / "mark.json")
    first = platform.api.put("domain", "a.example.com", at=platform.now() - 9)
    platform.api.put("ip-dst", ip(7), at=platform.now() - 8, tags=("tlp:clear",))
    clock = lambda: platform.now() + 60  # noqa: E731
    counts = j.ingest(platform, lake, state, clock=clock, limit=1)
    assert counts["written"] == 2 and not counts["more"] and counts["pages"] >= 2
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


def test_a_missing_setting_is_refused_before_anything_is_read(monkeypatch, capsys):
    monkeypatch.delenv("HNX_MI_STATE_DIR", raising=False)
    assert job().main(["run"]) == 2
    assert "HNX_MI_STATE_DIR" in capsys.readouterr().err


def test_the_job_is_off_until_a_site_turns_it_on():
    assert defaults()[var("indicators_enabled")] is False
