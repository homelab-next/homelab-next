# SPDX-License-Identifier: Apache-2.0
"""The HUD's value history (``homelabnext.status.hud_history``) and its wiring into ``collect``."""

from __future__ import annotations

import multiprocessing
import sqlite3

from status_helpers import REGISTRY, ROOT, Clock

from homelabnext.status import hud_history as HH
from homelabnext.status.cli import main


def obs(item="a", value=1.0, state="ok", source="s", module="m"):
    return {"source": source, "module": module, "item": item, "state": state, "value": value}


def rows(path):
    db = sqlite3.connect(path)
    try:
        return db.execute("SELECT key, at, value FROM samples ORDER BY at, key").fetchall()
    finally:
        db.close()


def test_record_keeps_one_sample_per_step_and_drops_old_ones(tmp_path):
    clock = Clock(1_000_000)
    h = HH.HudHistory(tmp_path / "h.db", clock=clock)
    assert h.record([obs("a", 1), obs("b", 2)]) == 2
    clock.advance(HH.MIN_STEP_S - 1)
    assert h.record([obs("a", 3)]) == 0  # inside the step: kept once
    clock.advance(1)
    assert h.record([obs("a", 4), obs("c", float("nan")), obs("d", True), obs("e", None)]) == 1
    assert [(k, v) for k, _, v in rows(tmp_path / "h.db")] == [
        ("s/m/a", 1),
        ("s/m/b", 2),
        ("s/m/a", 4),
    ]
    # a reading the hub cannot read is never sampled
    clock.advance(HH.MIN_STEP_S)
    assert h.record([obs("a", 9, state="stale"), obs("b", 9, state="unknown")]) == 0
    clock.advance(HH.KEEP_S)
    h.record([obs("z", 7)])
    assert [k for k, _, _ in rows(tmp_path / "h.db")] == ["s/m/z"]


def test_series_is_thinned_to_300_points_and_keeps_both_ends(tmp_path):
    clock = Clock(1_000_000)
    h = HH.HudHistory(tmp_path / "h.db", clock=clock)
    for n in range(500):
        h.record([obs("a", n)])
        clock.advance(HH.MIN_STEP_S)
    pts = h.series("s/m/a", HH.KEEP_S)
    assert len(pts) == HH.MAX_POINTS and pts[0][1] == 0 and pts[-1][1] == 499
    assert [p[0] for p in pts] == sorted(p[0] for p in pts)
    assert h.series("s/m/none") == [] and h.series_many([]) == {}


def test_normal_needs_a_day_of_samples_and_says_so_when_short(tmp_path):
    clock = Clock(1_000_000)
    h = HH.HudHistory(tmp_path / "h.db", clock=clock)
    for n in range(120):  # 120 samples over ten hours: enough samples, too short a span
        h.record([obs("a", n % 10)])
        clock.advance(300)
    assert h.normal("s/m/a") is None
    for n in range(300):  # over a day now
        h.record([obs("a", n % 10)])
        clock.advance(300)
    low, high = h.normal("s/m/a")
    assert 0 <= low <= 1 and 8 <= high <= 9
    assert h.normal("s/m/other") is None
    from homelabnext.status import hud_words as W

    assert W.normal_text(None, "count") == "not enough history yet (needs 24 h)"
    assert W.normal_text((low, high), "count").startswith("usually ")
    assert W.normal_text(None, None) == ""


def _writer(path, start, n):
    clock = Clock(start)
    h = HH.HudHistory(path, clock=clock)
    for i in range(n):
        h.record([obs(f"w{start}", i)])
        clock.advance(HH.MIN_STEP_S)


def test_two_processes_can_share_the_history(tmp_path):
    path = tmp_path / "h.db"
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_writer, args=(path, 1_000_000 + n, 20)) for n in range(2)]
    for p in procs:
        p.start()
    reader = HH.HudHistory(path, clock=Clock(1_000_000 + 20 * 300))
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    assert len(rows(path)) == 40
    assert len(reader.series("s/m/w1000000", 86400)) == 20


def test_an_unreadable_history_is_no_history_not_an_error(tmp_path):
    bad = tmp_path / "h.db"
    bad.write_bytes(b"not a database at all" * 20)
    h = HH.HudHistory(bad, clock=Clock(1_000_000))
    assert h.series("x") == [] and h.normal("x") is None
    assert HH.HudHistory(tmp_path / "missing.db", clock=Clock(1)).series("x") == []
    assert not (tmp_path / "missing.db").exists()


FILE_SOURCES = ["--source", "invariants", "--source", "proposals", "--source", "approvals"]


def test_collect_records_history_and_a_store_error_does_not_fail_the_run(
    tmp_path, capsys, monkeypatch
):
    state, hist = tmp_path / "state.json", tmp_path / "h.db"
    base = ["collect", "--registry", str(REGISTRY), "--root", str(ROOT), "--state", str(state)]
    assert main([*base, *FILE_SOURCES, "--hud-history", str(hist)]) == 0
    assert hist.exists()
    capsys.readouterr()

    def boom(self, observations):
        raise sqlite3.OperationalError("disk is full")

    monkeypatch.setattr(HH.HudHistory, "record", boom)
    assert main([*base, *FILE_SOURCES, "--hud-history", str(hist)]) == 0
    err = capsys.readouterr()
    assert "OperationalError" in err.err and "collected 3 source(s)" in err.out
    assert main(["collect", "--hud-history"]) == 2  # the flag needs a file
