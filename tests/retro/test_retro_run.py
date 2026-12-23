# SPDX-License-Identifier: Apache-2.0
"""One run end to end: the three-run scenario, the bounds that make work wait, exit codes, the lock,
a crash between the lake and the state, and the commands that read nothing."""

from __future__ import annotations

import json
import os
import urllib.error
from dataclasses import replace
from datetime import timedelta

import pytest
from retro_rig import NOW, Clock, FakeEngine, FakeIntel, addr, write_settings

from homelabnext.lake.errors import LakeError
from homelabnext.retro import cli as rcli
from homelabnext.retro import tables
from homelabnext.retro.intel import IntelError, IntelReader
from homelabnext.retro.model import RetroError
from homelabnext.retro.run import State, run_once
from homelabnext.retro.settings import load_settings
from homelabnext.state.store import file_lock

SMALL = {"batch_size": 2, "chunk_size": 1, "max_entities": 3}


def build(tmp_path, adds=(), **retro):
    s = load_settings(write_settings(tmp_path, retro={**SMALL, **retro}))
    eng, intel = FakeEngine(), FakeIntel()
    for t in ("domain", "hostname", "ip-src", "ip-dst", "sha256", "url"):
        intel.add(t, 1, "seed.example.com")
    run_once(s, engine=eng, intel=intel, clock=Clock())
    for i, (t, v) in enumerate(adds, start=2):
        intel.add(t, i, v)
    return s, eng, intel


def go(s, eng, intel, clock=None):
    return run_once(s, engine=eng, intel=intel, clock=clock or Clock())


def four():
    return [
        ("domain", "a.example.com"), ("domain", "b.example.com"),
        ("ip-dst", addr(93, 184, 216, 34)), ("ip-dst", addr(93, 184, 216, 35)),
    ]  # fmt: skip


def test_a_three_run_scenario_on_the_fake_lake(tmp_path):
    s = load_settings(write_settings(tmp_path))
    eng, intel = FakeEngine(), FakeIntel()
    intel.add("domain", 5, "old.example.com")
    r1 = go(s, eng, intel)  # first install: takes nothing
    assert (
        r1.intake["started_at"]["domain"] == NOW.isoformat() and r1.sweep["indicators_swept"] == 0
    )
    eng.dns(NOW - timedelta(days=3), "bad.example.com", src=addr(192, 0, 2, 50))
    intel.add("domain", 6, "bad.example.com")
    r2 = go(s, eng, intel)  # stores and sweeps
    assert r2.sweep["sightings"] == 1 and r2.status == "ok"
    [r] = eng.rows("sighting")
    assert r["lag_s"] == 3 * 86400 and r["window_from"] < r["first_event"]
    r3 = go(s, eng, intel)  # nothing new
    assert (
        r3.intake["search"] == 0
        and r3.sweep["batches_done"] == 0
        and len(eng.rows("sighting")) == 1
    )


def test_work_over_the_statement_budget_waits_and_is_counted(tmp_path):
    s, eng, intel = build(tmp_path, four(), max_statements_per_run=80)
    out = go(s, eng, intel)
    assert out.sweep["batches_done"] == 1
    assert out.waiting["batches"] == 1 and out.waiting["indicators"] == 2
    assert out.waiting["why"] == ["statement budget"] and out.status == "waiting"
    assert out.sweep["statements"] <= 80
    nxt = go(s, eng, intel)
    assert nxt.sweep["batches_done"] == 1 and nxt.waiting["batches"] == 0 and nxt.status == "ok"


def test_work_over_the_daily_cap_waits_and_is_counted_and_runs_the_next_day(tmp_path):
    s, eng, intel = build(tmp_path, four(), max_indicators_per_day=2)
    out = go(s, eng, intel)
    assert out.sweep["batches_done"] == 1 and out.waiting["why"] == ["daily cap"]
    assert out.waiting["indicators"] == 2
    same_day = go(s, eng, intel)
    assert same_day.sweep["batches_done"] == 0 and same_day.waiting["batches"] == 1
    next_day = go(s, eng, intel, Clock(NOW + timedelta(days=1)))
    assert next_day.sweep["batches_done"] == 1 and next_day.waiting["batches"] == 0


def test_a_run_cut_by_time_redoes_the_batch_and_writes_it_once(tmp_path):
    s, eng, intel = build(tmp_path, [("domain", "bad.example.com")], max_runtime_s=1)
    eng.dns(NOW - timedelta(days=2), "bad.example.com")
    cut = go(s, eng, intel, Clock(step=0.4))
    assert cut.sweep["redone"] == 1 and cut.sweep["batches_done"] == 0
    assert cut.waiting["why"] == ["time budget"] and eng.rows("sighting") == []
    assert State(s.state_dir).doc["queue"][0]["tries"] == 1
    done = go(s, eng, intel)
    assert done.sweep["batches_done"] == 1 and len(eng.rows("sighting")) == 1
    go(s, eng, intel)
    assert len(eng.rows("sighting")) == 1


def test_waiting_work_is_never_reported_as_nothing_found(tmp_path):
    s, eng, intel = build(tmp_path, four(), max_indicators_per_day=2)
    out = go(s, eng, intel)
    d = out.as_dict()
    assert out.sweep["sightings"] == 0  # nothing found in what was swept...
    assert d["waiting"]["indicators"] == 2 and d["status"] == "waiting"  # ...and the rest is said
    assert d["status"] != "ok" and d["waiting"]["oldest_seen_at"] == NOW.isoformat()


def test_nothing_is_dropped_over_three_runs(tmp_path):
    adds = [("domain", f"d{i}.example.com") for i in range(6)]
    s, eng, intel = build(tmp_path, adds, max_indicators_per_day=2)
    for i in range(6):
        eng.dns(NOW - timedelta(days=2), f"d{i}.example.com", src=addr(192, 0, 2, i + 1))
    swept = 0
    for day in range(3):
        swept += go(s, eng, intel, Clock(NOW + timedelta(days=day))).sweep["indicators_swept"]
    assert swept == 6 and State(s.state_dir).doc["queue"] == []
    found = sorted(r["value"] for r in eng.rows("sighting"))
    assert found == [f"d{i}.example.com" for i in range(6)]  # each swept exactly once


def test_a_second_start_while_one_runs_does_nothing(tmp_path):
    s, eng, intel = build(tmp_path, [("domain", "bad.example.com")])
    before, searches = len(eng.statements), intel.searches
    with file_lock(os.path.join(s.state_dir, "run.lock")):
        out = go(s, eng, intel)
    assert out.status == "already running" and out.exit_code == 0
    assert len(eng.statements) == before and intel.searches == searches


def test_a_crash_after_the_lake_write_and_before_the_state_save_leaves_no_duplicate(
    tmp_path, monkeypatch
):
    s, eng, intel = build(tmp_path, [("domain", "bad.example.com")])
    eng.dns(NOW - timedelta(days=2), "bad.example.com")
    real_save = State.save
    state = {"wrote": False}
    real_write = tables.Store.write_sightings

    def write_then_flag(self, *a, **k):
        real_write(self, *a, **k)
        state["wrote"] = True

    def save(self):
        if state["wrote"]:
            raise RuntimeError("crash between the lake and the state")
        real_save(self)

    monkeypatch.setattr(tables.Store, "write_sightings", write_then_flag)
    monkeypatch.setattr(State, "save", save)
    with pytest.raises(RuntimeError, match="crash"):
        go(s, eng, intel)
    assert len(eng.rows("sighting")) == 1 and len(State(s.state_dir).doc["queue"]) == 1
    monkeypatch.undo()
    out = go(s, eng, intel)  # the batch is redone; the delete-first write keeps one row
    assert out.sweep["batches_done"] == 1 and len(eng.rows("sighting")) == 1
    assert State(s.state_dir).doc["queue"] == []


def test_the_summary_has_every_key_on_an_empty_run(tmp_path):
    s, eng, intel = build(tmp_path)
    d = go(s, eng, intel).as_dict()
    assert set(d) == {
        "run_id", "self_test", "intake", "sweep", "waiting", "tables_short", "warning_lists",
        "status",
    }  # fmt: skip
    assert set(d["intake"]) == {
        "read", "known", "search", "never_searched", "by_reason", "started_at", "types_unfinished",
        "left",
    }  # fmt: skip
    assert set(d["sweep"]) == {
        "batches_done", "indicators_swept", "statements", "sightings", "noisy", "redone",
    }  # fmt: skip
    assert set(d["waiting"]) == {"batches", "indicators", "oldest_seen_at", "why"}
    assert d["waiting"] == {"batches": 0, "indicators": 0, "oldest_seen_at": None, "why": []}
    assert json.loads((tmp_path / "state" / "last-run.json").read_text()) == d


def _main(cfg, args, eng=None, intel=None, clock=None):
    def no(*a):
        raise AssertionError("opened what it must not open")

    return rcli.main(
        [*args, "--config", cfg],
        open_engine=(lambda live, d: eng) if eng is not None else no,
        open_intel=(lambda st: intel) if intel is not None else no,
        clock=clock or Clock(),
    )


def test_exit_codes(tmp_path, capsys):
    cfg = write_settings(tmp_path, retro=SMALL)
    eng, intel = FakeEngine(), FakeIntel()
    assert _main(cfg, ["run"], eng, intel) == 0
    bad = tmp_path / "bad.yml"
    bad.write_text("lake: {domain: x}\n")
    assert _main(str(bad), ["run"]) == 2
    assert _main(str(tmp_path / "missing.yml"), ["check"]) == 2
    broken = FakeEngine()
    broken.override = lambda sql: [] if "GROUP BY" in sql else None
    assert _main(cfg, ["run"], broken, FakeIntel()) == 3

    class Down(FakeIntel):
        def page(self, *a, **k):
            raise IntelError("the platform could not be reached")

    fresh = write_settings(
        tmp_path / "other" if (tmp_path / "other").mkdir() is None else tmp_path, retro=SMALL
    )
    assert _main(fresh, ["run"], FakeEngine(), Down()) == 100
    err = capsys.readouterr().err
    assert "could not read" in err


def test_check_reads_no_lake_and_no_platform(tmp_path, capsys):
    cfg = write_settings(tmp_path)
    assert _main(cfg, ["check"]) == 0
    assert "accepted" in capsys.readouterr().out
    assert not (tmp_path / "state").exists()  # not even the state directory


def test_status_reads_only_the_state_dir(tmp_path, capsys):
    s, eng, intel = build(tmp_path, four(), max_indicators_per_day=2)
    go(s, eng, intel)
    capsys.readouterr()
    cfg = write_settings(tmp_path, retro={**SMALL, "max_indicators_per_day": 2})
    assert _main(cfg, ["status", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["last_run"]["waiting"]["batches"] == 1 and len(doc["queue"]) == 1
    # a state directory that was never written reads as empty, and creates nothing
    other = tmp_path / "empty"
    other.mkdir()
    cfg2 = write_settings(other)
    assert _main(cfg2, ["status"]) == 0 and not (other / "state").exists()


def test_the_key_never_appears_in_output_or_errors(tmp_path, capsys, monkeypatch):
    key = "SECRET" + "KEY0123456789"  # split: a fake key, not a finding
    kf = tmp_path / "key"
    kf.write_text(key)
    kf.chmod(0o600)

    class Boom:
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 403, f"forbidden {key}", {}, None)

    import homelabnext.retro.intel as intel_mod

    monkeypatch.setattr(intel_mod, "credential_opener", lambda ca: Boom())
    cfg = write_settings(
        tmp_path,
        retro=SMALL,
        intel={
            "url": "https://intel.example.com",
            "key_file": str(kf),
            "ca_file": "ca",
            "types": ["domain"],
        },
    )
    code = rcli.main(
        ["run", "--config", cfg], open_engine=lambda live, d: FakeEngine(), clock=Clock()
    )
    out = capsys.readouterr()
    assert code == 100 and key not in out.out + out.err and "HTTP 403" in out.err
    kf.chmod(0o644)  # a readable key file is refused, and still not echoed
    code = rcli.main(
        ["run", "--config", cfg], open_engine=lambda live, d: FakeEngine(), clock=Clock()
    )
    out = capsys.readouterr()
    assert code == 2 and key not in out.out + out.err
    with pytest.raises(IntelError, match="https"):
        IntelReader("http://intel.example.com", key, "ca")
    reader = IntelReader(
        "https://intel.example.com",
        key,
        "ca",
        opener=lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError(key)),
    )
    with pytest.raises(IntelError) as e:
        reader.page("domain", since=1, until=2)
    assert key not in str(e.value)
    assert issubclass(IntelError, LakeError)


def test_a_hit_and_the_last_good_run_are_written_for_the_host_exporter(tmp_path):
    prom = tmp_path / "retro.prom"
    s = load_settings(write_settings(tmp_path, metrics_file=str(prom)))
    eng, intel = FakeEngine(), FakeIntel()
    intel.add("domain", 5, "old.example.com")
    go(s, eng, intel)
    text = prom.read_text()
    assert "hnx_retro_sightings_last_run 0\n" in text
    assert f"hnx_retro_last_success_timestamp_seconds {int(NOW.timestamp())}\n" in text
    eng.dns(NOW - timedelta(days=3), "bad.example.com", src=addr(192, 0, 2, 50))
    intel.add("domain", 6, "bad.example.com")
    go(s, eng, intel)
    assert "hnx_retro_sightings_last_run 1\n" in prom.read_text()
    go(s, eng, intel)  # nothing new: the count is the last run's
    assert "hnx_retro_sightings_last_run 0\n" in prom.read_text()


def test_a_hit_is_written_even_when_a_later_batch_fails_the_run(tmp_path, monkeypatch):
    from homelabnext.retro import run as runmod

    prom = tmp_path / "retro.prom"
    s, eng, intel = build(tmp_path, four())
    s = replace(s, metrics_file=str(prom))
    eng.dns(NOW - timedelta(days=3), "a.example.com", src=addr(192, 0, 2, 50))
    real, calls = runmod.sweep_batch, []

    def second_fails(*a, **kw):
        calls.append(1)
        if len(calls) > 1:
            raise LakeError("gone")
        return real(*a, **kw)

    monkeypatch.setattr(runmod, "sweep_batch", second_fails)
    with pytest.raises(LakeError):
        go(s, eng, intel)
    text = prom.read_text()
    assert "hnx_retro_sightings_last_run 1\n" in text


def test_a_failed_run_does_not_keep_an_earlier_runs_count(tmp_path, monkeypatch):
    from homelabnext.retro import run as runmod

    prom = tmp_path / "retro.prom"
    s = load_settings(write_settings(tmp_path, metrics_file=str(prom)))
    eng, intel = FakeEngine(), FakeIntel()
    intel.add("domain", 5, "old.example.com")
    go(s, eng, intel)
    prom.write_text("hnx_retro_sightings_last_run 3\n")

    def broken(*a, **kw):
        raise LakeError("gone")

    monkeypatch.setattr(runmod, "self_test", broken)
    with pytest.raises(LakeError):
        go(s, eng, intel)
    assert "hnx_retro_sightings_last_run 0\n" in prom.read_text()
    assert f"last_success_timestamp_seconds {int(NOW.timestamp())}\n" in prom.read_text()


def test_a_metrics_file_that_cannot_be_written_fails_the_run(tmp_path):
    s = load_settings(write_settings(tmp_path, metrics_file=str(tmp_path / "none" / "r.prom")))
    with pytest.raises(RetroError, match="metrics file"):
        go(s, FakeEngine(), FakeIntel())
