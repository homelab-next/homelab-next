# SPDX-License-Identifier: Apache-2.0
"""Compaction inside the lake maintenance run (modules/trino): the rendered script run against the
stand-in engine of test_lake_roles. Statement order, the day range that is never an unsettled day,
commit-conflict handling, the budget, and the result recorded in the state file."""

from __future__ import annotations

import datetime as dt
import io
import json
import re

import pytest
import test_lake_roles as base
from test_lake_roles import _Engine, _EngineHandler, _Notify, _serve

maintenance = base.maintenance  # the rendered-script fixture, shared

RAW = "soc.raw_archive"
CONFLICT = "Failed to commit the table update: the base metadata changed"


class _Handler(_EngineHandler):
    """The shared handler, with a per-substring error message (the base one always says heap space)."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        for needle, message in self.server.messages.items():
            if needle in body:
                self.server.statements.append(body)
                raw = json.dumps({"error": {"message": message}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
        self.rfile = io.BytesIO(body.encode())
        super().do_POST()


def _engine(tables=(("soc", "raw_archive"),), messages=None, fail=()):
    engine = _Engine(list(tables), fail=fail)
    engine.RequestHandlerClass = _Handler
    engine.messages = messages or {}
    return _serve(engine), _serve(_Notify())


def _cfg(**over):
    comp = {"enabled": True, "tables": [RAW], "file_size_threshold": "128MB", "settle_days": 1,
            "lookback_days": 14, "max_partitions": 7, "recompact_days": 7, "budget": 1800,
            "timeout": 900, "time_column": "time", "time_tz": True, "overrides": {}}  # fmt: skip
    comp.update(over)
    return {"compaction": comp, "today": TODAY.isoformat()}


TODAY = dt.date(2026, 11, 28)  # the script's `today` setting: the tests inject the clock


def _today():
    return TODAY


def _optimize(engine):
    return [s for s in engine.statements if "EXECUTE optimize" in s]


def _kinds(engine):
    out = []
    for s in engine.statements:
        for k in ("expire_snapshots", "optimize", "remove_orphan_files"):
            if s.startswith("ALTER TABLE") and f"EXECUTE {k}" in s:
                out.append(k)
    return out


def _run(maintenance, engine, notify, *args, **cfg):
    return maintenance(engine, notify, *args, cfg=_cfg(**cfg))


def test_compaction_runs_after_expire_and_before_orphan_removal_with_the_exact_day_range(
    maintenance,
):
    engine, notify = _engine()
    try:
        r = _run(maintenance, engine, notify, max_partitions=2)
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 0, r.stdout + r.stderr
    assert _kinds(engine) == ["expire_snapshots", "optimize", "optimize", "remove_orphan_files"]
    d1, d2 = _today() - dt.timedelta(days=2), _today() - dt.timedelta(days=3)
    q = f'ALTER TABLE {maintenance.config()["catalog"]}."soc"."raw_archive" EXECUTE optimize(file_size_threshold => \'128MB\') '
    assert _optimize(engine) == [
        q + f'WHERE "time" >= TIMESTAMP \'{d}  00:00:00 UTC\' AND "time" < TIMESTAMP \'{d + dt.timedelta(days=1)} 00:00:00 UTC\''.replace("  ", " ")
        for d in (d1, d2)
    ]  # fmt: skip
    state = json.loads(maintenance.state.read_text())
    comp = state["compaction"]
    assert comp["enabled"] and comp["partitions"] == 2 and comp["conflicts"] == 0
    assert comp["tables"][RAW]["compacted"] == [d1.isoformat(), d2.isoformat()]
    assert "deadline" not in comp
    assert "compaction: 2 day(s) compacted, 0 conflict(s)" in r.stdout


def _days_named(engine):
    """Every (first, end) day range the optimize statements name."""
    return [
        tuple(dt.date.fromisoformat(d) for d in re.findall(r"TIMESTAMP '(\d{4}-\d\d-\d\d)", s))
        for s in _optimize(engine)
    ]


@pytest.mark.parametrize(
    ("settle", "override", "newest"),
    [
        (1, None, 2),  # the default: neither today nor yesterday
        (0, None, 1),  # yesterday too
        (1, 0, 1),  # per table
        (0, 1, 2),
        (-5, None, 1),  # a value the role refuses still cannot reach today
        (1, -5, 1),
    ],
)
def test_compaction_never_names_today_and_yesterday_only_when_asked(
    maintenance, settle, override, newest
):
    engine, notify = _engine()
    over = {} if override is None else {RAW: {"settle_days": override}}
    try:
        r = _run(maintenance, engine, notify, settle_days=settle, lookback_days=60,
                 max_partitions=100, overrides=over)  # fmt: skip
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 0, r.stdout + r.stderr
    days = _days_named(engine)
    assert len(days) == 60 and all(end - first == dt.timedelta(days=1) for first, end in days)
    assert max(first for first, _ in days) == _today() - dt.timedelta(days=newest)
    assert max(end for _, end in days) <= _today()  # the newest range ends before today starts


def test_compaction_is_off_by_default_and_only_for_the_opted_in_table(maintenance):
    engine, notify = _engine([("soc", "raw_archive"), ("soc", "dns_activity")])
    try:
        off = maintenance(engine, notify)  # the role's default: nothing opted in
        assert _optimize(engine) == []
        r = _run(maintenance, engine, notify, max_partitions=1)
    finally:
        engine.shutdown(), notify.shutdown()
    assert off.returncode == 0 and r.returncode == 0
    assert len(_optimize(engine)) == 1 and '"raw_archive"' in _optimize(engine)[0]


def test_compaction_does_not_run_when_the_tables_expire_failed(maintenance):
    engine, notify = _engine(fail=['"raw_archive" EXECUTE expire_snapshots'])
    try:
        r = _run(maintenance, engine, notify)
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 1
    assert _kinds(engine) == ["expire_snapshots"]  # no optimize, no orphan removal
    state = json.loads(maintenance.state.read_text())
    assert state["skipped"][f"{RAW}:compact"] == "expire_snapshots did not succeed in this run"


def test_a_commit_conflict_is_skipped_until_the_next_run_and_never_retried_in_a_loop(maintenance):
    engine, notify = _engine(messages={"EXECUTE optimize": CONFLICT})
    try:
        first = _run(maintenance, engine, notify)
        assert first.returncode == 0, first.stdout + first.stderr
        assert len(_optimize(engine)) == 1  # one attempt, the other days not tried behind it
        assert _kinds(engine) == ["expire_snapshots", "optimize", "remove_orphan_files"]
        state = json.loads(maintenance.state.read_text())
        assert state["compaction"]["conflicts"] == 1 and state["failed"] == {}
        assert (
            RAW + ":compact" in state["skipped"]
            and "retried next run" in state["skipped"][RAW + ":compact"]
        )
        assert state["compaction"]["tables"][RAW]["compacted"] == []
        assert notify.messages == []  # contention is not an alert
        second = _run(maintenance, engine, notify)  # the next scheduled run tries again
        assert second.returncode == 0 and len(_optimize(engine)) == 2
        third = _run(maintenance, engine, notify)  # a conflict that never clears is a failure
    finally:
        engine.shutdown(), notify.shutdown()
    assert third.returncode == 1 and len(_optimize(engine)) == 3
    assert RAW + ":compact" in json.loads(maintenance.state.read_text())["failed"]
    assert len(notify.messages) == 1 and "soc.raw_archive:compact" in notify.messages[0]["body"]


def test_a_conflict_streak_resets_once_a_run_compacts_cleanly(maintenance):
    engine, notify = _engine(messages={"EXECUTE optimize": CONFLICT})
    try:
        _run(maintenance, engine, notify), _run(maintenance, engine, notify)
        engine.messages = {}
        ok = _run(maintenance, engine, notify, max_partitions=1)
        assert ok.returncode == 0
        assert json.loads(maintenance.state.read_text())["compaction_conflicts"] == {}
    finally:
        engine.shutdown(), notify.shutdown()


def test_another_compaction_error_fails_the_step_but_orphan_removal_still_follows(maintenance):
    engine, notify = _engine(messages={"EXECUTE optimize": "Unsupported predicate for OPTIMIZE"})
    try:
        r = _run(maintenance, engine, notify)
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 1
    assert len(_optimize(engine)) == 1  # stops at the first failing day
    assert (
        _kinds(engine)[-1] == "remove_orphan_files"
    )  # the failed query has ended: orphans still follow
    state = json.loads(maintenance.state.read_text())
    assert "Unsupported predicate" in state["failed"][RAW + ":compact"]
    assert len(notify.messages) == 1


def test_the_budget_stops_compaction_without_starting_a_statement(maintenance):
    engine, notify = _engine()
    try:
        r = _run(
            maintenance, engine, notify, budget=30
        )  # under the 60 s a statement needs to start
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 0 and _optimize(engine) == []
    assert _kinds(engine) == ["expire_snapshots", "remove_orphan_files"]
    state = json.loads(maintenance.state.read_text())
    assert state["compaction"]["budget_exhausted"] is True
    assert "budget spent" in state["skipped"][RAW + ":compact"]
    assert "budget spent" in r.stdout


def test_days_compacted_recently_are_not_repeated_and_the_window_moves_on(maintenance):
    engine, notify = _engine()
    try:
        _run(maintenance, engine, notify, max_partitions=3, lookback_days=5)
        _run(maintenance, engine, notify, max_partitions=3, lookback_days=5)
        third = _run(maintenance, engine, notify, max_partitions=3, lookback_days=5)
    finally:
        engine.shutdown(), notify.shutdown()
    stmts = _optimize(engine)
    assert (
        len(stmts) == 5 and len(set(stmts)) == 5
    )  # 3, then the 2 left, then nothing: no day twice
    assert third.returncode == 0
    assert json.loads(maintenance.state.read_text())["compaction"]["partitions"] == 0


def test_dry_run_prints_the_compaction_statements_and_executes_nothing(maintenance):
    engine, notify = _engine()
    try:
        r = _run(maintenance, engine, notify, "--dry-run", max_partitions=2)
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 0
    assert r.stdout.count("EXECUTE optimize") == 2
    assert not [s for s in engine.statements if s.startswith("ALTER")]
    assert not maintenance.state.exists()


def test_a_timestamp_without_zone_column_and_a_named_column_shape_the_range(maintenance):
    engine, notify = _engine()
    try:
        r = _run(
            maintenance, engine, notify, max_partitions=1, time_column="event_time", time_tz=False
        )
    finally:
        engine.shutdown(), notify.shutdown()
    assert r.returncode == 0
    (sql,) = _optimize(engine)
    assert '"event_time" >= TIMESTAMP \'' in sql and "UTC" not in sql
