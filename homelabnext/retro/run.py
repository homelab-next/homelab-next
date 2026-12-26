# SPDX-License-Identifier: Apache-2.0
"""One run from start to finish, and the state it keeps.

Steps: lock, load the state, make sure the tables exist, run the negative control (a failure stops
the run before the platform is read), read what changed on the platform since each type's mark, sweep the
queued batches oldest first inside the bounds, write the summary.  Work over a bound is never
dropped and never reported as "nothing found": it stays queued and the summary's ``waiting`` block
counts it.  This module sends no message and opens no case: the run's result is its exit code, its
summary and the rows it writes in its own namespace.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext.state.store import StateLockBusy, StateStore, atomic_write_text, file_lock

from .batch import BatchRef, Meter, OutOfStatements, OutOfTime, sweep_batch, worst_case
from .intake import IntakeResult, Intel, intake
from .model import IndicatorRow, RetroError
from .selftest import SelfTestResult, self_test
from .settings import RunSettings
from .sweep import SweepResult, plan_spans
from .tables import Store

__all__ = ["RunSummary", "State", "run_once"]

STATE_FILE = "state.json"
LAST_RUN = "last-run.json"
LOCK_FILE = "run.lock"
_KEY = "retro"
_RECENT_DAYS = 7
#: how far back the intake looks for a value it has stored already
_STORED_DAYS = 366


class State:
    """The job's memory: a mark (a time) per type, the queue of waiting batches, the day's count."""

    def __init__(self, state_dir: str | Path, *, read_only: bool = False):
        self.dir = Path(state_dir)
        self.path = self.dir / STATE_FILE
        self.existed = self.path.exists()
        self._store = StateStore(self.path, read_only=read_only)
        doc = self._store.get(_KEY) or {}
        self.doc: dict[str, Any] = {
            "types": doc.get("types") or {},
            "queue": doc.get("queue") or [],
            "day": doc.get("day") or {},
            "self_test": doc.get("self_test") or {},
            "marks": doc.get("marks"),
            "writing": doc.get("writing") or [],
            "last_success": doc.get("last_success"),
        }

    def save(self) -> None:
        self._store.put(_KEY, self.doc)


@dataclass
class RunSummary:
    run_id: str
    status: str = "ok"
    self_test: dict[str, Any] = field(default_factory=dict)
    intake: dict[str, Any] = field(default_factory=dict)
    sweep: dict[str, Any] = field(default_factory=dict)
    waiting: dict[str, Any] = field(default_factory=dict)
    tables_short: list[str] = field(default_factory=list)
    flagged: int = 0

    @property
    def exit_code(self) -> int:
        return 3 if self.status == "self_test_failed" else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "self_test": self.self_test,
            "intake": self.intake or IntakeResult().as_dict(),
            "sweep": self.sweep
            or {
                "batches_done": 0,
                "indicators_swept": 0,
                "statements": 0,
                "sightings": 0,
                "noisy": 0,
                "redone": 0,
            },
            "waiting": self.waiting
            or {"batches": 0, "indicators": 0, "oldest_seen_at": None, "why": []},
            "tables_short": self.tables_short,
            "warning_lists": _warning_lists(self.flagged, self.intake.get("read", 0)),
            "status": self.status,
        }


def _warning_lists(flagged: int, read: int) -> str:
    """Only what the replies showed: they do not say which lists the platform has switched on."""
    text = f"{flagged} of {read} values read are on a false-positive warning list"
    if not flagged:
        text += " (also when no list is switched on in the platform)"
    return text


def _run_id(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _write_last_run(state_dir: Path, summary: RunSummary) -> None:
    atomic_write_text(
        state_dir / LAST_RUN, json.dumps(summary.as_dict(), indent=2, sort_keys=True) + "\n"
    )


def _write_metrics(path: str, sightings: int, last_success: int | None) -> None:
    """The host exporter's textfile.  Written in place: the file is the job's, its directory is not.
    A file that cannot be written fails the run: a hit nobody hears of must not end green."""
    gauges = [("sightings_last_run", sightings, "Sightings the last run stored.")]
    if last_success is not None:
        gauges.append(
            ("last_success_timestamp_seconds", last_success, "End of the last run that ended well.")
        )
    lines = []
    for name, value, text in gauges:
        metric = f"hnx_retro_{name}"
        lines += [f"# HELP {metric} {text}", f"# TYPE {metric} gauge", f"{metric} {value}"]
    try:
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as e:
        raise RetroError(f"the metrics file could not be written: {e.strerror}") from None


def _recent_indicators(run: Callable, store: Store, now: datetime) -> int:
    """How many indicator rows the last week holds: a bounded count, to tell a lost state from a
    first install."""
    hi = datetime.combine(now.astimezone(UTC).date() + timedelta(days=1), datetime.min.time(), UTC)
    rows = run(
        f"SELECT count(*) AS n FROM {store.table('indicator')} "
        'WHERE "seen_at" >= :lo AND "seen_at" < :hi',
        {"lo": hi - timedelta(days=_RECENT_DAYS), "hi": hi},
    )
    return int(rows[0]["n"]) if rows else 0


class _IntakeLake:
    """The intake's three uses of the indicator table."""

    def __init__(self, store: Store, now: datetime):
        self._store = store
        self._hi = datetime.combine(
            now.astimezone(UTC).date() + timedelta(days=1), datetime.min.time(), UTC
        )

    def write(self, rows: Sequence[IndicatorRow], day: tuple[datetime, datetime]) -> None:
        self._store.write_indicators(rows, day=day)

    def discard(self, batch_id: str, day: tuple[datetime, datetime]) -> None:
        self._store.delete_indicator_batch(batch_id, lo=day[0], hi=day[1])

    def known(self, ids: Sequence[str]) -> set[tuple[str, str]]:
        lo = self._hi - timedelta(days=_STORED_DAYS)
        return self._store.known_indicators(ids, lo=lo, hi=self._hi)


def run_once(
    settings: RunSettings,
    *,
    engine: Any,
    intel: Intel,
    clock: Callable[[], datetime],
    state: State | None = None,
) -> RunSummary:
    """One run.  ``engine`` has ``query(sql, params)`` and ``sql_dialect``; ``intel`` is the
    platform's reader; ``clock`` the time (read again for the time budget)."""
    started = clock().astimezone(UTC)
    run_id = _run_id(started)
    state_dir = Path(settings.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with file_lock(state_dir / LOCK_FILE, timeout=0):
            return _locked(settings, engine, intel, clock, state, started, run_id)
    except StateLockBusy:
        return RunSummary(run_id, status="already running")


def _locked(settings, engine, intel, clock, state, started, run_id) -> RunSummary:
    state = state or State(settings.state_dir)
    doc = state.doc
    store = Store(engine.query, write=settings.catalog, read=settings.read_catalog)
    summary = RunSummary(run_id)
    # before anything can fail: a count left by an earlier run is not this run's
    if settings.metrics_file:
        _write_metrics(settings.metrics_file, 0, doc["last_success"])
    store.ensure()
    if not state.existed and _recent_indicators(engine.query, store, started) > 0:
        raise RetroError(
            "the state was lost; restore it (the lake holds indicators stored in the last "
            f"{_RECENT_DAYS} days, and starting again would skip what was waiting)"
        )
    result: SelfTestResult = self_test(
        store, engine.query, engine, now=started, run_id=run_id, ignore=settings.ignore
    )
    summary.self_test = {
        "ok": result.ok,
        "planted": result.planted,
        "found": result.found,
        "control_found": result.control_found,
    }
    if result.detail:
        summary.self_test["detail"] = result.detail
    if not result.ok:
        summary.status = "self_test_failed"
        _write_last_run(Path(settings.state_dir), summary)
        return summary
    doc["self_test"] = {"at": started.isoformat(), "ok": True}

    deadline = started + timedelta(seconds=settings.max_runtime_s)
    why: list[str] = []
    got = intake(
        intel,
        types=settings.intel.types,
        ignore=settings.ignore,
        batch_size=settings.batch_size,
        pages_left=settings.max_pages_per_run,
        first_s=settings.first_days * 86400,
        overlap_s=settings.overlap_hours * 3600,
        now=started,
        run_id=run_id,
        doc=doc,
        save=state.save,
        lake=_IntakeLake(store, started),
    )
    summary.intake = got.as_dict()
    summary.flagged = got.flagged
    if got.types_unfinished:
        why.append("platform not read" if got.failed else "page cap")
    spans = plan_spans(started, settings.lookback_days, settings.span_days)
    meter = Meter(
        engine.query, statements=settings.max_statements_per_run, until=deadline, clock=clock
    )
    tables: dict[str, dict[str, Any]] = {}
    sw = {
        "batches_done": 0,
        "indicators_swept": 0,
        "statements": 0,
        "sightings": 0,
        "noisy": 0,
        "redone": 0,
    }
    today = f"{started:%Y-%m-%d}"
    if doc["day"].get("date") != today:
        doc["day"] = {"date": today, "started": 0}
    for entry in list(doc["queue"]):
        ref = BatchRef(
            entry["batch_id"],
            entry["kind"],
            int(entry["count"]),
            datetime.fromisoformat(entry["seen_at"]),
        )
        if doc["day"]["started"] + ref.count > settings.max_indicators_per_day:
            why.append("daily cap")
            break
        need = worst_case(
            ref.kind,
            spans=len(spans),
            batch_size=settings.batch_size,
            chunk_size=settings.chunk_size,
        )
        if meter.left < need:
            why.append("statement budget")
            break
        try:
            out = sweep_batch(
                meter,
                engine,
                ref,
                now=started,
                run_id=run_id,
                catalog=settings.read_catalog,
                write_catalog=settings.catalog,
                tables=tables,
                days=settings.lookback_days,
                span_days=settings.span_days,
                batch_size=settings.batch_size,
                chunk_size=settings.chunk_size,
                max_entities=settings.max_entities,
            )
        except OutOfTime:
            sw["redone"] += 1
            entry["tries"] = int(entry.get("tries", 0)) + 1
            state.save()
            why.append("time budget")
            break
        except OutOfStatements:
            why.append("statement budget")
            break
        # the lake first, the state second: a crash between them redoes the batch, and the
        # delete-first write makes that harmless
        until = datetime.combine(started.date() + timedelta(days=1), datetime.min.time(), UTC)
        store.write_sightings(ref.batch_id, out.sightings, since=ref.seen_day[0], until=until)
        doc["queue"].remove(entry)
        doc["day"]["started"] += ref.count
        state.save()
        sw["batches_done"] += 1
        sw["indicators_swept"] += ref.count
        sw["sightings"] += len(out.sightings)
        sw["noisy"] += out.noisy
        # at once, not at the end: a later batch may fail, and this one is not searched again
        if settings.metrics_file and out.sightings:
            _write_metrics(settings.metrics_file, sw["sightings"], doc["last_success"])
    sw["statements"] = meter.sent
    summary.sweep = sw
    left = doc["queue"]
    summary.waiting = {
        "batches": len(left),
        "indicators": sum(int(e["count"]) for e in left),
        "oldest_seen_at": min((e["seen_at"] for e in left), default=None),
        "why": sorted(set(why)),
    }
    if tables:
        probe = SweepResult(spans=spans, tables=tables)
        summary.tables_short = probe.short(spans[0][0])
    if left or got.types_unfinished:
        summary.status = "waiting"
    if got.failed:
        summary.status = "platform not read"
    _write_last_run(Path(settings.state_dir), summary)
    if got.failed:  # said last: what was stored before is searched all the same
        raise got.failed
    if settings.metrics_file:
        doc["last_success"] = int(clock().timestamp())
        state.save()
        _write_metrics(settings.metrics_file, sw["sightings"], doc["last_success"])
    return summary


def status_doc(state_dir: str) -> Mapping[str, Any]:
    """What ``hnx retro status`` prints: the last run's summary and the queue; reads no lake."""
    d = Path(state_dir)
    last = None
    p = d / LAST_RUN
    if p.exists():
        try:
            last = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise RetroError(f"{p} is not readable JSON") from None
    state = State(d, read_only=True)
    return {
        "last_run": last,
        "queue": state.doc["queue"],
        "types": state.doc["types"],
        "day": state.doc["day"],
        "self_test": state.doc["self_test"],
    }
