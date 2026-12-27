# SPDX-License-Identifier: Apache-2.0
"""Score a run from the lake, keep the result, and let a person rule on it (ADR-0064, 6, 7, 10).

Three tables in the ``purple`` namespace, apart from every live table: ``exercise_run`` and
``exercise_step`` (the scorer's) and ``exercise_ruling`` (a person's, append only).  Every row is
``kind: exercise`` and TLP ``red``.  Scoring a run again replaces its ``exercise_run`` and
``exercise_step`` rows and leaves the rulings alone.  Everything is read before anything is
written, so a read that fails changes nothing.  A rescore never turns ``caught``, ``missed`` or
``seen_other`` into ``blind`` or ``not_yet`` (raw events age out) without ``--replace-measured``.  The run's
row is written last: step rows without it are an incomplete scoring.  One scorer at a time per run
on a host, by a lock file beside the record.

The settings are one YAML or JSON file::

    lake: {domain, warehouse, catalog, read_catalog, namespace, user, credential_file, ca_file}
    grace_minutes: 10          how long after a step a finding still counts
    clock_slack_s: 5           how long before a step a finding still counts (0 to 60)
    settle_minutes: 30         how long after that before a step is judged at all
    telemetry_host_column: agent_name
    max_rows: 20000            a read over this is an error, never a shorter answer
    deadline_s: 300            seconds one write may run
    earlier_hours: 24          how far back ``propose`` looks for must-not-fire events

``lake.catalog`` is the engine catalog ``purple`` is written through and ``lake.read_catalog`` (the
same by default) the one findings and events are read through.  Names from the lake are untrusted
text: bounded, stripped of control characters, and written only as quoted literals.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from getpass import getuser
from pathlib import Path
from typing import Any, ClassVar

from ..lake.ceiling import RedGrant, raw_query
from ..lake.defence_cli import _Engine, _settings
from ..lake.defence_graph import DefenceGraphError, literal
from ..lake.errors import LakeError
from ..lake.table_store import TableStore
from ..risk.text import plain
from .record import RecordError, RunRecord, load_record
from .score import (
    SILENT,
    VERDICTS,
    ReadConfig,
    ScoreError,
    ScoreResult,
    StepVerdict,
    score_from_lake,
)

__all__ = ["TABLES", "ResultStore", "Settings", "load_settings", "rule_command", "score_command"]

_TS, _STR, _INT, _LIST = "timestamp(6) with time zone", "varchar", "bigint", "array(varchar)"
KIND, TLP = "exercise", "red"
CREDENTIAL_REF = "secret:exercise/lake-password"
DEFAULT_USER = "analyzer:exercise"
MEASURED = ("caught", "seen_other", "missed")
MAX_ITEMS = 20  # detection ids and finding ids kept per step
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9T:._-]{0,63}\Z")
_GRANT = RedGrant("exercise", "host names, times, detection ids and counts; read to score a drill")

TABLES: dict[str, tuple[tuple[str, str], ...]] = {
    "exercise_run": (
        ("run_id", _STR), ("kind", _STR), ("chain_id", _STR), ("chain_sha256", _STR),
        ("operation_id", _STR), ("started_by", _STR), ("started_at", _TS), ("finished_at", _TS),
        ("run_status", _STR), ("guard", _STR), ("targets", _LIST), ("steps_planned", _INT),
        ("steps_run", _INT), *((f"steps_{v}", _INT) for v in VERDICTS),
        ("scorer_version", _STR), ("scored_at", _TS), ("tlp", _STR),
    ),
    "exercise_step": (
        ("run_id", _STR), ("kind", _STR), ("step_no", _INT), ("tactic", _STR),
        ("technique", _STR), ("ability_id", _STR), ("ability_name", _STR), ("target", _STR),
        ("exec_status", _STR), ("started_at", _TS), ("finished_at", _TS), ("window_start", _TS),
        ("window_end", _TS), ("verdict", _STR), ("basis", _STR), ("detection_ids", _LIST),
        ("finding_uids", _LIST), ("seconds_to_finding", _INT), ("reason", _STR),
        ("scorer_version", _STR),
        ("scored_at", _TS), ("tlp", _STR),
    ),
    "exercise_ruling": (
        ("run_id", _STR), ("kind", _STR), ("step_no", _INT), ("verdict", _STR),
        ("reason", _STR), ("ruled_by", _STR), ("ruled_at", _TS), ("tlp", _STR),
    ),
}  # fmt: skip


def clean(value: Any, limit: int = 256) -> str:
    """Untrusted text as it is stored and shown: no control characters, bounded."""
    return plain(value)[:limit]


class ResultStore(TableStore):
    """The ``purple`` tables.  ``run(sql)`` executes one statement and returns its rows."""

    tables = TABLES
    defaults: ClassVar[Mapping[str, str]] = {"kind": KIND, "tlp": TLP}

    def __init__(
        self,
        run: Callable[[str], list[dict[str, Any]]],
        *,
        write: str,
        namespace: str = "purple",
    ):
        super().__init__(run, write=write, namespace=namespace)

    def ddl(self) -> list[str]:
        return [f"CREATE SCHEMA IF NOT EXISTS {self.write}.{self.namespace}", *super().ddl()]

    def replace_run(self, record: RunRecord, result: ScoreResult, now: datetime) -> None:
        """This run's rows, instead of any an earlier scoring left.  The run's row goes first and
        comes back last, so a run that has one has all its steps; each step's row is replaced on
        its own, so a crash loses at most one."""
        where = f"WHERE run_id = {literal(record.run_id)}"
        self._run(f"DELETE FROM {self.table('exercise_run')} {where}")
        for step, v in zip(record.steps, result.steps, strict=True):
            self._run(
                f"DELETE FROM {self.table('exercise_step')} {where} "
                f"AND step_no = {literal(step.step_no)}"
            )
            self.insert(
                "exercise_step",
                {
                    "run_id": record.run_id, "step_no": step.step_no,
                    "tactic": clean(step.tactic, 64), "technique": step.technique,
                    "ability_id": clean(step.ability_id, 128),
                    "ability_name": clean(step.ability_name), "target": clean(step.target, 253),
                    "exec_status": clean(step.exec_status, 32), "started_at": step.started_at,
                    "finished_at": step.finished_at, "window_start": v.window_start,
                    "window_end": v.window_end, "verdict": v.verdict, "basis": v.basis,
                    "detection_ids": [clean(x, 128) for x in v.detection_ids[:MAX_ITEMS]],
                    "finding_uids": [clean(x, 128) for x in v.finding_uids[:MAX_ITEMS]],
                    "seconds_to_finding": None if v.seconds_to_finding is None
                    else int(v.seconds_to_finding),
                    "reason": clean(v.reason, 500),
                    "scorer_version": result.scorer_version, "scored_at": now,
                },
            )  # fmt: skip
        self.insert(
            "exercise_run",
            {
                "run_id": record.run_id, "chain_id": clean(record.chain_id, 128),
                "chain_sha256": clean(record.chain_sha256, 64),
                "operation_id": clean(record.caldera_operation_id, 128),
                "started_by": clean(record.started_by, 64), "started_at": record.started_at,
                "finished_at": record.finished_at, "run_status": record.status,
                "guard": record.guard, "targets": [clean(t, 253) for t in record.targets],
                "steps_planned": record.steps_planned, "steps_run": record.steps_run,
                **{f"steps_{v}": n for v, n in result.counts().items()},
                "scorer_version": result.scorer_version, "scored_at": now,
            },
        )  # fmt: skip

    def steps(self, run_id: str) -> dict[int, dict[str, Any]]:
        """The step rows an earlier scoring left."""
        rows = self._run(
            "SELECT step_no, verdict, basis, detection_ids, finding_uids, seconds_to_finding "
            f"FROM {self.table('exercise_step')} WHERE run_id = {literal(run_id)}"
        )
        return {int(r["step_no"]): dict(r) for r in rows}

    def complete(self, run_id: str) -> bool:
        """The run's own row is there: its last scoring was written to the end."""
        return bool(
            self._run(
                f"SELECT run_id FROM {self.table('exercise_run')} "
                f"WHERE run_id = {literal(run_id)} LIMIT 1"
            )
        )

    def has_step(self, run_id: str, step_no: int) -> bool:
        return bool(
            self._run(
                f"SELECT step_no FROM {self.table('exercise_step')} "
                f"WHERE run_id = {literal(run_id)} AND step_no = {literal(step_no)} LIMIT 1"
            )
        )

    def rulings(self, run_id: str) -> dict[int, dict[str, Any]]:
        """The newest ruling of each step that has one."""
        rows = self._run(
            "SELECT step_no, verdict, reason, ruled_by, ruled_at "
            f"FROM {self.table('exercise_ruling')} WHERE run_id = {literal(run_id)} "
            "ORDER BY ruled_at"
        )
        return {int(r["step_no"]): dict(r) for r in rows}


def _items(value: Any) -> tuple[str, ...]:
    """A stored list, as the engine returns it (a list, or JSON text)."""
    if isinstance(value, str):
        value = json.loads(value)
    return tuple(str(x) for x in value or ())


def keep_earlier(result: ScoreResult, earlier: Mapping[int, Mapping[str, Any]]) -> ScoreResult:
    """A measurement is not replaced by the lack of one: ``caught``, ``seen_other`` and ``missed``
    stay when the step would now be ``blind`` or ``not_yet``."""
    steps = []
    for v in result.steps:
        old = earlier.get(v.step_no)
        if old and old["verdict"] in MEASURED and v.verdict in ("blind", "not_yet"):
            why = "the raw events are gone from the lake" if v.reason == SILENT else v.reason
            v = replace(
                v,
                verdict=str(old["verdict"]),
                basis=str(old["basis"] or ""),
                detection_ids=_items(old["detection_ids"]),
                finding_uids=_items(old["finding_uids"]),
                seconds_to_finding=old["seconds_to_finding"],
                reason=f"kept from an earlier scoring; now {v.verdict}: {why}",
            )
        steps.append(v)
    return replace(result, steps=tuple(steps))


class Busy(Exception):
    """Another scorer holds the run."""


@contextlib.contextmanager
def _one_scorer(record_path: str, run_id: str) -> Iterator[None]:
    path = Path(record_path).parent / f".{run_id}.score.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy from None
        yield
    finally:
        os.close(fd)


INCOMPLETE = "the last scoring of run {} is incomplete: score it again"


@dataclass(frozen=True)
class Settings:
    live: Mapping[str, Any]
    read: ReadConfig
    namespace: str
    deadline: float
    earlier: timedelta


def load_settings(path: str) -> Settings:
    try:
        cfg = _settings(path, ScoreError)
    except ScoreError as exc:
        text = str(exc).removeprefix("settings: ")
        raise ScoreError(f"settings: {text}") from None
    live = {"user": DEFAULT_USER, **cfg["lake"]}
    try:
        read = ReadConfig(
            catalog=str(live.get("read_catalog") or live["catalog"]),
            telemetry_host_column=str(cfg.get("telemetry_host_column", "agent_name")),
            max_rows=int(cfg.get("max_rows", 20_000)),
            grace=timedelta(minutes=float(cfg.get("grace_minutes", 10))),
            slack=timedelta(seconds=float(cfg.get("clock_slack_s", 5))),
            settle=timedelta(minutes=float(cfg.get("settle_minutes", 30))),
        )
        earlier = timedelta(hours=float(cfg.get("earlier_hours", 24)))
        deadline = float(cfg.get("deadline_s", 300))
    except (TypeError, ValueError, OverflowError, LakeError, ScoreError) as exc:
        raise ScoreError(f"settings: {exc}") from None
    if earlier <= timedelta(0):
        raise ScoreError("settings: earlier_hours is above 0")
    return Settings(live, read, str(live.get("namespace", "purple")), deadline, earlier)


def open_lake(settings: Settings) -> Any:
    """The read client (``query(sql, params)``) for findings and events."""
    from ..lake.cli import open_engine

    return open_engine(settings.live, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER)


def open_store(settings: Settings) -> ResultStore:
    from ..lake.cli import _secret_from_file

    password = _secret_from_file(settings.live["credential_file"], "lake.credential_file")
    engine = _Engine(settings.live, password, settings.deadline, ScoreError)
    return ResultStore(engine, write=settings.live["catalog"], namespace=settings.namespace)


def reader(lake: Any) -> Callable[[str, Mapping[str, Any]], list[dict[str, Any]]]:
    return lambda sql, params: raw_query(lake, _GRANT, sql, params)


def read_record(path: str) -> RunRecord:
    record = load_record(path)
    if not RUN_ID.match(record.run_id):
        raise RecordError("the run id is 1 to 64 letters, digits and T : . _ -")
    return record


def failed(exc: Exception) -> int:
    """One line for a command that could not do its work: 2 bad input, 100 could not measure."""
    bad_input = isinstance(exc, RecordError) or str(exc).startswith("settings:")
    what = "refused" if bad_input else "could not measure, nothing is judged"
    print(f"hnx exercise: {what}: {clean(exc, 600)}", file=sys.stderr)
    return 2 if bad_input else 100


ERRORS = (RecordError, ScoreError, LakeError, DefenceGraphError)


def _row(record: RunRecord, v: StepVerdict, ruling: Mapping[str, Any] | None) -> dict[str, Any]:
    step = next(s for s in record.steps if s.step_no == v.step_no)
    return {
        "step": v.step_no,
        "technique": step.technique,
        "target": clean(step.target, 253),
        "verdict": v.verdict,
        "basis": v.basis,
        "seconds_to_finding": v.seconds_to_finding,
        "reason": clean(v.reason, 500),
        "detections": [clean(x, 128) for x in v.detection_ids[:MAX_ITEMS]],
        "ruling": None
        if ruling is None
        else {k: clean(ruling[k]) for k in ("verdict", "ruled_by", "reason")},
    }


def _now() -> datetime:
    return datetime.now(UTC)


def score_command(args: argparse.Namespace, *, clock: Callable[[], datetime] = _now) -> int:
    try:
        settings = load_settings(args.config)
        record = read_record(args.record)
        with _one_scorer(args.record, record.run_id):
            lake = open_lake(settings)
            now = clock()
            result = score_from_lake(reader(lake), lake, settings.read, record, now=now)
            store = open_store(settings)
            store.ensure()
            earlier = store.steps(record.run_id)
            if earlier and not store.complete(record.run_id):
                print(
                    f"hnx exercise: {INCOMPLETE.format(record.run_id)}; doing so", file=sys.stderr
                )
            if not args.replace_measured:
                result = keep_earlier(result, earlier)
            store.replace_run(record, result, now)
            rulings = store.rulings(record.run_id)
    except Busy:
        print(f"hnx exercise: another scorer is working on run {record.run_id}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"hnx exercise: refused: cannot lock beside the record: {exc}", file=sys.stderr)
        return 2
    except ERRORS as exc:
        return failed(exc)
    rows = [_row(record, v, rulings.get(v.step_no)) for v in result.steps]
    counts = result.counts()
    if args.json:
        print(json.dumps({"run_id": record.run_id, "steps": rows, "counts": counts}, indent=2))
        return 0
    print(
        f"run {record.run_id}, chain {clean(record.chain_id, 128)}, scorer {result.scorer_version}"
    )
    print(f"{'step':4} {'technique':10} {'target':15} {'verdict':10} {'basis':7} detections")
    for r in rows:
        print(
            f"{r['step']:<4} {r['technique']:10} {r['target']:15} {r['verdict']:10} "
            f"{r['basis']:7} {', '.join(r['detections'])}".rstrip()
        )
        if r["reason"]:
            print(f"     {r['reason']}")
        if r["ruling"]:
            said = r["ruling"]
            print(f"     ruled {said['verdict']} by {said['ruled_by']}: {said['reason']}")
    print(", ".join(f"{n} {v}" for v, n in counts.items()))
    return 0


def rule_command(args: argparse.Namespace, *, clock: Callable[[], datetime] = _now) -> int:
    reason = clean(args.reason, 500).strip()
    if not RUN_ID.match(args.run) or not reason:
        print("hnx exercise: refused: a run id and a reason are needed", file=sys.stderr)
        return 2
    try:
        store = open_store(load_settings(args.config))
        store.ensure()
        if not store.has_step(args.run, args.step):
            print(
                f"hnx exercise: refused: no scored step {args.step} in run {args.run} "
                "(score the run first)",
                file=sys.stderr,
            )
            return 2
        if not store.complete(args.run):
            print(f"hnx exercise: refused: {INCOMPLETE.format(args.run)}", file=sys.stderr)
            return 2
        who = clean(getuser(), 64)
        store.insert(
            "exercise_ruling",
            {
                "run_id": args.run, "step_no": args.step, "verdict": args.verdict,
                "reason": reason, "ruled_by": who, "ruled_at": clock(),
            },
        )  # fmt: skip
    except ERRORS as exc:
        return failed(exc)
    print(f"run {args.run} step {args.step}: ruled {args.verdict} by {who}")
    return 0
