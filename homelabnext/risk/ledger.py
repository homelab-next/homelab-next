# SPDX-License-Identifier: Apache-2.0
"""The risk ledger: one SQLite file that remembers what the scorer has read and what it decided.

Observations are hourly buckets (entity, rule, hour).  A source's span is stored in ONE
transaction that removes what that source had in the span, inserts what the lake says now and moves
the source's cursor, so reading a span again replaces it: nothing is counted twice and a bucket
that vanished on the re-read is gone.  A crash in the middle leaves the old rows and the old cursor.

Times are UTC; a time without a zone is refused (:func:`homelabnext.risk.model.utc`).  The file is
mode 0600.  One writer at a time: :meth:`Ledger.lock` takes an exclusive file lock without waiting.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .._sqlite import DatabaseError, backup_database, transaction
from .model import Coverage, Observation, Score, Sight, utc

__all__ = [
    "SCHEMA_VERSION",
    "Cursor",
    "Ledger",
    "LedgerError",
    "Snapshot",
]

SCHEMA_VERSION = 2
# version 1 had no ``expected`` column on an observation; it is added when an old ledger is opened
_OLDEST = 1
OBSERVATION_DAYS = 35
HISTORY_DAYS = 90
_ERROR_CHARS = 500

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS observation (
    entity TEXT NOT NULL,
    rule TEXT NOT NULL,
    hour TEXT NOT NULL,
    source TEXT NOT NULL,
    count INTEGER NOT NULL,
    severity INTEGER NOT NULL,
    first TEXT NOT NULL,
    last TEXT NOT NULL,
    techniques TEXT NOT NULL,
    title TEXT NOT NULL,
    expected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (entity, rule, hour)
);
CREATE INDEX IF NOT EXISTS observation_hour ON observation (source, hour);
CREATE TABLE IF NOT EXISTS cursor (
    source TEXT PRIMARY KEY,
    position TEXT,
    last_success TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started TEXT NOT NULL,
    finished TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS score_snapshot (
    entity TEXT NOT NULL,
    window_hours INTEGER NOT NULL,
    at TEXT NOT NULL,
    value REAL NOT NULL,
    breadth INTEGER NOT NULL,
    PRIMARY KEY (entity, window_hours, at)
);
CREATE TABLE IF NOT EXISTS coverage (
    run_id INTEGER NOT NULL,
    entity TEXT NOT NULL,
    sight TEXT NOT NULL,
    newest TEXT,
    reason TEXT NOT NULL,
    PRIMARY KEY (run_id, entity)
);
"""


class LedgerError(Exception):
    """The ledger file is not one this code can use, or a write was refused."""


@dataclass(frozen=True)
class Cursor:
    """Where a source has been read to.  ``position`` is the end of the last COMPLETE hour read:
    every hour before it is final."""

    source: str
    position: datetime | None
    last_success: datetime | None
    failures: int
    last_error: str


@dataclass(frozen=True)
class Snapshot:
    entity: str
    window_hours: int
    at: datetime
    value: float
    breadth: int


def _t(value: datetime) -> str:
    """A UTC time as fixed-width text, so text order is time order."""
    return utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _dt(text: str | None) -> datetime | None:
    if text is None:
        return None
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def _migrate(db: Any, version: int) -> None:
    """Bring a ledger of an older schema up to this one, in the caller's transaction.  Version 1 to
    2 adds the observation's ``expected`` column: every old row is 0 (not expected), which is what
    those rows were scored as, so no stored value changes."""
    if version < 2:
        db.execute("ALTER TABLE observation ADD COLUMN expected INTEGER NOT NULL DEFAULT 0")
    if version < SCHEMA_VERSION:
        db.execute("UPDATE schema_version SET version = ?", (SCHEMA_VERSION,))


class Ledger:
    """The ledger at ``path``; every method is one short transaction on its own connection."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # created 0600 before SQLite sees it; the -wal and -shm files take the main file's mode
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        os.chmod(self.path, 0o600)
        with transaction(self.path) as db:
            have = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version'"
            ).fetchone()
            if have is None:
                db.executescript(_SCHEMA)
                db.execute("INSERT INTO schema_version VALUES (?)", (SCHEMA_VERSION,))
            else:
                row = db.execute("SELECT max(version) FROM schema_version").fetchone()
                if row[0] is None or not _OLDEST <= row[0] <= SCHEMA_VERSION:
                    raise LedgerError(
                        f"{self.path}: ledger schema version {row[0]}, this code reads "
                        f"{_OLDEST} to {SCHEMA_VERSION}"
                    )
                _migrate(db, row[0])

    # ------------------------------------------------------------------ the lock
    @contextmanager
    def lock(self) -> Iterator[bool]:
        """Hold the exclusive lock for the block and yield True; when another holder has it, yield
        False at once (never wait): ``with ledger.lock() as got: if not got: <already running>``."""
        lock_path = self.path.with_name(self.path.name + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            try:
                yield True
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ observations
    def store_span(
        self,
        source: str,
        start: datetime,
        end: datetime,
        observations: Iterable[Observation],
        cursor: datetime,
        *,
        at: datetime,
    ) -> int:
        """Replace ``source``'s observations in the hours [``start``, ``end``) by ``observations``
        and move the source's cursor to ``cursor``, in one transaction.  ``at`` is the time of this
        success.  Returns the number of observations stored.  Any error leaves everything as it
        was."""
        s, e = utc(start), utc(end)
        if e <= s:
            raise ValueError("a span ends after it starts")
        n = 0
        with transaction(self.path) as db:
            db.execute(
                "DELETE FROM observation WHERE source = ? AND hour >= ? AND hour < ?",
                (source, _t(s), _t(e)),
            )
            for o in observations:
                if not s <= o.hour < e:
                    raise ValueError(f"an observation at {o.hour.isoformat()} is outside the span")
                db.execute(
                    "INSERT INTO observation (entity, rule, hour, source, count, severity, first, "
                    "last, techniques, title, expected) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        o.entity,
                        o.rule,
                        _t(o.hour),
                        source,
                        o.count,
                        o.severity,
                        _t(o.first),
                        _t(o.last),
                        json.dumps(list(o.techniques)),
                        o.title,
                        1 if o.expected else 0,
                    ),
                )
                n += 1
            db.execute(
                "INSERT INTO cursor (source, position, last_success, failures, last_error) "
                "VALUES (?,?,?,0,'') ON CONFLICT(source) DO UPDATE SET position=excluded.position,"
                " last_success=excluded.last_success, failures=0, last_error=''",
                (source, _t(cursor), _t(at)),
            )
        return n

    def observations(
        self, entity: str | None = None, *, since: datetime, until: datetime
    ) -> list[Observation]:
        """Observations whose hour is in [``since``, ``until``), oldest first."""
        sql = (
            "SELECT entity, rule, hour, count, severity, first, last, techniques, title, "
            "expected FROM observation WHERE hour >= ? AND hour < ?"
        )
        args: list[Any] = [_t(since), _t(until)]
        if entity is not None:
            sql += " AND entity = ?"
            args.append(entity)
        sql += " ORDER BY hour, entity, rule"
        with transaction(self.path) as db:
            rows = db.execute(sql, args).fetchall()
        return [
            Observation(
                entity=r[0],
                rule=r[1],
                hour=_dt(r[2]),  # type: ignore[arg-type]
                count=r[3],
                severity=r[4],
                first=_dt(r[5]),  # type: ignore[arg-type]
                last=_dt(r[6]),  # type: ignore[arg-type]
                techniques=tuple(json.loads(r[7])),
                title=r[8],
                expected=bool(r[9]),
            )
            for r in rows
        ]

    def set_expected(
        self,
        marks: Iterable[tuple[str, str, datetime, bool]],
        *,
        current: dict[tuple[str, str, datetime], bool] | None = None,
    ) -> int:
        """Set the ``expected`` mark of observations, (entity, rule, hour, expected), in one
        transaction; a row whose ``current`` value is already the same is not written.  Returns the
        number of rows changed."""
        todo = [
            (1 if flag else 0, entity, rule, _t(hour))
            for entity, rule, hour, flag in marks
            if current is None or current.get((entity, rule, hour)) != flag
        ]
        with transaction(self.path) as db:
            db.executemany(
                "UPDATE observation SET expected = ? WHERE entity = ? AND rule = ? AND hour = ?",
                todo,
            )
        return len(todo)

    def entities(self, *, since: datetime, until: datetime) -> list[str]:
        with transaction(self.path) as db:
            rows = db.execute(
                "SELECT DISTINCT entity FROM observation WHERE hour >= ? AND hour < ? "
                "ORDER BY entity",
                (_t(since), _t(until)),
            ).fetchall()
        return [r[0] for r in rows]

    # ------------------------------------------------------------------ cursors
    def cursor(self, source: str) -> Cursor:
        with transaction(self.path) as db:
            r = db.execute(
                "SELECT position, last_success, failures, last_error FROM cursor WHERE source=?",
                (source,),
            ).fetchone()
        if r is None:
            return Cursor(source, None, None, 0, "")
        return Cursor(source, _dt(r[0]), _dt(r[1]), r[2], r[3])

    def record_failure(self, source: str, error: str) -> None:
        """Count a failed read of ``source``; its position is left where it was."""
        with transaction(self.path) as db:
            db.execute(
                "INSERT INTO cursor (source, failures, last_error) VALUES (?,1,?) "
                "ON CONFLICT(source) DO UPDATE SET failures=failures+1, "
                "last_error=excluded.last_error",
                (source, str(error)[:_ERROR_CHARS]),
            )

    # ------------------------------------------------------------------ runs, snapshots, coverage
    def add_run(self, started: datetime, finished: datetime, summary: dict[str, Any]) -> int:
        with transaction(self.path) as db:
            cur = db.execute(
                "INSERT INTO run (started, finished, summary) VALUES (?,?,?)",
                (_t(started), _t(finished), json.dumps(summary, sort_keys=True, default=str)),
            )
            return int(cur.lastrowid or 0)

    def runs(self, limit: int = 10) -> list[tuple[int, datetime, datetime, dict[str, Any]]]:
        with transaction(self.path) as db:
            rows = db.execute(
                "SELECT id, started, finished, summary FROM run ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [(r[0], _dt(r[1]), _dt(r[2]), json.loads(r[3])) for r in rows]  # type: ignore[misc]

    def add_snapshots(self, scores: Sequence[Score]) -> int:
        """Keep the value of each score.  Only an entity that was seen has a score, so there is no
        way to store a value for one that was not; a value that is not a finite number is refused."""
        rows = []
        for s in scores:
            if not math.isfinite(s.value):
                raise ValueError(f"the score of {s.entity!r} is not a finite number")
            rows.append((s.entity, s.window_hours, _t(s.at), float(s.value), s.breadth))
        with transaction(self.path) as db:
            db.executemany(
                "INSERT OR REPLACE INTO score_snapshot VALUES (?,?,?,?,?)",
                rows,
            )
        return len(rows)

    def snapshots(self, entity: str, window_hours: int) -> list[Snapshot]:
        """Every snapshot of one entity and window, oldest first."""
        with transaction(self.path) as db:
            rows = db.execute(
                "SELECT entity, window_hours, at, value, breadth FROM score_snapshot "
                "WHERE entity = ? AND window_hours = ? ORDER BY at",
                (entity, window_hours),
            ).fetchall()
        return [Snapshot(r[0], r[1], _dt(r[2]), r[3], r[4]) for r in rows]  # type: ignore[arg-type]

    def latest_snapshots(self, window_hours: int | None = None) -> list[Snapshot]:
        """The newest snapshot of every entity (of one window when given), highest value first."""
        sql = (
            "SELECT s.entity, s.window_hours, s.at, s.value, s.breadth FROM score_snapshot s "
            "JOIN (SELECT entity, window_hours, max(at) AS at FROM score_snapshot GROUP BY "
            "entity, window_hours) m ON m.entity=s.entity AND m.window_hours=s.window_hours "
            "AND m.at=s.at"
        )
        args: list[Any] = []
        if window_hours is not None:
            sql += " WHERE s.window_hours = ?"
            args.append(window_hours)
        sql += " ORDER BY s.value DESC, s.entity"
        with transaction(self.path) as db:
            rows = db.execute(sql, args).fetchall()
        return [Snapshot(r[0], r[1], _dt(r[2]), r[3], r[4]) for r in rows]  # type: ignore[arg-type]

    def add_coverage(self, run_id: int, coverage: Sequence[Coverage]) -> int:
        with transaction(self.path) as db:
            db.executemany(
                "INSERT OR REPLACE INTO coverage VALUES (?,?,?,?,?)",
                [
                    (
                        run_id,
                        c.entity,
                        c.sight.value,
                        None if c.newest is None else _t(c.newest),
                        c.reason,
                    )
                    for c in coverage
                ],
            )
        return len(coverage)

    def latest_coverage(self) -> list[Coverage]:
        """The coverage rows of the newest run that wrote any."""
        with transaction(self.path) as db:
            rows = db.execute(
                "SELECT entity, sight, newest, reason FROM coverage WHERE run_id = "
                "(SELECT max(run_id) FROM coverage) ORDER BY entity"
            ).fetchall()
        return [Coverage(r[0], Sight(r[1]), _dt(r[2]), r[3]) for r in rows]

    def latest_coverage_run(self) -> tuple[int, datetime, datetime, dict[str, Any]] | None:
        """The newest run that wrote coverage rows, with its summary; None when there is none."""
        with transaction(self.path) as db:
            r = db.execute(
                "SELECT id, started, finished, summary FROM run WHERE id = "
                "(SELECT max(run_id) FROM coverage)"
            ).fetchone()
        if r is None:
            return None
        return (r[0], _dt(r[1]), _dt(r[2]), json.loads(r[3]))  # type: ignore[return-value]

    # ------------------------------------------------------------------ export and restore
    def backup_to(self, dest: str | Path) -> int:
        """A consistent copy of the whole ledger at ``dest`` (SQLite's online backup, so a run in
        the middle of a write cannot tear it), mode 0600, written under a temporary name and moved
        into place.  Returns the number of runs it holds."""
        out = Path(dest)
        part = out.with_name(out.name + ".part")
        part.unlink(missing_ok=True)
        os.close(os.open(part, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        backup_database(self.path, part)
        with transaction(part) as db:
            runs = int(db.execute("SELECT count(*) FROM run").fetchone()[0])
        os.replace(part, out)
        return runs

    def restore_from(self, source: str | Path) -> int:
        """Replace an EMPTY ledger (no run recorded) by the backup at ``source``, after checking it
        is a ledger of this schema version and passes SQLite's integrity check.  A ledger that
        already holds runs is never overwritten.  Returns the number of runs restored."""
        src = Path(source)
        if not src.is_file():
            raise LedgerError(f"{src}: not a file")
        try:
            # a read-only open of a WAL file would create files; a private copy is read instead
            with tempfile.TemporaryDirectory(dir=self.path.parent) as tmp:
                copy = Path(tmp) / "check.db"
                backup_database(src, copy, read_only=True)
                with transaction(copy) as db:
                    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise LedgerError(f"{src}: the integrity check failed")
                    version = db.execute("SELECT max(version) FROM schema_version").fetchone()[0]
                    runs = int(db.execute("SELECT count(*) FROM run").fetchone()[0])
                if version is None or not _OLDEST <= version <= SCHEMA_VERSION:
                    raise LedgerError(
                        f"{src}: ledger schema version {version}, this code reads "
                        f"{_OLDEST} to {SCHEMA_VERSION}"
                    )
                with self.lock() as got:
                    if not got:
                        raise LedgerError("a run holds the ledger: nothing was restored")
                    if self.runs(1):
                        raise LedgerError(
                            "the ledger already holds runs; restoring over it would lose them"
                        )
                    backup_database(copy, self.path)
                    with transaction(self.path) as db:  # a copy of an older ledger is brought up
                        _migrate(db, int(version))
        except DatabaseError as exc:
            raise LedgerError(f"{src}: not a usable ledger: {exc}") from None
        return runs

    # ------------------------------------------------------------------ pruning
    def prune(self, now: datetime) -> dict[str, int]:
        """Drop observations older than 35 days and snapshots, runs and their coverage older than
        90.  Returns what was removed."""
        n = utc(now)
        obs_cut = _t(n - timedelta(days=OBSERVATION_DAYS))
        old_cut = _t(n - timedelta(days=HISTORY_DAYS))
        out: dict[str, int] = {}
        with transaction(self.path) as db:
            out["observations"] = db.execute(
                "DELETE FROM observation WHERE hour < ?", (obs_cut,)
            ).rowcount
            out["snapshots"] = db.execute(
                "DELETE FROM score_snapshot WHERE at < ?", (old_cut,)
            ).rowcount
            db.execute(
                "DELETE FROM coverage WHERE run_id IN (SELECT id FROM run WHERE finished < ?)",
                (old_cut,),
            )
            out["runs"] = db.execute("DELETE FROM run WHERE finished < ?", (old_cut,)).rowcount
        return out
