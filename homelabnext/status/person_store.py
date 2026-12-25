# SPDX-License-Identifier: Apache-2.0
"""What the hub remembers per person: the message settings (ADR-0065 decision 7) and, in the same
file, the item store with the dismissals (:mod:`.hud_store`).

One SQLite file (``--person-store``).  Reading never creates or writes it: a ``GET`` changes
nothing.  A change of settings and the sentence that names it are one transaction; the collector
sends the sentence and marks it told (:func:`.messages.announce`).
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

BUSY_S = 5.0
_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS notify_people(
  actor TEXT PRIMARY KEY, revision INTEGER NOT NULL, night_start TEXT NOT NULL,
  night_end TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notify_levels(
  actor TEXT NOT NULL, category TEXT NOT NULL, level TEXT NOT NULL,
  PRIMARY KEY(actor, category));
CREATE TABLE IF NOT EXISTS notify_changes(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL,
  text TEXT NOT NULL, told_at TEXT);
COMMIT;
"""


class StoreError(RuntimeError):
    """The store cannot be read or written."""


class Changed(RuntimeError):
    """The settings are no longer the ones the person saw."""


@dataclass(frozen=True)
class Settings:
    revision: int = 0  # 0: never saved
    levels: Mapping[str, str] = field(default_factory=dict)
    night_start: str = ""
    night_end: str = ""


class PersonStore:
    #: what a writer creates when it opens the file
    schema = _SCHEMA

    def __init__(self, path: str | os.PathLike[str], *, clock: Callable[[], float]) -> None:
        self.path = Path(path)
        self.clock = clock

    def _now(self) -> str:
        return datetime.fromtimestamp(self.clock(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    @contextlib.contextmanager
    def _db(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """One transaction.  A writer creates the file; a reader opens it read-only."""
        try:
            if write:
                os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
            else:
                self._recover()
            uri = f"{self.path.resolve().as_uri()}?mode={'rw' if write else 'ro'}"
            db = sqlite3.connect(uri, uri=True, timeout=BUSY_S, isolation_level=None)
            try:
                if write:
                    self._prepare(db)
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:
                    yield db
                except BaseException:
                    db.execute("ROLLBACK")
                    raise
                db.execute("COMMIT")
            finally:
                db.close()
        except (OSError, sqlite3.Error) as exc:
            raise StoreError(f"{type(exc).__name__}: {exc}") from None

    def _prepare(self, db: sqlite3.Connection) -> None:
        """What a writer does first: the tables that are not there yet."""
        db.executescript(self.schema)

    def _recover(self) -> None:
        """A writer that was killed leaves its journal behind, and a read-only connection cannot
        roll it back: every read would fail until somebody writes, and nobody writes without
        reading first.  A connection that may write rolls it back on its first read."""
        if not Path(f"{self.path}-journal").exists():
            return
        uri = f"{self.path.resolve().as_uri()}?mode=rw"
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=BUSY_S)) as db:
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()

    def _exists(self) -> bool:
        try:
            return self.path.stat().st_size > 0
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StoreError(f"{type(exc).__name__}: {exc}") from None

    @staticmethod
    def _read(db: sqlite3.Connection, actor: str) -> Settings:
        row = db.execute(
            "SELECT revision, night_start, night_end FROM notify_people WHERE actor = ?", (actor,)
        ).fetchone()
        if row is None:
            return Settings()
        levels = dict(
            db.execute("SELECT category, level FROM notify_levels WHERE actor = ?", (actor,))
        )
        return Settings(row[0], levels, row[1], row[2])

    def get(self, actor: str) -> Settings:
        if not self._exists():
            return Settings()
        with self._db() as db:
            return self._read(db, actor)

    def people(self) -> list[Settings]:
        if not self._exists():
            return []
        with self._db() as db:
            actors = [r[0] for r in db.execute("SELECT actor FROM notify_people ORDER BY actor")]
            return [self._read(db, a) for a in actors]

    def save(self, actor: str, new: Settings, text: str) -> int:
        """Write ``new`` over the settings of revision ``new.revision`` (else :class:`Changed`),
        with the sentence that names the change; the new revision."""
        with self._db(write=True) as db:
            if self._read(db, actor).revision != new.revision:
                raise Changed("the settings changed")
            at, revision = self._now(), new.revision + 1
            db.execute(
                "INSERT OR REPLACE INTO notify_people VALUES (?, ?, ?, ?, ?)",
                (actor, revision, new.night_start, new.night_end, at),
            )
            db.execute("DELETE FROM notify_levels WHERE actor = ?", (actor,))
            db.executemany(
                "INSERT INTO notify_levels VALUES (?, ?, ?)",
                [(actor, c, level) for c, level in sorted(new.levels.items())],
            )
            db.execute(
                "INSERT INTO notify_changes(at, actor, text) VALUES (?, ?, ?)", (at, actor, text)
            )
            return revision

    def unannounced(self) -> list[tuple[int, str]]:
        if not self._exists():
            return []
        with self._db() as db:
            return list(
                db.execute(
                    "SELECT seq, text FROM notify_changes WHERE told_at IS NULL ORDER BY seq"
                )
            )

    def announced(self, seq: int) -> None:
        with self._db(write=True) as db:
            db.execute("UPDATE notify_changes SET told_at = ? WHERE seq = ?", (self._now(), seq))
