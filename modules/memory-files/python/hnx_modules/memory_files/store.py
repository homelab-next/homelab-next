# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-store
#   kind: tool
#   purpose: Keep the private store of blocks that are taken out of memory files.
#   owner: platform
#   trigger: [manual]
#   inputs: the state folder
#   outputs: a SQLite file (0600) that holds the text of what is taken out
#   exit:
#     "0": imported
"""The store of ``take-out``: one row for each run of neighbouring blocks taken out of one file.
It holds their **text**, so its folder is 0700, its file 0600 and it lies outside every source. A
scan never touches it. Each change is one transaction, on disk when it returns.

A row's state: ``taking`` (stored, the file may or may not be changed yet), ``out``, ``returning``
(put back being written), ``back`` (returned: the text is removed from the row)."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from homelabnext._sqlite import DatabaseError, transaction

from .config import Config
from .state import StateError, check_private, make_private_dir

_TABLE = (
    "CREATE TABLE IF NOT EXISTS spans (id INTEGER PRIMARY KEY, note TEXT NOT NULL,"
    " digest TEXT NOT NULL, file_id TEXT NOT NULL, state TEXT NOT NULL, taken_at TEXT NOT NULL,"
    " back_note TEXT, record TEXT NOT NULL)"
)
_SELECT = "SELECT id, note, digest, file_id, state, taken_at, back_note, record FROM spans"


@dataclass
class Span:
    id: int | None
    note: str
    digest: str
    file_id: str
    state: str
    taken_at: str
    back_note: str | None
    record: dict[str, Any]


@contextmanager
def _database(config: Config, *, write: bool) -> Iterator[Any]:
    path = config.taken_dir / "store.sqlite"
    check_private(path, "the store")
    try:
        with transaction(
            path, read_only=not write, secure_delete=write, journal_mode="DELETE"
        ) as db:
            yield db
    except DatabaseError as exc:
        raise StateError(f"the store cannot be used ({type(exc).__name__})") from None


def make_store(config: Config) -> None:
    make_private_dir(config.state_dir, "state_dir")
    make_private_dir(config.taken_dir, "the store's folder")
    path = config.taken_dir / "store.sqlite"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.fchmod(fd, 0o600)
        os.close(fd)
        folder = os.open(config.taken_dir, os.O_RDONLY | os.O_DIRECTORY)
        os.fsync(folder)
        os.close(folder)
    except FileExistsError:
        pass
    except OSError as exc:
        raise StateError(f"the store cannot be made: {exc.strerror}") from None
    with _database(config, write=True) as db:
        db.execute(_TABLE)


def spans(config: Config) -> list[Span]:
    """Every row, oldest first; empty when nothing was ever taken out. Writes nothing."""
    path = config.taken_dir / "store.sqlite"
    if not os.path.lexists(path):
        return []
    check_private(config.taken_dir, "the store's folder", directory=True)
    with _database(config, write=False) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'spans'").fetchone():
            return []
        rows = db.execute(f"{_SELECT} ORDER BY id").fetchall()
    return [Span(*row[:7], json.loads(row[7])) for row in rows]


def save(config: Config, rows: list[Span], drop: list[Span] | None = None) -> None:
    """Insert or update ``rows`` and delete ``drop``, all at once."""
    with _database(config, write=True) as db:
        for row in drop or []:
            db.execute("DELETE FROM spans WHERE id = ?", (row.id,))
        for row in rows:
            values = (
                row.note,
                row.digest,
                row.file_id,
                row.state,
                row.taken_at,
                row.back_note,
                json.dumps(row.record),
            )
            if row.id is None:
                row.id = db.execute(
                    "INSERT INTO spans (note, digest, file_id, state, taken_at, back_note,"
                    " record) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    values,
                ).lastrowid
            else:
                db.execute(
                    "UPDATE spans SET note = ?, digest = ?, file_id = ?, state = ?,"
                    " taken_at = ?, back_note = ?, record = ? WHERE id = ?",
                    (*values, row.id),
                )
