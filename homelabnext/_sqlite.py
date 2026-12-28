# SPDX-License-Identifier: Apache-2.0
"""One SQLite connection per operation, the way the hub's stores use it (the agent activity store,
the orchestration telemetry store): one transaction, always closed.

A writer sets the journal mode on every open: ``WAL`` (the default, the agent activity store, which
the hub writes itself) or ``DELETE`` (a rollback journal: the orchestration telemetry store, which
one-shot passes write and another user may read).  A ``read_only`` open needs no write access to
the file or its directory only when the database is NOT in WAL mode: a WAL reader must map the
``-shm`` index, so it creates ``-wal`` and ``-shm`` when they are missing (owned by the reader, so
a writer running as another user can never open the database again) and fails when it cannot
create them.  A read-only open of a WAL database is therefore refused before SQLite sees it, unless
the caller asks for one ``beside_writer`` (the controller's database, read while the controller has
it open): then both files are there already and none is made."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

#: the journal modes a writer may set
JOURNAL_MODES = ("WAL", "DELETE")
_HEADER = b"SQLite format 3\x00"


def is_wal(path: str | Path) -> bool:
    """True when the database file's header says WAL (file format read/write version 2)."""
    with open(path, "rb") as f:
        head = f.read(20)
    return len(head) == 20 and head.startswith(_HEADER) and 2 in (head[18], head[19])


DatabaseError = sqlite3.DatabaseError


def backup_database(source: str | Path, dest: str | Path, *, read_only: bool = False) -> None:
    """SQLite's online backup of the database at ``source`` into the database file ``dest`` (made
    when missing; an existing one is overwritten whole).  A writer in the middle of a transaction
    cannot tear the copy.  ``read_only`` opens ``source`` with ``mode=ro`` (no file is created)."""
    if read_only:
        src = sqlite3.connect(f"{Path(source).resolve().as_uri()}?mode=ro", uri=True, timeout=10)
    else:
        src = sqlite3.connect(source, timeout=10)
    dst = sqlite3.connect(dest, timeout=10)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


@contextmanager
def transaction(
    path: str | Path,
    *,
    secure_delete: bool = False,
    read_only: bool = False,
    beside_writer: bool = False,
    query_only: bool = False,
    journal_mode: str = "WAL",
) -> Iterator[sqlite3.Connection]:
    """A connection to ``path`` inside one transaction (committed on exit, rolled back on an
    exception).  ``secure_delete``: deleted rows are overwritten, not left in a free page.
    ``journal_mode``: what a writer sets (:data:`JOURNAL_MODES`).  ``read_only``: opened with
    ``mode=ro`` (a missing file is an error, never created, and every write is refused by SQLite),
    the journal mode is left as the writer set it, and a database in WAL mode is refused
    (:class:`sqlite3.OperationalError`) since reading it would create files (module docstring);
    with ``beside_writer`` it is read while its ``-wal`` and ``-shm`` are there, and refused when
    they are not (no writer has it open).
    ``query_only``: opened ``mode=rw`` (a missing file is an error, never created) with every
    write refused, for a WAL database no writer holds open between its passes (the activity
    store): SQLite may make its ``-wal`` and ``-shm``, and removes them when the last connection
    closes.  A ``-wal`` that was there before is left as it was: from Python 3.12 closing does not
    checkpoint it into the database (on 3.11 the last connection to close does).
    A reader that meets a writer's lock waits for it (``timeout``) instead of failing."""
    if journal_mode not in JOURNAL_MODES:
        raise ValueError(f"journal_mode is one of {JOURNAL_MODES}, not {journal_mode!r}")
    if read_only:
        side = [Path(f"{Path(path).resolve()}{end}") for end in ("-wal", "-shm")]
        if is_wal(path) and not (beside_writer and all(p.exists() for p in side)):
            if beside_writer:
                raise sqlite3.OperationalError(f"{path} is in WAL mode and no writer has it open")
            raise sqlite3.OperationalError(
                f"{path} is in WAL mode: a read-only open would create its -wal and -shm files; "
                "a writer pass of its owner converts it"
            )
        db = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True, timeout=10)
    elif query_only:
        left = Path(f"{Path(path).resolve()}-wal").exists()
        db = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=rw", uri=True, timeout=10)
        db.execute("PRAGMA query_only=ON")
        # only then: files this reader makes must go again, or their owner is the wrong user
        if left and hasattr(db, "setconfig"):
            db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
    else:
        db = sqlite3.connect(path, timeout=10)
    try:
        if not (read_only or query_only):
            got = db.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0]
            if got.upper() != journal_mode:
                raise sqlite3.OperationalError(f"{path}: journal mode is {got}, not {journal_mode}")
        if secure_delete:
            db.execute("PRAGMA secure_delete=ON")
        with db:
            yield db
    finally:
        db.close()
