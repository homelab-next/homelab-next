# SPDX-License-Identifier: Apache-2.0
"""``read_wal``: a WAL database of another user is read and no file is ever made beside it."""

import os
import sqlite3
import subprocess
import sys
import threading

import pytest

from homelabnext import _sqlite
from homelabnext._sqlite import ChangedWhileRead, read_wal

# a writer of its own process: it commits one row into the file and one into the -wal, then holds
# the database until told to go, or dies without closing
WRITER = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA journal_mode=WAL")
db.execute("CREATE TABLE t(x)")
db.execute("INSERT INTO t VALUES ('in the file')")
db.commit()
db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
db.execute("PRAGMA wal_autocheckpoint=0")
db.execute("INSERT INTO t VALUES ('in the wal')")
db.commit()
print("ready", flush=True)
sys.stdin.readline()
os._exit(0)
"""


def database(tmp_path, how):
    """``how``: closed (no -wal), live (a writer has it open), killed (both files left) or
    wal-only.  Returns the database and the writer to end."""
    where = tmp_path / "store"
    where.mkdir()
    path = where / "a.db"
    writer = subprocess.Popen(
        [sys.executable, "-c", WRITER, str(path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert writer.stdout.readline() == "ready\n"
    if how != "live":
        writer.communicate("go\n", timeout=30)
    if how == "closed":
        with sqlite3.connect(path) as db:
            db.execute("SELECT 1 FROM t")
        db.close()
    elif how == "wal-only":
        (where / "a.db-shm").unlink()
    return path, writer


def rows(path):
    """The rows, and the directory's files while the database is open."""
    with read_wal(path) as con:
        got = [r[0] for r in con.execute("SELECT x FROM t ORDER BY rowid")]
        return got, sorted(os.listdir(path.parent))


# "locked" is what a reader of another user has.  Root is not held by the modes: there the listing
# of the directory alone says that no file was made, and it is asserted either way.
@pytest.mark.parametrize("locked", [True, False], ids=["locked", "writable"])
@pytest.mark.parametrize("how", ["closed", "live", "killed", "wal-only"])
def test_every_state_of_the_database_is_read_and_no_file_is_made(tmp_path, how, locked):
    path, writer = database(tmp_path, how)
    where = path.parent
    before = sorted(os.listdir(where))
    assert (
        before
        == {
            "closed": ["a.db"],
            "live": ["a.db", "a.db-shm", "a.db-wal"],
            "killed": ["a.db", "a.db-shm", "a.db-wal"],
            "wal-only": ["a.db", "a.db-wal"],
        }[how]
    )
    try:
        if locked:
            for name in before:
                (where / name).chmod(0o444)
            where.chmod(0o555)
        if how == "wal-only":
            # a writer that opens or closes looks like this for a moment: the caller reads again
            with pytest.raises(ChangedWhileRead, match="no -shm"):
                rows(path)
        else:
            assert rows(path) == (["in the file", "in the wal"], before)
            with pytest.raises(sqlite3.OperationalError), read_wal(path) as con:
                con.execute("INSERT INTO t VALUES ('mine')")
        assert sorted(os.listdir(where)) == before
    finally:
        where.chmod(0o755)
        if how == "live":
            writer.communicate("go\n", timeout=30)


@pytest.mark.parametrize("writer_stays", [False, True], ids=["came and went", "still there"])
def test_a_change_while_an_unlocked_database_is_read_is_an_error(tmp_path, writer_stays):
    path, _ = database(tmp_path, "closed")
    others = []

    def read():
        with read_wal(path) as con:
            con.execute("SELECT x FROM t").fetchall()
            others.append(sqlite3.connect(path))
            others[0].execute("INSERT INTO t VALUES ('meanwhile')")
            others[0].commit()
            if not writer_stays:
                others[0].close()

    with pytest.raises(ChangedWhileRead):
        read()
    others[0].close()


def test_a_writer_that_opens_and_closes_for_every_row_does_not_stop_the_reader(tmp_path):
    """The busy store of a hub: one connection for each write.  Every read is right or says that
    the file changed, and three tries are enough."""
    path, _ = database(tmp_path, "closed")
    stop = threading.Event()

    def writer():
        while not stop.is_set():
            con = sqlite3.connect(path, timeout=10)
            con.execute("INSERT INTO t VALUES ('more')")
            con.commit()
            con.close()
            stop.wait(0.05)

    busy = threading.Thread(target=writer)
    busy.start()
    try:
        good = 0
        for _ in range(60):
            try:
                rows(path)
                good += 1
            except ChangedWhileRead:
                pass
    finally:
        stop.set()
        busy.join()
    assert good > 10


def test_a_failed_open_is_tried_once_more(tmp_path, monkeypatch):
    path, _ = database(tmp_path, "closed")
    real, calls = sqlite3.connect, []

    def connect(*args, **kwargs):
        calls.append(args[0])
        if len(calls) == 1:
            raise sqlite3.OperationalError("the writer just went")
        return real(*args, **kwargs)

    monkeypatch.setattr(_sqlite.sqlite3, "connect", connect)
    assert rows(path)[0] == ["in the file", "in the wal"] and len(calls) == 2
