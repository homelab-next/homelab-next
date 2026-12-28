# SPDX-License-Identifier: Apache-2.0
"""The scheduled database dump of compose_app (ADR-0042 decision 2): the dump script against a fake
``docker compose exec``, and the role's timer task end to end on localhost."""

from __future__ import annotations

import contextlib
import grp
import importlib.util
import json
import os
import pwd
import re
import sqlite3
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from rolerun import calls, fake, first_run, logging_fake, run_cases, run_role

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/compose_app/files/hnx-export-run.py"


def load():
    spec = importlib.util.spec_from_file_location("hnx_export_run", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# A fake `docker compose -f F exec -T <service> <argv...>`: answers by what is asked.
DOCKER = r"""
import os, sys
a = sys.argv[1:]
cmd = " ".join(a[a.index("-T") + 2:])
log = open(LOG, "a"); log.write(cmd + "\n"); log.close()
if os.path.exists(FAIL + ".all"):
    sys.stderr.write("boom\n"); sys.exit(1)
if "query_to_xml" in cmd:
    if os.path.exists(FAIL + ".fp"):
        sys.stderr.write("no counts\n"); sys.exit(1)
    sys.stdout.write("public.orders|7\npublic.users|3\n")
elif "show server_version" in cmd:
    sys.stdout.write("16.4\n")
elif "select version()" in cmd:
    sys.stdout.write("10.11.6-MariaDB\n")
elif "information_schema.tables" in cmd:
    sys.stdout.write("app\tusers\napp\torders\n")
elif "count(*)" in cmd:
    sys.stdout.write("5\n")
elif "pg_database" in cmd:
    sys.stdout.write("appdb\nother\n")
elif "pg_dumpall" in cmd:
    sys.stdout.write("-- PostgreSQL database cluster dump complete\n")
elif "pg_dump -Fc" in cmd:
    if os.path.exists(FAIL + ".pg"):
        sys.stderr.write("denied\n"); sys.exit(1)
    sys.stdout.buffer.write(b"PGDMP" + b"x" * 64)
elif "mariadb-dump" in cmd:
    sys.stdout.write("-- Dump completed on 2026-11-22\n" if not os.path.exists(FAIL + ".trunc") else "CREATE TABLE")
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    body = DOCKER.replace("LOG", repr(str(tmp_path / "docker.log"))).replace(
        "FAIL", repr(str(tmp_path / "fail"))
    )
    fake(bindir / "docker", body)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("HNX_EXPORT_STAGE_ROOT", str(tmp_path / "stage-root"))
    return tmp_path


def manifest(tmp_path, jobs, export=None):
    export = export or str(tmp_path / "var" / "backups" / "compose" / "app" / "export" / "db")
    doc = {
        "app": "app",
        "compose_file": str(tmp_path / "docker-compose.yml"),
        "export_dir": export,
        "jobs": jobs,
        "images": {"db": "x@sha256:" + "0" * 64},
    }
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(doc))
    return p, Path(export)


def test_postgres_dumps_every_database_and_the_globals_and_lists_them(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "postgres"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert sorted(p.name for p in (export / "db").iterdir()) == [
        "appdb.dump",
        "globals.sql",
        "other.dump",
    ]
    listing = (export / "listing.sha256").read_text()
    assert "db/appdb.dump" in listing and "db/globals.sql" in listing
    meta = json.loads((export / "manifest.json").read_text())
    assert meta["jobs"]["db"]["engine"] == "postgres" and "image backup" in meta["does_not_carry"]
    assert stat.S_IMODE((export / "db" / "appdb.dump").stat().st_mode) == 0o600
    assert stat.S_IMODE(export.stat().st_mode) == 0o700
    # the dump ran inside the container as its own user: no password on any command line
    assert all(
        "PASSWORD" not in line.split("MYSQL_PWD")[0]
        for line in (env / "docker.log").read_text().splitlines()
    )


def test_the_manifest_says_what_wrote_each_postgres_dump(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "postgres"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    dumps = json.loads((export / "manifest.json").read_text())["jobs"]["db"]["dumps"]
    assert sorted(dumps) == ["appdb.dump", "globals.sql", "other.dump"]
    one = dumps["appdb.dump"]
    assert one["image_digest"] == "sha256:" + "0" * 64 and one["engine_version"] == "16.4"
    assert one["fingerprint"] == {"public.orders": 7, "public.users": 3}
    assert {"owner", "group", "mode"} <= set(one) and one["mode"] == "0600"
    assert "fingerprint" not in dumps["globals.sql"]  # the roles and grants have no rows to count


def test_the_manifest_says_what_wrote_a_mysql_dump(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "mysql"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    one = json.loads((export / "manifest.json").read_text())["jobs"]["db"]["dumps"]
    one = one["all-databases.sql"]
    assert one["engine_version"] == "10.11.6-MariaDB"
    assert one["fingerprint"] == {"app.orders": 5, "app.users": 5}


def test_a_fingerprint_the_engine_will_not_give_is_left_out_not_invented(env, capsys):
    mod = load()
    (env / "fail.fp").write_text("")
    mf, export = manifest(env, [{"service": "db", "engine": "postgres"}])
    assert mod.main(["--manifest", str(mf)]) == 0  # the verified dump still lands
    one = json.loads((export / "manifest.json").read_text())["jobs"]["db"]["dumps"]["appdb.dump"]
    assert "fingerprint" not in one and "no fingerprint" in capsys.readouterr().err


def test_mysql_dump_is_a_single_transaction_dump_checked_for_its_trailer(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "mysql"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (export / "db" / "all-databases.sql").read_text().startswith("-- Dump completed")
    assert "--single-transaction" in (env / "docker.log").read_text()


def test_a_truncated_dump_fails_the_run_and_leaves_the_last_good_one(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "mysql"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    good = (export / "db" / "all-databases.sql").read_text()
    (env / "fail.trunc").write_text("")
    assert mod.main(["--manifest", str(mf)]) == 1
    assert (export / "db" / "all-databases.sql").read_text() == good
    assert not [p for p in export.iterdir() if p.name.startswith(".stage-")]


def test_one_failing_service_does_not_stop_the_others_and_keeps_its_old_dump(env):
    mod = load()
    jobs = [{"service": "db", "engine": "postgres"}, {"service": "sql", "engine": "mysql"}]
    mf, export = manifest(env, jobs)
    assert mod.main(["--manifest", str(mf)]) == 0
    (env / "fail.pg").write_text("")
    assert mod.main(["--manifest", str(mf)]) == 1
    meta = json.loads((export / "manifest.json").read_text())
    assert meta["jobs"]["db"].get("stale") is True and "stale" not in meta["jobs"]["sql"]
    assert (export / "db" / "appdb.dump").exists()


def test_the_previous_dump_is_kept_once(env):
    mod = load()
    mf, export = manifest(env, [{"service": "sql", "engine": "mysql"}])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert mod.main(["--manifest", str(mf)]) == 0
    assert mod.main(["--manifest", str(mf)]) == 0
    assert sorted(p.name for p in export.iterdir() if p.is_dir()) == ["sql", "sql.prev"]


def test_a_dead_engine_container_fails(env):
    mod = load()
    mf, _ = manifest(env, [{"service": "db", "engine": "postgres"}])
    (env / "fail.all").write_text("")
    assert mod.main(["--manifest", str(mf)]) == 1


@pytest.mark.parametrize(
    "export",
    ["relative/path", "/var/../etc/x", "/tmp", "/a/b"],
)
def test_a_shallow_or_traversing_export_dir_is_refused(env, export):
    mod = load()
    mf, _ = manifest(env, [{"service": "db", "engine": "postgres"}], export=export)
    assert mod.main(["--manifest", str(mf)]) == 2


def test_a_symlinked_export_dir_is_refused(env):
    mod = load()
    real = env / "real" / "deep" / "dir"
    real.mkdir(parents=True)
    link = env / "link" / "to" / "x"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    mf, _ = manifest(env, [{"service": "db", "engine": "postgres"}], export=str(link))
    assert mod.main(["--manifest", str(mf)]) == 2


def test_an_unknown_engine_or_name_is_refused(env):
    mod = load()
    for job in ({"service": "db", "engine": "mongo"}, {"service": "../x", "engine": "postgres"}):
        mf, _ = manifest(env, [job])
        assert mod.main(["--manifest", str(mf)]) == 2


def test_no_jobs_is_a_clean_no_op(env):
    mod = load()
    mf, export = manifest(env, [])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert not export.exists()


# ------------------------------------------------------------------ file jobs (sqlite, tree)
def make_db(path, rows=3, wal=False):
    import sqlite3

    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
    con.execute("create table t (x integer)")
    con.executemany("insert into t values (?)", [(i,) for i in range(rows)])
    con.commit()
    return con  # left open: a live database


def test_a_sqlite_job_copies_every_matching_database_while_it_is_open_and_checks_the_copy(env):
    import sqlite3

    mod = load()
    live = [make_db(env / "data" / "users" / u / "db.sqlite", wal=True) for u in ("a", "b")]
    mf, export = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/users/*/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    assert sorted(p.name for p in (export / "feeds").iterdir()) == ["a__db.sqlite", "b__db.sqlite"]
    assert sqlite3.connect(export / "feeds" / "a__db.sqlite").execute(
        "select count(*) from t"
    ).fetchone() == (3,)
    assert stat.S_IMODE((export / "feeds" / "a__db.sqlite").stat().st_mode) == 0o600
    assert "feeds/a__db.sqlite" in (export / "listing.sha256").read_text()
    for con in live:
        con.close()


def test_a_sqlite_dump_records_its_row_counts_and_the_source_s_owner_and_mode(env):
    mod = load()
    src = env / "data" / "db.sqlite"
    con = make_db(src, rows=4)
    src.chmod(0o640)
    mf, export = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    one = json.loads((export / "manifest.json").read_text())["jobs"]["feeds"]["dumps"]["db.sqlite"]
    assert one["fingerprint"] == {"t": 4} and one["engine_version"]
    assert one["mode"] == "0640"  # the source's, which a restore sets; the copy itself is 0600
    assert one["owner"] == pwd.getpwuid(os.getuid()).pw_name
    assert one["group"] == grp.getgrgid(os.getgid()).gr_name
    assert "image_digest" not in one  # a file job runs no image
    con.close()


# ------------------------------------------------------------------ a computed index another SQLite wrote
# ``f`` stands for a built-in such as julianday that two SQLite releases round differently: the server's
# library and the checking one each register their own.


def _same(value):
    return value


def _other(value):
    return "zz" if value == "x7" else value


def _connect_with(function):
    def connect(*args, **kwargs):
        con = sqlite3.connect(*args, **kwargs)
        con.create_function("f", 1, function, deterministic=True)
        return con

    return connect


def _server_db(path, index, rows=200, lacks=None):
    """A database as the server wrote it.  ``lacks`` names rows that never got an entry in the index."""
    con = _connect_with(_same)(path)
    con.execute("create table t(id integer primary key, a text)")
    con.executemany("insert into t(a) values(?)", [(f"x{i}",) for i in range(rows)])
    word = "and" if " where " in index else "where"
    con.execute(index + (f" {word} not ({lacks})" if lacks else ""))
    if lacks:  # the index then claims to cover every row
        con.execute("pragma writable_schema=1")
        con.execute("update sqlite_master set sql = ? where name = 'i'", (index,))
    con.commit()
    con.close()
    return path


def _copy_as(monkeypatch, src, dest, function):
    mod = load()
    stub = SimpleNamespace(connect=_connect_with(function), sqlite_version=sqlite3.sqlite_version)
    monkeypatch.setattr(mod, "sqlite3", stub)
    mod.copy_sqlite(str(src), str(dest))


COMPUTED = "create index i on t(f(a))"
PARTIAL = "create index i on t(f(a)) where a != ''"


@pytest.mark.parametrize(
    "function", [_other, lambda value: f"{value}!"], ids=["one row", "all rows"]
)
def test_an_index_value_another_sqlite_computed_does_not_refuse_the_copy(
    tmp_path, monkeypatch, capsys, function
):
    src = _server_db(tmp_path / "s.db", COMPUTED)
    _copy_as(monkeypatch, src, tmp_path / "c.db", function)
    said = capsys.readouterr().out
    assert "missing from the computed index(es) i, as when another SQLite version" in said
    assert f"than this one ({sqlite3.sqlite_version}) wrote them" in said
    # the check built the index anew and undid it: the copy is what a check that found nothing leaves
    _copy_as(monkeypatch, src, tmp_path / "plain.db", _same)
    assert (tmp_path / "c.db").read_bytes() == (tmp_path / "plain.db").read_bytes()
    con = _connect_with(_same)(tmp_path / "c.db")
    assert con.execute("pragma integrity_check").fetchall() == [("ok",)]


def test_a_sound_copy_says_nothing(tmp_path, monkeypatch, capsys):
    _copy_as(monkeypatch, _server_db(tmp_path / "s.db", COMPUTED), tmp_path / "c.db", _same)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "index",
    ["create index i on t(a)", COMPUTED, PARTIAL],
    ids=["plain column", "computed", "partial computed"],
)
def test_an_index_that_really_lacks_a_row_refuses_the_copy(tmp_path, monkeypatch, index):
    src = _server_db(tmp_path / "s.db", index, lacks="id = 7")
    with pytest.raises(RuntimeError, match=r"copy is not sound .*index i"):
        _copy_as(monkeypatch, src, tmp_path / "c.db", _same)
    assert not (tmp_path / "c.db").exists()


def test_a_plain_column_s_index_with_a_wrong_value_refuses_the_copy(tmp_path, monkeypatch):
    """The entry count is right and the one finding is a missing row: no computed value explains it."""
    path = tmp_path / "s.db"
    con = _connect_with(_other)(_server_db(path, COMPUTED))
    con.execute("reindex i")
    con.execute("pragma writable_schema=1")
    con.execute("update sqlite_master set sql = 'create index i on t(a)' where name = 'i'")
    con.commit()
    con.close()
    with pytest.raises(RuntimeError, match=r"integrity 'row 8 missing from index i'"):
        _copy_as(monkeypatch, path, tmp_path / "c.db", _same)
    assert not (tmp_path / "c.db").exists()


def test_a_damaged_table_page_beside_another_library_s_value_refuses_the_copy(
    tmp_path, monkeypatch
):
    src = _server_db(tmp_path / "s.db", COMPUTED)
    con = sqlite3.connect(src)
    con.execute("create table u(b text)")
    con.execute("insert into u values('y')")
    con.commit()
    page = con.execute("pragma page_size").fetchone()[0]
    root = con.execute("select rootpage from sqlite_master where name = 'u'").fetchone()[0]
    con.close()
    data = bytearray(src.read_bytes())
    at = (root - 1) * page + 3  # the leaf page's number of cells: one more than it holds
    data[at : at + 2] = (2).to_bytes(2, "big")
    src.write_bytes(data)
    with pytest.raises(RuntimeError, match="copy is not sound"):
        _copy_as(monkeypatch, src, tmp_path / "c.db", _other)
    assert not (tmp_path / "c.db").exists()


def test_lost_entries_are_seen_where_the_entry_count_is_reported_after_the_rows(tmp_path):
    """Some SQLite releases say "wrong # of entries" after the rows and stop at the line limit."""
    src = _server_db(tmp_path / "s.db", COMPUTED, rows=300, lacks="id <= 150")

    class CountLast:
        def __init__(self, con):
            self.con = con

        def execute(self, sql, *args):
            asked = re.fullmatch(r"PRAGMA integrity_check(?:\((\d+)\))?", sql)
            if not asked:
                return self.con.execute(sql, *args)
            lines = [r[0] for r in self.con.execute("PRAGMA integrity_check(1000000)")]
            lines.sort(key=lambda line: line.startswith("wrong # of entries"))
            lines = lines[: int(asked[1] or 100)]
            return self.con.execute("SELECT value FROM json_each(?)", (json.dumps(lines),))

    con = _connect_with(_same)(src)
    assert load().integrity(CountLast(con), "s.db") != "ok"
    con.close()


def test_a_glob_that_matches_nothing_fails_instead_of_passing_empty(env):
    mod = load()
    mf, export = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "none/*/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 1
    assert not (export / "feeds").exists()


def test_a_file_that_is_not_a_database_fails_and_keeps_the_last_good_copy(env):
    mod = load()
    make_db(env / "data" / "x" / "db.sqlite").close()
    mf, export = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/x/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    good = (export / "feeds" / "db.sqlite").read_bytes()
    (env / "data" / "x" / "db.sqlite").write_bytes(b"this is not a database" * 50)
    assert mod.main(["--manifest", str(mf)]) == 1
    assert (export / "feeds" / "db.sqlite").read_bytes() == good


def test_a_tree_job_archives_the_directory_minus_the_exclusions(env):
    import tarfile

    mod = load()
    src = env / "state"
    (src / "sub").mkdir(parents=True)
    (src / "keep.json").write_text("{}")
    (src / "sub" / "log.txt").write_text("x")
    (src / "store.db-wal").write_text("skip")
    mf, export = manifest(
        env,
        [{"service": "state", "engine": "tree", "path": str(src), "exclude": ["*.db-wal", "sub"]}],
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    with tarfile.open(export / "state" / "state.tar.gz") as tar:
        names = sorted(m.name for m in tar if m.isfile())
    assert names == ["tree/keep.json"]
    assert stat.S_IMODE((export / "state" / "state.tar.gz").stat().st_mode) == 0o600
    meta = json.loads((export / "manifest.json").read_text())
    tar_meta = meta["jobs"]["state"]["dumps"]["state.tar.gz"]
    assert tar_meta["mode"] == format(stat.S_IMODE(src.stat().st_mode), "04o")
    assert "fingerprint" not in tar_meta  # a tree is not a table store
    assert (
        meta["jobs"]["state"]["engine"] == "tree"
        and "not a quiesced dump" in meta["does_not_carry"]
    )


def test_a_tree_that_is_empty_or_missing_fails(env):
    mod = load()
    (env / "empty").mkdir()
    for path in (env / "empty", env / "absent"):
        mf, _ = manifest(env, [{"service": "state", "engine": "tree", "path": str(path)}])
        assert mod.main(["--manifest", str(mf)]) == 1


def state_job(env, **extra):
    src = env / "state"
    src.mkdir()
    return src, {"service": "state", "engine": "tree", "path": str(src), **extra}


def entry_of(export):
    return json.loads((export / "manifest.json").read_text())["jobs"]["state"]


def test_keep_empty_exports_an_empty_folder_as_an_empty_one(env):
    import tarfile

    mod = load()
    src, job = state_job(env, keep_empty=True)
    (src / "sub").mkdir()
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    got = entry_of(export)
    assert got["count"] == 0 and got["files"] == ["state.tar.gz"]
    assert "stale" not in got and "had" not in got and "EMPTIED" not in got.get("note", "")
    with tarfile.open(export / "state" / "state.tar.gz") as tar:
        assert sorted(m.name for m in tar) == ["tree", "tree/sub"]
    assert "state/state.tar.gz" in (export / "listing.sha256").read_text()
    (src / "a").write_text("x")
    assert mod.main(["--manifest", str(mf)]) == 0
    assert entry_of(export)["count"] == 1


def test_keep_empty_still_fails_on_a_missing_folder(env):
    mod = load()
    src, job = state_job(env, keep_empty=True)
    mf, export = manifest(env, [job])
    src.rmdir()
    assert mod.main(["--manifest", str(mf)]) == 1
    assert not (export / "state").exists()


def test_a_folder_that_was_filled_and_is_empty_now_is_said_for_as_long_as_it_is_empty(env, capsys):
    mod = load()
    src, job = state_job(env, keep_empty=True)
    (src / "a").write_text("x")
    (src / "b").write_text("y")
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    (src / "a").unlink()
    (src / "b").unlink()
    for _ in range(2):
        capsys.readouterr()
        assert mod.main(["--manifest", str(mf)]) == 0
        got = entry_of(export)
        assert got["count"] == 0 and got["had"] is True
        assert "EMPTIED: the folder holds no file now" in got["note"]
        assert "EMPTIED" in capsys.readouterr().out
    # a night with the folder gone fails and forgets nothing
    src.rmdir()
    other = {"service": "other", "engine": "tree", "path": str(env / "other"), "keep_empty": True}
    (env / "other").mkdir()
    mf, export = manifest(env, [job, other])
    assert mod.main(["--manifest", str(mf)]) == 1
    assert entry_of(export)["stale"] is True and entry_of(export)["files"] == ["state.tar.gz"]
    src.mkdir()
    assert mod.main(["--manifest", str(mf)]) == 0
    assert entry_of(export)["had"] is True
    (src / "c").write_text("z")
    assert mod.main(["--manifest", str(mf)]) == 0
    got = entry_of(export)
    assert got["count"] == 1 and "had" not in got and "note" not in got


def test_the_last_copy_that_held_something_outlives_every_empty_one(env):
    import tarfile

    def held(folder):
        with tarfile.open(export / folder / "state.tar.gz") as tar:
            return sorted(m.name for m in tar if m.isfile())

    mod = load()
    src, job = state_job(env, keep_empty=True)
    (src / "a").write_text("x")
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    (src / "a").unlink()
    for _ in range(3):
        assert mod.main(["--manifest", str(mf)]) == 0
        assert (held("state"), held("state.prev")) == ([], ["tree/a"])
    # filled again: the old copy is still there for one more run, then the ordinary turn
    (src / "b").write_text("y")
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (held("state"), held("state.prev")) == (["tree/b"], ["tree/a"])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (held("state"), held("state.prev")) == (["tree/b"], ["tree/b"])


def test_a_night_that_died_before_the_manifest_loses_no_filled_copy(env, monkeypatch):
    import tarfile

    def night(filled, dies=False):
        with contextlib.suppress(FileNotFoundError):
            (src / "a").unlink()
        if filled:
            (src / "a").write_text(filled)
        with monkeypatch.context() as m:
            if dies:
                m.setattr(mod, "record", lambda *_: sys.exit(1))
            with contextlib.suppress(SystemExit):
                mod.main(["--manifest", str(mf)])

    def last_held():
        for folder in ("state", "state.prev"):
            with tarfile.open(export / folder / "state.tar.gz") as tar:
                for m in tar:
                    if m.isfile():
                        return tar.extractfile(m).read().decode()

    mod = load()
    src, job = state_job(env, keep_empty=True)
    mf, export = manifest(env, [job])
    night("")
    night("one", dies=True)
    night("")
    assert last_held() == "one" and entry_of(export)["had"] is True
    night("two")
    night("", dies=True)
    night("")
    (export / "manifest.json").unlink()
    night("")
    assert last_held() == "two"
    # killed between the two renames: the filled copy is the .prev, and nothing is in its place
    (src / "a").write_text("three")
    assert mod.main(["--manifest", str(mf)]) == 0
    mod.shutil.rmtree(export / "state.prev")
    (export / "state").rename(export / "state.prev")
    night("")
    assert last_held() == "three" and entry_of(export)["had"] is True


def test_keep_empty_takes_no_link_and_no_folder_of_links_for_an_empty_folder(env):
    mod = load()
    src, job = state_job(env, keep_empty=True)
    mf, _ = manifest(env, [job])
    (src / "to").symlink_to("/nowhere")
    assert mod.main(["--manifest", str(mf)]) == 1
    (src / "to").unlink()
    real = env / "real"
    real.mkdir()
    src.rmdir()
    src.symlink_to(real)
    assert mod.main(["--manifest", str(mf)]) == 1


def test_a_folder_copied_before_it_said_keep_empty_is_seen_as_emptied(env):
    mod = load()
    src, job = state_job(env)
    (src / "a").write_text("x")
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    (src / "a").unlink()
    mf, export = manifest(env, [{**job, "keep_empty": True}])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (
        entry_of(export)["note"].startswith("EMPTIED")
        and (export / "state.prev" / "state.tar.gz").exists()
    )


def test_keep_empty_is_a_bool_and_not_together_with_may_be_empty(env):
    mod = load()
    _, job = state_job(env)
    for bad in ({"keep_empty": "yes"}, {"keep_empty": True, "may_be_empty": True}):
        mf, _ = manifest(env, [{**job, **bad}])
        assert mod.main(["--manifest", str(mf)]) == 2


def test_file_jobs_need_no_compose_file_and_refuse_a_bad_source(env):
    mod = load()
    make_db(env / "data" / "x" / "db.sqlite").close()
    mf, _ = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/x/db.sqlite")}]
    )
    doc = json.loads(mf.read_text())
    del doc["compose_file"]
    mf.write_text(json.dumps(doc))
    assert mod.main(["--manifest", str(mf)]) == 0
    for bad in (
        {"engine": "sqlite", "glob": "rel/*.db"},
        {"engine": "tree", "path": "/a/b"},
        {"engine": "tree", "path": "/a/../b/c"},
    ):
        mf, _ = manifest(env, [{"service": "x", **bad}])
        assert mod.main(["--manifest", str(mf)]) == 2
    # a database job still needs the compose file
    mf, _ = manifest(env, [{"service": "db", "engine": "postgres"}])
    doc = json.loads(mf.read_text())
    del doc["compose_file"]
    mf.write_text(json.dumps(doc))
    assert mod.main(["--manifest", str(mf)]) == 2


def test_two_jobs_cannot_share_a_name(env):
    mod = load()
    jobs = [{"service": "x", "engine": "tree", "path": str(env / "a" / "b")}] * 2
    mf, _ = manifest(env, jobs)
    assert mod.main(["--manifest", str(mf)]) == 2


# ----------------------------------------------------------- tree pre_exec and stop_service
# A fake docker that logs every argv to <env>/docker.log, writes a snapshot file when it sees
# "meta snapshot" (the pre_exec case), and succeeds on the project-level commands (compose -f
# FILE stop | compose -f FILE up -d) we need for stop_service.
DOCKER_PROJECT = r"""
import os, sys
log = open(LOG, "a"); log.write(" ".join(sys.argv[1:]) + "\n"); log.close()
# compose -f FILE stop                                → no extra op, exit 0
# compose -f FILE up -d                               → no extra op, exit 0
# compose -f FILE exec -T svc <argv>                  → the inner fake's behaviour
if "-T" in sys.argv:
    inner = sys.argv[sys.argv.index("-T") + 2:]
    if inner[0:3] == ["/bin/snapshot", "meta", "do"] and SNAPSHOT:
        open(SNAPSHOT, "wb").write(b"snap")
sys.exit(0)
"""


@pytest.fixture
def project_env(tmp_path, monkeypatch):
    """A fake docker that logs every command it is given and succeeds on project-level ones."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    snapshot = tmp_path / "state" / "snapshot.lmdb"
    body = DOCKER_PROJECT.replace("LOG", repr(str(tmp_path / "docker.log"))).replace(
        "SNAPSHOT", repr(str(snapshot))
    )
    fake(bindir / "docker", body)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("HNX_EXPORT_STAGE_ROOT", str(tmp_path / "stage-root"))
    return tmp_path


def test_a_tree_job_with_pre_exec_runs_the_snapshot_before_the_tar_and_includes_it(project_env):
    import tarfile

    mod = load()
    src = project_env / "state"
    src.mkdir()
    (src / "existing.json").write_text("{}")
    mf, export = manifest(
        project_env,
        [
            {
                "service": "meta",
                "engine": "tree",
                "path": str(src),
                "pre_exec": {"service": "app", "argv": ["/bin/snapshot", "meta", "do"]},
            }
        ],
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    with tarfile.open(export / "meta" / "meta.tar.gz") as tar:
        names = sorted(m.name for m in tar if m.isfile())
    assert "tree/snapshot.lmdb" in names and "tree/existing.json" in names
    log = (project_env / "docker.log").read_text()
    assert "exec -T app /bin/snapshot meta do" in log


def test_a_tree_job_with_stop_service_quiesces_the_project_around_the_tar(project_env):
    mod = load()
    src = project_env / "state"
    src.mkdir()
    (src / "keep.txt").write_text("x")
    mf, export = manifest(
        project_env,
        [
            {
                "service": "flows",
                "engine": "tree",
                "path": str(src),
                "stop_service": True,
            }
        ],
    )
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (export / "flows" / "flows.tar.gz").exists()
    log = (project_env / "docker.log").read_text()
    stop_at = log.find("compose -f") + log[log.find("compose -f") :].find("stop")
    up_at = log.find("up -d")
    assert "stop" in log and "up -d" in log and up_at > stop_at


def test_stop_service_restarts_the_project_even_when_the_tar_fails(project_env):
    mod = load()
    # the dir exists but every file is excluded → the tar step fails ("holds no file to keep"),
    # which is a failure that happens AFTER the stop and must still be followed by up -d
    src = project_env / "state"
    src.mkdir()
    (src / "excluded.log").write_text("x")
    mf, _ = manifest(
        project_env,
        [
            {
                "service": "flows",
                "engine": "tree",
                "path": str(src),
                "stop_service": True,
                "exclude": ["*.log"],
            }
        ],
    )
    assert mod.main(["--manifest", str(mf)]) == 1
    # the finally: brought the project back up
    assert "up -d" in (project_env / "docker.log").read_text()


def test_pre_exec_and_stop_service_refuse_a_manifest_with_no_compose_file(env):
    mod = load()
    src = env / "state"
    src.mkdir()
    (src / "a.txt").write_text("x")
    for job in (
        {
            "service": "x",
            "engine": "tree",
            "path": str(src),
            "pre_exec": {"service": "y", "argv": ["/bin/true"]},
        },
        {"service": "x", "engine": "tree", "path": str(src), "stop_service": True},
    ):
        mf, _ = manifest(env, [job])
        doc = json.loads(mf.read_text())
        del doc["compose_file"]
        mf.write_text(json.dumps(doc))
        assert mod.main(["--manifest", str(mf)]) == 2


def test_a_malformed_pre_exec_or_stop_service_is_refused(env):
    mod = load()
    src = env / "state"
    src.mkdir()
    (src / "a.txt").write_text("x")
    for bad in (
        {"pre_exec": {"service": "y"}},  # no argv
        {"pre_exec": {"service": "y", "argv": []}},  # empty argv
        {"pre_exec": {"service": "../bad", "argv": ["/bin/true"]}},  # bad service name
        {"pre_exec": {"service": "y", "argv": [""]}},  # empty element
        {"stop_service": "yes"},  # not a bool
    ):
        job = {"service": "x", "engine": "tree", "path": str(src), **bad}
        mf, _ = manifest(env, [job])
        assert mod.main(["--manifest", str(mf)]) == 2


# ------------------------------------------------- pre_exec.finish: a copy the server goes on writing
class Clock:
    """The clock and sleep the job is given: sleeping only moves the time and runs what falls due."""

    def __init__(self, at=None):
        self.t, self.at = 0.0, dict(at or {})

    def __call__(self):
        return self.t

    def sleep(self, seconds):
        assert seconds > 0
        self.t += seconds
        for due in sorted(d for d in self.at if d <= self.t):
            self.at.pop(due)()


class Server:
    """A snapshot directory with an older copy and its archive, and the command that adds a new one."""

    # sorts before the old folders: the server's clock was set back
    NEW = "2025-01-01T00:00:00Z"

    def __init__(self, tmp_path, monkeypatch, wait_s=600):
        self.mod = load()
        self.root = tmp_path / "state" / "snapshots"
        for name in ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"):
            (self.root / name).mkdir(parents=True)
            make_db(self.root / name / "db.sqlite", rows=1)
        self.db = self.root / self.NEW / "db.sqlite"
        self.journal = self.db.parent / "db.sqlite-journal"
        self.command_fails, self.writes = False, lambda: None
        monkeypatch.setattr(self.mod, "compose", self.compose)
        job = {
            "service": "meta",
            "engine": "tree",
            "path": str(self.root),
            "newest": True,
            "pre_exec": {
                "service": "s",
                "argv": ["x"],
                "finish": {"file": "db.sqlite", "wait_s": wait_s},
            },
        }
        self.manifest, export = manifest(tmp_path, [job])
        self.archive = export / "meta" / "meta.tar.gz"
        self.archive.parent.mkdir(parents=True)
        self.archive.write_bytes(b"previous archive")

    def compose(self, doc, service, argv, stdout):
        self.writes()
        if self.command_fails:
            raise RuntimeError("s: exit 1: Error: 1 nodes returned an error")

    def copy(self, rows=3, journal=False):
        def write():
            self.db.parent.mkdir()
            make_db(self.db, rows=rows)
            if journal:
                self.journal.write_bytes(b"j")

        self.writes = write

    def run(self, clock):
        return self.mod.main(["--manifest", str(self.manifest)], clock=clock, sleep=clock.sleep)

    def archived_rows(self, tmp_path):
        import tarfile

        with tarfile.open(self.archive) as tar:
            assert sorted(m.name for m in tar if m.isfile()) == ["tree/db.sqlite"]
            (tmp_path / "got.sqlite").write_bytes(tar.extractfile("tree/db.sqlite").read())
        con = sqlite3.connect(tmp_path / "got.sqlite")
        try:
            return con.execute("select count(*) from t").fetchone()[0]
        finally:
            con.close()


def test_a_failed_command_that_leaves_a_sound_copy_is_waited_for_and_said(env, monkeypatch, capsys):
    srv = Server(env, monkeypatch)
    srv.copy(rows=7, journal=True)
    srv.command_fails = True
    clock = Clock({42: srv.journal.unlink})
    assert srv.run(clock) == 0
    assert srv.archived_rows(env) == 7  # the new folder, though its name sorts first
    assert clock.t == 45
    said = capsys.readouterr().err
    assert "1 nodes returned an error" in said and "after 45 s of waiting: archived" in said


def test_a_folder_name_with_uri_characters_is_checked_as_the_file_it_is(env, monkeypatch):
    srv = Server(env, monkeypatch)
    srv.db = srv.root / "a?b#c%41" / "db.sqlite"
    srv.copy(rows=4)
    assert srv.run(Clock()) == 0
    assert srv.archived_rows(env) == 4


def test_a_command_that_succeeds_archives_at_once_and_says_nothing(env, monkeypatch, capsys):
    srv = Server(env, monkeypatch)
    srv.copy(rows=5)
    clock = Clock()
    assert srv.run(clock) == 0
    assert srv.archived_rows(env) == 5 and clock.t == 0
    assert capsys.readouterr().err == ""


def test_an_empty_file_with_no_journal_yet_is_not_taken_for_the_copy(env, monkeypatch):
    srv = Server(env, monkeypatch)

    def begin():
        srv.db.parent.mkdir()
        srv.db.write_bytes(b"")

    srv.writes, srv.command_fails = begin, True
    clock = Clock({12: lambda: make_db(srv.db, rows=2)})
    assert srv.run(clock) == 0
    assert srv.archived_rows(env) == 2 and clock.t == 15


@pytest.mark.parametrize("command_fails", [True, False])
def test_no_new_folder_fails_and_keeps_the_previous_archive(
    env, monkeypatch, capsys, command_fails
):
    srv = Server(env, monkeypatch)
    srv.command_fails = command_fails
    clock = Clock()
    assert srv.run(clock) == 1
    assert srv.archive.read_bytes() == b"previous archive" and clock.t == 0
    want = "1 nodes returned an error" if command_fails else "0 new folders"
    assert want in capsys.readouterr().err


def test_two_new_folders_are_not_guessed_between(env, monkeypatch, capsys):
    srv = Server(env, monkeypatch)

    def two():
        for name in ("a", "b"):
            (srv.root / name).mkdir()
            make_db(srv.root / name / "db.sqlite")

    srv.writes = two
    assert srv.run(Clock()) == 1
    assert srv.archive.read_bytes() == b"previous archive"
    assert "2 new folders" in capsys.readouterr().err


def test_a_journal_that_never_goes_fails_after_wait_s(env, monkeypatch, capsys):
    srv = Server(env, monkeypatch, wait_s=62)
    srv.copy(journal=True)
    srv.command_fails = True
    clock = Clock()
    assert srv.run(clock) == 1
    assert clock.t == 62 and srv.archive.read_bytes() == b"previous archive"
    said = capsys.readouterr().err
    assert "not finished after 62 s (its journal is still there)" in said
    assert "1 nodes returned an error" in said


def test_a_folder_the_server_takes_away_ends_the_wait(env, monkeypatch, capsys):
    srv = Server(env, monkeypatch)
    srv.copy(journal=True)
    srv.command_fails = True

    def remove():
        srv.db.unlink()
        srv.journal.unlink()
        srv.db.parent.rmdir()

    clock = Clock({7: remove})
    assert srv.run(clock) == 1
    assert clock.t == 10 and "was removed" in capsys.readouterr().err


@pytest.mark.parametrize("fault", ["short", "long", "no table", "not sqlite"])
def test_a_copy_that_is_not_sound_fails_and_keeps_the_previous_archive(
    env, monkeypatch, capsys, fault
):
    srv = Server(env, monkeypatch)

    def write():
        srv.db.parent.mkdir()
        if fault == "no table":
            con = sqlite3.connect(srv.db)
            con.execute("pragma user_version = 1")
            con.close()
        elif fault == "not sqlite":
            srv.db.write_bytes(b"x" * 8192)
        else:
            make_db(srv.db, rows=2000)
            data = srv.db.read_bytes()
            srv.db.write_bytes(data[:-100] if fault == "short" else data + b"x" * 100)

    srv.writes = write
    assert srv.run(Clock()) == 1
    assert srv.archive.read_bytes() == b"previous archive"
    assert "the copy is not sound" in capsys.readouterr().err


@pytest.mark.parametrize(
    "finish,newest",
    [
        ({"file": "db.sqlite"}, True),
        ({"file": "../db", "wait_s": 5}, True),
        ({"file": 123, "wait_s": 5}, True),
        ({"file": "db.sqlite", "wait_s": 0}, True),
        ({"file": "db.sqlite", "wait_s": 5401}, True),
        ({"file": "db.sqlite", "wait_s": "60"}, True),
        ({"file": "db.sqlite", "wait_s": True}, True),
        ({"file": "db.sqlite", "wait_s": 60, "x": 1}, True),
        ("db.sqlite", True),
        ({"file": "db.sqlite", "wait_s": 60}, False),
    ],
)
def test_a_malformed_finish_is_refused_by_the_script_and_by_the_role(env, finish, newest):
    mod = load()
    job = {"pre_exec": {"service": "y", "argv": ["/x"], "finish": finish}, "newest": newest}
    mf, _ = manifest(env, [{"service": "x", "engine": "tree", "path": "/a/b/c", **job}])
    assert mod.main(["--manifest", str(mf)]) == 2
    entry = {"name": "x", "kind": "tree", "path": "/a/b/c", **job}
    r = run_role(
        env, "compose_app", "export_timer", role_vars(env, compose_app_export_files=[entry])
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "compose_app_export_files: each entry" in out, out


def test_finish_reaches_the_manifest_and_a_pre_exec_without_it_is_rendered_as_before(tmp_path):
    plain = {"service": "app", "argv": ["/bin/snapshot"]}
    for case, pre in (
        ("without", plain),
        ("with", {**plain, "finish": {"file": "db.sqlite", "wait_s": 3600}}),
    ):
        work = tmp_path / case
        work.mkdir()
        entry = {
            "name": "state",
            "kind": "tree",
            "path": "/srv/app/state",
            "newest": True,
            "pre_exec": pre,
        }
        r = run_role(
            work,
            "compose_app",
            "export_timer",
            role_vars(work, spec={"services": {}}, compose_app_export_files=[entry]),
        )
        assert r.returncode == 0, r.stdout + r.stderr
        mf = json.loads((work / "opt" / "export-manifest.json").read_text())
        assert mf["jobs"] == [
            {
                "service": "state",
                "engine": "tree",
                "path": "/srv/app/state",
                "exclude": [],
                "pre_exec": pre,
                "newest": True,
            }
        ]


# ------------------------------------------------------------------ the role's timer task
SPEC = {
    "services": {
        "web": {
            "image": "registry.example.internal/org/web",
            "tag": "1",
            "digest": "sha256:" + "a" * 64,
        },
        "db": {"image": "docker.io/library/postgres", "tag": "17", "digest": "sha256:" + "b" * 64},
        "maria": {
            "image": "docker.io/library/mariadb",
            "tag": "11",
            "digest": "sha256:" + "c" * 64,
        },
        "cache": {"image": "docker.io/library/valkey", "tag": "8", "digest": "sha256:" + "d" * 64},
    }
}


def role_vars(tmp_path, spec=SPEC, **kw):
    d = {
        "compose_app_name": "app",
        "compose_app_spec": spec,
        "compose_app_dir": str(tmp_path / "opt"),
        "compose_app_export_dir": str(tmp_path / "export"),
        "compose_app_owner": os.getenv("USER") or "root",
        "compose_app_group": grp.getgrgid(os.getgid()).gr_name,
        "compose_app_root_owner": os.getenv("USER") or "root",  # unprivileged: stands in for root
        "compose_app_root_group": grp.getgrgid(os.getgid()).gr_name,
        "compose_app_unit_dir": str(tmp_path / "units"),
        "compose_app_systemctl_cli": logging_fake(tmp_path, "systemctl", out="disabled\n"),
        "compose_app_export_script": str(tmp_path / "libexec" / "hnx-export-run"),
        "compose_app_export_last_run_dir": str(tmp_path / "last-run"),
        "compose_app_export_last_run_group": grp.getgrgid(os.getgid()).gr_name,
        "compose_app_export_last_run_writer": str(tmp_path / "libexec" / "hnx-last-run"),
    }
    (tmp_path / "units").mkdir(exist_ok=True)
    (tmp_path / "opt").mkdir(exist_ok=True)
    d.update(kw)
    return d


def _timer_first(tmp_path):
    return {"role": "compose_app", "tasks_from": "export_timer", "extra_vars": role_vars(tmp_path)}


@first_run(_timer_first)
def test_the_timer_task_installs_script_manifest_units_and_arms_the_timer(first):
    result, tmp = first
    assert result.returncode == 0, result.stdout + result.stderr
    mf = json.loads((tmp / "opt" / "export-manifest.json").read_text())
    assert mf["jobs"] == [
        {"service": "db", "engine": "postgres"},
        {"service": "maria", "engine": "mysql"},
    ]
    assert mf["export_dir"] == str(tmp / "export" / "db")
    assert mf["images"]["db"].endswith("@sha256:" + "b" * 64)
    assert stat.S_IMODE((tmp / "opt" / "export-manifest.json").stat().st_mode) == 0o600
    service = (tmp / "units" / "hnx-export-app.service").read_text()
    assert (
        "hnx-export-run --manifest" in service
        and "timer:compose_app/export-app --replaces timer:compose_app/export " in service
    )
    timer = (tmp / "units" / "hnx-export-app.timer").read_text()
    assert "OnCalendar=*-*-* 07:30:00 UTC" in timer and "RandomizedDelaySec=15min" in timer
    assert (tmp / "libexec" / "hnx-export-run").stat().st_mode & stat.S_IEXEC
    log = calls(tmp)
    assert "systemctl daemon-reload" in log and "systemctl enable --now hnx-export-app.timer" in log


def test_an_existing_export_directory_keeps_the_module_s_owner_and_mode(tmp_path):
    """A module that owns export/db as its database's user keeps it: the dump never changes it."""
    db = tmp_path / "export" / "db"
    db.mkdir(parents=True)
    db.chmod(0o750)  # a mode the role would not choose: kept means untouched
    before = db.stat()
    r = run_role(tmp_path, "compose_app", tasks_from="export_timer", extra_vars=role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    after = db.stat()
    assert stat.S_IMODE(after.st_mode) == 0o750
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)


def test_an_override_can_disable_or_add_an_engine_and_a_bad_one_is_refused(tmp_path):
    ok = run_role(
        tmp_path,
        "compose_app",
        "export_timer",
        role_vars(tmp_path, compose_app_export_engines={"db": "none", "web": "mysql"}),
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    jobs = json.loads((tmp_path / "opt" / "export-manifest.json").read_text())["jobs"]
    assert [j["service"] for j in jobs] == ["maria", "web"]
    bad = tmp_path / "bad"
    bad.mkdir()
    for eng in ({"db": "mongo"}, {"nosuch": "postgres"}):
        r = run_role(
            bad, "compose_app", "export_timer", role_vars(bad, compose_app_export_engines=eng)
        )
        assert r.returncode != 0 and "compose_app_export_engines" in r.stdout + r.stderr


def test_a_database_image_the_detection_does_not_know_fails_the_role_until_named(tmp_path):
    """LL-722: a service on a pg-family image with an empty job list was installed with no dump, silently."""
    spec = {
        "services": {
            "pg": {
                "image": "registry.example.test/community/pg-gvm",
                "tag": "stable",
                "digest": "sha256:" + "e" * 64,
            },
            "web": SPEC["services"]["web"],
        }
    }
    r = run_role(tmp_path, "compose_app", "export_timer", role_vars(tmp_path, spec=spec))
    assert r.returncode != 0
    out = r.stdout + r.stderr
    assert "pg" in out and "no dump job" in out
    assert not (tmp_path / "units" / "hnx-export-app.timer").exists()
    named = tmp_path / "named"
    named.mkdir()
    ok = run_role(
        named,
        "compose_app",
        "export_timer",
        role_vars(named, spec=spec, compose_app_export_engines={"pg": "postgres"}),
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert json.loads((named / "opt" / "export-manifest.json").read_text())["jobs"] == [
        {"service": "pg", "engine": "postgres"}
    ]
    skipped = tmp_path / "skipped"
    skipped.mkdir()
    none = run_role(
        skipped,
        "compose_app",
        "export_timer",
        role_vars(skipped, spec=spec, compose_app_export_engines={"pg": "none"}),
    )
    assert none.returncode == 0, none.stdout + none.stderr  # deliberate: nothing to keep


def test_an_application_with_no_database_gets_no_timer(tmp_path):
    spec = {"services": {"web": SPEC["services"]["web"], "cache": SPEC["services"]["cache"]}}
    r = run_role(tmp_path, "compose_app", "export_timer", role_vars(tmp_path, spec=spec))
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "units" / "hnx-export-app.timer").exists()
    assert "enable" not in " ".join(calls(tmp_path))


def test_the_timer_a_database_left_is_removed_when_the_database_goes(tmp_path):
    first = run_role(tmp_path, "compose_app", "export_timer", role_vars(tmp_path))
    assert first.returncode == 0, first.stdout + first.stderr
    (tmp_path / "calls.log").unlink()
    spec = {"services": {"web": SPEC["services"]["web"]}}
    r = run_role(tmp_path, "compose_app", "export_timer", role_vars(tmp_path, spec=spec))
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "units" / "hnx-export-app.timer").exists()
    assert "systemctl disable --now hnx-export-app.timer" in calls(tmp_path)


FILES = [
    {"name": "app-db", "kind": "sqlite", "glob": "/srv/app/data/users/*/db.sqlite"},
    {"name": "app-state", "kind": "tree", "path": "/srv/app/state", "exclude": ["*.lock"]},
]


def test_files_alone_install_the_timer_with_no_compose_file_and_no_docker_condition(tmp_path):
    r = run_role(
        tmp_path,
        "compose_app",
        "export_timer",
        role_vars(tmp_path, spec={"services": {}}, compose_app_export_files=FILES),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    mf = json.loads((tmp_path / "opt" / "export-manifest.json").read_text())
    assert mf["jobs"] == [
        {"service": "app-db", "engine": "sqlite", "glob": "/srv/app/data/users/*/db.sqlite"},
        {"service": "app-state", "engine": "tree", "path": "/srv/app/state", "exclude": ["*.lock"]},
    ]
    assert "compose_file" not in mf
    assert "ConditionPathExists" not in (tmp_path / "units" / "hnx-export-app.service").read_text()
    assert "systemctl enable --now hnx-export-app.timer" in calls(tmp_path)


def test_files_beside_a_database_keep_the_database_jobs_and_the_compose_file(tmp_path):
    r = run_role(
        tmp_path, "compose_app", "export_timer", role_vars(tmp_path, compose_app_export_files=FILES)
    )
    assert r.returncode == 0, r.stdout + r.stderr
    mf = json.loads((tmp_path / "opt" / "export-manifest.json").read_text())
    assert [j["engine"] for j in mf["jobs"]] == ["postgres", "mysql", "sqlite", "tree"]
    assert mf["compose_file"].endswith("docker-compose.yml")
    assert "ConditionPathExists" in (tmp_path / "units" / "hnx-export-app.service").read_text()


@pytest.mark.parametrize(
    "bad",
    [
        [{"name": "x", "kind": "zip", "path": "/a/b/c"}],
        [{"name": "x", "kind": "sqlite"}],
        [{"name": "x", "kind": "tree"}],
        [
            {"name": "x", "kind": "tree", "path": "/a/b/c"},
            {"name": "x", "kind": "tree", "path": "/a/b/d"},
        ],
        [{"name": "db", "kind": "tree", "path": "/a/b/c"}],  # a service of the spec
        # pre_exec is {service, argv: non-empty list}: each of these is malformed
        [{"name": "x", "kind": "tree", "path": "/a/b/c", "pre_exec": {"service": "y"}}],
        [{"name": "x", "kind": "tree", "path": "/a/b/c", "pre_exec": {"argv": ["/x"]}}],
        [{"name": "x", "kind": "tree", "path": "/a/b/c", "pre_exec": {"service": "y", "argv": []}}],
        # pre_exec and stop_service are tree-only; a sqlite entry with either is refused
        [
            {
                "name": "x",
                "kind": "sqlite",
                "glob": "/a/b/*.db",
                "pre_exec": {"service": "y", "argv": ["/x"]},
            }
        ],
        [{"name": "x", "kind": "sqlite", "glob": "/a/b/*.db", "stop_service": True}],
        [{"name": "x", "kind": "tree", "path": "/a/b/c", "may_be_empty": True, "keep_empty": True}],
    ],
)
def test_a_file_job_the_script_would_not_run_is_refused_by_the_role(tmp_path, bad):
    r = run_role(
        tmp_path, "compose_app", "export_timer", role_vars(tmp_path, compose_app_export_files=bad)
    )
    assert r.returncode != 0 and "compose_app_export_files" in r.stdout + r.stderr


def test_the_role_writes_keep_empty_into_the_job_list(tmp_path):
    files = [{"name": "state", "kind": "tree", "path": "/srv/app/state", "keep_empty": True}]
    r = run_role(
        tmp_path,
        "compose_app",
        "export_timer",
        role_vars(tmp_path, spec={"services": {}}, compose_app_export_files=files),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    (job,) = json.loads((tmp_path / "opt" / "export-manifest.json").read_text())["jobs"]
    assert job["keep_empty"] is True and "may_be_empty" not in job


def test_a_tree_pre_exec_or_stop_service_puts_the_compose_file_in_the_manifest(tmp_path):
    """A tree job that needs `docker compose` (pre_exec or stop_service) keeps compose_file in the
    manifest and the service unit's ConditionPathExists, even when the spec runs no database."""
    for case, files, needs_compose in (
        (
            "pre-exec",
            [
                {
                    "name": "state",
                    "kind": "tree",
                    "path": "/srv/app/state",
                    "pre_exec": {"service": "app", "argv": ["/bin/snapshot"]},
                    "newest": True,
                }
            ],
            True,
        ),
        (
            "stop-service",
            [
                {
                    "name": "state",
                    "kind": "tree",
                    "path": "/srv/app/state",
                    "stop_service": True,
                }
            ],
            True,
        ),
        (
            "plain-tree",
            [{"name": "state", "kind": "tree", "path": "/srv/app/state"}],
            False,  # a plain tree copy: no compose_file needed
        ),
    ):
        work = tmp_path / f"case-{case}"
        work.mkdir(parents=True)
        r = run_role(
            work,
            "compose_app",
            "export_timer",
            role_vars(work, spec={"services": {}}, compose_app_export_files=files),
        )
        assert r.returncode == 0, r.stdout + r.stderr
        mf = json.loads((work / "opt" / "export-manifest.json").read_text())
        assert ("compose_file" in mf) is needs_compose
        service = (work / "units" / "hnx-export-app.service").read_text()
        assert ("ConditionPathExists" in service) is needs_compose
        job = mf["jobs"][0]
        if files[0].get("pre_exec"):
            assert job["pre_exec"] == files[0]["pre_exec"] and job["newest"] is True
        if files[0].get("stop_service"):
            assert job["stop_service"] is True


@pytest.mark.static
def test_the_script_is_a_program_the_interpreter_can_compile():
    compile(SCRIPT.read_text(), str(SCRIPT), "exec")
    assert sys.version_info >= (3, 8)


# ------------------------------------------------------------------ container-planted links (F18, F36)
def test_staging_happens_outside_the_container_owned_export_dir(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "mysql"}])
    seen = []
    real = mod.dump_to

    def spy(doc, service, argv, dest_dir, name, kind):
        seen.append(dest_dir)
        return real(doc, service, argv, dest_dir, name, kind)

    mod.dump_to = spy
    assert mod.main(["--manifest", str(mf)]) == 0
    assert seen and all(not d.startswith(str(export)) for d in seen)
    assert stat.S_IMODE((env / "stage-root").stat().st_mode) == 0o700


def test_a_symlink_planted_in_export_dir_is_never_written_through(env):
    mod = load()
    mf, export = manifest(env, [{"service": "db", "engine": "mysql"}])
    victim = env / "victim"
    victim.mkdir()
    export.mkdir(parents=True)
    # a container that owns export/db pre-plants the names root would use
    (export / "db").symlink_to(victim)
    (export / "db.prev").symlink_to(victim)
    (export / "manifest.json").symlink_to(victim / "m.json")
    (export / "listing.sha256").symlink_to(victim / "l.sha256")
    mod.main(["--manifest", str(mf)])
    assert list(victim.iterdir()) == []


def test_a_planted_sqlite_symlink_is_refused_not_copied(env):
    import sqlite3

    mod = load()
    other = env / "other-app" / "secret.sqlite"
    make_db(other).close()
    users = env / "data" / "users" / "zzz"
    users.mkdir(parents=True)
    (users / "db.sqlite").symlink_to(other)
    mf, export = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/users/*/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 1
    assert not (export / "feeds").exists()
    assert sqlite3.connect(other).execute("select count(*) from t").fetchone()[0] == 3


def test_a_fifo_as_sqlite_source_is_refused_without_blocking(env):
    mod = load()
    d = env / "data" / "users" / "p"
    d.mkdir(parents=True)
    os.mkfifo(d / "db.sqlite")
    mf, _ = manifest(
        env, [{"service": "feeds", "engine": "sqlite", "glob": str(env / "data/users/*/db.sqlite")}]
    )
    assert mod.main(["--manifest", str(mf)]) == 1


def test_a_tree_job_takes_a_folder_that_only_pre_exec_creates(project_env, monkeypatch):
    """A fresh install has no snapshot folder until the first snapshot: the check comes after the command that makes it."""
    mod = load()
    snapshots = project_env / "state" / "snapshots"

    def fake_compose(doc, service, argv, stdout):
        (snapshots / "2026-01-01T00:00:00Z").mkdir(parents=True)
        (snapshots / "2026-01-01T00:00:00Z" / "db").write_text("x")

    monkeypatch.setattr(mod, "compose", fake_compose)
    job = {
        "service": "meta",
        "engine": "tree",
        "path": str(snapshots),
        "newest": True,
        "pre_exec": {"service": "s", "argv": ["x"]},
    }
    mf, export = manifest(project_env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert (export / "meta" / "meta.tar.gz").is_file()


def test_a_newest_tree_job_archives_only_the_snapshot_pre_exec_just_wrote(project_env):
    """A store that writes its snapshots beside its live database: neither the older ones nor the live file is read."""
    import tarfile

    mod = load()
    snapshots = project_env / "state" / "snapshots"
    (snapshots / "2026-01-01T00:00:00Z").mkdir(parents=True)
    (snapshots / "2026-01-01T00:00:00Z" / "old.db").write_text("old")
    (snapshots / "2026-01-02T00:00:00Z").mkdir()
    (snapshots / "2026-01-02T00:00:00Z" / "new.db").write_text("new")
    (snapshots / "zz-not-a-folder").write_text("x")
    job = {"service": "meta", "engine": "tree", "path": str(snapshots), "newest": True}
    mf, export = manifest(project_env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    with tarfile.open(export / "meta" / "meta.tar.gz") as tar:
        assert sorted(m.name for m in tar if m.isfile()) == ["tree/new.db"]
    # no snapshot folder at all is a failure, not the files that lie there
    empty = project_env / "state" / "none"
    empty.mkdir()
    (empty / "stray").write_text("x")
    mf, _ = manifest(project_env, [{**job, "path": str(empty)}])
    assert mod.main(["--manifest", str(mf)]) == 1
    mf, _ = manifest(project_env, [{**job, "newest": "yes"}])
    assert mod.main(["--manifest", str(mf)]) == 2


def test_a_suffix_that_would_share_or_spoil_the_record_is_refused(tmp_path):
    """LL-814: two applications of one host once shared one record; an empty suffix would again."""
    results = run_cases(
        tmp_path,
        "compose_app",
        "export_timer",
        role_vars(tmp_path),
        [{"compose_app_export_job_suffix": ""}, {"compose_app_export_job_suffix": "-a b"}],
    )
    assert all(f and "compose_app_export_job_suffix is -" in m for f, m in results), results


def test_an_include_list_keeps_only_what_it_names_and_new_key_files_stay_out(env):
    import tarfile

    mod = load()
    src = env / "state"
    for name in ("audit/a.jsonl", "audit/leaked.key", "audit/.digest.key.12.ab.tmp", "new.key",
                 ".digest.key.99.cd.tmp", "codemode/s", "outbox.seq"):  # fmt: skip
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_text("x")
    job = {"service": "record", "engine": "tree", "path": str(src),
           "include": ["audit", "outbox.seq"], "exclude": ["*.key", "*.pem", ".*.tmp"]}  # fmt: skip
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    with tarfile.open(export / "record" / "record.tar.gz") as tar:
        names = sorted(m.name for m in tar if m.isfile())
    assert names == ["tree/audit/a.jsonl", "tree/outbox.seq"]
    mf, export = manifest(env, [{**job, "include": ["audit", "gone"]}])
    assert mod.main(["--manifest", str(mf)]) == 0
    note = json.loads((export / "manifest.json").read_text())["jobs"]["record"]["note"]
    assert "include name(s) gone" in note
    mf, _ = manifest(env, [{**job, "include": []}])
    assert mod.main(["--manifest", str(mf)]) == 2


def test_a_folder_that_may_be_empty_is_a_note_and_the_last_copy_stays(env):
    mod = load()
    src = env / "state"
    src.mkdir()
    (src / "a").write_text("x")
    job = {"service": "state", "engine": "tree", "path": str(src), "may_be_empty": True}
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    (src / "a").unlink()
    assert mod.main(["--manifest", str(mf)]) == 0
    got = json.loads((export / "manifest.json").read_text())["jobs"]["state"]
    assert (
        got["files"] == ["state.tar.gz"] and "holds no file" in got["note"] and got["stale"] is True
    )
    assert (export / "state" / "state.tar.gz").is_file()
    src.rmdir()
    assert mod.main(["--manifest", str(mf)]) == 0


def test_a_folder_that_was_never_filled_is_listed_with_no_file(env):
    mod = load()
    job = {
        "service": "state",
        "engine": "tree",
        "path": str(env / "no" / "such"),
        "may_be_empty": True,
    }
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    assert json.loads((export / "manifest.json").read_text())["jobs"]["state"]["files"] == []


def test_a_file_that_vanishes_during_the_copy_is_a_note_not_a_failure(env, monkeypatch):
    import tarfile

    mod = load()
    src = env / "state"
    src.mkdir()
    for name in ("a", "gone", "z"):
        (src / name).write_text(name)
    real = mod.os.open

    def opening(path, *args, **kw):
        if str(path).endswith("/gone"):
            raise FileNotFoundError(path)
        return real(path, *args, **kw)

    monkeypatch.setattr(mod.os, "open", opening)
    job = {"service": "state", "engine": "tree", "path": str(src), "may_be_empty": True}
    mf, export = manifest(env, [job])
    assert mod.main(["--manifest", str(mf)]) == 0
    with tarfile.open(export / "state" / "state.tar.gz") as tar:
        assert sorted(m.name for m in tar if m.isfile()) == ["tree/a", "tree/z"]
    assert (
        "1 file(s) vanished"
        in json.loads((export / "manifest.json").read_text())["jobs"]["state"]["note"]
    )


# ------------------------------------------------------------------ compose_service: whose image wrote a copy


def _copies(env, **job):
    """A sqlite and a tree job over real sources, each with the extra keys."""
    make_db(env / "data" / "db.sqlite").close()
    (env / "state").mkdir()
    (env / "state" / "file").write_text("x")
    return manifest(
        env,
        [
            {"service": "feeds", "engine": "sqlite", "glob": str(env / "data/db.sqlite"), **job},
            {"service": "state", "engine": "tree", "path": str(env / "state"), **job},
        ],
    )


@pytest.mark.parametrize("named", [True, False])
def test_a_file_copy_has_the_digest_of_the_service_it_names_and_none_without(env, named):
    mod = load()
    mf, export = _copies(env, **({"compose_service": "db"} if named else {}))
    assert mod.main(["--manifest", str(mf)]) == 0
    jobs = json.loads((export / "manifest.json").read_text())["jobs"]
    for name in ("feeds", "state"):
        (one,) = jobs[name]["dumps"].values()
        assert one.get("image_digest") == ("sha256:" + "0" * 64 if named else None)


@pytest.mark.parametrize("ref", ["x:1", "x@", ""])
def test_a_named_service_with_no_digest_is_said_and_costs_no_copy(env, capsys, ref):
    mod = load()
    mf, export = _copies(env, compose_service="db")
    doc = json.loads(mf.read_text())
    doc["images"]["db"] = ref
    mf.write_text(json.dumps(doc))
    assert mod.main(["--manifest", str(mf)]) == 0
    jobs = json.loads((export / "manifest.json").read_text())["jobs"]
    for name in ("feeds", "state"):
        (one,) = jobs[name]["dumps"].values()
        assert "image_digest" not in one
    err = capsys.readouterr().err
    for name in ("feeds", "state"):
        assert err.count(f"{name}: no image digest for db") == 1


@pytest.mark.parametrize("images", [{"db": "x:1"}, {}])
def test_a_database_dump_with_no_digest_is_taken_and_said_once(env, capsys, images):
    mod = load()
    make_db(env / "data" / "db.sqlite").close()
    mf, export = manifest(
        env,
        [
            {"service": "db", "engine": "postgres"},
            {"service": "feeds", "engine": "sqlite", "glob": str(env / "data/db.sqlite")},
        ],
    )
    doc = json.loads(mf.read_text())
    doc["images"] = images
    mf.write_text(json.dumps(doc))
    assert mod.main(["--manifest", str(mf)]) == 0
    jobs = json.loads((export / "manifest.json").read_text())["jobs"]
    assert set(jobs) == {"db", "feeds"}
    assert not any("image_digest" in d for d in jobs["db"]["dumps"].values())
    assert capsys.readouterr().err.count("db: no image digest for db") == 1


@pytest.mark.parametrize("owner", ["nothing", "", 5, None, ["db"]])
def test_the_script_refuses_a_compose_service_with_no_image_in_the_manifest(env, capsys, owner):
    mod = load()
    mf, export = _copies(env, compose_service=owner)
    assert mod.main(["--manifest", str(mf)]) == 2
    assert "compose_service" in capsys.readouterr().err
    assert not (export / "manifest.json").exists()


def test_the_role_writes_compose_service_into_the_job_list(tmp_path):
    files = [
        {"name": "a", "kind": "sqlite", "glob": "/srv/app/data/*.db", "compose_service": "web"},
        {"name": "b", "kind": "tree", "path": "/srv/app/state", "compose_service": "cache"},
        {"name": "c", "kind": "tree", "path": "/srv/app/other"},
    ]
    r = run_role(
        tmp_path, "compose_app", "export_timer", role_vars(tmp_path, compose_app_export_files=files)
    )
    assert r.returncode == 0, r.stdout + r.stderr
    mf = json.loads((tmp_path / "opt" / "export-manifest.json").read_text())
    jobs = {j["service"]: j for j in mf["jobs"]}
    assert jobs["a"]["compose_service"] == "web" and jobs["b"]["compose_service"] == "cache"
    assert "compose_service" not in jobs["c"]
    assert mf["images"]["web"].endswith("@sha256:" + "a" * 64)


@pytest.mark.parametrize("spec", [SPEC, {"services": {}}], ids=["other services", "no application"])
def test_the_role_refuses_a_compose_service_the_spec_does_not_have(tmp_path, spec):
    files = [{"name": "x", "kind": "tree", "path": "/a/b/c", "compose_service": "nothing"}]
    r = run_role(
        tmp_path,
        "compose_app",
        "export_timer",
        role_vars(tmp_path, spec=spec, compose_app_export_files=files),
    )
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "compose_service names a service" in out, out
    assert not (tmp_path / "opt" / "export-manifest.json").exists()


def test_the_role_refuses_a_compose_service_on_a_sealed_entry(tmp_path):
    spec = {"services": {"web": SPEC["services"]["web"]}}
    entry = {"name": "x", "kind": "sealed", "path": "/a/b/c/d", "take": ["f"]}
    key = "age1" + "q" * 52 + "5cu47z"
    for extra, ok in (({}, True), ({"compose_service": "web"}, False)):
        work = tmp_path / str(ok)
        work.mkdir()
        r = run_role(
            work,
            "compose_app",
            "export_timer",
            role_vars(
                work,
                spec=spec,
                compose_app_export_files=[{**entry, **extra}],
                compose_app_export_recipient=key,
                compose_app_export_age_package="",
            ),
        )
        assert (r.returncode == 0) is ok, r.stdout + r.stderr
        assert (work / "opt" / "export-manifest.json").exists() is ok
