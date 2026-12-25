#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: compose-app-export-run
#   kind: job
#   purpose: Take the application-consistent dump of every database engine a compose application runs, and a consistent copy of its SQLite files and state trees (ADR-0042 decision 2, ADR-0008 decision 1), into the application's export directory, where the guest's image backup picks it up.
#   owner: platform
#   trigger: [role:compose_app, timer:compose_app/export]
#   inputs: the manifest the role renders (--manifest)
#   outputs: <export dir>/<service>/<database>.dump or all-databases.sql (for a sqlite job <name>/<file>.sqlite, for a tree job <name>/<name>.tar.gz), <export dir>/listing.sha256 and manifest.json (mode 0600, directories 0700); the previous dump of a service is kept once as <service>.prev
#   installs_to: /usr/local/libexec/homelabnext/hnx-export-run
#   exit:
#     "0": every job dumped and verified (or the manifest lists no supported engine)
#     "1": at least one job failed; the last good dump of that service is untouched
#     "2": bad arguments or a refused path
"""Managed by homelabnext (role compose_app); local changes are overwritten.

The dump runs *inside* the engine's own container (``docker compose exec -T``), so the engine's
credentials never leave it and never appear on this script's command line: PostgreSQL over its
socket as the container's own ``POSTGRES_USER``, MariaDB/MySQL with ``MYSQL_PWD`` taken from the
container's own environment.  Every dump is written to a temporary file in the service's export
directory, checked (a custom-format dump starts with ``PGDMP``; an SQL dump ends with the engine's
completion trailer) and only then renamed into place, so a failed or interrupted run leaves the
last good dump alone.  What the dump does not carry (bind-mounted files, uploads, a cache) is
written into ``manifest.json`` (ADR-0008 decision 4); those travel in the guest's image backup.

``manifest.json`` also says what wrote each dump (ADR-0042 decision 2): per file, the image digest that
wrote it, the engine version, a fingerprint (row count per table, for the two SQL engines and SQLite) and
the owner, group and mode a restore sets.  A manifest written before this carries none of it and still
reads: every one of these fields is optional to a reader.

Two more job kinds need no container: ``sqlite`` copies every file a glob matches through SQLite's
online backup API (a consistent snapshot of a live database, read-only on the source), and checks
the copy (it holds a table, and ``PRAGMA integrity_check`` is ``ok``).  One finding is let through, and
said in the journal: rows missing from an index on an expression that is not partial, when the check is ``ok``
with that index built anew.  The SQLite here may compute the expression differently from the one that wrote
the file; the build is rolled back, so the copy is not changed.  ``tree`` writes a gzip tar of a directory,
minus the listed exclusions, and checks it reads back.  A glob that matches nothing or a tree that is empty is a
failure, not an empty success.  A tree job may narrow itself with ``include`` (patterns for the names at
the top of the tree; nothing else is kept) and may say ``may_be_empty: true`` for a folder that is written
while it is read: a missing or empty folder and files that vanish during the copy are then a ``note`` in
the manifest, and the last copy stays.

A ``tree`` job can also quiesce the source before it tars it (products whose live files are no
database: the object store's metadata database, the dataflow engine's stored flow and repositories).
``pre_exec: {service, argv}`` runs ``docker compose exec -T <service> <argv>`` first, so a product
takes a product-consistent snapshot of its own (e.g. the object store's ``meta snapshot``) that the
subsequent tar then copies.  ``stop_service: true`` runs ``docker compose stop`` before the tar and
``docker compose up -d`` after it (in a ``try/finally``, so a failed tar still restarts the
service), for a product whose repositories are a live database no snapshot command captures
(the dataflow engine's state).  Either needs ``compose_file`` in the manifest.

``newest: true`` on a tree job says ``path`` holds one folder per snapshot the product itself writes (named so
that they sort by age): only the last one is archived, taken after ``pre_exec``, and the older ones and
whatever lies beside them are left out.

``pre_exec.finish: {file, wait_s}`` (only with ``newest``) is for a command that can give up on its own work while
the server carries on with it: the snapshot folder is the one that was not there before the command ran.  Whatever
the command's exit code, the job waits, at most ``wait_s`` seconds, until ``file`` in that folder is there with no
``<file>-journal`` beside it, then checks it as SQLite (a table, pages x page size = file size) and archives that
folder.  A failed command that left a sound copy is a success and is said so in the journal."""

import argparse
import contextlib
import datetime
import fnmatch
import glob
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse

SCHEMA = "homelabnext.compose-app.export/1"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
ENGINES = ("postgres", "mysql")
TABLE = re.compile(r"^[A-Za-z0-9_$]{1,64}\Z")
FILE_KINDS = ("sqlite", "tree")
FINISH_WAIT_MAX = 5400  # the unit's TimeoutStartSec is 2 h: the command and the tar need the rest
FINISH_POLL_S = 5
MISSING_ROW = re.compile(r"row \d+ missing from index (.+)\Z")
# Stage in a directory only root can reach: export_dir is bind-mounted into (and often owned by) the
# database/app container, so anything root builds inside it can be swapped for a symlink (CWE-59/367).
STAGE_BASE = os.environ.get("HNX_EXPORT_STAGE_ROOT") or "/var/lib/homelabnext/export-stage"
NOT_CARRIED = (
    "anything the jobs above do not name (bind-mounted files, uploads, caches): it is in the guest's image backup; "
    "a sqlite or tree job is a copy of live files, not a quiesced dump of the application"
)


PG_COUNTS = (
    "select table_schema || '.' || table_name, (xpath('/row/c/text()', query_to_xml("
    "format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text "
    "from information_schema.tables where table_type = 'BASE TABLE' "
    "and table_schema not in ('pg_catalog', 'information_schema') order by 1"
)
MY_TABLES = (
    "select table_schema, table_name from information_schema.tables where table_type = 'BASE TABLE' "
    "and table_schema not in ('mysql', 'information_schema', 'performance_schema', 'sys') order by 1, 2"
)
PG_SH = 'exec psql -U "${POSTGRES_USER:-postgres}" -d "$1" -At -c "$2"'
MY_SH = 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec "$(command -v mariadb || command -v mysql)" -uroot -N -e "$1"'


class Refused(Exception):
    pass


def now():
    utc = datetime.timezone.utc  # noqa: UP017 - the guest's own Python 3
    return datetime.datetime.now(utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def principal(st):
    """Owner, group and mode of a stat result: names where the host knows them, else the number."""
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return {"owner": owner, "group": group, "mode": format(stat.S_IMODE(st.st_mode), "04o")}


def image_digest(doc, service):
    """The sha256 digest of the image a service of the spec runs (manifest ``images``), or None."""
    ref = str(doc.get("images", {}).get(service, ""))
    return ref.split("@", 1)[1] if "@" in ref else None


def sqlite_counts(path):
    """Row count per table of a SQLite file, read-only: the fingerprint of a copy."""
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)  # no -wal or -shm beside it
    try:
        names = [
            r[0]
            for r in con.execute(
                "select name from sqlite_master where type = 'table' and name not like 'sqlite_%' order by name"
            )
        ]
        return {
            n: con.execute('select count(*) from "' + n.replace('"', '""') + '"').fetchone()[0]
            for n in names
        }
    finally:
        con.close()


def parse_counts(text):
    """``name|count`` or ``name<TAB>count`` lines to a {name: int} fingerprint; other lines are skipped."""
    out = {}
    for line in text.splitlines():
        name, sep, num = line.replace("\t", "|").rpartition("|")
        if sep and name.strip() and num.strip().isdigit():
            out[name.strip()] = int(num)
    return out


def safe_export_dir(path):
    """Refuse a path the script must never write under (shallow, relative, traversing)."""
    if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/"):
        raise Refused(f"export dir {path!r} is not a normalised absolute path")
    if len([p for p in path.split("/") if p]) < 3:
        raise Refused(f"export dir {path!r} is too shallow")
    real = os.path.realpath(path)
    if real != os.path.normpath(path):
        raise Refused(f"export dir {path!r} resolves elsewhere ({real!r}): a symlink")
    return path


def private_stage_root():
    """The root-owned 0700 directory staging happens in; created on first use, never a link."""
    os.makedirs(STAGE_BASE, mode=0o700, exist_ok=True)
    st = os.lstat(STAGE_BASE)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused(f"{STAGE_BASE} must be a real directory owned by this user, mode 0700")
    return STAGE_BASE


def open_export_dir(path):
    """One descriptor on export_dir (no final-component link); every later write goes through it."""
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def regular_source(src):
    """Refuse a source that is, or sits below, a link, or is not a regular file (device, FIFO, socket)."""
    try:
        st = os.lstat(src)
    except FileNotFoundError:
        raise RuntimeError(f"{src}: vanished") from None
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"{src}: not a regular file (link, device or FIFO): refused")
    parent = os.path.dirname(src)
    if os.path.realpath(parent) != os.path.normpath(parent):
        raise RuntimeError(f"{src}: a parent directory is a link: refused")


def safe_source(path):
    """Refuse a source path that is relative, traversing or shallow (the source is read, never written)."""
    if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/"):
        raise Refused(f"source {path!r} is not a normalised absolute path")
    if len([p for p in path.split("/") if p]) < 3:
        raise Refused(f"source {path!r} is too shallow")
    return path


def load_manifest(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    for key in ("app", "export_dir", "jobs"):
        if key not in doc:
            raise Refused(f"manifest lacks {key!r}")
    if not NAME.match(str(doc["app"])):
        raise Refused("manifest app name is not a plain name")
    safe_export_dir(doc["export_dir"])
    names = set()
    for job in doc["jobs"]:
        name, kind = str(job.get("service", "")), job.get("engine")
        if not NAME.match(name) or name in names or kind not in ENGINES + FILE_KINDS:
            raise Refused(
                f"job {job!r}: a unique plain name and one of {ENGINES + FILE_KINDS} are required"
            )
        names.add(name)
        if kind in ENGINES and "compose_file" not in doc:
            raise Refused(f"manifest lacks 'compose_file' for job {name!r}")
        if kind == "sqlite":
            safe_source(job.get("glob"))
        elif kind == "tree":
            safe_source(job.get("path"))
            for key in ("exclude", "include"):
                patterns = job.get(key, [])
                if not isinstance(patterns, list) or not all(
                    isinstance(x, str) and x for x in patterns
                ):
                    raise Refused(f"job {name!r}: {key} is a list of patterns")
            if job.get("include") == []:
                raise Refused(f"job {name!r}: an empty include list would keep everything")
            if job.get("may_be_empty") not in (None, False, True):
                raise Refused(f"job {name!r}: may_be_empty is a bool")
            if "pre_exec" in job:
                pre = job["pre_exec"]
                if (
                    not isinstance(pre, dict)
                    or not NAME.match(str(pre.get("service", "")))
                    or not isinstance(pre.get("argv"), list)
                    or not pre["argv"]
                    or not all(isinstance(a, str) and a for a in pre["argv"])
                ):
                    raise Refused(f"job {name!r}: pre_exec is {{service, argv: [str, ...]}}")
                if "compose_file" not in doc:
                    raise Refused(
                        f"manifest lacks 'compose_file' for tree job {name!r} with pre_exec"
                    )
            finish = (job.get("pre_exec") or {}).get("finish")
            if finish is not None and (
                not isinstance(finish, dict)
                or set(finish) != {"file", "wait_s"}
                or not isinstance(finish["file"], str)
                or not NAME.match(finish["file"])
                or type(finish["wait_s"]) is not int
                or not 1 <= finish["wait_s"] <= FINISH_WAIT_MAX
                or job.get("newest") is not True
            ):
                raise Refused(
                    f"job {name!r}: pre_exec.finish is {{file: plain name, wait_s: 1 to {FINISH_WAIT_MAX}}}, "
                    "with newest"
                )
            if job.get("stop_service") not in (None, False, True):
                raise Refused(f"job {name!r}: stop_service is a bool")
            if job.get("newest") not in (None, False, True):
                raise Refused(f"job {name!r}: newest is a bool")
            if job.get("stop_service") and "compose_file" not in doc:
                raise Refused(
                    f"manifest lacks 'compose_file' for tree job {name!r} with stop_service"
                )
    return doc


def compose(doc, service, remote_argv, stdout):
    """Run remote_argv in the service's container, streaming stdout to the open file."""
    argv = ["docker", "compose", "-f", doc["compose_file"], "exec", "-T", service, *remote_argv]
    proc = subprocess.run(argv, stdout=stdout, stderr=subprocess.PIPE, check=False)
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        raise RuntimeError(f"{service}: exit {proc.returncode}: {tail[0][:200]}")


def compose_text(doc, service, remote_argv):
    argv = ["docker", "compose", "-f", doc["compose_file"], "exec", "-T", service, *remote_argv]
    proc = subprocess.run(argv, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{service}: exit {proc.returncode}")
    return proc.stdout.decode("utf-8", "replace")


PG_USER = '"${POSTGRES_USER:-postgres}"'
MY_DUMP = (
    'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec "$(command -v mariadb-dump || command -v mysqldump)"'
    " --all-databases --single-transaction --routines --events -uroot"
)


def check_file(path, kind):
    size = os.path.getsize(path)
    if size == 0:
        raise RuntimeError(f"{os.path.basename(path)}: empty dump")
    with open(path, "rb") as fh:
        head = fh.read(5)
        fh.seek(max(0, size - 4096))
        tail = fh.read().decode("utf-8", "replace")
    if kind == "custom" and head != b"PGDMP":
        raise RuntimeError(f"{os.path.basename(path)}: not a custom-format dump")
    if kind == "pg-sql" and "PostgreSQL database cluster dump complete" not in tail:
        raise RuntimeError(f"{os.path.basename(path)}: no completion trailer")
    if kind == "mysql-sql" and "Dump completed" not in tail:
        raise RuntimeError(f"{os.path.basename(path)}: no completion trailer")


def dump_to(doc, service, remote_argv, dest_dir, name, kind):
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=dest_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            compose(doc, service, remote_argv, fh)
        check_file(tmp, kind)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(dest_dir, name))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return name


def computed_index(db, name):
    """Does the index hold an expression's value and cover every row of its table?

    A partial index never counts: SQLite 3.46.1 reports no wrong number of entries for one, so a row it really
    lacks would look the same as a value computed differently."""
    found = db.execute(
        "SELECT 1 FROM sqlite_master m, pragma_index_list(m.tbl_name) l, pragma_index_xinfo(m.name) x"
        " WHERE m.type = 'index' AND m.name = ? AND l.name = m.name AND NOT l.partial AND x.cid = -2",
        (name,),
    )
    return found.fetchone() is not None


def integrity(db, label):
    """``ok``, or what ``PRAGMA integrity_check`` finds wrong with the copy.

    SQLite releases may compute an expression differently: ``julianday`` of a time ending in 00.99975 s is
    00.999 s from 3.49.0 on and 01.000 s in 3.46.1. A row that a newer library wrote is then "missing" from an
    index on that expression for this one, with nothing damaged. So rows missing from such an index (not from a
    partial one) are no fault when the copy is ``ok`` with the index built anew, which is undone: the copy stays
    as the server wrote it. Everything else (a plain column's index, a wrong number of entries, a page) is a
    fault. All lines are asked for: some releases report a wrong number of entries after the rows, past the
    default limit. The limit of this: a wrong entry in such an index with the right number of entries passes;
    the table is whole then and a REINDEX repairs the index."""
    found = [row[0] for row in db.execute("PRAGMA integrity_check(1000000000)")]
    rows = [MISSING_ROW.match(line) for line in found]
    if not found or not all(rows):
        return found[0] if found else "no answer"
    names = sorted({m[1] for m in rows})
    if not all(computed_index(db, name) for name in names):
        return found[0]
    db.execute("BEGIN")
    try:
        for name in names:
            db.execute('REINDEX "{}"'.format(name.replace('"', '""')))
        verdict = db.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        db.execute("ROLLBACK")
    if verdict == "ok":
        print(
            f"hnx-export-run: {label}: sound; {len(rows)} row(s) are missing from the computed index(es)"
            f" {', '.join(names)}, as when another SQLite version than this one ({sqlite3.sqlite_version})"
            " wrote them; the check is ok with the index built anew; the copy is kept as written"
        )
    return verdict


def copy_sqlite(src, dest):
    """Online backup of a live SQLite file, then prove the copy: ``integrity`` ok and a table in it."""
    regular_source(src)
    tmp = dest + ".tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
    try:
        old = os.umask(0o077)  # the copy is never readable by anyone else, even before the chmod
        try:
            target = sqlite3.connect(tmp)
        finally:
            os.umask(old)
        try:
            source.backup(target)
            verdict = integrity(target, os.path.basename(src))
            tables = target.execute(
                "select count(*) from sqlite_master where type = 'table'"
            ).fetchone()[0]
        finally:
            target.close()
    finally:
        source.close()
    if verdict != "ok" or tables == 0:
        os.unlink(tmp)
        raise RuntimeError(
            f"{os.path.basename(src)}: copy is not sound (integrity {verdict!r}, {tables} tables)"
        )
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)


def sqlite_job(job, out, info):
    pattern = job["glob"]
    base = os.path.dirname(pattern)  # the directory part; walk up past any wildcard in it
    while any(c in base for c in "*?["):
        base = os.path.dirname(base)
    matches = sorted(glob.glob(pattern))
    if not matches:
        raise RuntimeError(f"{job['service']}: {pattern} matches no file")
    files = []
    for src in matches:
        name = os.path.relpath(src, base).replace("/", "__")
        if not NAME.match(name):
            raise RuntimeError(f"{job['service']}: {src}: not a plain file name once flattened")
        copy_sqlite(src, os.path.join(out, name))
        info[name] = principal(os.lstat(src))
        files.append(name)
    return files


def compose_project(doc, action):
    """Run `docker compose -f FILE <action...>` against the project; the action is argv."""
    argv = ["docker", "compose", "-f", doc["compose_file"], *action]
    proc = subprocess.run(argv, capture_output=True, check=False)
    if proc.returncode != 0:
        tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        raise RuntimeError(
            f"docker compose {' '.join(action)}: exit {proc.returncode}: {tail[0][:200]}"
        )


def snapshot_folders(root):
    """The folders (never links) a snapshot directory holds; none when it is not there yet."""
    try:
        with os.scandir(root) as entries:
            return {e.path for e in entries if e.is_dir(follow_symlinks=False)}
    except FileNotFoundError:
        return set()


def check_snapshot(path):
    """Prove a finished SQLite copy without changing it: it holds a table and is as long as its header says."""
    regular_source(path)
    # quoted: the folder's name is the server's choice, and ?, # or % in it must not change which file is read
    con = sqlite3.connect(f"file:{urllib.parse.quote(path)}?mode=ro&immutable=1", uri=True)
    try:
        tables = con.execute("select count(*) from sqlite_master where type = 'table'").fetchone()[
            0
        ]
        pages = con.execute("PRAGMA page_count").fetchone()[0]
        page_size = con.execute("PRAGMA page_size").fetchone()[0]
    finally:
        con.close()
    size = os.path.getsize(path)
    if tables == 0 or pages * page_size != size:
        raise RuntimeError(
            f"{tables} tables, {pages} pages of {page_size} bytes in a file of {size}"
        )


def wait_for_snapshot(folder, finish, clock, sleep):
    """Wait until the server has finished the copy in ``folder`` and check it; the seconds waited."""
    path = os.path.join(folder, finish["file"])
    journal = path + "-journal"
    start = clock()
    while True:
        if not os.path.isdir(folder):
            raise RuntimeError(f"{folder} was removed before the copy finished")
        # data first, then the journal: a file with data and no journal is complete; an empty one is not yet begun
        if os.path.isfile(path) and os.path.getsize(path) > 0 and not os.path.lexists(journal):
            break
        left = finish["wait_s"] - (clock() - start)
        if left <= 0:
            what = "its journal is still there" if os.path.lexists(journal) else "no data in it"
            raise RuntimeError(f"{path}: not finished after {finish['wait_s']} s ({what})")
        sleep(min(FINISH_POLL_S, left))
    waited = int(clock() - start)
    try:
        check_snapshot(path)
    except (RuntimeError, OSError, sqlite3.Error) as exc:
        raise RuntimeError(f"{path}: the copy is not sound: {exc}") from None
    return waited


def run_snapshot(doc, job, root, clock, sleep):
    """Run a tree job's pre_exec. With ``finish``, return the folder it made, once the copy in it is sound."""
    pre = job["pre_exec"]
    finish = pre.get("finish")
    before = snapshot_folders(root) if finish else set()
    failed = None
    try:
        compose(doc, pre["service"], pre["argv"], subprocess.DEVNULL)
    except RuntimeError as exc:
        if not finish:
            raise
        failed = exc
    if not finish:
        return None
    new = sorted(snapshot_folders(root) - before)
    if len(new) != 1:
        if failed and not new:
            raise failed
        said = f"{failed}; " if failed else ""
        raise RuntimeError(f"{said}{len(new)} new folders in {root} after the command, not one")
    try:
        waited = wait_for_snapshot(new[0], finish, clock, sleep)
    except RuntimeError as exc:
        if failed:
            raise RuntimeError(f"{failed}; then {exc}") from None
        raise
    if failed:
        print(
            f"hnx-export-run: {job['service']}: the snapshot command failed ({failed}), but the copy in "
            f"{new[0]} finished and is sound after {waited} s of waiting: archived",
            file=sys.stderr,
        )
    return new[0]


def add_live(tar, path, arc, keep, gone, spool):
    """tar.add for a folder that is written while it is read: what vanishes is counted in ``gone``, and a
    file that grows or shrinks is stored as long as it was when read."""
    try:
        info = tar.gettarinfo(path, arc)
        if info is None or keep(info) is None:
            return
        if info.isreg():
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with (
                os.fdopen(fd, "rb") as src,
                tempfile.SpooledTemporaryFile(1 << 22, dir=spool) as held,
            ):
                shutil.copyfileobj(src, held)
                info.size = held.tell()
                held.seek(0)
                tar.addfile(info, held)
            return
        tar.addfile(info)
        names = sorted(os.listdir(path)) if info.isdir() else []
    except FileNotFoundError:
        gone.append(arc)
        return
    for name in names:
        add_live(tar, os.path.join(path, name), f"{arc}/{name}", keep, gone, spool)


def tree_job(job, out, doc, info, clock, sleep, notes=None):
    root, exclude = job["path"].rstrip("/"), job.get("exclude", [])
    include, live = job.get("include"), bool(job.get("may_be_empty"))
    notes = [] if notes is None else notes
    pre_exec, stop_service = job.get("pre_exec"), bool(job.get("stop_service"))

    def keep(info):
        rel = info.name.split("/", 1)[1] if "/" in info.name else ""
        # an include list names what is kept at the top of the tree: whatever else appears there stays out
        if include and rel and not any(fnmatch.fnmatch(rel.split("/")[0], pat) for pat in include):
            return None
        if any(
            fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat)
            for pat in exclude
        ):
            return None
        return info

    name = f"{job['service']}.tar.gz"
    tmp = os.path.join(out, "." + name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)

    def _tar_it(made):
        if live and not os.path.lexists(root):
            return
        if not os.path.isdir(root):  # after pre_exec: a product's first snapshot makes the folder
            raise RuntimeError(f"{job['service']}: {root} is not a directory")
        src = made or root
        # without finish the folder is looked up now: pre_exec has just written the one wanted
        if job.get("newest") and not made:
            with os.scandir(root) as entries:
                folders = sorted(e.path for e in entries if e.is_dir(follow_symlinks=False))
            if not folders:
                raise RuntimeError(f"{job['service']}: {root} holds no snapshot folder")
            src = folders[-1]
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            if include:
                unmatched = [p for p in include if not fnmatch.filter(os.listdir(src), p)]
                if unmatched:
                    notes.append(f"nothing matches the include name(s) {', '.join(unmatched)}")
            if not live:
                tar.add(src, arcname="tree", filter=keep)
                return
            gone = []
            add_live(tar, src, "tree", keep, gone, out)
            if gone:
                notes.append(f"{len(gone)} file(s) vanished while they were copied")

    if stop_service:
        # the service MUST be brought back whatever happens, so the tar sits in try/finally
        compose_project(doc, ["stop"])
        try:
            _tar_it(run_snapshot(doc, job, root, clock, sleep) if pre_exec else None)
        finally:
            compose_project(doc, ["up", "-d"])
    else:
        # the pre_exec runs with the service UP so it is a snapshot the product writes itself
        _tar_it(run_snapshot(doc, job, root, clock, sleep) if pre_exec else None)

    members = 0
    if os.path.exists(tmp):
        with tarfile.open(tmp, "r:gz") as tar:
            members = sum(1 for m in tar if m.isfile())
    if members == 0:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        if live:
            notes.append("the folder is missing or holds no file: nothing was copied")
            return []
        raise RuntimeError(f"{job['service']}: {root} holds no file to keep")
    os.replace(tmp, os.path.join(out, name))
    info[name] = principal(os.lstat(root))
    return [name]


def run_job(doc, job, stage, info, clock, sleep, notes=None):
    """Dump one job into the stage; info collects {file: owner, group, mode} where the source has them."""
    service, engine = job["service"], job["engine"]
    out = os.path.join(stage, service)
    os.makedirs(out, mode=0o700, exist_ok=True)
    files = []
    if engine == "sqlite":
        return sqlite_job(job, out, info)
    if engine == "tree":
        return tree_job(job, out, doc, info, clock, sleep, notes)
    if engine == "postgres":
        listing = compose_text(
            doc,
            service,
            [
                "sh",
                "-c",
                f'psql -U {PG_USER} -d postgres -Atc "select datname from pg_database where not datistemplate"',
            ],
        )
        dbs = [d.strip() for d in listing.splitlines() if NAME.match(d.strip())]
        if not dbs:
            raise RuntimeError(f"{service}: no database listed")
        for db in dbs:
            files.append(
                dump_to(
                    doc,
                    service,
                    ["sh", "-c", f'pg_dump -Fc -U {PG_USER} -d "{db}"'],
                    out,
                    f"{db}.dump",
                    "custom",
                )
            )
        files.append(
            dump_to(
                doc,
                service,
                ["sh", "-c", f"pg_dumpall --globals-only -U {PG_USER}"],
                out,
                "globals.sql",
                "pg-sql",
            )
        )
    else:
        files.append(
            dump_to(doc, service, ["sh", "-c", MY_DUMP], out, "all-databases.sql", "mysql-sql")
        )
    return files


def engine_facts(doc, job, out, files):
    """Per staged file: engine version and fingerprint (None when the engine would not say)."""
    service, engine = job["service"], job["engine"]
    facts = {name: {} for name in files}
    try:
        if engine == "sqlite":
            for name in files:
                facts[name] = {
                    "engine_version": sqlite3.sqlite_version,
                    "fingerprint": sqlite_counts(os.path.join(out, name)),
                }
        elif engine == "postgres":
            version = compose_text(
                doc, service, ["sh", "-c", PG_SH, "sh", "postgres", "show server_version"]
            ).strip()
            for name in files:
                if name.endswith(".dump"):
                    counts = compose_text(
                        doc, service, ["sh", "-c", PG_SH, "sh", name[: -len(".dump")], PG_COUNTS]
                    )
                    facts[name] = {"engine_version": version, "fingerprint": parse_counts(counts)}
                else:
                    facts[name] = {"engine_version": version}
        elif engine == "mysql":
            version = compose_text(doc, service, ["sh", "-c", MY_SH, "sh", "select version()"])
            tables = [
                ln.split("\t")
                for ln in compose_text(
                    doc, service, ["sh", "-c", MY_SH, "sh", MY_TABLES]
                ).splitlines()
            ]
            counts = {}
            for schema, table in (t for t in tables if len(t) == 2):
                if not (TABLE.match(schema) and TABLE.match(table)):
                    continue
                sql = f"select count(*) from `{schema}`.`{table}`"
                num = compose_text(doc, service, ["sh", "-c", MY_SH, "sh", sql]).strip()
                counts[f"{schema}.{table}"] = int(num)
            for name in files:
                facts[name] = {"engine_version": version.strip(), "fingerprint": counts}
    except (RuntimeError, OSError, ValueError, sqlite3.Error) as exc:
        # the dump is verified; what the engine would not say is left out, loudly, never invented
        print(f"hnx-export-run: {service}: no fingerprint: {exc}", file=sys.stderr)
    return facts


def describe(doc, job, stage, files, info):
    """What wrote each staged dump: image digest, engine version, fingerprint, owner, group, mode."""
    out = os.path.join(stage, job["service"])
    facts = engine_facts(doc, job, out, files)
    digest = image_digest(doc, job["service"]) if job["engine"] in ENGINES else None
    dumps = {}
    for name in files:
        entry = dict(info.get(name) or principal(os.lstat(os.path.join(out, name))))
        if digest:
            entry["image_digest"] = digest
        entry.update(facts[name])
        dumps[name] = entry
    return dumps


def sha256_of(name, dir_fd):
    h = hashlib.sha256()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise RuntimeError(f"{name}: not a regular file")
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _subdir(name, dir_fd):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)


def _rmtree_in(name, dir_fd):
    shutil.rmtree(name, dir_fd=dir_fd)  # fd-based walk: never follows a link planted in it


def publish(export_fd, stage, service):
    """Replace <export>/<service> by the staged one, keeping the previous one once as <service>.prev.

    The staged files are root's own (STAGE_BASE); they are copied into a fresh directory made
    through export_fd with O_EXCL|O_NOFOLLOW and then renamed into place, so nothing the export
    directory's owner plants can redirect a write."""
    final, prev = service, service + ".prev"
    new = "".join((".", service, ".new-", str(os.getpid()), "-", secrets.token_hex(4)))
    os.mkdir(new, 0o700, dir_fd=export_fd)
    try:
        nfd = _subdir(new, export_fd)
        try:
            src_dir = os.path.join(stage, service)
            for name in sorted(os.listdir(src_dir)):
                with open(os.path.join(src_dir, name), "rb") as inp:
                    ofd = os.open(
                        name,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                        0o600,
                        dir_fd=nfd,
                    )
                    with os.fdopen(ofd, "wb") as out:
                        shutil.copyfileobj(inp, out)
        finally:
            os.close(nfd)
        for stale in (prev, final):  # a non-directory here is a planted link or file: drop the name
            mode = _lstat_in(stale, export_fd)
            if mode and not stat.S_ISDIR(mode):
                os.unlink(stale, dir_fd=export_fd)
        if stat.S_ISDIR(_lstat_in(final, export_fd)):
            if stat.S_ISDIR(_lstat_in(prev, export_fd)):
                _rmtree_in(prev, export_fd)  # only ever our own .prev
            os.rename(final, prev, src_dir_fd=export_fd, dst_dir_fd=export_fd)
        os.rename(new, final, src_dir_fd=export_fd, dst_dir_fd=export_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            _rmtree_in(new, export_fd)
        raise


def _lstat_in(name, dir_fd):
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return 0


def atomic_write(export_fd, name, text, mode=0o600):
    """Write text to <export>/name through a sibling temp file created at its final mode, then rename."""
    tmp = "." + name + ".tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp, dir_fd=export_fd)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=export_fd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.rename(tmp, name, src_dir_fd=export_fd, dst_dir_fd=export_fd)


def write_listing(export_fd, doc, results):
    lines = []
    for service in sorted(results):
        if not results[service]["files"]:
            continue
        sfd = _subdir(service, export_fd)
        try:
            for name in sorted(os.listdir(sfd)):
                if not name.startswith("."):
                    lines.append(f"{sha256_of(name, sfd)}  {service}/{name}\n")
        finally:
            os.close(sfd)
    atomic_write(export_fd, "listing.sha256", "".join(lines))
    meta = {
        "schema": SCHEMA,
        "app": doc["app"],
        "created": now(),
        "jobs": {s: results[s] for s in sorted(results)},
        "images": doc.get("images", {}),
        "does_not_carry": NOT_CARRIED,
    }
    atomic_write(export_fd, "manifest.json", json.dumps(meta, indent=2, sort_keys=True) + "\n")


def snapshot_only(doc, clock, sleep):
    """Run each tree job's pre_exec that has ``finish`` and wait for its copy; nothing is archived."""
    jobs = [j for j in doc["jobs"] if (j.get("pre_exec") or {}).get("finish")]
    if not jobs:
        print("hnx-export-run: no job with pre_exec.finish: nothing to snapshot", file=sys.stderr)
        return 2
    failed = False
    for job in jobs:
        try:
            made = run_snapshot(doc, job, job["path"].rstrip("/"), clock, sleep)
        except (RuntimeError, OSError) as exc:
            failed = True
            print(f"hnx-export-run: {job['service']}: FAILED: {exc}", file=sys.stderr)
            continue
        print(f"hnx-export-run: {job['service']}: snapshot finished and sound: {made}")
    return 1 if failed else 0


def main(argv=None, clock=time.monotonic, sleep=time.sleep):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", required=True)
    ap.add_argument(
        "--snapshot-only",
        action="store_true",
        help="run the pre_exec of each job with finish, wait for its copy, archive nothing",
    )
    args = ap.parse_args(argv)
    try:
        doc = load_manifest(args.manifest)
    except (OSError, ValueError, Refused) as exc:
        print(f"hnx-export-run: {exc}", file=sys.stderr)
        return 2
    if args.snapshot_only:
        return snapshot_only(doc, clock, sleep)
    export_dir = doc["export_dir"]
    if not doc["jobs"]:
        print(
            "hnx-export-run: no supported engine or file job in this application: nothing to dump"
        )
        return 0
    os.makedirs(export_dir, mode=0o700, exist_ok=True)
    try:
        export_fd = open_export_dir(export_dir)
        os.fchmod(export_fd, 0o700)
        stage = tempfile.mkdtemp(prefix=".stage-", dir=private_stage_root())
    except (OSError, Refused) as exc:
        print(f"hnx-export-run: {exc}", file=sys.stderr)
        return 2
    results, failed = {}, []
    try:
        for job in doc["jobs"]:
            try:
                info, notes = {}, []
                files = run_job(doc, job, stage, info, clock, sleep, notes)
                dumps = describe(doc, job, stage, files, info)
            except (RuntimeError, OSError, sqlite3.Error, tarfile.TarError) as exc:
                failed.append(job["service"])
                print(f"hnx-export-run: {job['service']}: FAILED: {exc}", file=sys.stderr)
                continue
            if notes and not files:
                # nothing to copy now: the last copy, if any, stays; said in the manifest, not a failure
                kept = []
                if stat.S_ISDIR(_lstat_in(job["service"], export_fd)):
                    sfd = _subdir(job["service"], export_fd)
                    try:
                        kept = sorted(os.listdir(sfd))
                    finally:
                        os.close(sfd)
                results[job["service"]] = {
                    "engine": job["engine"],
                    "files": kept,
                    "note": "; ".join(notes),
                }
                if kept:  # the last copy ages: an emptied folder must not read as today's for ever
                    results[job["service"]]["stale"] = True
                print(f"hnx-export-run: {job['service']}: {results[job['service']]['note']}")
                continue
            try:
                publish(export_fd, stage, job["service"])
            except OSError as exc:
                # a full or read-only target: the last good dump stays where it is
                failed.append(job["service"])
                print(f"hnx-export-run: {job['service']}: FAILED: {exc}", file=sys.stderr)
                continue
            results[job["service"]] = {"engine": job["engine"], "files": files, "dumps": dumps}
            if notes:
                results[job["service"]]["note"] = "; ".join(notes)
                print(f"hnx-export-run: {job['service']}: {results[job['service']]['note']}")
            print(f"hnx-export-run: {job['service']}: {len(files)} dump(s) verified")
        if results:
            # a failed service keeps its last good dump, so it stays in the listing
            for job in doc["jobs"]:
                svc = job["service"]
                if svc not in results and stat.S_ISDIR(_lstat_in(svc, export_fd)):
                    sfd = _subdir(svc, export_fd)
                    try:
                        results[svc] = {
                            "engine": job["engine"],
                            "files": sorted(os.listdir(sfd)),
                            "stale": True,
                        }
                    finally:
                        os.close(sfd)
            write_listing(export_fd, doc, results)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        os.close(export_fd)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
