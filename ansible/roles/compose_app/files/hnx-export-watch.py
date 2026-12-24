#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: compose-app-export-watch
#   kind: job
#   purpose: Say how old each expected application export of a host is, and load one PostgreSQL export into a throwaway database without network to prove it restores (ADR-0008 decision 2).
#   owner: platform
#   trigger: [role:compose_app, timer:compose_app/export-watch]
#   inputs: the config the role renders (--config), each export's root-owned job list, its manifest.json and dumps
#   outputs: a node-exporter textfile (hnx_export_*), the state file with the last load of each export; a throwaway container and folder, both removed
#   installs_to: /usr/local/libexec/homelabnext/hnx-export-watch
#   exit:
#     "0": the report was written; a load verified, or none was due
#     "1": the script itself broke (a traceback)
#     "2": bad arguments or an unreadable config
#     "3": a load was due and could not be tried (not measured)
#     "4": a load failed
"""Managed by homelabnext (role compose_app); local changes are overwritten.

Two files describe an export.  The **job list** is what ``hnx-export-run`` is given (root's, mode
0600): the jobs that must be there and the images they run.  The export's own ``manifest.json`` may lie
in a folder the database's container writes, so it is read through no-follow descriptors and nothing in
it chooses a path, an image or a job.

``report`` writes what it finds of every expected export as a textfile: an export that is not there, or
misses a job, is ``hnx_export_present 0``; a job the last run could not take again (``stale``) makes the
export as old as that job's last good copy.

``load`` takes the loadable export whose last try is oldest among those that are due, starts a
container of the image the export's manifest names (never pulled; no network, no capabilities, not
root, memory, CPU and time limited, its only writable path a scratch folder that is removed after),
loads every database dump with ``pg_restore``, counts tables and rows and compares them with the
counts written down when the dump was made.  ``failed`` means the dump was tried and did not come
back; ``unmeasured`` means it could not be tried (no image, no room, no container) and is never
reported as a pass.  Nothing of it reaches the application the dump came from."""

import argparse
import contextlib
import datetime
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
SIZE = re.compile(r"^[1-9][0-9]{0,5}[mg]\Z")
IMAGE = re.compile(r"^[a-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}\Z")
MANIFEST_CAP = 8 << 20
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC
CONTAINER = "hnx-export-load"
# every container of a load
ISOLATED = ("run", "--pull", "never", "--network", "none", "--cap-drop", "ALL", "--read-only")
ISOLATED += ("--security-opt", "no-new-privileges")
DUMP_FACTOR = 15  # a custom-format dump grows about tenfold once loaded and indexed
ROOM_MARGIN = 1 << 30
DEFAULTS = {"every_days": 1, "timeout_s": 3600, "memory": "2g", "cpus": 2}
COUNTS = (
    "select table_schema || '.' || table_name, (xpath('/row/c/text()', query_to_xml("
    "format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text "
    "from information_schema.tables where table_type = 'BASE TABLE' "
    "and table_schema not in ('pg_catalog', 'information_schema') order by 1"
)
PATHS = 'PATH="$(ls -d /usr/lib/postgresql/{major}/bin 2>/dev/null || true):$PATH"; '
START = (
    PATHS + "mkdir -m 700 /scratch/sock && "
    "initdb -D /scratch/data -U postgres --auth=trust -E UTF8 --locale=C >/scratch/initdb.log 2>&1 && "
    'pg_ctl -D /scratch/data -l /scratch/server.log -o "-c listen_addresses= -k /scratch/sock" -w start >/dev/null'
)


class Unmeasured(Exception):
    """The load could not be tried."""


class Failed(Exception):
    """The load was tried and the export did not come back."""


def load_config(path):
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key in ("guest", "exports", "textfile", "state", "scratch"):
        if key not in cfg:
            raise ValueError(f"config lacks {key!r}")
    names = set()
    for item in cfg["exports"]:
        name = str(item.get("name", ""))
        paths = (str(item.get("dir", "")), str(item.get("job_list", "")))
        if not NAME.match(name) or name in names or not all(p.startswith("/") for p in paths):
            raise ValueError(
                f"export {item!r}: a unique plain name and an absolute dir and job_list are required"
            )
        names.add(name)
        if item.get("load"):
            item["load"] = {
                **DEFAULTS,
                **(item["load"] if isinstance(item["load"], dict) else {}),
            }
            if not SIZE.match(str(item["load"]["memory"])):
                raise ValueError(f"export {name}: memory is a number and m or g")
            for key in ("every_days", "timeout_s", "cpus"):
                if type(item["load"][key]) is not int or item["load"][key] < 1:
                    raise ValueError(f"export {name}: {key} is a whole number of at least 1")
    parts = [p for p in cfg["scratch"].split("/") if p]
    if not cfg["scratch"].startswith("/") or ".." in parts or len(parts) < 3:
        raise ValueError(f"scratch {cfg['scratch']!r} is not a deep absolute path")
    return cfg


def _object(fd, trusted=False):
    """The JSON object in an open descriptor (closed here), or None.  ``trusted``: only our own file
    that nobody else can write."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MANIFEST_CAP:
            return None
        if trusted and (st.st_uid != os.geteuid() or st.st_mode & 0o022):
            return None
        doc = json.loads(os.read(fd, MANIFEST_CAP))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return doc if isinstance(doc, dict) else None


def read_json(path, trusted=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW)
    except OSError:
        return None
    return _object(fd, trusted)


@contextlib.contextmanager
def folder(path, dir_fd=None):
    """A descriptor on a directory that is not a link."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def export_manifest(export_fd):
    try:
        fd = os.open("manifest.json", os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=export_fd)
    except OSError:
        return None
    return _object(fd)


def job_list(item):
    """({job name: engine}, {service: image}) of the export's root-owned job list, or None."""
    doc = read_json(item["job_list"], trusted=True)
    try:
        jobs = {str(j["service"]): str(j["engine"]) for j in doc["jobs"]}
        images = dict(doc.get("images") or {})
    except (KeyError, TypeError, ValueError):
        return None
    if not jobs or not all(NAME.match(n) for n in jobs):
        return None
    return jobs, images


def created_of(manifest):
    """The time an export's manifest says it was made, as seconds; None when it says none."""
    try:
        when = datetime.datetime.strptime(manifest["created"], "%Y-%m-%dT%H:%M:%SZ")
    except (KeyError, TypeError, ValueError):
        return None
    return when.replace(tzinfo=datetime.timezone.utc).timestamp()  # noqa: UP017 - the guest's own Python 3


def export_age(item, expected, at):
    """The time the export's oldest job was taken, or None when it is not all there."""
    try:
        with folder(item["dir"]) as export_fd:
            manifest = export_manifest(export_fd)
            if manifest is None:
                return None
            created = created_of(manifest)
            jobs = manifest.get("jobs")
            # a time ahead of the clock would read as fresh for ever
            if created is None or created > at + 3600 or not isinstance(jobs, dict):
                return None
            for name in expected:
                job = jobs.get(name)
                if not isinstance(job, dict):
                    return None
                if job.get("stale"):
                    st = os.stat(name, dir_fd=export_fd, follow_symlinks=False)
                    created = min(created, st.st_mtime)
    except OSError:
        return None
    return created


def write_atomic(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), mode)
        fh.write(text)
    os.replace(tmp, path)


def metrics(cfg, state, at):
    """The textfile's text.  load_result: 1 verified, 0 failed, -1 not measured (never tried, not
    triable, or the last verdict is older than the export's own rhythm allows)."""
    lines = [f'hnx_export_report_timestamp_seconds{{guest="{cfg["guest"]}"}} {int(at)}']
    for item in cfg["exports"]:
        labels = f'{{guest="{cfg["guest"]}",export="{item["name"]}"}}'
        listed = job_list(item)
        if listed is not None:  # without the list nothing can be said: the series stay away
            created = export_age(item, listed[0], at)
            lines.append(f"hnx_export_present{labels} {0 if created is None else 1}")
            if created is not None:
                lines.append(f"hnx_export_created_timestamp_seconds{labels} {int(created)}")
        if not item.get("load"):
            continue
        last = state.get(item["name"], {})
        max_age = (item["load"]["every_days"] + 1) * 86400 + 12 * 3600
        verdict, verdict_at = last.get("verdict"), last.get("verdict_at", 0)
        if verdict == "failed":
            result = (
                0  # a failure stands until a load verifies: not being able to retry hides nothing
            )
        elif verdict == "ok" and last.get("result") == "ok" and at - verdict_at <= max_age:
            result = 1
        else:
            result = -1
        lines.append(f"hnx_export_load_result{labels} {result}")
        if verdict:
            lines.append(f"hnx_export_load_timestamp_seconds{labels} {int(verdict_at)}")
            lines.append(f"hnx_export_load_tables{labels} {last.get('tables', 0)}")
            lines.append(f"hnx_export_load_rows{labels} {last.get('rows', 0)}")
            lines.append(f"hnx_export_load_recorded_rows{labels} {last.get('recorded_rows', 0)}")
    return "\n".join(lines) + "\n"


def report(cfg, at):
    write_atomic(cfg["textfile"], metrics(cfg, read_json(cfg["state"]) or {}, at), 0o644)


def due(cfg, state, at):
    """The loadable export to try now: due by its own rhythm, the longest untried first."""
    waiting = []
    for item in cfg["exports"]:
        if not item.get("load"):
            continue
        last = state.get(item["name"], {})
        tried = last.get("at", 0)
        # half a day of slack: a daily timer with a random delay must not skip every other day
        if last.get("result") != "ok" or at - tried >= item["load"]["every_days"] * 86400 - 43200:
            waiting.append((tried, item["name"], item))
    return min(waiting, key=lambda w: w[:2])[2] if waiting else None


def docker(argv, deadline, **kw):
    left = deadline - time.monotonic()
    if left <= 0:
        raise subprocess.TimeoutExpired(argv, 0)
    return subprocess.run(["docker", *argv], timeout=left, check=False, **kw)


def said(proc):
    """The engine's own error line, short: no context lines, which can quote rows."""
    lines = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
    errors = [ln for ln in lines if "error:" in ln.lower()]
    return (errors or lines or [""])[0 if errors else -1][:160]


def plan(item, export_fd):
    """(image, major version, service, [(database, dump name, recorded counts)])."""
    listed = job_list(item)
    if listed is None:
        raise Unmeasured("the export's job list is not there or not root's own")
    jobs, images = listed
    services = [name for name, engine in jobs.items() if engine == "postgres"]
    if len(services) != 1:
        raise Unmeasured(f"the job list names {len(services)} PostgreSQL services, not one")
    service = services[0]
    ref = str(images.get(service, ""))
    if not IMAGE.match(ref):
        raise Unmeasured("the job list names no pinned image for the database")
    manifest = export_manifest(export_fd)
    if manifest is None:
        raise Unmeasured("no readable manifest.json: there is no export to load")
    job = (manifest.get("jobs") or {}).get(service)
    if not isinstance(job, dict) or job.get("stale") or not job.get("dumps"):
        raise Unmeasured("the export's last run did not take this database")
    databases, major = [], None
    for name, facts in sorted(job["dumps"].items()):
        if not name.endswith(".dump") or not NAME.match(name):
            continue
        counts = facts.get("fingerprint")
        version = str(facts.get("engine_version", "")).split(".")[0].split(" ")[0]
        major = version if version.isdigit() else major
        if counts is None:
            raise Unmeasured(f"{name}: no counts were recorded when the dump was made")
        if not counts:
            if name == "postgres.dump":  # the maintenance database holds no table
                continue
            raise Failed(f"{name}: the database held no table when it was dumped")
        databases.append((name[: -len(".dump")], name, counts))
    if not databases:
        raise Failed("the export holds no database with a table")
    return ref, major or "*", service, databases


def open_dump(service_fd, name):
    """The dump as a binary file: a regular file, not a link, not a FIFO."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=service_fd)
    except OSError:
        raise Failed(f"{name}: the manifest lists it and it is not a readable file") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise Failed(f"{name}: not a regular file")
    os.set_blocking(fd, True)
    return os.fdopen(fd, "rb")


def compare(name, loaded, recorded):
    """Refuse a load that does not look like what was written down when the dump was made."""
    if not loaded:
        raise Failed(f"{name}: no table after the load")
    missing = sorted(set(recorded) - set(loaded))
    if missing:
        raise Failed(f"{name}: {len(missing)} recorded table(s) missing, first {missing[0]}")
    want, got = sum(recorded.values()), sum(loaded[t] for t in recorded)
    if want and not got:
        raise Failed(f"{name}: every table is empty after the load")
    # a few rows may come and go between the dump and the count; a table that had some may not be empty
    empty = sorted(t for t, n in recorded.items() if n > 10 and not loaded[t])
    if empty:
        raise Failed(f"{name}: {len(empty)} table(s) empty after the load, first {empty[0]}")
    if got * 10 < want * 9:
        raise Failed(f"{name}: {got} rows after the load, {want} recorded")


def parse_counts(text):
    out = {}
    for line in text.splitlines():
        name, sep, num = line.rpartition("|")
        if sep and name and num.isdigit():
            out[name] = int(num)
    return out


def teardown(scratch):
    """Remove the throwaway container and folder; True when both are gone."""
    try:
        proc = subprocess.run(
            ["docker", "rm", "-f", "-v", CONTAINER], capture_output=True, timeout=300, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    shutil.rmtree(scratch, ignore_errors=True)
    gone = proc.returncode == 0 or b"No such container" in proc.stderr
    return gone and not os.path.lexists(scratch)


def load_one(item, scratch):
    """Load every database of one export; {"tables", "rows", "recorded_rows"} or raise."""
    if not os.path.isdir(item["dir"]):
        raise Unmeasured("the export folder is not there")
    with folder(item["dir"]) as export_fd:
        return _load(item, export_fd, scratch)


def _load(item, export_fd, scratch):
    ref, major, service, databases = plan(item, export_fd)
    limits = item["load"]
    deadline = time.monotonic() + limits["timeout_s"]
    teardown(scratch)  # what a killed run left
    dumps = []
    try:
        try:
            with folder(service, export_fd) as service_fd:
                dumps = [(n, open_dump(service_fd, f), c) for n, f, c in databases]
        except OSError:
            raise Failed("the dumps the manifest lists are not there") from None
        os.makedirs(os.path.dirname(scratch), mode=0o700, exist_ok=True)
        if docker(["image", "inspect", ref], deadline, capture_output=True).returncode != 0:
            raise Unmeasured("the image the export names is not on this host (nothing is pulled)")
        size = sum(os.fstat(d.fileno()).st_size for _, d, _ in dumps)
        need = DUMP_FACTOR * size + ROOM_MARGIN
        free = shutil.disk_usage(os.path.dirname(scratch)).free
        if free < need:
            raise Unmeasured(f"not enough room: {free >> 20} MiB free, {need >> 20} MiB wanted")
        ids = []
        for flag in ("-u", "-g"):
            proc = docker(
                [
                    *ISOLATED,
                    "--rm",
                    "--memory",
                    limits["memory"],
                    "--entrypoint",
                    "id",
                    ref,
                    flag,
                    "postgres",
                ],
                deadline,
                capture_output=True,
            )
            out = proc.stdout.strip()
            if proc.returncode != 0 or not out.isdigit() or int(out) == 0:
                raise Unmeasured("the image has no unprivileged postgres user")
            ids.append(int(out))
        os.mkdir(scratch, 0o700)
        os.chown(scratch, *ids)
        start = [*ISOLATED, "-d", "--name", CONTAINER, "--init", "--tmpfs", "/tmp"]
        start += ["--user", f"{ids[0]}:{ids[1]}", "--cpu-shares", "2", "--oom-score-adj", "1000"]
        start += ["--memory", limits["memory"], "--memory-swap", limits["memory"]]
        start += ["--cpus", str(limits["cpus"]), "--pids-limit", "512", "-v", f"{scratch}:/scratch"]
        start += ["-e", "PGHOST=/scratch/sock", "--entrypoint", "sleep", ref]
        proc = docker([*start, str(limits["timeout_s"] + 600)], deadline, capture_output=True)
        if proc.returncode != 0:
            raise Unmeasured(f"the throwaway container did not start: {said(proc)}")
        inside = PATHS.format(major=major)
        proc = docker(
            ["exec", CONTAINER, "sh", "-c", START.replace("{major}", major)],
            deadline,
            capture_output=True,
        )
        if proc.returncode != 0:
            raise Unmeasured(f"the throwaway database did not start: {said(proc)}")

        def tool(args, **kw):
            return docker(
                ["exec", "-i", CONTAINER, "sh", "-c", inside + 'exec "$@"', "sh", *args],
                deadline,
                **kw,
            )

        total = {"tables": 0, "rows": 0, "recorded_rows": 0}
        for name, dump, recorded in dumps:
            if name != "postgres":
                proc = tool(
                    ["createdb", "-U", "postgres", "-T", "template0", name], capture_output=True
                )
                if proc.returncode != 0:
                    raise Failed(f"{name}: createdb exit {proc.returncode}: {said(proc)}")
            restore = ["pg_restore", "-U", "postgres", "--no-owner", "--no-privileges"]
            proc = tool([*restore, "--exit-on-error", "-d", name], stdin=dump, capture_output=True)
            if proc.returncode != 0:
                raise Failed(f"{name}: pg_restore exit {proc.returncode}: {said(proc)}")
            proc = tool(
                ["psql", "-U", "postgres", "-d", name, "-At", "-c", COUNTS], capture_output=True
            )
            if proc.returncode != 0:
                raise Failed(f"{name}: the count query failed: {said(proc)}")
            loaded = parse_counts(proc.stdout.decode("utf-8", "replace"))
            compare(name, loaded, recorded)
            total["tables"] += len(loaded)
            total["rows"] += sum(loaded.values())
            total["recorded_rows"] += sum(recorded.values())
        return total
    except subprocess.TimeoutExpired:
        raise Failed(f"not finished within {limits['timeout_s']} s") from None
    finally:
        for _, dump, _ in dumps:
            dump.close()
        if not teardown(scratch):
            print(
                "hnx-export-watch: the throwaway container or folder was NOT removed",
                file=sys.stderr,
            )


def load(cfg, at):
    state = read_json(cfg["state"]) or {}
    item = due(cfg, state, at)
    if item is None:
        print("hnx-export-watch: no load is due")
        return 0
    entry = dict(state.get(item["name"], {}))
    entry["at"] = at
    try:
        counts = load_one(item, cfg["scratch"])
    except Failed as exc:
        entry.update(result="failed", verdict="failed", verdict_at=at, reason=str(exc))
        entry.update(tables=0, rows=0, recorded_rows=0)
        code = 4
    except Exception as exc:  # whatever else stopped it, an older "ok" must not stand as today's
        entry.update(result="unmeasured", reason=f"{type(exc).__name__}: {exc}"[:300])
        code = 3
    else:
        entry.update(result="ok", verdict="ok", verdict_at=at, reason="", **counts)
        code = 0
    state[item["name"]] = entry
    write_atomic(cfg["state"], json.dumps(state, indent=2, sort_keys=True) + "\n", 0o600)
    print(
        f"hnx-export-watch: {item['name']}: {entry['result']}: "
        + (
            entry["reason"]
            or f"{entry['tables']} tables, {entry['rows']} rows ({entry['recorded_rows']} recorded at export)"
        ),
        file=sys.stderr if code else sys.stdout,
    )
    return code


def _stop(signum, frame):
    raise OSError(f"stopped by signal {signum}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Report and load-test application exports.")
    ap.add_argument("--config", required=True)
    ap.add_argument("command", choices=("report", "load"))
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"hnx-export-watch: {exc}", file=sys.stderr)
        return 2
    code = 0
    if args.command == "load":
        signal.signal(signal.SIGTERM, _stop)
        os.makedirs(os.path.dirname(cfg["state"]), mode=0o700, exist_ok=True)
        with open(cfg["state"] + ".lock", "w", encoding="utf-8") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("hnx-export-watch: a load is already running", file=sys.stderr)
                return 3
            code = load(cfg, time.time())
    report(cfg, time.time())
    return code


if __name__ == "__main__":
    sys.exit(main())
