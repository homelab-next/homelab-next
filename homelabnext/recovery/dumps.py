# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery dumps check``: is there a dump behind each row's ``recovery`` entry, young enough.

The entries come from the registry (rows with ``recovery``) and the facts from the export manifests
handed in (``manifest.json`` of ``hnx-export-run``), files or folders of ``*.json``, one per guest and
application.  Nothing is fetched over the network.  An entry is tied to a manifest only by what it
declares, ``dump: {app, job}`` (service schema 2.20), never by a likeness of names.  A manifest
does not name its guest: ``HOST=PATH`` says which registry host the files at PATH came from, which
rows on different hosts naming one ``{app, job}`` need.  One state each:

* **ok**: the job's last run wrote dumps and they are younger than ``rpo``;
* **too-old**: older than ``rpo``, or the last run failed to take them again;
* **missing**: the application's manifest has no such job, or the job holds no dump;
* **wrong-method**: the job kind that wrote it does not fit ``method``;
* **not-judged**: nothing declared, no manifest handed in, two for one application, entries that
  cannot be told apart, or a time in the future.

Exit 0 when every entry is ok, 1 when one is not (not-judged included: it is never green), 2 on a
usage error or an unreadable file.  A manifest is written where an application's container may
write, so it is read with a size cap and every type is checked.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ..registry import model
from .drills import _ts, _utcnow, parse_duration

SCHEMA = "homelabnext.compose-app.export/1"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
MANIFEST_CAP = 8 << 20
#: how far ahead of this clock a manifest's time may be and still be believed
SLACK = datetime.timedelta(hours=1)
#: job kind of the export runner -> the methods it can be.  A ``tree`` job is a file copy; the
#: manifest does not say what was done to make it consistent, so it fits each file-based method.
METHODS = {
    "postgres": frozenset({"pg-dump"}),
    "mysql": frozenset({"mysql-dump"}),
    "sqlite": frozenset({"sqlite-backup"}),
    "tree": frozenset(
        {"record-tree", "quiesced-files", "search-snapshot", "kv-snapshot", "lake-snapshot"}
    ),
}


def entries(registry: model.Registry) -> list[tuple[model.Service, str, dict]]:
    """``(row, entry name, entry)`` for every ``recovery`` entry, non-primary rows included (a
    retiring row still holds data)."""
    rows = {**registry.services, **registry.non_primary}
    return [
        (rows[r], name, entry)
        for r in sorted(rows)
        for name, entry in sorted((rows[r].recovery or {}).items())
    ]


def claims(registry: model.Registry) -> dict[tuple[str, str], list[str]]:
    """``{(app, job): [host of each entry naming it]}``: more than one is a shared declaration."""
    out: dict[tuple[str, str], list[str]] = {}
    for row, _, entry in entries(registry):
        if dump := entry.get("dump"):
            out.setdefault((dump["app"], dump["job"]), []).append(row.host)
    return out


def _require(ok: bool, what: str) -> None:
    if not ok:
        raise ValueError(what)


def read_manifest(path: Path) -> dict:
    """The manifest at ``path``, types checked; :class:`ValueError` or :class:`OSError` if not one."""
    # non-blocking and fstat first: a FIFO or a device planted in the folder must not hang the check
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        _require(stat.S_ISREG(os.fstat(fh.fileno()).st_mode), "not a regular file")
        raw = fh.read(MANIFEST_CAP + 1)
    _require(len(raw) <= MANIFEST_CAP, f"larger than {MANIFEST_CAP} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except RecursionError:
        raise ValueError("nested too deeply") from None
    _require(isinstance(doc, dict) and doc.get("schema") == SCHEMA, f"not a {SCHEMA} manifest")
    app, jobs = doc.get("app"), doc.get("jobs")
    _require(isinstance(app, str) and bool(NAME.match(app)), "app is not a plain name")
    _require(_ts(doc.get("created")) is not None, "created is not YYYY-MM-DDTHH:MM:SSZ")
    _require(isinstance(jobs, dict), "jobs is not a mapping")
    for job in jobs.values():
        _require(isinstance(job, dict) and isinstance(job.get("engine"), str), "a job is malformed")
        files = job.get("files")
        _require(
            isinstance(files, list) and all(isinstance(f, str) for f in files),
            "a job's files is not a list of names",
        )
        _require(isinstance(job.get("stale", False), bool), "a job's stale is not true or false")
        dumped = job.get("dumps", {})
        _require(
            isinstance(dumped, dict)
            and all(
                isinstance(d, dict) and isinstance(d.get("fingerprint", {}), dict)
                for d in dumped.values()
            ),
            "a job's dumps is not a mapping of records",
        )
    images = doc.get("images", {})
    _require(
        isinstance(images, dict) and all(isinstance(v, str) for v in images.values()),
        "images is not a mapping of names",
    )
    return doc


def load_manifests(
    given: Iterable[tuple[str | None, Path]],
) -> tuple[dict[str, list[tuple[str | None, dict]]], list[str]]:
    """``({app: [(host or None, manifest), ...]}, [error, ...])`` of files and of every ``*.json``
    under folders."""
    found: dict[str, list[tuple[str | None, dict]]] = {}
    errors: list[str] = []
    for host, top in given:
        for path in sorted(top.rglob("*.json")) if top.is_dir() else [top]:
            try:
                doc = read_manifest(path)
            except (OSError, ValueError) as exc:
                errors.append(f"{str(path)!r}: {str(exc)[:160]!r}")
                continue
            found.setdefault(doc["app"], []).append((host, doc))
    return found, errors


def parse_given(args: Iterable[str], hosts: Iterable[str]) -> list[tuple[str | None, Path]]:
    """Each ``PATH`` or ``HOST=PATH``; an argument that is itself a path is taken as one."""
    out: list[tuple[str | None, Path]] = []
    for arg in args:
        host, sep, rest = arg.partition("=")
        named = not Path(arg).exists() and sep and host in hosts
        # an empty path would be the current folder: an unset variable must not choose what is read
        if not (rest if named else arg):
            raise OSError(f"empty path in {arg!r}")
        out.append((host, Path(rest)) if named else (None, Path(arg)))
    missing = [str(p) for _, p in out if not p.exists()]
    if missing:
        raise OSError(f"no such file or folder (HOST= takes a registry host): {', '.join(missing)}")
    return out


def _holds_no_dump(name: str, job: dict) -> str | None:
    """Why what the manifest lists is no dump of the job, or None."""
    files = job["files"]
    if not files or not all(NAME.match(f) for f in files):
        return "holds no dump"
    engine = job["engine"]
    wanted = {
        "postgres": [f for f in files if f.endswith(".dump")],
        "mysql": [f for f in files if f == "all-databases.sql"],
        "tree": [f for f in files if f == f"{name}.tar.gz"],
    }.get(engine, files)
    if not wanted:
        return f"lists no file that can be the {engine} dump"
    records = [job.get("dumps", {}).get(f, {}) for f in wanted]
    if any(r.get("size") == 0 for r in records):
        return "records a dump of size 0"
    # one empty database beside others is normal; no table in any of them proves nothing
    prints = [r["fingerprint"] for r in records if "fingerprint" in r]
    if prints and not any(prints):
        return "recorded no table in any dump"
    return None


def _image_note(row: model.Service, service: str | None, images: dict) -> str | None:
    """The note when the product's image in the manifest is not the row's version."""
    ref = images.get(service) if service else None
    if ref is None or not row.version:
        return None
    name = ref.split("@", 1)[0].rsplit("/", 1)[-1]
    tag = name.partition(":")[2].removeprefix("v")
    if not tag or tag == row.version or tag.startswith(row.version + "-"):
        return None
    return f"written with image tag {tag[:64]!r}, the row is at {row.version}"


def judge(
    entry: dict,
    host: str,
    claimed: dict[tuple[str, str], list[str]],
    manifests: dict[str, list[tuple[str | None, dict]]],
    now: datetime.datetime,
) -> tuple[str, str, dict | None]:
    """``(state, why, manifest judged)`` of one ``recovery`` entry."""
    dump = entry.get("dump")
    if not dump:
        return "not-judged", "the entry names no export job (dump: {app, job})", None
    app, name = dump["app"], dump["job"]
    sharing = claimed[app, name]
    if sharing.count(host) > 1:
        return (
            "not-judged",
            f"two entries on {host} name {app}/{name}: cannot tell them apart",
            None,
        )
    all_of_app = manifests.get(app, [])
    have = [d for h, d in all_of_app if h == host]
    if not have and len(sharing) == 1:
        have = [d for h, d in all_of_app if h is None]
    if not have:
        if len(sharing) > 1:
            why = f"rows on several hosts name {app}/{name}: hand in {host}=PATH"
        else:
            why = f"no manifest of {app} was handed in"
        return "not-judged", why, None
    if len(have) > 1:
        return (
            "not-judged",
            f"{len(have)} manifests of {app}: hand in the one of the row's guest",
            None,
        )
    doc = have[0]
    # the same file, a link to it or a copy: one manifest cannot be two hosts'
    if any(h not in (None, host) and d == doc for h, d in all_of_app):
        return "not-judged", f"one manifest of {app} was handed in for two hosts", None
    job = doc["jobs"].get(name)
    if job is None:
        return "missing", f"the manifest of {app} has no job {name}", doc
    method, engine = entry["method"], job["engine"]
    if method not in METHODS.get(engine, ()):
        return "wrong-method", f"job {name} is {engine[:32]!r}, which is not {method}", doc
    if why := _holds_no_dump(name, job):
        return "missing", f"job {name} {why}", doc
    if job.get("stale"):
        return (
            "too-old",
            "the last run did not take it again; the manifest does not say how old the copy is",
            doc,
        )
    created = _ts(doc["created"])
    if created > now + SLACK:
        return "not-judged", f"the manifest is from the future ({doc['created']})", doc
    hours = max((now - created).total_seconds() / 3600, 0)
    if now - created > parse_duration(entry["rpo"]):
        return "too-old", f"{hours:.0f} h old (rpo {entry['rpo']})", doc
    return "ok", f"{hours:.0f} h old (rpo {entry['rpo']})", doc


def check(
    registry: model.Registry,
    manifests: dict[str, list[tuple[str | None, dict]]],
    now: datetime.datetime,
) -> list[dict[str, Any]]:
    """One ``{row, entry, state, why, notes}`` per ``recovery`` entry of the registry."""
    out = []
    claimed = claims(registry)
    for row, name, entry in entries(registry):
        state, why, doc = judge(entry, row.host, claimed, manifests, now)
        note = doc and _image_note(row, entry["dump"].get("image"), doc.get("images", {}))
        out.append(
            {
                "row": row.name,
                "entry": name,
                "state": state,
                "why": why,
                "notes": [note] if note else [],
            }
        )
    return out


def main(
    argv: list[str] | None = None,
    clock: Callable[[], datetime.datetime] = _utcnow,
) -> int:
    ap = argparse.ArgumentParser(prog="hnx recovery dumps", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="judge the dumps against the registry's recovery blocks")
    c.add_argument("--registry", required=True, type=Path)
    c.add_argument(
        "--manifests",
        nargs="+",
        action="extend",
        default=[],
        metavar="[HOST=]PATH",
        help="manifest files, or folders of *.json; HOST= names the registry host they came from",
    )
    c.add_argument("--json", action="store_true")
    c.add_argument("--now", help="the evaluation time (YYYY-MM-DDTHH:MM:SSZ), for a replay")
    args = ap.parse_args(argv)
    try:
        now = _ts(args.now) if args.now else clock()
        if now is None:
            raise ValueError("--now is YYYY-MM-DDTHH:MM:SSZ")
        registry = model.load(args.registry)
        given = parse_given(args.manifests, registry.hosts)
        manifests, errors = load_manifests(given)
        rows = check(registry, manifests, now)
    except (OSError, ValueError, OverflowError, model.RegistryError) as exc:
        print(f"hnx recovery dumps: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"hnx recovery dumps: unreadable manifest {error}", file=sys.stderr)
    failing = sum(r["state"] != "ok" for r in rows)
    # a registry with no entry has nothing to judge, which is not the same as all good
    ok = bool(rows) and not failing and not errors
    if args.json:
        print(json.dumps({"ok": ok, "entries": rows, "errors": errors}, indent=2))
    else:
        for r in rows:
            notes = "".join(f"; note: {n}" for n in r["notes"])
            print(f"{r['state'].upper():12}  {r['row']}/{r['entry']}: {r['why']}{notes}")
        if not rows:
            print("NOT-JUDGED    the registry has no recovery entry")
        print(
            f"recovery dumps: {'ok' if ok else 'FAIL'} ({len(rows)} entries, {failing} not ok, "
            f"{len(errors)} unreadable)"
        )
    return 2 if errors else 0 if ok else 1
