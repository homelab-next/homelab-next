# SPDX-License-Identifier: Apache-2.0
"""One restore drill of kind ``service`` (ADR-0042 decision 3), and its record.

:func:`run` restores the newest dump of each ``recovery`` entry of a registry row into a fresh
instance, with the image digest that wrote it, compares the restored data's fingerprint with the
one the dump's manifest holds, waits for the service, runs the capability's suite against the
rendered target, checks the time against the row's ``rto`` and tears the instance down.  What
starts, restores and tears down is the caller's (:class:`Instance`): nothing here contacts a host.

A record and a failure hold reason words from :data:`REASONS` and error class names only.  What
a command printed or raised is never copied: it may quote the dumped data.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..state import atomic_write_text, file_lock
from . import dumps
from .drill_target import Refused, Rendered
from .drills import _FMT, parse_duration

REASONS = {
    "target-refused": "the drill's target was refused; nothing was started",
    "no-dump": "no usable dump of every recovery entry of the row",
    "dump-corrupt": "a dump does not match the checksum recorded when it was taken",
    "no-digest": "the manifest does not say which image wrote the dump",
    "no-fingerprint": "no fingerprint was recorded at dump time, so the restore cannot be judged",
    "start-failed": "the drill instance did not start",
    "restore-failed": "the dump did not restore",
    "fingerprint-mismatch": "the restored data differs from what was dumped",
    "unhealthy": "the restored service did not become healthy",
    "suite-failed": "the capability's suite did not pass",
    "rto-exceeded": "the drill took longer than the row's rto",
    "teardown-failed": "the teardown failed or left something behind",
}
#: files of an engine job that hold no rows, so no fingerprint
NO_ROWS = frozenset({"globals.sql"})


class Failed(Exception):
    """A verdict: ``reason`` is one of :data:`REASONS`."""

    def __init__(self, reason: str) -> None:
        super().__init__(REASONS[reason])
        self.reason = reason


@dataclass(frozen=True)
class Dump:
    name: str
    path: Path
    #: ``sha256:...`` of the image that wrote it
    digest: str
    fingerprint: Mapping[str, int] | None


@dataclass(frozen=True)
class DumpSet:
    """The dumps one export job wrote in one run."""

    created: str
    engine: str
    files: tuple[Dump, ...]

    @property
    def digest(self) -> str:
        return self.files[0].digest


class Instance(Protocol):
    """The throw-away instance; each method raises when its command fails."""

    def start(self, digests: Mapping[str, str]) -> None:
        """Start the empty data engines, each with ``{entry: image digest}``."""

    def restore(self, entry: str, dumps: DumpSet) -> None: ...

    def fingerprint(self, entry: str, dump: Dump) -> Mapping[str, int]:
        """What the restored data holds, counted as at dump time."""

    def serve(self) -> None:
        """Start the service on the restored data and wait until it is healthy."""

    def suite(self, target: Rendered) -> bool:
        """Run the capability's suite against ``target``; True when it passed."""

    def teardown(self) -> list[str]:
        """Remove everything the drill made; return what is still there."""


def _sha256(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise OSError("not a regular file")
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _listing(folder: Path) -> dict[str, str]:
    lines = (folder / "listing.sha256").read_text(encoding="utf-8").splitlines()
    return {rel: digest for digest, _, rel in (ln.partition("  ") for ln in lines)}


def read_dumps(folder: Path, app: str, job: str) -> DumpSet:
    """The dumps of ``job`` in one export folder of ``app``, checksums verified."""
    try:
        doc = dumps.read_manifest(folder / "manifest.json")
        found = doc["jobs"].get(job)
        if doc["app"] != app or found is None or found.get("stale"):
            raise Failed("no-dump")
        names = found["files"]
        if not names or not all(dumps.NAME.match(n) for n in names) or not dumps.NAME.match(job):
            raise Failed("no-dump")
        listing = _listing(folder)
        files = []
        for name in names:
            path = folder / job / name
            if listing.get(f"{job}/{name}") != _sha256(path):
                raise Failed("dump-corrupt")
            facts = found.get("dumps", {}).get(name, {})
            digest = facts.get("image_digest")
            if not (isinstance(digest, str) and digest.startswith("sha256:")):
                raise Failed("no-digest")
            files.append(Dump(name, path, digest, facts.get("fingerprint")))
    except (OSError, ValueError):
        raise Failed("no-dump") from None
    if len({f.digest for f in files}) != 1:
        raise Failed("no-digest")
    if not any(f.fingerprint for f in files) or any(
        f.fingerprint is None and f.name not in NO_ROWS for f in files
    ):
        raise Failed("no-fingerprint")
    return DumpSet(doc["created"], found["engine"], tuple(files))


def newest(folders: list[Path], app: str, job: str) -> DumpSet:
    """The newest of the export folders of ``app``; a newer one that is unusable is not skipped."""
    stamped = []
    for folder in folders:
        try:
            stamped.append((dumps.read_manifest(folder / "manifest.json")["created"], folder))
        except (OSError, ValueError):
            raise Failed("no-dump") from None
    if not stamped:
        raise Failed("no-dump")
    return read_dumps(max(stamped)[1], app, job)


def run(
    entries: Mapping[str, Mapping[str, Any]],
    *,
    render: Callable[[], Rendered],
    dumps_of: Callable[[str, str], DumpSet],
    instance: Instance,
    clock: Callable[[], float],
    now: datetime.datetime,
    say: Callable[[str], None] = lambda _line: None,
) -> dict[str, Any]:
    """Drill the row whose ``recovery`` block is ``entries`` and return its record.

    ``render`` gives the drill's target (:func:`homelabnext.recovery.drill_target.render`) and
    runs first; ``dumps_of(app, job)`` gives the newest dumps of an export job; ``clock`` counts
    seconds; ``now`` is the time the record carries."""
    failures: list[str] = []
    notes: list[str] = []
    snapshot = suite = None
    match: bool | None = None
    duration = None
    started_at = None

    def step(reason: str, call: Callable[[], Any]) -> Any:
        try:
            return call()
        except Failed:
            raise
        except Refused as exc:
            notes.extend(exc.problems)  # names from the target, never data
            raise Failed("target-refused") from None
        except Exception as exc:  # the text may quote dumped data: the class name only
            say(f"{reason}: {type(exc).__name__}")
            raise Failed(reason) from None

    try:
        target = step("target-refused", render)
        suite = target.capability
        if not entries or not all(e.get("dump") for e in entries.values()):
            raise Failed("no-dump")
        sets = {
            name: step("no-dump", lambda e=e: dumps_of(e["dump"]["app"], e["dump"]["job"]))
            for name, e in sorted(entries.items())
        }
        snapshot = min(s.created for s in sets.values())
        rto = min(parse_duration(e["rto"]) for e in entries.values()).total_seconds()
        started_at = clock()
        try:
            step("start-failed", lambda: instance.start({n: s.digest for n, s in sets.items()}))
            for name, dumpset in sets.items():
                step("restore-failed", lambda n=name, s=dumpset: instance.restore(n, s))
            for name, dumpset in sets.items():
                for dump in dumpset.files:
                    if dump.fingerprint is None:
                        continue
                    got = step("restore-failed", lambda n=name, d=dump: instance.fingerprint(n, d))
                    if dict(got) != dict(dump.fingerprint):
                        match = False
                        raise Failed("fingerprint-mismatch")
            match = True
            step("unhealthy", instance.serve)
            if step("suite-failed", lambda: instance.suite(target)) is not True:
                raise Failed("suite-failed")
            duration = round(clock() - started_at)
            if clock() - started_at > rto:
                raise Failed("rto-exceeded")
        finally:
            if duration is None:
                duration = round(clock() - started_at)
            try:
                left = instance.teardown()
            except Exception as exc:
                say(f"teardown-failed: {type(exc).__name__}")
                left = ["unknown"]
            if left:
                failures.append("teardown-failed")
    except Failed as exc:
        failures.insert(0, exc.reason)

    at = now.strftime(_FMT)
    record: dict[str, Any] = {
        "kind": "service",
        "snapshot": snapshot,
        "verified": not failures,
        "suite": suite,
        "fingerprint_match": match,
        "duration": duration,
    }
    if failures:
        record["last_failure"] = at
        record["failure"] = "; ".join(f"{r}: {REASONS[r]}" for r in failures)
        for note in notes:
            say(f"target-refused: {note}")
    else:
        record["last_verified"] = at
    return record


def save(path: Path, row: str, record: Mapping[str, Any]) -> None:
    """Put ``record`` at ``services.<row>.service`` of the drill records file, keeping every other
    mapping and the last verified time of a row that now fails.  An export record the image drill
    keeps under the same name stays beside it.  A file that is not a records file is left alone."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # held from the read to the replace: a writer beside this one would otherwise lose a record
    with file_lock(path.with_name(f"{path.name}.lock"), timeout=60):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            doc = {}
        if not isinstance(doc, dict):
            raise ValueError(f"{path}: not a drill records file")
        services = doc.setdefault("services", {})
        guests = doc.setdefault("guests", {})
        if not isinstance(services, dict) or not isinstance(guests, dict):
            raise ValueError(f"{path}: not a drill records file")
        entry = services.get(row, {})
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: the record of {row} is not a mapping")
        previous = entry.get("service")
        merged = dict(record)
        if isinstance(previous, dict) and "last_verified" in previous:
            merged.setdefault("last_verified", previous["last_verified"])
        services[row] = {**entry, "service": merged}
        atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
