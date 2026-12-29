# SPDX-License-Identifier: Apache-2.0
"""One restore drill of kind ``service`` (ADR-0042 decision 3), and its record.

:func:`run` restores the newest dump of each ``recovery`` entry of a registry row into a fresh
instance, with the image digest that wrote it, compares the restored data's fingerprint with the
one the dump's manifest holds, waits for the service, runs the capability's suite against the
rendered target, checks the time against the row's ``rto`` and tears the instance down.  Where the
current pin is given and differs from the writing digest, it then does the same with the current
pin (ADR-0042 decision 10).  What starts, restores and tears down is the caller's
(:class:`Instance`): nothing here contacts a host.

Two outcomes are neither a plain pass nor a plain failure, and the record's ``outcome`` names
them.  ``not-proven``: the manifest does not say which image wrote the dump, so nothing shows that
the writing code restores it.  ``image-gone``: an image the restore needs can no longer be pulled.

Where a second restore follows, the record of the first is handed to the caller before it starts,
with ``current_pin`` ``pending``, so that a drill that dies in the second leaves it behind.  That
record is never ``verified`` and sets no ``last_verified``; ``writing_verified`` is the time of a
first restore that passed.  The record :func:`run` returns replaces it.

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
    "image-gone": "the image that wrote the dump can no longer be pulled",
    "current-image-gone": "the image of the current pin can no longer be pulled",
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


class ImageGone(Exception):
    """:meth:`Instance.start` raises this when a registry no longer holds an image."""


class Failed(Exception):
    """A verdict: ``reason`` is one of :data:`REASONS`."""

    def __init__(self, reason: str) -> None:
        super().__init__(REASONS[reason])
        self.reason = reason


@dataclass(frozen=True)
class Dump:
    name: str
    path: Path
    #: ``sha256:...`` of the image that wrote it, None when the manifest does not say
    digest: str | None
    fingerprint: Mapping[str, int] | None


@dataclass(frozen=True)
class DumpSet:
    """The dumps one export job wrote in one run."""

    created: str
    engine: str
    files: tuple[Dump, ...]

    @property
    def digest(self) -> str | None:
        """The one image that wrote every file, None when that is not known."""
        found = {f.digest for f in self.files}
        return found.pop() if len(found) == 1 else None


class Instance(Protocol):
    """The throw-away instance; each method raises when its command fails.

    With a current pin the drill may start it a second time after :meth:`teardown`, so the
    teardown removes what the instance made and leaves the dumps readable."""

    def start(self, digests: Mapping[str, str]) -> None:
        """Start the empty data engines, each with ``{entry: image digest}``; raise
        :class:`ImageGone` when an image cannot be pulled."""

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
                digest = None  # not proven, which run() says
            files.append(Dump(name, path, digest, facts.get("fingerprint")))
    except (OSError, ValueError):
        raise Failed("no-dump") from None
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
    current: Mapping[str, str] | None = None,
    say: Callable[[str], None] = lambda _line: None,
    keep: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Drill the row whose ``recovery`` block is ``entries`` and return its record.

    ``render`` gives the drill's target (:func:`homelabnext.recovery.drill_target.render`) and
    runs first; ``dumps_of(app, job)`` gives the newest dumps of an export job; ``clock`` counts
    seconds; ``now`` is the time the record carries; ``current`` is ``{entry: image digest}`` of
    what is pinned today; ``keep`` saves the first restore's record before a second one starts
    (as :func:`save` does), and its failing is said, not raised.  ``rto`` and ``duration`` are
    those of the restore with the writing digest.  A dump with no recorded digest is restored with
    the current pin, when there is one, and is not proven however well that goes; what fails in it
    is a failure."""
    failures: list[str] = []
    notes: list[str] = []
    snapshot = suite = None
    match: bool | None = None
    duration = None
    unproven = False
    current_pin: str | None = None

    def step(reason: str, call: Callable[[], Any], gone: str = "image-gone") -> Any:
        try:
            return call()
        except Failed:
            raise
        except ImageGone:
            raise Failed(gone) from None
        except Refused as exc:
            notes.extend(exc.problems)  # names from the target, never data
            raise Failed("target-refused") from None
        except Exception as exc:  # the text may quote dumped data: the class name only
            say(f"{reason}: {type(exc).__name__}")
            raise Failed(reason) from None

    def attempt(
        digests: Mapping[str, str],
        sets: Mapping[str, DumpSet],
        target: Rendered,
        rto: float | None,
        gone: str,
    ) -> tuple[list[str], int]:
        """One instance from start to teardown: ``(failure reasons, seconds taken)``."""
        nonlocal match
        found: list[str] = []
        took = None
        began = clock()
        try:
            try:
                step("start-failed", lambda: instance.start(digests), gone)
                for name, dumpset in sets.items():
                    step("restore-failed", lambda n=name, s=dumpset: instance.restore(n, s), gone)
                for name, dumpset in sets.items():
                    for dump in dumpset.files:
                        if dump.fingerprint is None:
                            continue
                        got = step(
                            "restore-failed",
                            lambda n=name, d=dump: instance.fingerprint(n, d),
                            gone,
                        )
                        if dict(got) != dict(dump.fingerprint):
                            match = False
                            raise Failed("fingerprint-mismatch")
                match = match is not False
                step("unhealthy", instance.serve, gone)
                if step("suite-failed", lambda: instance.suite(target), gone) is not True:
                    raise Failed("suite-failed")
                took = round(clock() - began)
                if rto is not None and clock() - began > rto:
                    raise Failed("rto-exceeded")
            finally:
                if took is None:
                    took = round(clock() - began)
                try:
                    left = instance.teardown()
                except Exception as exc:
                    say(f"teardown-failed: {type(exc).__name__}")
                    left = ["unknown"]
                if left:
                    found.append("teardown-failed")
        except Failed as exc:
            found.insert(0, exc.reason)
        return found, took

    def made() -> dict[str, Any]:
        """The record of what is known now."""
        at = now.strftime(_FMT)
        record: dict[str, Any] = {
            "kind": "service",
            "snapshot": snapshot,
            "verified": not failures and not unproven and current_pin != "pending",
            "suite": suite,
            "fingerprint_match": match,
            "duration": duration,
        }
        if current_pin:
            record["current_pin"] = current_pin
        if failures:
            record["last_failure"] = at
            sentences = [f"{r}: {REASONS[r]}" for r in failures]
            if current_pin == "failed":
                sentences.append("the restore with the current pin failed")
            record["failure"] = "; ".join(sentences)
            if any(r.endswith("image-gone") for r in failures):
                record["outcome"] = "image-gone"
        elif unproven:
            record["outcome"] = "not-proven"
            record["last_not_proven"] = at
            record["not_proven"] = f"no-digest: {REASONS['no-digest']}"
        elif current_pin == "pending":
            record["writing_verified"] = at
        else:
            record["last_verified"] = at
        return record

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
        pins = dict(current or {})
        written = {name: s.digest for name, s in sets.items()}
        unproven = None in written.values()
        first = {name: digest or pins.get(name) for name, digest in written.items()}
        # what a second restore, with the current pin, would start
        upgrade = {name: pins.get(name, digest) for name, digest in first.items()}
        if pins:
            current_pin = "not-tried"
        if all(first.values()):
            gone = "current-image-gone" if unproven else "image-gone"
            found, duration = attempt(first, sets, target, rto, gone)
            failures.extend(found)
            if pins and not unproven and upgrade == first:
                current_pin = "same"
            # a writing image that is gone leaves the current pin as the only way back: try it
            elif pins and upgrade != first and found in ([], ["image-gone"]):
                current_pin = "pending"
                if keep is not None:
                    try:
                        keep(made())
                    except Exception as exc:  # the second restore is still worth running
                        say(f"record-not-kept: {type(exc).__name__}")
                again, _ = attempt(upgrade, sets, target, None, "current-image-gone")
                failures.extend(r for r in again if r not in failures)
                current_pin = "failed" if again else "restored"
    except Failed as exc:
        failures.insert(0, exc.reason)

    if failures:
        for note in notes:
            say(f"target-refused: {note}")
    return made()


def save(path: Path, row: str, record: Mapping[str, Any]) -> None:
    """Put ``record`` at ``services.<row>.service`` of the drill records file, keeping every other
    mapping and the last verified time of a row that now fails.  A drill that proved nothing, or has
    not finished (``current_pin`` ``pending``), also keeps the last failure, which it has not
    answered.  An export record the image drill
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
        kept = ["last_verified"]
        if record.get("outcome") == "not-proven" or record.get("current_pin") == "pending":
            kept += ["last_failure", "failure"]
        for key in kept:
            if isinstance(previous, dict) and key in previous:
                merged.setdefault(key, previous[key])
        services[row] = {**entry, "service": merged}
        atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
