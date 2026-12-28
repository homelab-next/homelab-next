# SPDX-License-Identifier: Apache-2.0
"""The run records folders as a whole (ADR-0068 decision 10): removing those past retention, and
those that hold a purged value.

Everything is done through the records directory's descriptor and by a folder's exact name: a
name that is a link is never followed, and nothing below a folder but its own plain files is
touched.  A folder is removed only under its lock, so never under a helper's hands.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.state import StateLockBusy
from homelabnext.state.store import _bounded_flock

from .errors import AgentError

#: the name of a run's folder
RUN_ID = re.compile(r"[0-9a-f]{32}")
OUTCOME = "outcome.json"
PACK = "pack.json"
#: how long a run's records are kept when the deploy says nothing
KEEP_DAYS = 30
#: the most folders past retention one call removes
RETIRE_LIMIT = 20
#: the most bytes of a record read to look for a value
_MAX_RECORD = 4 * 1024 * 1024
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextlib.contextmanager
def _open(records: str) -> Iterator[int]:
    fd = os.open(records, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def _folders(records_fd: int) -> list[str]:
    """The names of the run folders: real directories, no link."""
    out = []
    for name in os.listdir(records_fd):
        if RUN_ID.fullmatch(name):
            with contextlib.suppress(FileNotFoundError):
                if stat.S_ISDIR(os.lstat(name, dir_fd=records_fd).st_mode):
                    out.append(name)
    return sorted(out)


def _remove(records_fd: int, name: str, wanted: Callable[[int], bool] | None = None) -> bool:
    """Remove one folder and its files, its pack and then its outcome last, so that a removal cut
    short is still found by a purge.  ``wanted`` is asked again under the folder's lock.
    :class:`StateLockBusy` when a helper holds it, :class:`OSError` when it holds anything but
    files."""
    fd = os.open(name, _DIR, dir_fd=records_fd)
    try:
        _bounded_flock(fd, name, 0)
        if wanted is not None and not wanted(fd):
            return False
        files = os.listdir(fd)
        if any(stat.S_ISDIR(os.lstat(f, dir_fd=fd).st_mode) for f in files):
            raise OSError(f"the run folder {name} holds a directory")
        for f in sorted(files, key=lambda f: (f == OUTCOME, f == PACK, f)):
            os.unlink(f, dir_fd=fd)  # a link is removed, never its target
        os.rmdir(name, dir_fd=records_fd)
        return True
    finally:
        os.close(fd)


@dataclass
class Retired:
    """What one retention call did."""

    removed: list[str] = field(default_factory=list)
    unreported: int = 0  # of the removed, those that had no outcome
    failed: list[str] = field(default_factory=list)
    left_over: int = 0  # past retention, not tried because of the limit


def _age(folder_fd: int) -> tuple[float, bool]:
    """``(when the newest file of a folder was written, it has no outcome)``; an empty folder
    has its own time."""
    files = os.listdir(folder_fd)
    newest = max(
        (os.lstat(f, dir_fd=folder_fd).st_mtime for f in files),
        default=os.fstat(folder_fd).st_mtime,
    )
    return newest, OUTCOME not in files


def retire(records: str, *, keep_days: int, now: datetime) -> Retired:
    """Remove at most :data:`RETIRE_LIMIT` folders older than ``keep_days``, oldest first,
    whatever their state: no record is kept longer.  One that cannot be removed does not count,
    is named, and is tried again."""
    before = (now - timedelta(days=keep_days)).timestamp()
    done = Retired()
    with _open(records) as fd:
        old = []
        for name in _folders(fd):
            try:
                folder = os.open(name, _DIR, dir_fd=fd)
                try:
                    newest, unreported = _age(folder)
                finally:
                    os.close(folder)
            except OSError:
                done.failed.append(name)
                continue
            if newest < before:
                old.append((newest, name, unreported))
        for _, name, unreported in sorted(old):
            if len(done.removed) >= RETIRE_LIMIT:
                done.left_over += 1
                continue
            try:
                if not _remove(fd, name, lambda f: _age(f)[0] < before):
                    continue
            except (OSError, StateLockBusy):
                done.failed.append(name)
            else:
                done.removed.append(name)
                done.unreported += unreported
    return done


def retire_and_say(command: str, records: str, keep_days: int, now: datetime) -> None:
    """:func:`retire` after another command's own work: what it did and could not do goes to
    stderr, and nothing of it changes that command's result."""
    try:
        done = retire(records, keep_days=keep_days, now=now)
    except Exception as exc:  # the command's work is done: retention is tried again next time
        print(f"{command}: retention failed: {type(exc).__name__}", file=sys.stderr)
        return
    if done.unreported:
        print(
            f"{command}: removed {done.unreported} old run folders that had no outcome",
            file=sys.stderr,
        )
    if done.failed:
        print(f"{command}: old run folders that stay: {', '.join(done.failed)}", file=sys.stderr)


def keep_days(text: str) -> int:
    days = int(text)
    if days < 1:
        raise argparse.ArgumentTypeError("at least 1")
    return days


def main(argv: list[str], *, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> int:
    """``hnx agent run retire``: exit 0 done, 1 the records directory could not be read or a
    folder past retention could not be removed, 2 a usage error."""
    ap = argparse.ArgumentParser(
        prog="hnx agent run retire",
        description=f"Remove run folders older than --keep-days, at most {RETIRE_LIMIT} a call.",
    )
    ap.add_argument("--records", required=True, help="the run records directory")
    ap.add_argument("--keep-days", type=keep_days, default=KEEP_DAYS, help="retention")
    args = ap.parse_args(argv)
    try:
        done = retire(args.records, keep_days=args.keep_days, now=now())
    except OSError as exc:
        print(f"hnx agent run retire: {exc}", file=sys.stderr)
        return 1
    out = {
        "removed": len(done.removed),
        "without_outcome": done.unreported,
        "left_over": done.left_over,
        "failed": [os.path.join(os.path.abspath(args.records), n) for n in done.failed],
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 1 if done.failed else 0


def _read(folder_fd: int, name: str) -> str | None:
    """A plain file's text, or None when it cannot be read whole."""
    try:
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
        with os.fdopen(f, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return None
            data = fh.read(_MAX_RECORD + 1)
    except OSError:
        return None
    return None if len(data) > _MAX_RECORD else data.decode("utf-8", "replace")


def _json(text: str | None) -> Any:
    try:
        return None if text is None else json.loads(text)
    except (ValueError, RecursionError):
        return None


def _holds(doc: Any, needles: set[str], digest: str | None) -> bool:
    todo = [doc]
    while todo:
        node = todo.pop()
        if isinstance(node, str):
            if node == digest or any(n in node for n in needles):
                return True
        elif isinstance(node, dict):
            todo += [*node, *node.values()]
        elif isinstance(node, list):
            todo += node
    return False


def _shows(doc: Any, revisions: set[tuple[str, str, int]]) -> bool:
    """Whether a pack's memory block names one of ``revisions``: an index shows only the first
    line of a topic, so its text alone does not tell."""
    rows = doc.get("memory") if isinstance(doc, dict) else None
    return isinstance(rows, list) and any(
        isinstance(r, dict) and (r.get("scope"), r.get("key"), r.get("rev")) in revisions
        for r in rows
    )


def _owner(doc: Any) -> str | None:
    """The profile a pack or a report names."""
    bound = doc.get("profile") if isinstance(doc, dict) else None
    if isinstance(bound, dict):
        bound = bound.get("id")
    return bound if isinstance(bound, str) else None


def _look(
    folder_fd: int,
    owner: str,
    needles: set[str],
    digest: str | None,
    revisions: set[tuple[str, str, int]],
) -> bool | None:
    """Whether a folder of ``owner`` holds the value; None when that cannot be told."""
    texts = {
        name: _read(folder_fd, name)
        for name in os.listdir(folder_fd)
        if name not in (OUTCOME, "result.json")  # names and digests of the pack only
    }
    if not texts:
        return False
    docs = {name: _json(text) for name, text in texts.items()}
    if PACK in texts:
        named = _owner(docs[PACK])
    else:
        named = next((o for o in map(_owner, docs.values()) if o), None)
    if named is not None and named != owner:
        return False
    unsure = named is None
    for name, text in texts.items():
        if name == "prompt" and text is not None:
            found = _holds(text, needles, None)
        elif docs[name] is None:  # unreadable, too large, or cut short
            unsure = True
            found = text is not None and _holds(text, needles, digest)
        else:
            found = _holds(docs[name], needles, digest) or _shows(docs[name], revisions)
        if found and named == owner:
            return True
    return None if unsure else False


def holding(
    records: str,
    owner: str,
    values: Iterable[str],
    digest: str | None,
    revisions: Iterable[tuple[str, str, int]],
) -> tuple[list[str], list[str]]:
    """``(held, unread)``: the folders of ``owner``'s runs that hold one of ``values`` (as it is
    or as JSON writes it), name ``digest`` or show one of ``revisions``; and those that could not
    be looked into."""
    needles = {
        n
        for v in values
        if v
        for n in (v, json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1])
    }
    revisions = set(revisions)
    held: list[str] = []
    unread: list[str] = []
    with _open(records) as fd:
        for name in sorted(n for n in os.listdir(fd) if RUN_ID.fullmatch(n)):
            try:
                folder = os.open(name, _DIR, dir_fd=fd)  # a link is not looked into
                try:
                    found = _look(folder, owner, needles, digest, revisions)
                finally:
                    os.close(folder)
            except OSError:
                found = None
            if found is None:
                unread.append(name)
            elif found:
                held.append(name)
    return held, unread


def remove(records: str, names: Iterable[str]) -> None:
    """Remove the named folders, or :class:`~homelabnext.agent.errors.AgentError` naming those
    that stay."""
    stay = []
    with _open(records) as fd:
        for name in names:
            try:
                _remove(fd, name)
            except (OSError, StateLockBusy) as exc:
                stay.append(f"{name}: {type(exc).__name__}")
    if stay:
        raise AgentError("run folders that could not be removed: " + "; ".join(stay))
