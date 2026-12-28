# SPDX-License-Identifier: Apache-2.0
"""The audit share of the fast tier's live answers, and the operator's queue (ADR-0055 decision 4d).

``ask_question`` writes a chosen answer down (:func:`record`), :func:`run` asks the question's
``fallback_role`` about the waiting ones, a disagreement waits for a person (:func:`queued`) and
the person's label (:func:`label`) makes a gold **candidate** for the next version, in a file of
its own.  A teacher's label never becomes one, and no frozen gold set is touched.

An item that was agreed on, labelled or dropped is settled: it is not sampled again for the same
version and wording.  Only its id (a hash) is kept, the latest :data:`MAX_SETTLED`.

A sample holds the judged input, which can be private.  Everything is in one directory the owner
makes (mode 0700, owned by the caller): files are 0600, opened without following links, and capped
in number and bytes.  Nothing is deleted for its age.  No message, count or report holds any part
of an input or of a caller's item id.

In the directory: ``s-<id>.json`` waiting for the teacher, ``q-<id>.json`` waiting for a person,
``candidates.<question>.v<N>.jsonl``, ``counts.json``, ``settled.json`` and ``lock``.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import secrets
import stat
import sys
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .question_eval import Answer
from .questions import Question, wording_hash

#: waiting samples and queued disagreements together
MAX_ENTRIES = 500
MAX_BYTES = 16 * 1024 * 1024
#: ids of settled entries that are remembered
MAX_SETTLED = 10000
#: a caller that is answering waits this long for the directory, then gives the sample up
RECORD_WAIT_S = 0.05
WAIT_S = 5.0
COUNTS = ("sampled", "asked", "agreed", "disagreed", "checked", "dropped", "errors")
_TEXT_FIELDS = ("id", "question", "wording", "item", "fast_label", "sampled_at")


class SampleError(Exception):
    """A sample or the directory cannot be used.  Never carries input text."""


def default_item(state: Any) -> str:
    """The item id of a caller that gives none: a hash of the input."""
    text = json.dumps(state, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def entry_id(q: Question, item: str) -> str:
    key = f"{q.id}\0{q.version}\0{wording_hash(q)}\0{item}"
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:20]


def printable(text: str) -> str:
    """``text`` with every control, format and unassigned character escaped; newlines stay."""
    return "".join(
        c
        if c == "\n" or unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp")
        else c.encode("unicode_escape").decode("ascii")
        for c in text
    )


# ------------------------------------------------------------------ the directory
def _plain(name: str, flags: int, dfd: int) -> int:
    """``name`` opened in the directory, never through a link; anything but a plain file fails."""
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise OSError(errno.EINVAL, "not a plain file with one name", name)
    return fd


@contextlib.contextmanager
def _locked(
    directory: str | Path, wait: float = WAIT_S, clock: Callable[[], float] = time.monotonic
) -> Iterator[int]:
    """The directory, checked and locked, as a file descriptor.  It is never made here."""
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise SampleError("the sample directory must be your own, mode 0700")
        lock = _plain("lock", os.O_RDWR | os.O_CREAT, dfd)
        try:
            until = clock() + wait
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if clock() >= until:
                        raise SampleError("the sample directory is in use") from None
                    time.sleep(0.005)
            for name in os.listdir(dfd):  # every writer holds the lock: its writer is gone
                if name.startswith(".tmp-"):
                    os.unlink(name, dir_fd=dfd)
            yield dfd
        finally:
            os.close(lock)
    finally:
        os.close(dfd)


def _read(dfd: int, name: str) -> bytes | None:
    try:
        fd = _plain(name, os.O_RDONLY, dfd)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def _write(dfd: int, name: str, data: bytes) -> None:
    tmp = f".tmp-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(data)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dfd)
        raise


def _dump(doc: Mapping[str, Any]) -> bytes:
    return (json.dumps(doc) + "\n").encode("ascii")


def _exists(dfd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _names(dfd: int, prefix: str) -> list[str]:
    return sorted(n for n in os.listdir(dfd) if n.startswith(prefix) and n.endswith(".json"))


def _entry(dfd: int, name: str) -> dict | None:
    """The entry in ``name``, or None when it is not one."""
    try:
        doc = json.loads(_read(dfd, name) or b"")
        if not all(isinstance(doc[k], str) for k in _TEXT_FIELDS):
            return None
        datetime.fromisoformat(doc["sampled_at"])
        if name[2:-5] != doc["id"] or "state" not in doc or type(doc["version"]) is not int:
            return None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    return doc


# ------------------------------------------------------------------ counts and settled ids
def _say(text: str) -> None:
    with contextlib.suppress(OSError, ValueError):
        print(f"decide audit: {text}", file=sys.stderr)


def _state(dfd: int, name: str, parse: Callable[[Any], Any], empty: Any) -> Any:
    """``parse`` of the JSON in ``name``, or ``empty`` when there is none.  A file that cannot be
    read as that is set aside under another name, so that it is said once and nothing stops."""
    try:
        data = _read(dfd, name)
        return empty if data is None else parse(json.loads(data))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        aside = f"{name}.unreadable-{secrets.token_hex(4)}"
        try:
            os.replace(name, aside, src_dir_fd=dfd, dst_dir_fd=dfd)
        except OSError:
            _say(f"{name} cannot be read and could not be set aside")
        else:
            _say(f"{name} could not be read; it is now {aside} and a new one is started")
        return empty


def _save(dfd: int, name: str, doc: Any) -> None:
    """Keep the books.  A failure is said and stops nothing: the entry itself is what counts."""
    try:
        _write(dfd, name, _dump(doc))
    except OSError as exc:
        _say(f"{name} could not be written ({type(exc).__name__}); the rest was done")


def _parse_counts(doc: Any) -> dict:
    for table in (doc["total"], doc["reported"]):
        for row in table.values():
            if any(type(n) is not int for n in row.values()):
                raise ValueError("not counts")
    return {"total": dict(doc["total"]), "reported": dict(doc["reported"])}


def _counts(dfd: int) -> dict:
    return _state(dfd, "counts.json", _parse_counts, {"total": {}, "reported": {}})


def _bump(dfd: int, question: str, *keys: str) -> None:
    doc = _counts(dfd)
    row = doc["total"].setdefault(question, {})
    for k in keys:
        row[k] = row.get(k, 0) + 1
    _save(dfd, "counts.json", doc)


def _parse_settled(doc: Any) -> list[str]:
    if not isinstance(doc, list) or not all(isinstance(k, str) for k in doc):
        raise ValueError("not a list of ids")
    return doc


def _settled(dfd: int) -> list[str]:
    return _state(dfd, "settled.json", _parse_settled, [])


def _settle(dfd: int, key: str) -> None:
    keys = [k for k in _settled(dfd) if k != key]
    _save(dfd, "settled.json", [*keys, key][-MAX_SETTLED:])


def _tidy(dfd: int, key: str) -> bool:
    """A run that stopped between queuing an entry and removing its sample: finish it, and count
    what it had not counted."""
    doc = _entry(dfd, f"q-{key}.json")
    if not _exists(dfd, f"s-{key}.json") or doc is None:
        return False
    os.unlink(f"s-{key}.json", dir_fd=dfd)
    _bump(dfd, doc["question"], "asked", "disagreed")
    return True


def flush(directory: str | Path, report: str | Path, now: datetime) -> None:
    """Append to ``report`` (the file ``audit agreement`` reads) what each question counted since
    the last time: one record per question, numbers and names only."""
    with _locked(directory) as dfd:
        doc = _counts(dfd)
        records = []
        for question, row in sorted(doc["total"].items()):
            seen = doc["reported"].get(question, {})
            new = {k: max(0, row.get(k, 0) - seen.get(k, 0)) for k in COUNTS}
            if any(new.values()):
                records.append({"at": now.isoformat(), "gate": question, **new})
        if not records:
            return
        with open(report, "a", encoding="utf-8") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in records)
        doc["reported"] = doc["total"]
        _write(dfd, "counts.json", _dump(doc))


# ------------------------------------------------------------------ the three steps
def record(
    directory: str | Path,
    q: Question,
    item: str,
    state: Any,
    label: str,
    confidence: float,
    now: datetime,
) -> bool:
    """Write one fast answer down.  False: this item already waits or is settled.  Raises on a
    full or unusable directory."""
    key = entry_id(q, item)
    data = _dump(
        {
            "id": key,
            "question": q.id,
            "version": q.version,
            "wording": wording_hash(q),
            "item": item,
            "state": state,
            "fast_label": label,
            "fast_confidence": confidence,
            "sampled_at": now.isoformat(),
            "attempts": 0,
        }
    )
    with _locked(directory, RECORD_WAIT_S) as dfd:
        if _exists(dfd, f"s-{key}.json") or _exists(dfd, f"q-{key}.json") or key in _settled(dfd):
            return False
        held = _names(dfd, "s-") + _names(dfd, "q-")
        size = sum(os.stat(n, dir_fd=dfd, follow_symlinks=False).st_size for n in held)
        if len(held) >= MAX_ENTRIES or size + len(data) > MAX_BYTES:
            raise SampleError("the sample directory is full")
        _write(dfd, f"s-{key}.json", data)
        _bump(dfd, q.id, "sampled")
    return True


@dataclass
class Run:
    asked: int = 0
    agreed: int = 0
    disagreed: int = 0
    errors: int = 0
    waiting: int = 0  # still waiting for the teacher afterwards
    stale: int = 0  # of a wording or a question this registry no longer has
    unreadable: int = 0


def _current(reg: Mapping[str, Question], doc: Mapping) -> Question | None:
    q = reg.get(doc["question"])
    same = q and q.version == doc["version"] and wording_hash(q) == doc["wording"]
    return q if same else None


def run(
    directory: str | Path,
    reg: Mapping[str, Question],
    ask_for: Callable[[Question], Callable[[Any], Answer]],
    *,
    limit: int,
    now: datetime,
    drop_stale: bool = False,
) -> Run:
    """Ask the teacher about at most ``limit`` waiting samples, those least often tried and then
    the oldest first.  An agreement is counted and its input deleted; a disagreement moves to the
    operator's queue; a call that fails, or an answer that is not only an answer with its
    confidence, leaves the sample waiting."""
    out = Run()
    todo: list[tuple[int, str, str, dict, Question]] = []
    with _locked(directory) as dfd:
        for name in _names(dfd, "s-"):
            doc = _entry(dfd, name)
            if doc is None:
                out.unreadable += 1
            elif _tidy(dfd, doc["id"]):
                continue
            elif (q := _current(reg, doc)) is None:
                out.stale += 1
                if drop_stale:
                    os.unlink(name, dir_fd=dfd)
            else:
                tries = doc.get("attempts")
                tries = tries if type(tries) is int else 0
                todo.append((tries, doc["sampled_at"], name, doc, q))
    todo.sort(key=lambda t: t[:3])
    out.waiting = len(todo)
    for tries, _, name, doc, q in todo[: max(0, limit)]:
        # the lock is not held while the teacher answers: callers keep writing samples
        answer = ask_for(q)(doc["state"])
        if answer.error == "misconfigured":
            raise SampleError("the call was refused before it was sent (key or plain http)")
        good = answer.label in q.label_ids and answer.stated and answer.whole
        with _locked(directory) as dfd:
            if not _exists(dfd, name):  # another run took it
                continue
            if not good:
                out.errors += 1
                _write(dfd, name, _dump({**doc, "attempts": tries + 1}))
                _bump(dfd, q.id, "errors")
                continue
            out.asked += 1
            out.waiting -= 1
            if answer.label == doc["fast_label"]:
                out.agreed += 1
                _settle(dfd, doc["id"])
                os.unlink(name, dir_fd=dfd)
                _bump(dfd, q.id, "asked", "agreed")
                continue
            out.disagreed += 1
            queued_doc = {
                **doc,
                "teacher_label": answer.label,
                "teacher_confidence": answer.confidence,
                "teacher_role": q.fallback_role,
                "queued_at": now.isoformat(),
            }
            _write(dfd, "q-" + name[2:], _dump(queued_doc))
            os.unlink(name, dir_fd=dfd)
            _bump(dfd, q.id, "asked", "disagreed")
    return out


def held(directory: str | Path) -> tuple[list[dict], list[dict], int]:
    """``(queued, waiting, unreadable)``, each list oldest first."""
    with _locked(directory) as dfd:
        found, bad = [], 0
        for prefix in ("q-", "s-"):
            docs = [_entry(dfd, n) for n in _names(dfd, prefix)]
            bad += docs.count(None)
            found.append(sorted((d for d in docs if d), key=lambda d: (d["sampled_at"], d["id"])))
    return found[0], found[1], bad


def outdated(q: Question | None, doc: Mapping) -> str:
    """In words, when a queued entry was not judged under the question as it is now."""
    if q is None:
        return f"its question is not in this registry; `queue drop {doc['id']}` discards it"
    if q.version == doc["version"] and wording_hash(q) == doc["wording"]:
        return ""
    return (
        f"judged under an older version or wording (v{doc['version']}); {q.id} is now v{q.version}"
    )


def _queued(dfd: int, key: str) -> str:
    name = f"q-{key}.json"
    if name not in _names(dfd, "q-"):  # a name of the directory, never a path
        raise SampleError("no such entry in the queue")
    return name


@dataclass(frozen=True)
class Labelled:
    target: str  # the candidate file
    note: str  # :func:`outdated`
    replaced: Mapping[str, Any] | None  # the candidate row that was there


def label(
    directory: str | Path,
    reg: Mapping[str, Question],
    key: str,
    gold: str,
    now: datetime,
    *,
    by: str,
    replace: bool = False,
) -> Labelled:
    """A person's label for one queued disagreement: add it to the candidates of the question's
    next version and take it off the queue.  ``by`` names the person.  A candidate already there
    is replaced only with ``replace``."""
    if not by.strip():
        raise SampleError("say who labels it")
    with _locked(directory) as dfd:
        name = _queued(dfd, key)
        doc = _entry(dfd, name)
        if doc is None:
            raise SampleError(f"the entry cannot be read; `queue drop {key}` discards it")
        q = reg.get(doc["question"])
        if q is None:
            raise SampleError(outdated(q, doc))
        if gold not in q.label_ids:
            raise SampleError(f"the labels of {q.id} are: {', '.join(q.label_ids)}")
        target = f"candidates.{q.id}.v{q.version + 1}.jsonl"
        if _exists(dfd, target + ".sha256"):
            raise SampleError(f"{target} is frozen; move it and its .sha256 out of the directory")
        row = {
            "id": key,
            "source": doc["item"],
            "state": doc["state"],
            "gold": gold,
            "checked_by": by.strip(),
            "checked_at": now.isoformat(),
            "sampled_at": doc["sampled_at"],
            "seen_in_version": doc["version"],
            "seen_wording": doc["wording"],
        }
        rows, replaced = [], None
        try:
            for raw in (_read(dfd, target) or b"").split(b"\n"):
                if not raw:
                    continue
                old = json.loads(raw)
                if old["id"] == key:
                    replaced = old
                else:
                    rows.append(raw)
        except (ValueError, KeyError, TypeError) as exc:
            raise SampleError(f"{target} is not a candidate file; repair it first") from exc
        if replaced is not None and not replace:
            raise SampleError(
                f"{target} already has this item: {describe(replaced)}; `--replace` overwrites it"
            )
        _write(dfd, target, b"".join(r + b"\n" for r in rows) + _dump(row))
        _tidy(dfd, key)
        _settle(dfd, key)
        os.unlink(name, dir_fd=dfd)
        _bump(dfd, q.id, "checked")
    return Labelled(target, outdated(q, doc), replaced)


def describe(row: Mapping[str, Any]) -> str:
    """A candidate row's label and whose it is, never its input."""
    by, at = row.get("checked_by", "?"), row.get("checked_at", "?")
    return printable(f"{row.get('gold', '?')} by {by} at {at}").replace("\n", "\\n")


def drop(directory: str | Path, key: str) -> None:
    """Discard one queued entry without a label, readable or not, whatever its question."""
    with _locked(directory) as dfd:
        name = _queued(dfd, key)
        doc = _entry(dfd, name)
        _tidy(dfd, key)
        _settle(dfd, key)
        os.unlink(name, dir_fd=dfd)
        if doc is not None:
            _bump(dfd, doc["question"], "dropped")
