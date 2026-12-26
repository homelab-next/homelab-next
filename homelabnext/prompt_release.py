# SPDX-License-Identifier: Apache-2.0
"""The operator's release of one refused prompt (ADR-0061 decision 9).

A refused prompt is held in ``<hold_dir>/<sha256>`` so an operator can read it. An operator
releases it by its digest: ``<release_dir>/<sha256>.json``. The guard lets exactly those bytes
through once, after it wrote the marker ``<hold_dir>/spent/<release_id>``. A changed prompt has
another digest and is refused again. Nothing here depends on a date.

A release counts only when its file is a regular file (not a link), owned by one of the operator's
user ids, not writable by group or others, and names exactly this digest. Anything else is ignored;
only the class of the reason is recorded.

The limit: the hold folder, and with it the spent marker, belongs to the account the guard runs
as. "One use" protects against accident and shows in the records (two lines with one
``release_id``), not against a hostile job that deletes its own marker.

The held file is the refused text itself, whatever made it refused. It is written 0600.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import uuid
from collections.abc import Collection, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

#: a prompt larger than this is not held (its digest is still in the record, so it can be released)
HOLD_MAX_BYTES = 10_000_000
#: under the hold folder: one empty marker per used release, named by its release id
SPENT_DIR = "spent"
#: under the hold folder: how many held prompts were dropped to keep the bound
DROPPED_FILE = "dropped"
#: under the hold folder: a file being written (never a held prompt)
_TMP_PREFIX = ".tmp-"

_DIGEST = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[0-9a-f]{32}")
_BY = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}")
_CLASS = re.compile(r"[a-z-]{1,32}")
_RELEASE_MAX_BYTES = 4096


class ReleaseError(ValueError):
    """An operator command cannot be done (the message never holds prompt text)."""


@dataclass(frozen=True)
class Release:
    """One operator release: which bytes, who, when."""

    release_id: str
    sha256: str
    by: str
    made: str


@dataclass(frozen=True)
class Found:
    """What the release folder says about one digest: a release, or why a file there is ignored."""

    release: Release | None = None
    ignored: str | None = None  # not-a-file | owner | writable | content | unreadable


def _digest(sha256: str) -> str:
    if not _DIGEST.fullmatch(sha256):
        raise ReleaseError("a digest is 64 lower-case hex characters")
    return sha256


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).isoformat(timespec="seconds")


def _read_regular(path: str | Path, limit: int) -> tuple[bytes, os.stat_result]:
    """Read a regular file of at most ``limit`` bytes; a link or anything else raises."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise OSError("larger than allowed")
    return data, st


def _create(path: str | Path, data: bytes, mode: int) -> None:
    """Write a new file with exactly ``mode``; an existing name (a link too) raises."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)  # whatever the caller's umask is
            fh.write(data)
    except OSError:
        os.unlink(path)  # half a file is never left behind
        raise


# ------------------------------------------------------------------ holding
def _held_names(hold_dir: Path) -> list[str]:
    return [n for n in os.listdir(hold_dir) if _DIGEST.fullmatch(n)]


def dropped(hold_dir: str | Path) -> int:
    """How many held prompts were dropped to keep the folder's bound."""
    try:
        data, _st = _read_regular(Path(hold_dir) / DROPPED_FILE, 32)
        return max(0, int(data))
    except (OSError, ValueError):
        return 0


def _put(root: Path, name: str, data: bytes) -> None:
    """``root/name`` becomes ``data`` (0600) whole or not at all; what was there is replaced."""
    tmp = root / f"{_TMP_PREFIX}{uuid.uuid4().hex}"
    _create(tmp, data, 0o600)
    try:
        os.replace(tmp, root / name)
    except OSError:
        os.unlink(tmp)
        raise


@contextmanager
def _locked(hold_dir: Path) -> Iterator[None]:
    """One holder at a time. The kernel frees the lock of a process that is killed."""
    fd = os.open(hold_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _trim(hold_dir: Path, max_items: int, keep: str) -> None:
    """Drop the oldest held prompts past ``max_items`` (never ``keep``) and count them. A name
    that someone else removed first is no fault."""
    others = []
    for name in _held_names(hold_dir):
        if name != keep:
            with suppress(FileNotFoundError):
                others.append((os.lstat(hold_dir / name).st_mtime_ns, name))
    removed = 0
    for _mtime, name in sorted(others)[: max(0, len(others) + 1 - max_items)]:
        with suppress(FileNotFoundError):
            os.unlink(hold_dir / name)
            removed += 1
        (hold_dir / f"{name}.meta").unlink(missing_ok=True)
    if removed:
        total = str(dropped(hold_dir) + removed).encode()
        _put(hold_dir, DROPPED_FILE, total)


def hold(prompt: bytes, classes: Sequence[str], hold_dir: str | Path, max_items: int) -> bool:
    """Keep a refused prompt as ``<hold_dir>/<sha256>`` (0600). True when it is held. Never
    raises: a failed write changes no verdict. The folder is the caller's to create."""
    try:
        if len(prompt) > HOLD_MAX_BYTES:
            return False
        root = Path(hold_dir)
        name = hashlib.sha256(prompt).hexdigest()
        with _locked(root):
            # nobody else is writing now: a temporary file here was left by a killed process
            for left in root.glob(f"{_TMP_PREFIX}*"):
                left.unlink(missing_ok=True)
            _put(root, name, prompt)
            try:
                _trim(root, max_items, name)
            except OSError:
                os.unlink(root / name)  # the bound could not be kept
                return False
            # the class names are only for the list; the prompt is held without them
            with suppress(OSError):
                _put(root, f"{name}.meta", json.dumps({"classes": sorted(classes)}).encode())
        return True
    except Exception:
        return False


def held(hold_dir: str | Path) -> list[dict]:
    """The held prompts, oldest first: digest, time, size and classes. Never any text."""
    root = Path(hold_dir)
    try:
        names = _held_names(root)
    except OSError as exc:
        raise ReleaseError(f"the hold folder cannot be read ({type(exc).__name__})") from exc
    out = []
    for name in names:
        try:
            st = os.lstat(root / name)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        classes: list[str] = []
        try:
            data, _st = _read_regular(root / f"{name}.meta", _RELEASE_MAX_BYTES)
            # the folder is the job's to write: only class-shaped words reach the operator
            classes = [c for c in json.loads(data)["classes"] if _CLASS.fullmatch(c)]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        made = _stamp(datetime.fromtimestamp(st.st_mtime, UTC))
        out.append({"sha256": name, "time": made, "size": st.st_size, "classes": classes})
    return sorted(out, key=lambda r: (r["time"], r["sha256"]))


def show(sha256: str, hold_dir: str | Path) -> bytes:
    """The held bytes of one digest; refused when the file there is not those bytes."""
    path = Path(hold_dir) / _digest(sha256)
    try:
        data, _st = _read_regular(path, HOLD_MAX_BYTES)
    except OSError as exc:
        raise ReleaseError(f"no held prompt can be read ({type(exc).__name__})") from exc
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ReleaseError("the held file is not the prompt with this digest")
    return data


# ------------------------------------------------------------------ releasing
def release(
    sha256: str, by: str, release_dir: str | Path, *, now: datetime | None = None
) -> Release:
    """Write the release of one digest (0644: the guard reads it, only its writer changes it).
    A second release of the same digest replaces the first and allows one more use."""
    _digest(sha256)
    if not _BY.fullmatch(by):
        raise ReleaseError("a name is 1 to 64 letters, digits, spaces or . _ @ -")
    made = Release(uuid.uuid4().hex, sha256, by, _stamp(now or datetime.now(UTC)))
    root = Path(release_dir)
    tmp = root / f".{made.release_id}.tmp"
    try:
        _create(tmp, json.dumps(asdict(made), sort_keys=True).encode(), 0o644)
        os.replace(tmp, root / f"{sha256}.json")
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise ReleaseError(f"the release cannot be written ({type(exc).__name__})") from exc
    return made


def withdraw(sha256: str, release_dir: str | Path) -> bool:
    """Remove the release of one digest; False when there was none."""
    path = Path(release_dir) / f"{_digest(sha256)}.json"
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ReleaseError(f"the release cannot be removed ({type(exc).__name__})") from exc
    return True


def find_release(sha256: str, release_dir: str | Path, operator_uids: Collection[int]) -> Found:
    """The release of exactly this digest, if a file there counts. Whether it was used already is
    :func:`spend`'s to decide, in one step."""
    path = Path(release_dir) / f"{_digest(sha256)}.json"
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return Found(ignored="not-a-file")
        data, st = _read_regular(path, _RELEASE_MAX_BYTES)
    except FileNotFoundError:
        return Found()
    except OSError:
        return Found(ignored="unreadable")
    if st.st_uid not in operator_uids:
        return Found(ignored="owner")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return Found(ignored="writable")
    try:
        raw = json.loads(data)
        found = Release(raw["release_id"], raw["sha256"], raw["by"], raw["made"])
        ok = found.sha256 == sha256 and _ID.fullmatch(found.release_id) and _BY.fullmatch(found.by)
    except (ValueError, KeyError, TypeError):
        ok = False
    return Found(found) if ok else Found(ignored="content")


def spend(release: Release, spent_dir: str | Path) -> bool:
    """Mark a release used. True only for the one call that made the marker: a marker that is
    there already, or cannot be written, is no release."""
    try:
        root = Path(spent_dir)
        root.mkdir(mode=0o700, exist_ok=True)
        _create(root / release.release_id, b"", 0o600)
    except OSError:
        return False
    return True
