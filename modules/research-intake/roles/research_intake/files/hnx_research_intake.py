#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: research-intake
#   kind: service
#   purpose: Take one file with its origin from a listed sender over TLS, store it unopened under its SHA-256 on a noexec disk, and write one index line per request, taken or refused.
#   owner: operator
#   trigger: [role:research_intake]
#   inputs: the listening socket systemd passes, the settings and the senders' file (SHA-256 of each key, address, dates), the certificate and its key, POST /sample
#   outputs: one folder per file (the file and its origin), one JSON line per request in the index, journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-research-intake
#   exit:
#     "0": stopped on SIGTERM, or the command is done
#     "2": usage error, a file that cannot be read or is malformed, or no healthy answer from the service
"""The way in for files on a closed research machine (modules/research-intake; its README has the contract).

One listed sender hands in one file with its origin: ``POST /sample``, a multipart form with the parts
``file`` and ``provenance``.  The bytes go straight to a disk that is mounted noexec while their
SHA-256 is computed; they are never held in memory, opened, unpacked or run, and the name the sender
gives is only text.  Every request, taken or refused, is one JSON line in the index.

What this process does not have is the point: no network but the listening socket systemd hands it, no
secret (only the SHA-256 of each sender's key), nothing it can write but the incoming folder and the index.

Commands: ``serve`` (the unit), ``print-index`` (the forced command of the one reader account), ``due``
(what the retention would delete; changes nothing), ``health`` (what the service says of itself, asked
over verified TLS) and ``check`` (are the two settings files usable).
Standard library only; Python 3.11 or newer.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import email.parser
import errno
import hashlib
import hmac
import http.client
import http.server
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

LOG = logging.getLogger("research-intake")

CHUNK = 256 * 1024
#: what a request may be larger than its file: the form's own lines and the provenance
FORM_OVERHEAD = 64 * 1024
MAX_PROVENANCE = 16 * 1024
MAX_PART_HEADERS = 8 * 1024
#: the provenance's fields, all required, and the most characters each may have
FIELDS = {"source": 500, "operator_note": 4000, "hostname": 255, "ts": 64}
#: how much of a sender's text an index line carries (the whole text is in provenance.json)
CLIP = 300
SLOTS = 8  # connections served at once
OPENING_S = 15  # from the accept to the end of the headers, the TLS handshake inside it
IDLE_S = 30  # a client that sends nothing for this long is cut off
LINGER_S = 3  # after a refusal: how long a client may still be sending before the close
MINUTE_S = 60  # over the hourly limit: one line for so long
DAY_S = 86400
INDEX_BYTES = 5_000_000  # the index is rotated here, one old file is kept
KEY_FORM = re.compile(r"Bearer ([A-Za-z0-9._~+/=-]{32,256})")
SHA256 = re.compile(r"[0-9a-f]{64}")
PARTIAL = re.compile(r"\.partial-[0-9a-f]{32}")
BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,./:=?-]{1,70}")
OWN_FILES = {"sample", "provenance.json"}

CONFIG_KEYS = {
    "incoming": str,
    "index": str,
    "max_file_bytes": int,
    "max_total_bytes": int,
    "min_free_bytes": int,
    "requests_per_hour": int,
    "upload_seconds": int,
    "retention_days": int,
    "retention_delete": bool,
}
SENDER_KEYS = ("sender", "key", "address", "sha256", "valid_from", "valid_until")


class Refused(Exception):
    """The answer to a request that is not taken: a status, a fixed reason and one sentence."""

    def __init__(self, status: int, reason: str, message: str, sender: Key | None = None):
        super().__init__(message)
        self.status, self.reason, self.message, self.sender = status, reason, message, sender


# made anew each time: an exception raised twice keeps the traces of both
def not_here() -> Refused:
    return Refused(404, "not-here", "the only address here is POST /sample")


def too_many() -> Refused:
    return Refused(429, "too-many", "too many requests this hour")


class Dropped(Exception):
    """A connection that ended before it was a request."""


@dataclass(frozen=True)
class Key:
    """One key of one sender: its digest, never its value."""

    sender: str
    key: str
    address: str
    sha256: str
    valid_from: datetime
    valid_until: datetime

    def valid(self, now: datetime) -> bool:
        return self.valid_from <= now < self.valid_until


def utc(text: str) -> datetime:
    when = datetime.fromisoformat(text)
    if when.tzinfo is None:
        raise ValueError("a time needs its zone (end it with Z)")
    return when.astimezone(UTC)


def stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config(path: str) -> dict[str, Any]:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(cfg, dict) or set(cfg) != set(CONFIG_KEYS):
        raise ValueError(f"the settings need exactly these keys: {', '.join(CONFIG_KEYS)}")
    for name, kind in CONFIG_KEYS.items():
        if type(cfg[name]) is not kind or (kind is int and cfg[name] < 1):
            raise ValueError(f"the setting {name} is not usable")
    return cfg


def load_senders(path: str) -> list[Key]:
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not rows:
        raise ValueError("no sender is listed")
    keys = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != set(SENDER_KEYS):
            raise ValueError(f"a sender's key needs exactly: {', '.join(SENDER_KEYS)}")
        if not SHA256.fullmatch(row["sha256"]):
            raise ValueError(f"{row['sender']}/{row['key']}: sha256 is not a SHA-256")
        ipaddress.IPv4Address(row["address"])
        key = Key(
            **{k: row[k] for k in SENDER_KEYS[:4]},
            valid_from=utc(row["valid_from"]),
            valid_until=utc(row["valid_until"]),
        )
        if key.valid_from >= key.valid_until:
            raise ValueError(f"{key.sender}/{key.key}: it ends before it begins")
        keys.append(key)
    if len({k.sha256 for k in keys}) != len(keys):
        raise ValueError("two keys have the same value: every key of every sender is its own")
    return keys


def mount_problem(folder: str) -> str:
    """Why ``folder`` must not take a hostile file (empty: it may)."""
    try:
        flags = os.statvfs(folder).f_flag
        own_disk = os.stat(folder).st_dev != os.stat("/").st_dev
    except OSError as exc:
        return f"{folder} cannot be read ({errno.errorcode.get(exc.errno or 0, 'unknown')})"
    if not own_disk:
        return f"{folder} lies on the system disk: the disk for samples is not mounted"
    if not flags & os.ST_NOEXEC:
        return f"{folder} is not mounted noexec"
    return ""


def sample_folders(incoming: Path) -> Iterator[Path]:
    for entry in os.scandir(incoming):
        if SHA256.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):
            yield Path(entry.path)


def retention_view(incoming: Path, before: datetime) -> dict[str, list[Path]]:
    """What the retention sees; changes nothing.  A folder that holds anything but the two files this
    service wrote (KEEP, or somebody's notes) is kept."""
    out: dict[str, list[Path]] = {"due": [], "kept": [], "unreadable": []}
    for folder in sorted(sample_folders(incoming)):
        try:
            if set(os.listdir(folder)) - OWN_FILES:
                out["kept"].append(folder)
                continue
            doc = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
            if utc(doc["received_at"]) < before:
                out["due"].append(folder)
        except (OSError, ValueError, KeyError, TypeError):
            out["unreadable"].append(folder)
    return out


def clean(text: Any, limit: int = CLIP) -> str | None:
    """A sender's text for a JSON line: text only, bounded, always encodable; unknown stays null."""
    if not isinstance(text, str):
        return None
    return text.encode("utf-8", "replace").decode("utf-8")[:limit]


def provenance(raw: bytes) -> dict[str, str]:
    """The origin the sender states.  All of it is the sender's text: a note, never a proof."""
    bad = "bad-provenance"
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise Refused(400, bad, "the part provenance is not JSON in UTF-8") from None
    if not isinstance(doc, dict) or set(doc) != set(FIELDS):
        raise Refused(400, bad, f"provenance needs exactly the fields {', '.join(FIELDS)}")
    for name, limit in FIELDS.items():
        value = doc[name]
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise Refused(400, bad, f"{name} must be text of 1 to {limit} characters")
    try:
        when = utc(doc["ts"])
        if not 2000 <= when.year <= 2099:  # who reads the index takes no other year
            raise ValueError("no such year")
        doc["ts"] = stamp(when)
    except (ValueError, OverflowError):
        raise Refused(
            400,
            bad,
            "ts must be a time like 2026-01-31T12:00:00Z, with its zone, from 2000 to 2099",
        ) from None
    return {name: clean(doc[name], limit) or "" for name, limit in FIELDS.items()}


class Wire(io.RawIOBase):
    """What a client sends, with one end for all of it: a byte now and then does not move the end."""

    def __init__(self, sock: socket.socket, clock: Callable[[], float], ends: float):
        super().__init__()
        self._sock, self._clock, self.ends = sock, clock, ends

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self.ends - self._clock()
        if left <= 0:
            raise TimeoutError("too slow")
        self._sock.settimeout(min(IDLE_S, left))
        return self._sock.recv_into(buffer)


class Body:
    """The request's body: never more than its length, never later than its deadline."""

    def __init__(self, rfile: Any, length: int, ends: float, clock: Callable[[], float]):
        self._rfile, self.left, self._ends, self._clock = rfile, length, ends, clock

    def read(self) -> bytes:
        """The next bytes; empty only at the body's proper end."""
        if not self.left:
            return b""
        if self._clock() < self._ends:
            try:
                data = self._rfile.read1(min(CHUNK, self.left))
            except OSError:
                data = b""
            if data:
                self.left -= len(data)
                return data
        if self._clock() < self._ends:
            raise Refused(400, "cut-off", "the upload ended before its announced length")
        raise Refused(400, "cut-off", "the upload took too long")


class Form:
    """A multipart/form-data body read once, front to back, in bounded memory."""

    def __init__(self, body: Body, boundary: str):
        self._body, self._mark = body, b"\r\n--" + boundary.encode("ascii")
        # the first mark has no line before it: with this one, every mark reads the same
        self._buf = bytearray(b"\r\n")

    def _more(self) -> None:
        data = self._body.read()
        if not data:
            raise Refused(400, "bad-form", "the form has no closing boundary")
        self._buf += data

    def _take(self, n: int) -> bytes:
        while len(self._buf) < n:
            self._more()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _content(self) -> Iterator[bytes]:
        """The bytes up to the next mark; the mark itself is consumed."""
        keep = len(self._mark) - 1
        while True:
            at = self._buf.find(self._mark)
            upto = at if at >= 0 else len(self._buf) - keep
            if upto > 0:
                yield bytes(self._buf[:upto])
                del self._buf[:upto]
            if at >= 0:
                del self._buf[: len(self._mark)]
                return
            self._more()

    def _headers(self) -> Any:
        while (at := self._buf.find(b"\r\n\r\n")) < 0:
            if len(self._buf) > MAX_PART_HEADERS:
                break
            self._more()
        if not 0 <= at <= MAX_PART_HEADERS:
            raise Refused(400, "bad-form", "a part of the form has no usable header")
        text = self._take(at + 4).decode("utf-8", "replace")
        return email.parser.HeaderParser().parsestr(text)

    def parts(self) -> Iterator[tuple[str, str | None, Iterator[bytes]]]:
        """Each part's name, file name (the sender's text) and content.  A part's content must be
        read to its end before the next part."""
        if any(self._content()):
            raise Refused(400, "bad-form", "the form does not begin with its boundary")
        while (after := self._take(2)) != b"--":
            if after != b"\r\n":
                raise Refused(400, "bad-form", "a boundary of the form is damaged")
            head = self._headers()
            name = head.get_param("name", None, "content-disposition")
            filename = head.get_filename()
            encoding = str(head.get("content-transfer-encoding", "binary")).strip().lower()
            if encoding not in ("binary", "8bit", "7bit"):
                raise Refused(400, "bad-form", "send the file as it is, without an encoding")
            yield str(name), filename and str(filename), self._content()
        while self._body.left:  # what follows the closing mark is dropped, unread by anyone
            self._body.read()


class Index:
    """One JSON line per request.  The reader account prints it; nobody else writes it."""

    def __init__(self, path: str, limit: int = INDEX_BYTES):
        self.path, self._limit, self._lock = Path(path), limit, threading.Lock()
        self.n = max((r["n"] for r in self.rows() if type(r.get("n")) is int), default=0)
        with self.path.open("ab+") as f:  # a line cut by a power loss must not swallow the next
            if f.tell():
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    f.write(b"\n")

    def rows(self) -> Iterator[dict[str, Any]]:
        """The lines that are there, older ones first; a damaged one is passed over."""
        for path in (self.path.with_suffix(".jsonl.1"), self.path):
            with contextlib.suppress(FileNotFoundError), path.open("rb") as f:
                for line in f:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict):
                        yield row

    def append(self, row: dict[str, Any]) -> None:
        with self._lock:
            if self.path.exists() and self.path.stat().st_size > self._limit:
                os.replace(self.path, self.path.with_suffix(".jsonl.1"))
            line = json.dumps({"v": 1, "n": self.n + 1, **row}) + "\n"
            with self.path.open("ab", buffering=0) as f:
                size = f.tell()
                try:
                    if f.write(line.encode("ascii")) != len(line):
                        raise OSError(errno.ENOSPC, "half a line")
                    os.fsync(f.fileno())
                except OSError:
                    f.truncate(size)  # half a line would spoil the next one
                    raise
            self.n += 1


class Gate:
    """How many requests an hour one sender may make; everybody without a key is one sender.
    Counted in memory: a restart begins a new hour."""

    def __init__(self, per_hour: int, clock: Callable[[], float]):
        self._per_hour, self._clock, self._lock = per_hour, clock, threading.Lock()
        self._seen: dict[str, collections.deque[float]] = {}

    def wait_s(self, who: str) -> int:
        """0: this request may go on (and is counted); else the seconds until one may."""
        now = self._clock()
        with self._lock:
            seen = self._seen.setdefault(who, collections.deque())
            while seen and now - seen[0] >= 3600:
                seen.popleft()
            if len(seen) >= self._per_hour:
                return int(3600 - (now - seen[0])) + 1
            seen.append(now)
            return 0


class Held:
    """Requests over the hourly limit get one line a minute, so that a flood cannot push the real lines
    out; `repeats` says for how many it stands.  What is held when the minute ends has its line then: the
    last of a burst is never left untold."""

    def __init__(self, clock: Callable[[], float]):
        self._clock, self._lock = clock, threading.Lock()
        self._held: dict[tuple[Any, ...], tuple[float, int, dict[str, Any]]] = {}

    def add(self, who: tuple[Any, ...], row: dict[str, Any]) -> dict[str, Any] | None:
        """The line to write now, or None: this one is held."""
        now = self._clock()
        with self._lock:
            began, n, _ = self._held.get(who, (float("-inf"), 0, row))
            if now - began < MINUTE_S:
                self._held[who] = (began, n + 1, row)
                return None
            self._held[who] = (now, 0, row)
            return {**row, "repeats": n + 1}

    def ended(self, every: bool = False) -> list[dict[str, Any]]:
        """The lines of what is held and whose minute is over (or all of it, at the service's end)."""
        now, out = self._clock(), []
        with self._lock:
            for who, (began, n, row) in list(self._held.items()):
                if now - began < MINUTE_S and not every:
                    continue
                if n:
                    out.append({**row, "repeats": n})
                    self._held[who] = (now, 0, row)
                else:
                    del self._held[who]
        return out


class Intake:
    def __init__(
        self,
        cfg: dict[str, Any],
        keys: list[Key],
        *,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        clock: Callable[[], float] = time.monotonic,
        mount: Callable[[str], str] = mount_problem,
    ):
        self.cfg, self.keys, self.now, self.clock, self.mount = cfg, keys, now, clock, mount
        self.incoming = Path(cfg["incoming"])
        self.index = Index(cfg["index"])
        self.gate = Gate(cfg["requests_per_hour"], clock)
        self.held = Held(clock)
        self._reserved = 0
        self._space = threading.Lock()
        self._commit = threading.Lock()
        self.retention: dict[str, Any] | None = None

    # -- who ------------------------------------------------------------------------------------
    def identify(self, header: str | None, address: str) -> Key:
        given = KEY_FORM.fullmatch(header or "")
        if given is None:
            raise Refused(401, "no-key", "send the header Authorization: Bearer <your key>")
        digest = hashlib.sha256(given[1].encode("ascii")).hexdigest()
        found = None
        for key in self.keys:
            if hmac.compare_digest(key.sha256, digest):
                found = key
        if found is None:
            raise Refused(401, "unknown-key", "this key is not known here")
        now = self.now()
        if now >= found.valid_until:
            raise Refused(
                401,
                "key-ended",
                f"this key ended at {stamp(found.valid_until)}; this machine's clock says {stamp(now)}",
                found,
            )
        if now < found.valid_from:
            raise Refused(
                401,
                "key-not-yet-valid",
                f"this key begins at {stamp(found.valid_from)}; this machine's clock says {stamp(now)}",
                found,
            )
        if address != found.address:
            raise Refused(403, "wrong-address", "this key belongs to another address", found)
        return found

    # -- where ----------------------------------------------------------------------------------
    def used(self) -> int:
        """Bytes the taken files (and what lies beside them) hold."""
        total = 0
        for folder in sample_folders(self.incoming):
            for base, _dirs, names in os.walk(folder):
                total += sum(os.lstat(os.path.join(base, n)).st_size for n in names)
        return total

    def free(self) -> int:
        st = os.statvfs(self.incoming)
        return st.f_bavail * st.f_frsize

    def reserve(self, length: int) -> None:
        """Hold ``length`` bytes for one upload, or refuse it before its first byte is read."""
        why = self.mount(str(self.incoming))
        if why:
            LOG.error("nothing is taken: %s", why)
            raise Refused(503, "no-sample-disk", "the disk for samples is not ready")
        with self._space:
            held = self._reserved + length
            if self.free() - held < self.cfg["min_free_bytes"]:
                raise Refused(507, "disk-full", "the disk for samples is nearly full")
            if self.used() + held > self.cfg["max_total_bytes"]:
                raise Refused(507, "total-reached", "the space for samples is used up")
            self._reserved = held

    def release(self, length: int) -> None:
        with self._space:
            self._reserved -= length

    def clear_partials(self) -> int:
        """Remove what a stop in the middle of an upload left (at start, before any upload)."""
        left = [e.path for e in os.scandir(self.incoming) if PARTIAL.fullmatch(e.name)]
        for path in left:
            shutil.rmtree(path)
        return len(left)

    def lines_after_a_stop(self) -> int:
        """A stop between a file's place and its line leaves a file nobody was told of.  At start, before
        any request, every folder that has no line gets it, unless its line can have gone with a rotation:
        that is a file older than the oldest line there is.  Newer lines do not settle it: a start that
        could not write the owed line lets others in after it."""
        told, first, all_there = set(), None, False
        for line in self.index.rows():
            if line.get("result") in ("taken", "known"):  # a refusal names a hash too
                told.add(line.get("sha256"))
            all_there |= line.get("n") == 1  # nothing was ever rotated away
            if line.get("reason") != "line-after-a-stop":  # its time is older than its place
                first = first or line.get("time")
        late, unreadable = [], 0
        for folder in sample_folders(self.incoming):
            if folder.name in told:
                continue
            try:
                doc = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
                if first and not all_there and utc(doc["received_at"]) < utc(first):
                    continue  # its line was there once: the index is rotated
                stated = doc["stated_by_the_sender"]
                facts = {**stated, "name": stated["file_name"], "size": doc["size"]}
                row = self.row(doc["sender_address"], None, {**facts, "sha256": folder.name})
                row.update(
                    time=doc["received_at"], sender=doc["sender"], sender_key=doc["sender_key"]
                )
                late.append(
                    {**row, "result": "taken", "status": 201, "reason": "line-after-a-stop"}
                )
            except (OSError, ValueError, KeyError, TypeError):
                unreadable += 1
        if unreadable:
            LOG.error("folders without a line whose origin cannot be read: %d", unreadable)
        for row in sorted(late, key=lambda r: r["time"]):
            self.index.append(row)
        return len(late)

    # -- take -----------------------------------------------------------------------------------
    def receive(self, form: Form, folder: Path, facts: dict[str, Any]) -> dict[str, str]:
        """Read the form into ``folder``; ``facts`` learns the file's name, size and SHA-256."""
        origin: dict[str, str] | None = None
        for name, filename, content in form.parts():
            if name == "file" and "sha256" not in facts:
                facts["name"] = clean(filename)
                self._store(folder / "sample", content, facts)
            elif name == "provenance" and origin is None:
                raw = b""
                for data in content:
                    raw += data
                    if len(raw) > MAX_PROVENANCE:
                        raise Refused(400, "bad-provenance", "provenance is too long")
                origin = provenance(raw)
                facts.update(origin)
            else:
                raise Refused(
                    400, "bad-form", "the form has exactly one part file and one part provenance"
                )
        if "sha256" not in facts or origin is None:
            raise Refused(400, "bad-form", "the form needs the parts file and provenance")
        return origin

    def _store(self, path: Path, content: Iterator[bytes], facts: dict[str, Any]) -> None:
        digest, size, limit = hashlib.sha256(), 0, self.cfg["max_file_bytes"]
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, "wb", buffering=0) as out:
            for data in content:
                size += len(data)
                if size > limit:
                    raise Refused(413, "too-large", f"a file may have {limit} bytes")
                digest.update(data)
                view = memoryview(data)
                while view:
                    view = view[out.write(view) :]
            os.fsync(out.fileno())
        if not size:
            raise Refused(400, "empty-file", "the file is empty")
        facts.update(size=size, sha256=digest.hexdigest())

    def commit(self, folder: Path, row: dict[str, Any], key: Key) -> bool:
        """Give the upload its place and its line, or neither.  True: new; False: known."""
        final = self.incoming / row["sha256"]
        with self._commit:
            new = not final.exists()
            if new:
                os.chmod(folder, 0o750)
                os.rename(folder, final)
            elif not (final / "sample").is_file():
                raise Refused(
                    500, "folder-without-file", "this file's folder is there without the file", key
                )
            try:
                if new:
                    fd = os.open(self.incoming, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                self.index.append(
                    {**row, "result": "taken" if new else "known", "status": 201 if new else 208}
                )
            except OSError:
                if new:
                    shutil.rmtree(final)
                raise Refused(
                    500,
                    "no-index-line",
                    "the file's place or its index line cannot be written, so nothing was stored",
                    key,
                ) from None
        return new

    def take(self, form: Form, key: Key, address: str, facts: dict[str, Any]) -> bool:
        folder = self.incoming / f".partial-{secrets.token_hex(16)}"
        try:
            folder.mkdir(mode=0o700)
            origin = self.receive(form, folder, facts)
            doc = {
                "schema": 1,
                "sha256": facts["sha256"],
                "size": facts["size"],
                "received_at": stamp(self.now()),
                "sender": key.sender,
                "sender_key": key.key,
                "sender_address": address,
                "stated_by_the_sender": {**origin, "file_name": facts["name"]},
            }
            with open(folder / "provenance.json", "x", encoding="ascii") as f:
                f.write(json.dumps(doc, indent=2) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(folder / "provenance.json", 0o440)
            return self.commit(folder, self.row(address, key, facts), key)
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG):
                raise Refused(507, "disk-full", "the disk for samples is full", key) from None
            raise
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    # -- tell -----------------------------------------------------------------------------------
    def row(self, address: str, key: Key | None, facts: dict[str, Any]) -> dict[str, Any]:
        """What is known of a request; what is not known is null."""
        return {
            "kind": "request",
            "time": stamp(self.now()),
            "reason": None,
            "address": address,
            "sender": key and key.sender,
            "sender_key": key and key.key,
            "sha256": facts.get("sha256"),
            "size": facts.get("size"),
            "file_name": facts.get("name"),
            "stated_hostname": clean(facts.get("hostname")),
            "stated_source": clean(facts.get("source")),
            "stated_note": clean(facts.get("operator_note")),
            "stated_time": facts.get("ts"),
            "repeats": 1,
        }

    def refused(self, exc: Refused, address: str, key: Key | None, facts: dict[str, Any]) -> None:
        row = self.row(address, key or exc.sender, facts)
        row.update(result="refused", status=exc.status, reason=exc.reason)
        if exc.status == 429:
            # by address too, so that a line speaks for its own address; all that are not listed are one
            listed = any(address == k.address for k in self.keys)
            held = self.held.add((row["sender"], address if listed else None), row)
            if held is None:
                return
            row = held
        self._tell(row)

    def _tell(self, row: dict[str, Any]) -> None:
        try:
            self.index.append(row)
        except OSError as err:
            LOG.error("a refusal has no index line: %s", type(err).__name__)

    def tell_held(self, every: bool = False) -> None:
        for row in self.held.ended(every):
            self._tell(row)

    def tell_held_in_time(self, stop: threading.Event) -> None:
        while not stop.wait(MINUTE_S / 12):
            self.tell_held()

    def count(self, reason: str, address: str) -> None:
        """A connection that was let through and asked for nothing still leaves its line: so the last
        line is never older than the last connection."""
        exc = Refused(400, reason, "")
        if self.gate.wait_s(""):
            exc = too_many()
        self.refused(exc, address, None, {})

    def sweep(self) -> dict[str, Any]:
        """The daily retention: say what is due; delete it only where the site switched that on and
        the clock can be right (some key is valid today; a clock years ahead makes all files old)."""
        why = self.mount(str(self.incoming))
        if why:
            raise OSError(why)  # an empty mount point is not "nothing due"
        now = self.now()
        with self._commit:
            seen = retention_view(self.incoming, now - timedelta(days=self.cfg["retention_days"]))
            deleted = failed = 0
            if self.cfg["retention_delete"] and any(k.valid(now) for k in self.keys):
                for folder in seen["due"]:
                    try:
                        shutil.rmtree(folder)
                        deleted += 1
                    except OSError:
                        failed += 1
            row = {
                "kind": "retention",
                "time": stamp(now),
                **{name: len(found) for name, found in seen.items()},
                "deleted": deleted,
                "failed": failed,
            }
            self.index.append(row)
        self.retention = row
        return row

    def sweep_daily(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                self.sweep()
            except OSError as exc:
                self.retention = None  # not known is not "nothing due"
                LOG.error("the retention could not look: %s", type(exc).__name__)
            stop.wait(DAY_S)

    def health(self) -> tuple[int, dict[str, Any]]:
        """For this machine only: what works, and what could not be told."""
        now = self.now()
        problems = [p for p in [self.mount(str(self.incoming))] if p]
        try:
            free, used = self.free(), self.used()
        except OSError:
            free = used = None
            problems.append("the space for samples cannot be read")
        if free is not None and free < self.cfg["min_free_bytes"]:
            problems.append("the disk for samples is nearly full")
        if used is not None and used >= self.cfg["max_total_bytes"]:
            problems.append("the space for samples is used up")
        if not os.access(self.index.path, os.W_OK):
            problems.append("the index cannot be written")
        if self.retention is None:
            problems.append("the retention has not looked yet, or could not")
        ends = {}
        for sender in sorted({k.sender for k in self.keys}):
            live = [k.valid_until for k in self.keys if k.sender == sender and k.valid(now)]
            ends[sender] = stamp(max(live)) if live else None
            if not live:
                problems.append(f"no key of {sender} is valid now")
        doc = {
            "status": "not-ready" if problems else "ok",
            "problems": problems,
            "time": stamp(now),
            "keys_end": ends,
            "free_bytes": free,
            "used_bytes": used,
            "index_lines": self.index.n,
            "retention": self.retention,
        }
        return (503 if problems else 200), doc


def handler(intake: Intake) -> type[http.server.BaseHTTPRequestHandler]:
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # for Expect: 100-continue; every connection is one request
        server_version, sys_version = "research-intake", ""
        body: Body | None = None
        told = False  # this connection has its index line, or needs none

        def setup(self) -> None:
            super().setup()
            self.address, ends = self.client_address
            self.rfile.close()  # this one starts its limit again with every byte
            self.wire = Wire(self.request, intake.clock, ends)
            self.rfile = io.BufferedReader(self.wire)
            self.request.settimeout(max(ends - intake.clock(), 0.01))  # for the whole handshake
            try:
                self.request.do_handshake()
            except TimeoutError:
                intake.count("too-slow", self.address)
                raise Dropped from None
            except (OSError, ValueError):
                intake.count("tls-failed", self.address)
                raise Dropped from None

        def handle(self) -> None:
            with contextlib.suppress(OSError):  # the client is gone; what it did is told below
                self.handle_one_request()
            self.close_connection = True
            if not self.told:
                late = intake.clock() >= self.wire.ends
                intake.count("too-slow" if late else "no-request", self.address)

        def handle_expect_100(self) -> bool:
            return True  # not yet: do_POST asks for the body once the sender may send it

        def _send(self, status: int, doc: dict[str, Any], retry: int = 0) -> None:
            data = json.dumps(doc).encode("ascii") + b"\n"
            self.request.settimeout(IDLE_S)  # an answer has its own time
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            if retry:
                self.send_header("Retry-After", str(retry))
            self.end_headers()
            self.wfile.write(data)

        def _refuse(
            self, exc: Refused, key: Key | None = None, facts: Any = None, retry: int = 0
        ) -> None:
            self.told = True
            intake.refused(exc, self.address, key, facts or {})
            doc = {
                "error": exc.reason,
                "message": exc.message,
                "server_time": stamp(intake.now()),
            }
            self._send(exc.status, doc, retry)
            self._linger()

        def _linger(self) -> None:
            """Let a client that is still sending read the answer: closing at once would throw it away."""
            ends = intake.clock() + LINGER_S
            with contextlib.suppress(OSError, ValueError):
                while (left := ends - intake.clock()) > 0:
                    self.request.settimeout(left)
                    if not self.request.recv(CHUNK):
                        break

        def send_error(self, code: int, message: Any = None, explain: Any = None) -> None:
            self._stranger(Refused(int(code), "bad-request", "this is not a request for me"))

        def do_GET(self) -> None:
            here = self.request.getsockname()[0]
            if self.path != "/healthz" or self.address != here:
                self._stranger(not_here())
                return
            self.told = True  # this machine asking itself is no request
            self._send(*intake.health())

        def _stranger(self, exc: Refused) -> None:
            """Refuse what no sender asked."""
            wait = intake.gate.wait_s("")
            self._refuse(too_many() if wait else exc, retry=wait)

        def do_POST(self) -> None:
            if self.path != "/sample":
                self._stranger(not_here())
                return
            key: Key | None = None
            facts: dict[str, Any] = {}
            retry, held = 0, 0
            try:
                try:
                    why = None
                    key = intake.identify(self.headers.get("Authorization"), self.address)
                except Refused as exc:
                    why = exc
                retry = intake.gate.wait_s(key.sender if key else "")
                if retry:
                    raise too_many()
                if why:
                    raise why
                length, boundary = self._form()
                intake.reserve(length)
                held = length
                ends = self.wire.ends = intake.clock() + intake.cfg["upload_seconds"]
                if self.headers.get("Expect", "").lower() == "100-continue":
                    self.request.settimeout(IDLE_S)
                    self.send_response_only(100)
                    self.end_headers()
                body = Body(self.rfile, length, ends, intake.clock)
                new = intake.take(Form(body, boundary), key, self.address, facts)
                self.told = True
            except Refused as exc:
                self._refuse(exc, key, facts, retry)
                return
            except Exception as exc:  # nothing was kept; the sender must hear that
                LOG.error("a request failed: %s", type(exc).__name__)
                self._refuse(Refused(500, "failed", "nothing was stored; try again"), key, facts)
                return
            finally:
                if held:
                    intake.release(held)
            doc = {"result": "taken" if new else "known", "sha256": facts["sha256"]}
            self._send(201 if new else 208, {**doc, "size": facts["size"]})

        def _form(self) -> tuple[int, str]:
            """The body's length and the form's boundary, from the headers alone."""
            lengths = self.headers.get_all("Content-Length") or []
            if self.headers.get("Transfer-Encoding") or len(lengths) != 1:
                raise Refused(400, "no-length", "send one Content-Length and no chunks")
            if not re.fullmatch(r"[0-9]{1,18}", lengths[0].strip(), re.ASCII):
                raise Refused(400, "no-length", "Content-Length is not a number")
            length = int(lengths[0])
            limit = intake.cfg["max_file_bytes"]
            if length > limit + FORM_OVERHEAD:
                raise Refused(413, "too-large", f"a file may have {limit} bytes")
            boundary = self.headers.get_param("boundary", None, "content-type")
            if (
                self.headers.get_content_type() != "multipart/form-data"
                or not isinstance(boundary, str)
                or not BOUNDARY.fullmatch(boundary)
            ):
                raise Refused(400, "bad-form", "send multipart/form-data: file and provenance")
            return length, boundary

        def log_message(self, fmt: str, *args: Any) -> None:
            """Nothing from here: the index has the line, and a request line is a stranger's text."""

    return H


class Server(http.server.ThreadingHTTPServer):
    """Serves the socket it is given; it never opens one."""

    daemon_threads = True

    def __init__(self, sock: socket.socket, tls: ssl.SSLContext, intake: Intake):
        # not the usual way up: that one opens a socket of its own, which the unit forbids
        socketserver.BaseServer.__init__(self, sock.getsockname()[:2], handler(intake))
        self.socket, self._tls, self._intake = sock, tls, intake
        self.server_name, self.server_port = sock.getsockname()[:2]
        self._slots = threading.BoundedSemaphore(SLOTS)

    def get_request(self) -> tuple[Any, Any]:
        """A connection with a slot, and when its headers must be there.  The slot comes first: who still
        waits for one is not on the clock yet."""
        if not self._slots.acquire(timeout=1):
            raise OSError("all slots are taken")  # back to the loop, which also hears a stop
        try:
            sock, address = self.socket.accept()
            ends = self._intake.clock() + OPENING_S
            try:
                # the handshake is the connection's own thread's work, never the listener's
                tls = self._tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            except (OSError, ValueError):  # already gone again
                sock.close()
                self._intake.count("no-request", str(address[0]))
                raise OSError("no connection") from None
        except BaseException:
            self._slots.release()
            raise
        return tls, (str(address[0]), ends)

    def process_request(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread was started, so none gives the slot back
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if not isinstance(exc, (Dropped, OSError)):
            LOG.error("a connection failed: %s", type(exc).__name__)


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def inherited_socket() -> socket.socket:
    """The listening socket of the socket unit (sd_listen_fds(3)); this program opens none itself."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise ValueError("no listening socket was handed over: start the socket unit")
    return socket.socket(fileno=3)


def serve(args: argparse.Namespace) -> int:
    intake = Intake(load_config(args.config), load_senders(args.senders))
    server = Server(inherited_socket(), tls_context(args.tls_cert, args.tls_key), intake)
    why = intake.mount(str(intake.incoming))
    if why:
        LOG.error("nothing will be taken: %s", why)
    else:
        LOG.info("cut-off uploads removed at start: %d", intake.clear_partials())
        try:
            late = intake.lines_after_a_stop()
            LOG.info("lines written for files a stop left without one: %d", late)
        except OSError as exc:
            # still answer: a sender gets its 500, and a later start writes the line
            LOG.error("a file is still without its index line: %s", type(exc).__name__)
    stop = threading.Event()
    for work in (intake.sweep_daily, intake.tell_held_in_time):
        threading.Thread(target=work, args=(stop,), daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    LOG.info("listening on %s:%s", server.server_name, server.server_port)
    server.serve_forever()
    stop.set()
    intake.tell_held(every=True)
    return 0


def print_index(args: argparse.Namespace) -> int:
    path = Path(args.index)
    for part in (path.with_suffix(".jsonl.1"), path):
        try:
            with part.open("rb") as f:
                shutil.copyfileobj(f, sys.stdout.buffer)
        except FileNotFoundError:
            if part == path:
                raise
    return 0


def print_due(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    before = datetime.now(UTC) - timedelta(days=cfg["retention_days"])
    for name, found in retention_view(Path(cfg["incoming"]), before).items():
        for folder in found:
            print(f"{name:<11} {folder}")
    print(f"older than {cfg['retention_days']} days; delete is {cfg['retention_delete']}")
    return 0


def ask_health(args: argparse.Namespace) -> int:
    """Print what the service says of itself, and how long its certificate lasts.  Asked the way a
    sender asks: by its name, over TLS verified with the CA.  No answer is exit 2, never "well"."""
    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        socket.create_connection((args.address, args.port), timeout=args.timeout) as plain,
        ctx.wrap_socket(plain, server_hostname=args.hostname) as sock,
    ):
        ends = ssl.cert_time_to_seconds(str((sock.getpeercert() or {})["notAfter"]))
        sock.sendall(f"GET /healthz HTTP/1.1\r\nHost: {args.hostname}\r\n\r\n".encode("ascii"))
        answer = http.client.HTTPResponse(sock)
        answer.begin()
        doc = json.loads(answer.read(100_000))
    doc["certificate_days"] = int((ends - time.time()) // DAY_S)
    print(json.dumps(doc))
    return 0


def check(args: argparse.Namespace) -> int:
    if args.config:
        load_config(args.config)
    if args.senders:
        load_senders(args.senders)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx-research-intake", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("serve", help="the service (started by its socket unit)")
    for name in ("--config", "--senders", "--tls-cert", "--tls-key"):
        p.add_argument(name, required=True)
    p.set_defaults(run=serve)
    p = sub.add_parser("print-index", help="print the index, older lines first")
    p.add_argument("--index", required=True)
    p.set_defaults(run=print_index)
    p = sub.add_parser("due", help="list what the retention would delete; changes nothing")
    p.add_argument("--config", required=True)
    p.set_defaults(run=print_due)
    p = sub.add_parser("health", help="print what the running service says of itself")
    p.add_argument("--address", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--hostname", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--timeout", type=int, default=15)
    p.set_defaults(run=ask_health)
    p = sub.add_parser("check", help="are these settings files usable")
    p.add_argument("--config")
    p.add_argument("--senders")
    p.set_defaults(run=check)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        return args.run(args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # a settings file holds no secret, but an error may quote it: the sentence only of our own
        own = type(exc) is ValueError
        LOG.error("research-intake %s: %s", args.command, exc if own else type(exc).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main())
