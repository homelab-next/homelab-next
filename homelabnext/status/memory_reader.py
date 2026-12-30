# SPDX-License-Identifier: Apache-2.0
"""``hnx status memory-reader``: the small service that asks one other machine for a page of memory
entries, and files a proposal about picked ones (ADR-0070 steps 4b and 10a, ``docs/status.md``,
"The memory reader").

It runs as a user of its own and listens on a Unix socket; only the hub's user is answered
(``SO_PEERCRED``), any other peer gets nothing.  A request is one line, ``{"want": "all"}``,
``{"want": "marked"}`` or ``{"want": "taken-out"}``, and nothing else.  It runs ``ssh`` with an
argument list made of its own configuration alone: the request goes to the forced command of the
key on standard input, never on the command line.

``{"want": "propose", ...}`` names entry ids.  The other machine answers the data of the note, which
is checked against what was asked; the note is written here (:mod:`homelabnext.records.memory_note`)
and filed with the broker's ``proposal.file``, the one thing this user may ask the broker for.  It
is off without ``broker_socket`` in the configuration.

The answer holds text of memory.  It lives in this process only while it is handed on: no file, no
log line, no error and no argument list holds any of it, and what ``ssh`` printed is read only to
tell a machine that does not answer from one that refuses.  A log line is a code and a duration.
What is kept (in memory, gone at a restart) is the counts and times of the last good answer.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import selectors
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from conformance.protocols.broker import Denied, InvalidArguments
from homelabnext.broker.client import BrokerClient
from homelabnext.broker.server import peer_credentials
from homelabnext.records.memory_note import (
    ENTRY,
    NOTE_NAME,
    SOURCE,
    send_data,
    send_note,
    take_out_data,
    take_out_note,
)
from homelabnext.schema_registry import validator

from .model import iso, parse_iso

__all__ = [
    "BROKER_TIMEOUT_S",
    "CONNECT_S",
    "MAX_ANSWER",
    "MAX_NOTES_PER_HOUR",
    "TOTAL_S",
    "Config",
    "MemoryReader",
    "load_config",
    "serve",
]

WANTS = ("all", "marked", "taken-out")
MAX_REQUEST_BYTES = 256
#: of a ``propose`` request: 50 ids
MAX_PROPOSE_BYTES = 4096
MAX_PICKED = 50
MAX_NOTES_PER_HOUR = 6
#: of one exchange with the broker, after the other machine's :data:`TOTAL_S`
BROKER_TIMEOUT_S = 10.0
ACTION = "proposal.file"
#: taken from the other machine
MAX_ANSWER = 4 * 1024 * 1024
#: the hub takes at most this much
MAX_REPLY = 5 * 1024 * 1024
CONNECT_S = 5
TOTAL_S = 20.0
#: connections served at once; one of them asks, the others are told ``busy``
MAX_PEERS = 8
SSH = "/usr/bin/ssh"
#: kept of what ssh printed, in memory, to choose between two codes
_MAX_SAID = 4096
#: how ssh says that there was no connection
_NO_CONNECTION = (
    b"ssh: connect to host ",
    b"ssh: Could not resolve hostname ",
    b"Connection timed out during banner exchange",
)
_log = logging.getLogger(__name__)

_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
#: ssh splits these options at blanks and expands ``%``, ``~`` and ``$`` in them
_PATH = re.compile(r"/[A-Za-z0-9._/-]+")


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    user: str
    identity_file: str
    known_hosts: str
    #: the broker that notes are filed with; None: ``propose`` is off
    broker_socket: str | None = None


def load_config(path: str | os.PathLike[str]) -> Config:
    """The JSON file the role writes: ``{host, port, user, identity_file, known_hosts}``, and
    ``broker_socket`` when notes may be filed.  ``ValueError`` names the key that is wrong, never
    its value."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    keys = ("host", "port", "user", "identity_file", "known_hosts")
    if not isinstance(doc, dict) or set(doc) - {"broker_socket"} != set(keys):
        raise ValueError(
            f"the configuration has exactly the keys {', '.join(keys)}, and may have broker_socket"
        )
    checked = list(zip(keys, (_HOST, None, _USER, _PATH, _PATH), strict=True))
    if "broker_socket" in doc:
        checked.append(("broker_socket", _PATH))
    for key, pattern in checked:
        value = doc[key]
        if pattern is None:
            good = type(value) is int and 0 < value < 65536
        else:
            good = isinstance(value, str) and pattern.fullmatch(value) is not None
        if not good:
            raise ValueError(f"the configuration's {key} cannot be used")
    return Config(**doc)


def ssh_argv(config: Config, ssh: str = SSH) -> list[str]:
    """The whole command line.  No word of a request is in it: there is no remote command, the key's
    line on the other machine names the one that runs."""
    options = (
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        f"UserKnownHostsFile={config.known_hosts}",
        "GlobalKnownHostsFile=/dev/null",
        "UpdateHostKeys=no",
        "PreferredAuthentications=publickey",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "ControlMaster=no",
        "ControlPath=none",
        f"ConnectTimeout={CONNECT_S}",
        "ConnectionAttempts=1",
    )
    return [
        ssh,
        "-F", "none",  # no user and no system configuration
        "-T", "-a", "-x",
        *(word for option in options for word in ("-o", option)),
        "-i", config.identity_file,
        "-p", str(config.port),
        "-l", config.user,
        "--", config.host,
    ]  # fmt: skip


@dataclass
class _Ran:
    status: int
    out: bytes
    said: bytes
    late: bool = False
    too_big: bool = False


def _end(pid: int) -> None:
    """The child's process group: the child and everything it started."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


def _run(
    argv: list[str], line: bytes, total_s: float, monotonic: Callable[[], float] = time.monotonic
) -> _Ran:
    """``argv`` with ``line`` on its standard input, for at most ``total_s`` and
    :data:`MAX_ANSWER` bytes of output.  Nothing of its process group is left afterwards."""
    deadline = monotonic() + total_s
    out, said = bytearray(), bytearray()
    late = too_big = False
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        cwd="/",
        env={"LC_ALL": "C"},
        start_new_session=True,
    )
    pidfd = -1
    try:
        with contextlib.suppress(BrokenPipeError):
            proc.stdin.write(line)
        proc.stdin.close()
        pidfd = os.pidfd_open(proc.pid)
        with selectors.DefaultSelector() as waiting:
            waiting.register(proc.stdout, selectors.EVENT_READ, out)
            waiting.register(proc.stderr, selectors.EVENT_READ, said)
            waiting.register(pidfd, selectors.EVENT_READ, None)
            while waiting.get_map() and not too_big:
                left = deadline - monotonic()
                if left <= 0:
                    late = True
                    break
                for key, _ in waiting.select(left):
                    if key.data is None:  # it ended: so does what it left running
                        _end(proc.pid)
                        waiting.unregister(key.fileobj)
                        continue
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        waiting.unregister(key.fileobj)
                    elif key.data is out:
                        out += chunk
                        too_big = len(out) > MAX_ANSWER
                    else:
                        said += chunk[: _MAX_SAID - len(said)]
    finally:
        _end(proc.pid)  # before the wait: until then the group id is the child's
        proc.wait()
        proc.stdout.close()
        proc.stderr.close()
        if pidfd >= 0:
            os.close(pidfd)
    return _Ran(proc.returncode, bytes(out), bytes(said), late, too_big)


def _page(raw: bytes, want: str) -> tuple[dict[str, Any], str] | None:
    """``(document, indexed_at)`` when ``raw`` is a page for ``want``, else None.  A schema error
    quotes the value it refuses, so none is ever asked for."""
    try:
        doc = json.loads(raw.decode("utf-8"))
        if not validator("status", "memory_page.schema.json").is_valid(doc) or doc["want"] != want:
            return None
        # parsed and written anew: what is kept is a time, whatever the string held
        return doc, iso(parse_iso(doc["indexed_at"]))
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None


def _wanted(raw: bytes) -> str | None:
    if len(raw) > MAX_REQUEST_BYTES:
        return None
    try:
        pairs = json.loads(raw.decode("utf-8"), object_pairs_hook=list)
    except (ValueError, RecursionError):
        return None
    for want in WANTS:
        if pairs == [("want", want)]:
            return want
    return None


@dataclass(frozen=True)
class _Pick:
    """A ``propose`` request.  ``to`` is None for a take-out."""

    action: str
    to: str | None
    entries: tuple[str, ...]

    def line(self) -> bytes:
        """The ``note`` request of the other machine."""
        to = {} if self.to is None else {"to": self.to}
        doc = {"want": "note", "action": self.action, **to, "entries": list(self.entries)}
        return json.dumps(doc).encode("ascii") + b"\n"


def _proposal(raw: bytes) -> tuple[_Pick | None] | None:
    """None when ``raw`` is not a ``propose`` request; else ``(pick,)``, ``(None,)`` when it is
    not one that is taken."""
    if len(raw) > MAX_PROPOSE_BYTES:
        return None
    try:
        pairs = json.loads(raw.decode("utf-8"), object_pairs_hook=list)
    except (ValueError, RecursionError):
        return None
    # an object is now a list of tuples, an array a list of anything else
    if not isinstance(pairs, list) or not all(isinstance(p, tuple) for p in pairs):
        return None
    doc = dict(pairs)
    if doc.get("want") != "propose":
        return None
    action = doc.get("action")
    keys = {"want", "action", "entries"} | ({"to"} if action == "send" else set())
    ids, to = doc.get("entries"), doc.get("to")
    good = (
        action in ("take-out", "send")
        and len(doc) == len(pairs)
        and set(doc) == keys
        and isinstance(ids, list)
        and 0 < len(ids) <= MAX_PICKED
        and all(isinstance(i, str) and ENTRY.fullmatch(i) for i in ids)
        and len(set(ids)) == len(ids)
        and (action != "send" or (isinstance(to, str) and SOURCE.fullmatch(to) is not None))
    )
    return (_Pick(action, to, tuple(ids)) if good else None,)


def _note_answer(raw: bytes, pick: _Pick) -> tuple[str, dict[str, Any] | None]:
    """``("ok", note)`` when ``raw`` holds the data of exactly the note that was asked for; else
    the refusal of the other machine, or ``bad_answer``, and None."""
    try:
        doc = json.loads(raw.decode("utf-8"))
        if not validator("status", "memory_note.schema.json").is_valid(doc):
            return "bad_answer", None
        if "refused" in doc:
            return doc["refused"], None
        data = doc["data"]
        if pick.to is None:
            take_out_data(data)
        elif send_data(data)["to"]["source"] != pick.to:
            return "bad_answer", None
        ids = [e["entry"] for e in data["entries"]]
        if data["reason"] != "picked" or sorted(ids) != sorted(pick.entries):
            return "bad_answer", None
        return "ok", (take_out_note if pick.to is None else send_note)(data)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return "bad_answer", None


class MemoryReader:
    """One question at a time.  ``clock`` gives ``asked_at``; ``monotonic`` the time limits and
    the hour of the note limit.  ``broker`` is anything with ``call(action, params)``; without it
    the configuration's ``broker_socket`` is used, and without that ``propose`` is off."""

    def __init__(
        self,
        config: Config,
        *,
        ssh: str = SSH,
        total_s: float = TOTAL_S,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        broker: Any = None,
    ) -> None:
        if broker is None and config.broker_socket is not None:
            broker = BrokerClient(config.broker_socket, timeout_s=BROKER_TIMEOUT_S)
        self.broker = broker
        #: when each note of the last hour was filed, or may have been
        self._filed: list[float] = []
        self.argv = ssh_argv(config, ssh)
        self.total_s = total_s
        self.clock = clock
        self.monotonic = monotonic
        self._asking = threading.Lock()
        self._last: dict[str, Any] | None = None

    def handle(self, raw: bytes) -> dict[str, Any]:
        """The answer to one request line (without its newline)."""
        asked = _proposal(raw)
        if asked is not None:
            return self._handle_proposal(asked[0])
        want = _wanted(raw)
        if want is None:
            _log.info("bad_request")
            return {"ok": False, "code": "bad_request", "last": None}
        if not self._asking.acquire(blocking=False):
            _log.info("busy")
            return self._no("busy")
        try:
            return self._ask(want)
        finally:
            self._asking.release()

    def _no(self, code: str) -> dict[str, Any]:
        return {"ok": False, "code": code, "last": self._last}

    def _handle_proposal(self, pick: _Pick | None) -> dict[str, Any]:
        if pick is None:
            _log.info("propose: bad_request")
            return {"ok": False, "code": "bad_request"}
        started = self.monotonic()
        if self._asking.acquire(blocking=False):
            try:
                code, name = self._propose(pick)
            finally:
                self._asking.release()
        else:
            code, name = "busy", ""
        took = self.monotonic() - started
        _log.info("propose: %s, %d entries in %.1f s", code, len(pick.entries), took)
        return {"ok": True, "name": name} if code == "ok" else {"ok": False, "code": code}

    def _propose(self, pick: _Pick) -> tuple[str, str]:
        """``(code, the note's file name in the inbox)``; the name only with ``ok``."""
        if self.broker is None:
            return "off", ""
        now = self.monotonic()
        self._filed = [at for at in self._filed if at > now - 3600]
        if len(self._filed) >= MAX_NOTES_PER_HOUR:
            return "too_many", ""
        code, out = self._over_ssh(pick.line())
        if out is None:
            return code, ""
        code, note = _note_answer(out, pick)
        if note is None:
            return code, ""
        try:
            result = self.broker.call(ACTION, note)
        except (Denied, InvalidArguments):
            return "denied", ""
        except Exception as exc:  # away, silent or a broken answer: it may have been filed
            _log.error("the broker did not say: %s", type(exc).__name__)
            self._filed.append(now)
            return "unconfirmed", ""
        self._filed.append(now)
        path = result.get("path") if isinstance(result, dict) else None
        name = path.rpartition("/")[2] if isinstance(path, str) else ""
        if not NOTE_NAME.fullmatch(name):
            return "unconfirmed", ""
        return "ok", name

    def _ask(self, want: str) -> dict[str, Any]:
        asked_at, started = iso(self.clock()), self.monotonic()
        code, page = self._fetch(want)
        _log.info("%s in %.1f s", code, self.monotonic() - started)
        if page is None:
            return self._no(code)
        doc, indexed_at = page
        counts = {name: int(number) for name, number in doc["counts"].items()}
        self._last = {"asked_at": asked_at, "indexed_at": indexed_at, "counts": counts}
        return {"ok": True, "asked_at": asked_at, "page": doc}

    def _fetch(self, want: str) -> tuple[str, tuple[dict[str, Any], str] | None]:
        line = json.dumps({"want": want}).encode("ascii") + b"\n"
        code, out = self._over_ssh(line)
        if out is None:
            return code, None
        page = _page(out, want)
        return ("ok", page) if page else ("bad_answer", None)

    def _over_ssh(self, line: bytes) -> tuple[str, bytes | None]:
        """``("ok", output)`` of the other machine's command for ``line``, or why there is none."""
        try:
            ran = _run(self.argv, line, self.total_s, self.monotonic)
        except OSError as exc:
            _log.error("ssh could not be run: %s", type(exc).__name__)
            return "refused", None
        if ran.too_big:
            return "bad_answer", None
        if ran.late:  # not a byte: no connection, as far as can be told
            return ("bad_answer" if ran.out else "asleep"), None
        if ran.status == 255 and any(
            said.startswith(_NO_CONNECTION) for said in ran.said.splitlines()
        ):
            return "asleep", None
        if ran.status != 0:
            return "refused", None
        return "ok", ran.out


def _encoded(reply: dict[str, Any]) -> bytes:
    return json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n"


def _answer_one(conn: socket.socket, reader: MemoryReader, hub_uid: int, read_s: float) -> None:
    _pid, uid, _gid = peer_credentials(conn)
    if uid != hub_uid:
        _log.warning("refused a peer with uid %d", uid)
        return
    raw = b""
    deadline = reader.monotonic() + read_s
    # only an object may be a ``propose``, which is longer than the others
    while b"\n" not in raw and len(raw) <= (
        MAX_PROPOSE_BYTES if raw.startswith(b"{") else MAX_REQUEST_BYTES
    ):
        left = deadline - reader.monotonic()
        if left <= 0:
            break
        conn.settimeout(left)
        chunk = conn.recv(4096)  # past the limit too: unread bytes at close lose the reply
        if not chunk:
            break
        raw += chunk
    reply = _encoded(reader.handle(raw.split(b"\n", 1)[0]))
    if len(reply) > MAX_REPLY:
        _log.error("bad_answer: larger than the hub takes")
        reply = _encoded(reader._no("bad_answer"))
    conn.settimeout(read_s)
    conn.sendall(reply)


class _Server(socketserver.ThreadingUnixStreamServer):
    """A thread per connection, :data:`MAX_PEERS` at once; one more is closed unanswered."""

    daemon_threads = True

    def __init__(self, path: str, reader: MemoryReader, hub_uid: int, read_s: float) -> None:
        self.reader, self.hub_uid, self.read_s = reader, hub_uid, read_s
        self.places = threading.Semaphore(MAX_PEERS)
        super().__init__(path, _Peer)

    def verify_request(self, request: Any, client_address: Any) -> bool:
        return self.places.acquire(blocking=False)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # the base class prints the traceback, and a message could quote the answer
        _log.error("a connection could not be served: %s", sys.exc_info()[0].__name__)


class _Peer(socketserver.BaseRequestHandler):
    server: _Server

    def handle(self) -> None:
        server = self.server
        try:
            _answer_one(self.request, server.reader, server.hub_uid, server.read_s)
        except Exception as exc:  # its class only, as above
            _log.error("a request could not be answered: %s", type(exc).__name__)
        finally:
            server.places.release()


def serve(
    reader: MemoryReader,
    socket_path: str | os.PathLike[str],
    hub_uid: int,
    *,
    read_s: float = 5.0,
    ready: Callable[[socketserver.BaseServer], None] | None = None,
) -> None:
    """Listen until ``shutdown()``.  The socket is 0660: the unit's group decides who may open it,
    ``SO_PEERCRED`` who is answered."""
    path = Path(socket_path)
    validator("status", "memory_page.schema.json")  # a release without them fails at its start
    validator("status", "memory_note.schema.json")
    with contextlib.suppress(FileNotFoundError):
        if stat.S_ISSOCK(path.lstat().st_mode):
            path.unlink()  # left by a killed process
    with _Server(os.fspath(path), reader, hub_uid, read_s) as server:
        os.chmod(path, 0o660)
        if ready is not None:
            ready(server)
        server.serve_forever()
