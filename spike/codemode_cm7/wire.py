# SPDX-License-Identifier: Apache-2.0
"""What the host and the in-sandbox server share: the result's JSON form and a line relay.

Standard library and the executor protocol only: the file is staged into the sandbox as it is.
"""

from __future__ import annotations

import contextlib
import socket
import threading
from collections.abc import Callable
from typing import Any

from conformance.protocols.codemode_executor import (
    ExecutionError,
    ExecutionResult,
    PendingCall,
    ProgramTooLarge,
    UnencodableProgram,
    UnsupportedLanguage,
)

#: the caller's own mistakes, raised by ``run`` before anything runs; carried by name
RAISED = {c.__name__: c for c in (UnsupportedLanguage, ProgramTooLarge, UnencodableProgram)}
_LINE_MAX = 4 << 20  # one wire line (a request or a reply) is never longer than this
_RELAY_S = 30.0


def result_to_dict(res: ExecutionResult) -> dict[str, Any]:
    err = res.error
    return {
        "status": res.status,
        "value": res.value,
        "truncated": res.truncated,
        "limit": res.limit,
        "error": None if err is None else {"kind": err.kind, "message": err.message},
        "output": res.output,
        "pending": [
            {"step": p.step, "action": p.action, "request_id": p.request_id,
             "request_digest": p.request_digest}
            for p in res.pending
        ],
    }  # fmt: skip


def result_from_dict(d: dict[str, Any]) -> ExecutionResult:
    """The result from the server's JSON; anything malformed is a ``sandbox`` error."""
    try:
        err = d.get("error")
        return ExecutionResult(
            status=d["status"],
            value=d.get("value"),
            truncated=bool(d.get("truncated")),
            limit=d.get("limit"),
            error=None if err is None else ExecutionError(err["kind"], err["message"]),
            output=d.get("output", ""),
            pending=tuple(PendingCall(**p) for p in d.get("pending", ())),
        )
    except (KeyError, TypeError, AttributeError):
        return ExecutionResult(
            "error", error=ExecutionError("sandbox", "the sandbox server's result was malformed")
        )


def read_line(sock: socket.socket) -> bytes:
    """Bytes up to and including the first newline (or to end of stream); b'' at once on none."""
    buf = bytearray()
    while not buf.endswith(b"\n") and len(buf) < _LINE_MAX:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def _pump_one(conn: socket.socket, connect: Callable[[], socket.socket]) -> None:
    """One request line from ``conn`` to a fresh upstream, and its one reply line back."""
    try:
        with conn:
            conn.settimeout(_RELAY_S)
            req = read_line(conn)
            if not req:
                return
            with connect() as up:
                up.settimeout(_RELAY_S)
                up.sendall(req)
                reply = read_line(up)
            conn.sendall(reply)
    except OSError:
        return


class Relay:
    """Accepts on ``listener`` and forwards each connection's one line to ``connect()``."""

    def __init__(self, listener: socket.socket, connect: Callable[[], socket.socket]) -> None:
        self._listener, self._connect = listener, connect
        self._stop = threading.Event()
        listener.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=_pump_one, args=(conn, self._connect), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):  # wakes the blocked accept now, not at its timeout
            self._listener.shutdown(socket.SHUT_RDWR)
        self._thread.join(timeout=2.0)
        self._listener.close()
