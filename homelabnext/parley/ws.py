# SPDX-License-Identifier: Apache-2.0
"""A minimal WebSocket (RFC 6455) server end, standard library only: what the page's audio and
talk messages travel over (ADR-0059 decision 2).

Whether PARLEY's pipeline framework carries this socket instead is left open (the ADR marks it
*check*); the talk window, the speech and the identity checks do not depend on it. Scope: the
handshake check, text and binary messages, ping and pong, close, client frames masked as the RFC
requires, a message size limit, no extensions and no sub-protocol. A frame that breaks a rule closes
the connection (:class:`WebSocketError`).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import select
import socket
import struct
import threading
from collections.abc import Mapping

__all__ = ["MAX_MESSAGE", "WebSocket", "WebSocketError", "accept_key", "check_upgrade"]

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE = 1 << 20
TEXT, BINARY, CLOSE, PING, PONG, CONTINUATION = 1, 2, 8, 9, 10, 0


class WebSocketError(Exception):
    """The peer broke the protocol, closed, or is gone."""


def accept_key(key: str) -> str:
    # RFC 6455 fixes SHA-1 for this handshake value; it protects nothing
    digest = hashlib.sha1((key + GUID).encode(), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode()


def check_upgrade(headers: Mapping[str, str]) -> str | None:
    """The ``Sec-WebSocket-Accept`` value for a well-formed upgrade request, else ``None``."""
    conn = [t.strip().lower() for t in headers.get("Connection", "").split(",")]
    key = headers.get("Sec-WebSocket-Key", "")
    try:
        raw_len = len(base64.b64decode(key, validate=True))
    except ValueError:
        return None
    ok = (
        headers.get("Upgrade", "").lower() == "websocket"
        and "upgrade" in conn
        and headers.get("Sec-WebSocket-Version") == "13"
        and raw_len == 16
    )
    return accept_key(key) if ok else None


def _unmask(raw: bytes, mask: bytes) -> bytes:
    if not raw:
        return b""
    key = (mask * (len(raw) // 4 + 1))[: len(raw)]
    return (int.from_bytes(raw, "big") ^ int.from_bytes(key, "big")).to_bytes(len(raw), "big")


class WebSocket:
    """One connection after the 101 answer. ``receive`` is for one thread, the ``send_*`` calls
    for any."""

    def __init__(self, sock: socket.socket, *, max_message: int = MAX_MESSAGE) -> None:
        self._sock = sock
        self._max = max_message
        self._buf = b""
        self._send_lock = threading.Lock()
        self.closed = False

    # ------------------------------------------------------------------ out
    def _frame(self, opcode: int, payload: bytes) -> bytes:
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([n])
        elif n < 65536:
            head += bytes([126]) + struct.pack(">H", n)
        else:
            head += bytes([127]) + struct.pack(">Q", n)
        return head + payload

    def _send(self, opcode: int, payload: bytes) -> None:
        with self._send_lock:
            if self.closed:
                raise WebSocketError("closed")
            try:
                self._sock.sendall(self._frame(opcode, payload))
            except OSError:
                self.closed = True
                raise WebSocketError("gone") from None

    def send_text(self, text: str) -> None:
        self._send(TEXT, text.encode())

    def send_binary(self, data: bytes) -> None:
        self._send(BINARY, data)

    def close(self, code: int = 1000) -> None:
        with contextlib.suppress(WebSocketError):
            self._send(CLOSE, struct.pack(">H", code))
        self.closed = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)

    # ------------------------------------------------------------------ in
    def _read(self, n: int, timeout: float) -> bytes:
        self._sock.settimeout(timeout)
        while len(self._buf) < n:
            try:
                chunk = self._sock.recv(65536)
            except OSError:
                raise WebSocketError("gone") from None
            if not chunk:
                raise WebSocketError("closed by the peer")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def readable(self, timeout: float) -> bool:
        """Whether a frame (or the end) can be read now, waiting at most ``timeout`` seconds."""
        if self._buf:
            return True
        ready, _, _ = select.select([self._sock], [], [], timeout)
        return bool(ready)

    def receive(self, timeout: float = 10.0) -> tuple[str, bytes | str]:
        """The next message: ``("text", str)`` or ``("binary", bytes)``. Pings are answered, a
        close ends with :class:`WebSocketError`."""
        parts: list[bytes] = []
        kind = 0
        size = 0
        while True:
            b0, b1 = self._read(2, timeout)
            fin, opcode, rsv = bool(b0 & 0x80), b0 & 0x0F, b0 & 0x70
            if rsv or not b1 & 0x80:  # no extensions; a client frame is always masked
                raise WebSocketError("a frame breaks the rules")
            n = b1 & 0x7F
            if n == 126:
                (n,) = struct.unpack(">H", self._read(2, timeout))
            elif n == 127:
                (n,) = struct.unpack(">Q", self._read(8, timeout))
            if n > self._max or size + n > self._max:
                raise WebSocketError("a message is too large")
            mask = self._read(4, timeout)
            raw = self._read(n, timeout)
            data = _unmask(raw, mask)
            if opcode in (CLOSE, PING, PONG):
                if not fin or n > 125:
                    raise WebSocketError("a control frame breaks the rules")
                if opcode == PING:
                    self._send(PONG, bytes(data))
                elif opcode == CLOSE:
                    self.close()
                    raise WebSocketError("closed by the peer")
                continue
            if opcode in (TEXT, BINARY):
                if parts:
                    raise WebSocketError("a message began inside another")
                kind = opcode
            elif opcode != CONTINUATION or not parts:
                raise WebSocketError("a frame breaks the rules")
            parts.append(bytes(data))
            size += n
            if fin:
                break
        payload = b"".join(parts)
        if kind == TEXT:
            try:
                return "text", payload.decode()
            except UnicodeDecodeError:
                raise WebSocketError("text is not UTF-8") from None
        return "binary", payload
