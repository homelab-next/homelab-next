# SPDX-License-Identifier: Apache-2.0
"""A loopback server that sends its status line, then headers one byte at a time."""

from __future__ import annotations

import contextlib
import socket
import threading
from collections.abc import Iterator

from conformance.fakes._loopback import LOOPBACK


@contextlib.contextmanager
def drip(pause: float = 0.2) -> Iterator[str]:
    server = socket.create_server((LOOPBACK, 0))
    server.settimeout(0.1)
    stop = threading.Event()

    def talk(conn: socket.socket) -> None:
        with conn, contextlib.suppress(OSError):
            conn.recv(65536)
            conn.sendall(b"HTTP/1.0 200 OK\r\nX-Slow: ")
            for _ in range(int(30 / pause)):
                if stop.wait(pause):
                    return
                conn.sendall(b"a")

    def serve() -> None:
        while not stop.is_set():
            with contextlib.suppress(OSError):
                threading.Thread(target=talk, args=(server.accept()[0],), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield f"http://{LOOPBACK}:{server.getsockname()[1]}"
    finally:
        stop.set()
        thread.join()
        server.close()
