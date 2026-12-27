# SPDX-License-Identifier: Apache-2.0
"""A connection that trusts one service's own certificate and follows nothing.

``http.client`` alone: no redirect is followed and no proxy setting is read, so a credential goes
to the address it was given for and no other.
"""

from __future__ import annotations

import contextlib
import http.client
import socket
import ssl
import threading
import urllib.parse
from collections.abc import Callable, Iterator

from homelabnext._http import check_plaintext

__all__ = ["connector", "deadline"]


@contextlib.contextmanager
def deadline(conn: http.client.HTTPConnection, seconds: float) -> Iterator[threading.Event]:
    """Connect ``conn`` and end it ``seconds`` from now, whatever it is then reading.

    A socket timeout starts again with every byte, so a peer that drips its status line or headers
    would hold the call for as long as it likes.  A timer shuts the socket instead; the event says
    that it did, since what was being read then ends as if the peer had closed.
    """
    fired = threading.Event()
    conn.connect()
    sock = conn.sock

    def end() -> None:
        fired.set()
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)

    timer = threading.Timer(max(seconds, 0), end)
    timer.daemon = True
    timer.start()
    try:
        yield fired
    finally:
        timer.cancel()
        conn.close()


def connector(
    base_url: str, *, credentials: bool, ca_file: str | None, server_name: str | None
) -> tuple[Callable[[float], http.client.HTTPConnection], str, str]:
    """``(connect(timeout), path prefix, address for a repr)`` for ``base_url``."""
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("base_url must be an http(s) URL supplied by the caller")
    check_plaintext(base_url, credentials=credentials, allow_plaintext=False)
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    shown = f"{parts.scheme}://{host}:{port}"
    prefix = parts.path.rstrip("/")
    if parts.scheme == "http":
        return (
            lambda timeout: http.client.HTTPConnection(host, port, timeout=timeout),
            prefix,
            shown,
        )
    ctx = ssl.create_default_context(cafile=ca_file)
    # the service's own certificate is a leaf: a partial chain is the whole check
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    name = server_name or host

    class Named(http.client.HTTPSConnection):
        def connect(self) -> None:  # the name checked is the certificate's, not the address
            sock = socket.create_connection((self.host, self.port), self.timeout)
            self.sock = ctx.wrap_socket(sock, server_hostname=name)

    return lambda timeout: Named(host, port, timeout=timeout), prefix, shown
