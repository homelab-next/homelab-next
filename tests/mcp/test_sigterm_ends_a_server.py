# SPDX-License-Identifier: Apache-2.0
"""SIGTERM ends a server at once and with success, with a client connected: also when the server is
the first process of its own process view, where a signal without a handler is dropped."""

from __future__ import annotations

import signal
import socket
import subprocess
import sys
import types

import pytest

from homelabnext.status.serve import LOOPBACK

SERVER = """
import sys, types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from homelabnext import _mcp_serve, notevault_mcp
from homelabnext.status import cli
server = ThreadingHTTPServer((sys.argv[1], 0), BaseHTTPRequestHandler)
port = server.server_address[1]
print(port, flush=True)
settings = types.SimpleNamespace(paths={"/mcp": "real"}, listen_host=sys.argv[1], listen_port=port)
"""


@pytest.mark.parametrize(
    "serve",
    [
        '_mcp_serve.serve_until_stopped(server, "t", "/mcp")',
        'notevault_mcp.serve_until_stopped(server, settings, "t")',
        "cli._serve(server, None)",
    ],
)
def test_sigterm_ends_it_with_success(serve: str) -> None:
    with subprocess.Popen(
        [sys.executable, "-c", SERVER + serve, LOOPBACK],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    ) as p:
        try:
            port = int(p.stdout.readline())
            # answered once, so it serves; then a client that stays
            with socket.create_connection((LOOPBACK, port), timeout=20) as first:
                first.sendall(b"GET / HTTP/1.0\r\n\r\n")
                assert first.recv(12) == b"HTTP/1.0 501"
            with socket.create_connection((LOOPBACK, port), timeout=20):
                p.send_signal(signal.SIGTERM)
                assert p.wait(timeout=20) == 0
        finally:
            p.kill()


@pytest.mark.parametrize("which", ["shared", "vault"])
def test_the_line_comes_after_the_handler(which: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Whoever reads "serving" may stop the server at once: a stop before the handler was set
    ended it with a signal (seen on a slow runner, 2026-12-30)."""
    from homelabnext import _mcp_serve, notevault_mcp

    default, seen = signal.getsignal(signal.SIGTERM), []

    class Said:
        def write(self, text: str) -> int:
            if "serving" in text:
                seen.append(signal.getsignal(signal.SIGTERM))
            return len(text)

        def flush(self) -> None: ...

    server = types.SimpleNamespace(
        server_address=(LOOPBACK, 1), serve_forever=lambda: None, server_close=lambda: None
    )
    monkeypatch.setattr(sys, "stderr", Said())
    if which == "shared":
        _mcp_serve.serve_until_stopped(server, "t", "/mcp")
    else:
        settings = types.SimpleNamespace(paths={"/mcp": ""}, listen_host=LOOPBACK, listen_port=1)
        notevault_mcp.serve_until_stopped(server, settings, "t")
    assert len(seen) == 1 and seen[0] is not default


def test_the_handler_is_gone_afterwards() -> None:
    from homelabnext._mcp_serve import sigterm_ends_at_once

    before = signal.getsignal(signal.SIGTERM)
    with sigterm_ends_at_once():
        assert signal.getsignal(signal.SIGTERM) is not before
    assert signal.getsignal(signal.SIGTERM) is before
