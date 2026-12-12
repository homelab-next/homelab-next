# SPDX-License-Identifier: Apache-2.0
"""The pieces the read-only HTTP MCP servers share: the owner-only token file, the verified-TLS
opener, the serve loop and the ``mcp --config FILE [--check]`` command line.

Private to the package. Each server keeps its own settings, its own tools and its own wording of
errors; only code that must be identical in every server (so that one fix reaches them all) lives
here.
"""

from __future__ import annotations

import ssl
import stat
import sys
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from homelabnext._http import _NoRedirect

__all__ = ["command_line", "read_token_file", "serve_until_stopped", "tls_opener"]


def read_token_file(path: str, error_cls: type[Exception]) -> str:
    """The one token in an owner-only file; ``error_cls`` is raised (never with the path) when
    the file cannot be read, is readable by group or others, or is not exactly one token."""
    p = Path(path)
    try:
        mode = p.stat().st_mode
        text = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise error_cls(
            f"a token file cannot be read ({exc.strerror or type(exc).__name__})"
        ) from None
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise error_cls("a token file is readable by group or others: it must be 0600")
    if not text or any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in text):
        raise error_cls("a token file is empty or is not one token")
    return text


def tls_opener(ca_file: str | None, server_name: str | None) -> urllib.request.OpenerDirector:
    """Verified https (system roots, or ``ca_file`` plus ``server_name``), no redirect, no proxy."""
    from homelabnext.clients_mcp import _Handler  # late: clients_mcp is itself a client of this

    ctx = ssl.create_default_context(cafile=ca_file)
    if ca_file:
        # a self-signed certificate as the anchor has no CA flag: Python's strict check refuses it;
        # the chain, name and dates are still checked
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return urllib.request.build_opener(
        _NoRedirect, urllib.request.ProxyHandler({}), _Handler(ctx, server_name)
    )


def serve_until_stopped(server: ThreadingHTTPServer, label: str, path: str) -> int:
    """Answer on ``server`` until interrupted; ``label`` names the command in the one log line."""
    host, port = server.server_address[:2]
    print(f"{label}: serving {path} on {host}:{port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def command_line(argv: list[str], label: str, doc: str | None) -> tuple[str, bool] | int:
    """``(config path, check?)`` for ``mcp --config FILE [--check]``; otherwise the exit code to
    return at once: 0 after printing ``doc`` for ``-h``/``--help``, 2 (with the usage line) for
    anything else."""
    if {"-h", "--help"} & set(argv):
        print(doc)
        return 0
    match argv:
        case ["mcp", "--config", config]:
            return config, False
        case ["mcp", "--config", config, "--check"]:
            return config, True
    print(f"usage: {label} --config FILE [--check]", file=sys.stderr)
    return 2
