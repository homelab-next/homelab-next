# SPDX-License-Identifier: Apache-2.0
"""The pieces the read-only HTTP MCP servers share: the owner-only token file, the verified-TLS
opener, the serve loop and the ``mcp --config FILE [--check]`` command line.

Private to the package. Each server keeps its own settings, its own tools and its own wording of
errors; only code that must be identical in every server (so that one fix reaches them all) lives
here.

:func:`log_refusal` writes the one journal line of a tool call that did not end well. It takes
nothing a caller or a file wrote: the server's and the caller's names as the server holds them, a
tool name the server has, the outcome, the source line that refused, and the time taken.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import pwd
import signal
import ssl
import stat
import sys
import threading
import urllib.request
from collections.abc import Callable, Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType
from typing import Any

from homelabnext._http import _NoRedirect

__all__ = [
    "PROC_TABLES",
    "REFUSAL_EVENT",
    "command_line",
    "log_refusal",
    "peer_uid",
    "read_token_file",
    "serve_until_stopped",
    "sigterm_ends_at_once",
    "socket_owner_user",
    "tls_opener",
    "user_name",
]

PROC_TABLES = ("/proc/net/tcp", "/proc/net/tcp6")
_ESTABLISHED = "01"
REFUSAL_EVENT = "tool_call_refused"
_PACKAGE = os.path.dirname(os.path.abspath(__file__)) + os.sep
_WRITING = threading.Lock()  # calls end in different threads: one whole line at a time


def _raised_at(exc: BaseException | None, here: FrameType) -> tuple[str, str]:
    """``file.py:line`` and the function of the innermost frame inside this package that ``exc``
    went through; with no exception, of ``here``. A release moves the line, not the name."""
    at = (here.f_code, here.f_lineno)
    tb = exc.__traceback__ if exc is not None else None
    while tb is not None:
        code = tb.tb_frame.f_code
        if code.co_filename.startswith(_PACKAGE):
            at = (code, tb.tb_lineno)
        tb = tb.tb_next
    return f"{os.path.basename(at[0].co_filename)}:{at[1]}", at[0].co_name


def log_refusal(
    server: str,
    caller: str | None,
    tool: str | None,
    outcome: str,
    ms: int,
    exc: BaseException | None = None,
) -> None:
    """Write the line to stderr. ``outcome`` is ``refused`` or ``failed``; ``exc`` gives only the
    source line and its function (without it, those that called this). No message, argument or
    value is taken. It never raises: a log that cannot be written costs the line, not the call."""
    with contextlib.suppress(Exception):
        at, function = _raised_at(exc, sys._getframe(1))
        line = {
            "event": REFUSAL_EVENT,
            "server": server,
            "caller": caller or "unknown",
            "tool": tool or "unknown",
            "outcome": outcome,
            "at": at,
            "in": function,
            "ms": ms,
        }
        with _WRITING:
            sys.stderr.write(json.dumps(line, separators=(",", ":")) + "\n")  # ASCII: one line
            sys.stderr.flush()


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


@contextlib.contextmanager
def sigterm_ends_at_once(last: Callable[[], None] | None = None) -> Iterator[None]:
    """While it holds, a SIGTERM ends the process at once, with success. A unit with its own
    process view (``PrivatePIDs=``) runs its program as the first process there, and the kernel
    drops a signal such a process has no handler for. ``os._exit``: the interpreter's own shutdown
    can be slow enough, with a client connected, for the service manager to kill it first and
    record a failed stop. A server that must flush something at its end does not use this.
    ``last`` runs just before that end (a server that started a child process stops it there); it
    must not block. Outside the main thread, where Python sets no handler, it changes nothing."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def end(*_: Any) -> None:
        try:
            if last is not None:
                last()
        finally:
            os._exit(0)

    before = signal.signal(signal.SIGTERM, end)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, before)


def serve_until_stopped(
    server: ThreadingHTTPServer, label: str, path: str, last: Callable[[], None] | None = None
) -> int:
    """Answer on ``server`` until interrupted; ``label`` names the command in the one log line.
    ``last`` as in :func:`sigterm_ends_at_once`; it also runs after an interrupt."""
    host, port = server.server_address[:2]
    try:
        with sigterm_ends_at_once(last):
            # said only now: whoever reads it may stop the server at once
            print(f"{label}: serving {path} on {host}:{port}", file=sys.stderr)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if last is not None:
            last()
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


# ---------------------------------------------------------------------------------------------
# who is asking: the kernel's record of the connecting socket's owner (no token, nothing a client
# can assert). Used by every server that tells its callers apart by the OS user of their socket.


def _proc_addr(text: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int] | None:
    try:
        ip_hex, port_hex = text.split(":")
        raw = bytes.fromhex(ip_hex)
        port = int(port_hex, 16)
    except ValueError:
        return None
    if len(raw) == 4:
        return ipaddress.IPv4Address(raw[::-1]), port
    if len(raw) == 16:
        v6 = ipaddress.IPv6Address(b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4)))
        return (v6.ipv4_mapped or v6), port
    return None


def _norm(addr: Sequence[Any]) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    ip = ipaddress.ip_address(str(addr[0]).split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip, int(addr[1])


def peer_uid(
    peer: Sequence[Any], local: Sequence[Any], tables: Sequence[str] = PROC_TABLES
) -> int | None:
    """The uid that owns the connecting (client) end of an accepted socket, or None.

    ``peer`` and ``local`` are the accepted socket's ``(ip, port, ...)`` as the server sees them.
    The client's own end of the connection is the ESTABLISHED entry whose local address is
    ``peer`` and whose remote address is ``local``; its uid column is the owner. None when there
    is no such entry (a remote peer, a closed socket, no table) or more than one."""
    try:
        want_local, want_remote = _norm(peer), _norm(local)
    except ValueError:
        return None
    found: list[int] = []
    for table in tables:
        try:
            lines = Path(table).read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            cols = line.split()
            if len(cols) < 8 or cols[3] != _ESTABLISHED or not cols[7].isdigit():
                continue
            if _proc_addr(cols[1]) == want_local and _proc_addr(cols[2]) == want_remote:
                found.append(int(cols[7]))
    return found[0] if len(found) == 1 else None


def user_name(uid: int) -> str | None:
    """The OS user name of ``uid``, or None when there is none."""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def socket_owner_user(
    handler: BaseHTTPRequestHandler,
    lookup: Callable[[Sequence[Any], Sequence[Any]], int | None] = peer_uid,
    user_of: Callable[[int], str | None] = user_name,
) -> str | None:
    """The OS user that owns the socket ``handler`` was accepted on, or None (a remote peer, no
    table entry, more than one, a uid with no name). ``lookup`` and ``user_of`` are seams for a
    test; the caller decides what a None means (the servers answer a bare 403).

    The kernel gives the table in pieces, and a connection that opens or closes between two of
    them can hide a live one: no answer is asked for again, twice at most."""
    uid = None
    try:
        for _ in range(3):
            uid = lookup(handler.client_address, handler.connection.getsockname())
            if uid is not None:
                break
    except (OSError, ValueError, IndexError):
        return None
    return user_of(uid) if uid is not None else None
