# SPDX-License-Identifier: Apache-2.0
"""The Code Mode runner as a service (ADR-0031 CM-8a): ``hnx codemode serve``.

:class:`~homelabnext.codemode.runner.Runner` is a class; this makes it a process the broker's
``codemode.execute`` handler can reach.  The service builds the runner over two broker sockets
(the runner's own login and the sandbox's, ``SocketRunnerBroker`` and ``SocketSandboxBroker``),
listens on one Unix socket and answers **one JSON line with one JSON line**:

* in: ``{"request_id", "actor", "params"}``, the request the handler was given (``params`` is a
  ``codemode/execution_request``);
* out: ``{"ok": true, "result": <codemode/execution_result>}`` or ``{"ok": false, "reason",
  "message"}``: ``peer-refused`` (the peer's uid is not listed; nothing is read from it),
  ``request-malformed`` (not one JSON object line of the right shape), ``request-invalid`` (the
  runner refused the request) or ``runner-fault`` (a bug; the log says more).

**What stands between a peer and the runner.**  The listen socket is mode ``0660`` with the
group of the inbound login only (it is created ``0600`` and widened by hand, so there is no
moment it is more open), in a directory that is not group-writable and has nothing for others,
and every connection's peer uid (``SO_PEERCRED``) must be one of ``allowed_uids``: the file mode
and the uid are two boundaries.  ``serve`` refuses to start when the state directory is group-
or world-accessible, or when either broker socket path could be written by someone who is not
its owner (see :func:`check_broker_socket`).

**Read-only tokens.**  A token lists the actions the runner puts on it, and the broker narrows
that to what the actor may do.  The runner is given :func:`read_only_actions_for`: only an
explicit allowlist and/or the index's ``read`` tier, never what the profile happens to hold, so a
program of a profile that may write still gets a token that cannot.  No list, no start
(:class:`ServiceError`).  This is the smallest form of ADR-0031's open read-only variant.

**Executors.**  ``EXECUTORS`` is the fixed table ``--executor`` chooses from.  ``bubblewrap``
(:mod:`homelabnext.codemode.bwrap_executor`, CM-8b) starts only where its box and limits can be
made; it is not yet shown to be an isolation boundary (CM-13 and CM-14 have not run).  The
forking test fake is **not an isolation boundary**; it is refused unless the caller says
``test_only_fake``, and no deployment passes that.

The sweep (mark crashed runs ``interrupted``, drop expired journals) runs on a thread, once a
minute.  Peers are served on threads, at most ``max_connections`` at once (more are answered
``busy``); an execution holds its connection for as long as it runs, so the handler's own
timeout is the bound on a client.
"""

from __future__ import annotations

import contextlib
import grp
import json
import logging
import os
import socket
import socketserver
import stat
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from pathlib import Path
from typing import Any

from homelabnext.broker.client import BrokerClient
from homelabnext.broker.server import peer_credentials, supported

from .runner import (
    SWEEP_INTERVAL_S,
    Runner,
    RunnerError,
    SocketRunnerBroker,
    SocketSandboxBroker,
    load_index,
    load_preludes,
)

__all__ = [
    "EXECUTORS",
    "LISTEN_MODE",
    "MAX_LINE_BYTES",
    "RunnerService",
    "ServiceError",
    "check_broker_socket",
    "check_state_dir",
    "make_executor",
    "open_service",
    "read_line",
    "read_only_actions_for",
]

log = logging.getLogger("homelabnext.codemode.service")

#: the listen socket's mode: owner and the inbound login's group, nothing for others
LISTEN_MODE = 0o660
#: the longest request line (one execution request: its program is bounded by the schema)
MAX_LINE_BYTES = 4 << 20
#: seconds a peer has to send its whole line
READ_TIMEOUT_S = 10.0
MAX_CONNECTIONS = 16
LISTEN_BACKLOG = 16


class ServiceError(RuntimeError):
    """The service cannot start as asked (a refused path, a missing list, an unknown executor)."""


# ---------------------------------------------------------------- executors
def _test_fake() -> Any:
    try:  # a checkout-only path: the wheel carries no fakes
        from conformance.fakes.code_executor import ForkingExecutor
    except ImportError:
        raise ServiceError("the test fake is not installed (it is in a checkout only)") from None
    return ForkingExecutor()


def _bubblewrap() -> Any:
    from .bwrap_executor import BwrapExecutor, ExecutorUnavailable

    try:  # one harmless run: it does not start where the box or its limits cannot be made
        return BwrapExecutor()
    except ExecutorUnavailable as exc:
        raise ServiceError(str(exc)) from None


#: ``--executor`` names -> (factory, test_only).  ``bubblewrap`` is not yet shown to be an
#: isolation boundary: the probes of CM-13 and CM-14 have not run against it.
EXECUTORS: dict[str, tuple[Callable[[], Any], bool]] = {
    "bubblewrap": (_bubblewrap, False),
    "test-fake": (_test_fake, True),
}


def make_executor(name: str, *, test_only_fake: bool = False) -> Any:
    """The executor ``name`` of :data:`EXECUTORS`; a test-only one only with ``test_only_fake``."""
    try:
        factory, test_only = EXECUTORS[name]
    except KeyError:
        raise ServiceError(f"unknown executor {name!r} (one of: {', '.join(EXECUTORS)})") from None
    if test_only and not test_only_fake:
        raise ServiceError(
            f"the {name} executor is a test fake, not an isolation boundary; "
            "it starts only with --test-only-fake"
        )
    return factory()


# ---------------------------------------------------------------- tokens that only read
def read_only_actions_for(
    index: Mapping[str, Mapping[str, Mapping[str, Any]]],
    *,
    allow: Iterable[str] | None = None,
    read_tier_only: bool = False,
) -> Callable[[str], list[str]]:
    """``actions_for`` for the runner: an actor's token may list only these actions.

    ``allow`` is an explicit allowlist, ``read_tier_only`` keeps the index's ``read`` tier;
    with both, an action must satisfy both.  ``codemode.*`` is never listed.  With neither the
    result would be "everything the actor holds", so this refuses (fail closed)."""
    allowed = None if allow is None else frozenset(allow)
    if allowed is not None and not allowed:
        raise ServiceError("the action allowlist is empty; list the actions a token may carry")
    if allowed is None and not read_tier_only:
        raise ServiceError(
            "no action list: give --allow-action or --read-tier-only; "
            "a token never lists every action an actor holds"
        )

    def actions_for(actor: str) -> list[str]:
        out = []
        for name, entry in index.get(actor, {}).items():
            if name.startswith("codemode."):
                continue
            if allowed is not None and name not in allowed:
                continue
            if read_tier_only and entry.get("tier") != "read":
                continue
            out.append(name)
        return sorted(out)

    return actions_for


# ---------------------------------------------------------------- paths
def check_state_dir(path: str | os.PathLike[str]) -> Path:
    """The journal directory, created ``0700`` when missing; refused when it is a link, not
    ours, or accessible to its group or to others (it holds every result of the last days)."""
    p = Path(path)
    if not p.exists():
        p.mkdir(mode=0o700, parents=True)
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ServiceError(f"state directory {p} is not a real directory")
    if st.st_uid != os.geteuid():
        raise ServiceError(f"state directory {p} is owned by uid {st.st_uid}, not this user")
    if st.st_mode & 0o077:
        raise ServiceError(
            f"state directory {p} is mode {stat.S_IMODE(st.st_mode):o}; "
            "it must be 0700 (nothing for its group or for others)"
        )
    return p


def check_broker_socket(path: str | os.PathLike[str], *, label: str = "broker socket") -> Path:
    """A broker socket this service will speak to must be a socket that no one but its own user
    can write: not world-writable, group-writable only by a group this process is itself in, owned
    by this user or root, in a directory those two alone can change.  Anyone else who could write
    it could be the broker, or stand between the runner and the broker."""
    p = Path(path)
    try:
        st = p.lstat()
    except FileNotFoundError:
        raise ServiceError(f"{label} {p} does not exist") from None
    if not stat.S_ISSOCK(st.st_mode):
        raise ServiceError(f"{label} {p} is not a socket")
    mine = {os.getegid(), *os.getgroups()}
    me = os.geteuid()
    if st.st_uid not in (me, 0):
        raise ServiceError(f"{label} {p} is owned by uid {st.st_uid}, not this user or root")
    if st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and st.st_gid not in mine):
        raise ServiceError(f"{label} {p} is writable by someone who is not its user")
    parent = p.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid not in (me, 0):
        raise ServiceError(f"the directory of {label} {p} is not ours or root's")
    if parent.st_mode & stat.S_IWOTH or (
        parent.st_mode & stat.S_IWGRP and parent.st_gid not in mine
    ):
        raise ServiceError(f"the directory of {label} {p} is writable by someone else")
    return p


def _gid(group: str | int) -> int:
    if isinstance(group, int):
        return group
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        raise ServiceError(f"no group {group!r} for the listen socket") from None


# ---------------------------------------------------------------- the wire
def read_line(sock: socket.socket, limit: int, timeout_s: float, monotonic=time.monotonic) -> bytes:
    """One ``\\n``-ended line from ``sock`` (without the newline) within ``timeout_s`` for the
    whole line; ``ValueError`` when it is longer than ``limit``, absent, or too slow."""
    deadline = monotonic() + timeout_s
    buf = bytearray()
    while True:
        left = deadline - monotonic()
        if left <= 0:
            raise ValueError("too slow")
        sock.settimeout(left)
        try:
            chunk = sock.recv(65536)
        except OSError as exc:
            raise ValueError("unreadable") from exc
        if not chunk:
            raise ValueError("no complete line")
        buf += chunk
        end = buf.find(b"\n")
        if end >= 0:
            return bytes(buf[:end])
        if len(buf) > limit:
            raise ValueError("line too long")


def _refusal(reason: str, message: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason, "message": message}


class _Handler(socketserver.BaseRequestHandler):
    server: _Server

    def handle(self) -> None:
        svc = self.server.service
        conn: socket.socket = self.request
        try:
            _pid, uid, _ = svc.credentials(conn)
        except OSError:
            return
        if uid not in svc.allowed_uids:
            log.warning("codemode runner: refused a peer with uid %d", uid)
            self._send(conn, _refusal("peer-refused", "this peer may not use the runner"))
            return
        if not svc.slots.acquire(blocking=False):
            self._send(conn, _refusal("busy", "the runner has no free connection"))
            return
        try:
            self._send(conn, svc.answer(conn))
        finally:
            svc.slots.release()

    @staticmethod
    def _send(conn: socket.socket, response: Mapping[str, Any]) -> None:
        with contextlib.suppress(OSError):
            conn.settimeout(READ_TIMEOUT_S)
            conn.sendall(json.dumps(response, sort_keys=True).encode("utf-8") + b"\n")
            conn.shutdown(socket.SHUT_WR)


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = LISTEN_BACKLOG

    def __init__(self, service: RunnerService) -> None:
        self.service = service
        super().__init__(str(service.path), _Handler)

    def server_bind(self) -> None:
        old = os.umask(0o177)  # born 0600; widened below, so never more open than intended
        try:
            super().server_bind()
        finally:
            os.umask(old)
        os.chown(self.server_address, -1, self.service.gid)
        os.chmod(self.server_address, self.service.mode)


class RunnerService:
    """``runner`` on the Unix socket ``listen_socket`` (see the module doc).

    ``allowed_uids`` are the only peers served (required, non-empty); ``group`` owns the socket
    file (the inbound login's own group); ``credentials`` reads a connection's peer
    (default ``SO_PEERCRED``)."""

    def __init__(
        self,
        runner: Runner,
        listen_socket: str | os.PathLike[str],
        *,
        allowed_uids: Collection[int],
        group: str | int,
        mode: int = LISTEN_MODE,
        timeout_s: float = READ_TIMEOUT_S,
        max_line_bytes: int = MAX_LINE_BYTES,
        max_connections: int = MAX_CONNECTIONS,
        sweep_interval_s: float = SWEEP_INTERVAL_S,
        credentials: Callable[[socket.socket], tuple[int, int, int]] = peer_credentials,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not supported():
            raise ServiceError("peer credentials (SO_PEERCRED) are not available on this platform")
        if not allowed_uids:
            raise ServiceError("no allowed uid: the service serves nobody by default")
        if mode & 0o007 or mode & 0o600 != 0o600 or mode & ~0o777:
            raise ServiceError(f"listen mode {mode:o}: owner rw, nothing for others")
        self.runner = runner
        self.path = Path(listen_socket)
        self.allowed_uids = frozenset(int(u) for u in allowed_uids)
        self.gid = _gid(group)
        self.mode = mode
        self.timeout_s = timeout_s
        self.max_line_bytes = max_line_bytes
        self.slots = threading.BoundedSemaphore(max_connections)
        self.sweep_interval_s = sweep_interval_s
        self.credentials = credentials
        self.monotonic = monotonic
        self._server: _Server | None = None
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._serving = False

    # -- one request
    def answer(self, conn: socket.socket) -> dict[str, Any]:
        """The response to the one line ``conn`` carries."""
        try:
            raw = read_line(conn, self.max_line_bytes, self.timeout_s, self.monotonic)
            request = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _refusal("request-malformed", "one JSON object on one line")
        if not (
            isinstance(request, dict)
            and isinstance(request.get("request_id"), str)
            and isinstance(request.get("actor"), str)
            and isinstance(request.get("params"), dict)
        ):
            return _refusal("request-malformed", "request_id, actor and params are required")
        try:
            return {"ok": True, "result": self.runner.handle(request)}
        except RunnerError as exc:
            return _refusal("request-invalid", str(exc)[:200])
        except Exception:  # a bug of the runner's: say so, never take the service down
            log.exception("codemode runner: the request failed")
            return _refusal("runner-fault", "the runner failed; see its log")

    # -- life cycle
    def bind(self) -> None:
        parent = self.path.parent
        if not parent.exists():
            parent.mkdir(mode=0o750, parents=True)
            os.chown(parent, -1, self.gid)
        st = parent.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ServiceError(f"{parent} is not a real directory")
        if st.st_uid not in (os.geteuid(), 0):
            raise ServiceError(f"{parent} is not owned by this user or root")
        if st.st_mode & 0o027:
            raise ServiceError(
                f"{parent} is mode {stat.S_IMODE(st.st_mode):o}; the socket's directory must be "
                "0700 or 0750 (not group-writable, nothing for others)"
            )
        try:
            existing = self.path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(existing.st_mode):
                raise ServiceError(f"{self.path} exists and is not a socket; not replacing it")
            self.path.unlink()
        self._server = _Server(self)
        log.info("codemode runner listening on %s", self.path)

    def _sweeper(self) -> None:
        while True:
            try:
                self.runner.sweep()
            except Exception:  # the journal went away: try again next minute
                log.exception("codemode runner: the sweep failed")
            if self._stop.wait(self.sweep_interval_s):
                return

    def start(self) -> RunnerService:
        """Bind and serve on background threads (embedding and tests)."""
        if self._server is None:
            self.bind()
        assert self._server is not None
        self._serving = True
        for target in (lambda: self._server.serve_forever(poll_interval=0.2), self._sweeper):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def serve_forever(self) -> None:
        """Serve on this thread until :meth:`close` (from a signal handler's thread)."""
        if self._server is None:
            self.bind()
        assert self._server is not None
        self._serving = True
        sweeper = threading.Thread(target=self._sweeper, daemon=True)
        sweeper.start()
        self._threads.append(sweeper)
        self._server.serve_forever(poll_interval=0.2)

    def close(self) -> None:
        self._stop.set()
        server, self._server = self._server, None
        if server is not None:
            if self._serving:  # shutdown() waits for a serve_forever that never began
                server.shutdown()
            server.server_close()
            with contextlib.suppress(FileNotFoundError):
                self.path.unlink()
        for t in self._threads:
            t.join(timeout=5)
        self._threads.clear()
        close = getattr(self.runner.executor, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> RunnerService:
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()


def open_service(
    state_dir: str | os.PathLike[str],
    index_dir: str | os.PathLike[str],
    broker_socket_runner: str | os.PathLike[str],
    broker_socket_sandbox: str | os.PathLike[str],
    listen_socket: str | os.PathLike[str],
    executor: Any,
    *,
    allowed_uids: Collection[int],
    group: str | int,
    actions_for: Callable[[str], Iterable[str]] | None = None,
    allow: Iterable[str] | None = None,
    read_tier_only: bool = False,
    relay_uids: Iterable[int] | None = None,
    **runner_kw: Any,
) -> RunnerService:
    """Check the paths, build the runner, and return its service bound but not yet serving.

    ``actions_for`` overrides the token lists (tests); otherwise they come from ``allow`` and
    ``read_tier_only`` (:func:`read_only_actions_for`), which one of them must give."""
    state = check_state_dir(state_dir)
    check_broker_socket(broker_socket_runner, label="runner broker socket")
    check_broker_socket(broker_socket_sandbox, label="sandbox broker socket")
    index = load_index(index_dir)
    if actions_for is None:
        actions_for = read_only_actions_for(index, allow=allow, read_tier_only=read_tier_only)
    runner = Runner(
        SocketRunnerBroker(BrokerClient(broker_socket_runner)),
        executor,
        state,
        sandbox_broker=SocketSandboxBroker(BrokerClient(broker_socket_sandbox)),
        actions_for=actions_for,
        index=index,
        preludes=load_preludes(index_dir),
        relay_uids=relay_uids,
        **runner_kw,
    )
    service = RunnerService(runner, listen_socket, allowed_uids=allowed_uids, group=group)
    service.bind()
    return service
