# SPDX-License-Identifier: Apache-2.0
"""``hnx status serve``: the same page and ``status.json``, live from the hub's state.

Read-only by construction: the handler answers ``GET`` and ``HEAD`` (every other method is
``405``) for the routes :func:`homelabnext.status.views.route_ceiling` declares, by tier, and
``404`` for every other path, whatever site would offer it:

- **released** (:data:`~homelabnext.status.views.RELEASED_ROUTES`, ceiling ``clear``): ``/``,
  ``/index.html``, ``/status.json`` and the agent summary pages and exports, for every viewer,
  each through its release transform (a release that fails is ``500``).  ``/`` and ``/index.html``
  alone have a second reader: with a HUD configured, a viewer who passes the front door (granted
  ``red``) gets the HUD (:mod:`homelabnext.status.hud`) or its named view
  (:mod:`homelabnext.status.hud_panels`) instead; no other request does, and ``/status.json``
  never does;
- **withheld** (:data:`~homelabnext.status.views.WITHHELD_ROUTES`, ``red``): the strategy,
  projects, orchestration, agent runs, baselines, map and directory pages, the HUD's lists (``/hud``) and the
  maps' script, the agent board's data (:mod:`homelabnext.status.agents.board`), the web app's
  manifest and icons (:mod:`homelabnext.status.webapp`) and the
  phone app (``/app``: its page and files, :mod:`homelabnext.status.appshell`, and its data,
  :mod:`homelabnext.status.app`), ``403`` unless the request passes the trusted front door, judged
  before any site does any work, and access-logged;
- **private** (:data:`~homelabnext.status.views.PRIVATE_ROUTES`, ``red``): ``/private/*``, front
  door plus the access log; ``/approvals`` and ``/memory``, front door plus the approver group.

A ``POST`` is answered only on a route of the closed list :data:`homelabnext.status.door.WRITES`
that a configured page site serves, and every write passes that door (front door, approver group,
same-origin, a form token): ``/approvals/decide`` with the Approvals page
(:mod:`homelabnext.status.approvals`, which also binds the digest the person saw),
``/settings/notify`` with the message settings (:mod:`homelabnext.status.settings_page`),
``/item/dispatch`` with "Send an agent" (:mod:`homelabnext.status.send_site`) and
``/item/dismiss`` and ``/item/undo`` with the item store (:mod:`homelabnext.status.dismiss`),
``/memory/pick`` with picking on the memory page (:mod:`homelabnext.status.memory_page`),
``/question/answer`` with the answers (:mod:`homelabnext.status.answers`).  Every
other ``POST`` is ``405``.
Each request builds the document from the state file only -- it never calls a source -- so a hung
or blackholed source cannot stall the console (O-07); collection runs elsewhere
(``hnx status collect``).  ``hnx status serve`` builds it through a :class:`DocumentMemo`: one
build is reused while every input file (the state file, the activity store and its ``-wal``) is
unchanged and the clock is in the same :data:`DOCUMENT_BUCKET_S` window, so a burst of cheap
requests cannot each load every activity event; a write or a retention purge changes the store's
files and so drops the reused build.

It binds loopback by default.  Another address is refused unless ``allow_remote=True``, which
also requires ``allowed_hosts``: the server has no authentication of its own, so exposing it is a
decision for the proxy in front (the forward-auth edge), not a default.  Off loopback it also needs
either ``tls`` (:class:`homelabnext.status.tls.TLSSettings`: a TLS listener that requires a client
certificate from the edge's CA, optionally pinned to the edge's name) or the explicit
``plain_http=True`` opt-in (tests, lab-in-a-box).

**Who is the edge.**  Over TLS, a request's source address reaches the front door
(:mod:`homelabnext.status.agents.auth`) only when its connection presented a verified client
certificate that passes the pin; and a request that is not from a trusted proxy (by that rule) has
every identity header (:data:`IDENTITY_STRIP`) removed before any route sees it, so a client-sent
``X-Auth-Request-Preferred-Username`` or ``X-Forwarded-User`` never names anybody.  Over plain
HTTP the source address alone decides, as before Stage 5.

**DNS rebinding.**  Binding loopback is not enough: a web page the operator visits can point a
hostname of its own at the loopback address and read ``status.json`` same-origin.  So every request whose
``Host`` hostname (or ``Origin`` hostname, when the header is present) is not in the allowed set --
the IPv4 loopback address, ``localhost``, ``::1`` plus any configured ``allowed_hosts`` -- gets ``403``, as does
a request without ``Host``.  No CORS header is ever sent.  Every response carries ``nosniff``,
``no-store`` and a CSP that allows exactly the page's one inline stylesheet (by hash), nothing
else (after the AOS-1 monitor's ``hostAllowed``, MIT).
"""

from __future__ import annotations

import contextlib
import copy
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext._http import is_loopback
from homelabnext.edge_identity import IDENTITY_HEADERS

from . import appshell, webapp
from .agents import boardpage
from .release import ReleaseError
from .render import render_html, shell_html, style_hash
from .tls import CONNECTION_DEADLINE_S, HANDSHAKE_TIMEOUT_S, ServerTLSSettings, TLSSettings
from .views import dumps, public_status, route_ceiling, withheld_route

LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow the read-only console binds loopback by default
LOOPBACK_NAMES = frozenset({LOOPBACK, "localhost", "::1"})
#: connections the console serves at once; more are answered 503 at once (BoundedHTTPServer)
DEFAULT_MAX_CONNECTIONS = 64
#: at most one refused-TLS-connection line on stderr per this many seconds
REFUSAL_LOG_EVERY_S = 60.0
#: the listen backlog of the hub's listeners
LISTEN_BACKLOG = 128
_BUSY = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
    b"Content-Length: 5\r\nConnection: close\r\nRetry-After: 5\r\n\r\nbusy\n"
)
_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


#: identity headers some proxy or framework reads that the platform's set does not name: dropped,
#: with every header carrying the identity mark (``auth-request``, any spelling), from a request
#: that is not from a trusted proxy (an untrusted request names nobody, whatever it sends)
IDENTITY_STRIP = (
    "X-Forwarded-User",
    "X-Forwarded-Preferred-Username",
    "X-Forwarded-Email",
    "X-Forwarded-Groups",
    "X-Remote-User",
    "Remote-User",
)
_STRIP_FOLDED = frozenset(h.lower().replace("_", "-") for h in IDENTITY_STRIP)


def is_identity_header(name: str) -> bool:
    """Whether a request header names a person or their groups (see :data:`IDENTITY_STRIP`)."""
    return (
        IDENTITY_HEADERS.carries_mark(name)
        or name.strip().lower().replace("_", "-") in _STRIP_FOLDED
    )


def strip_identity(headers: Any) -> list[str]:
    """Remove every identity header from ``headers`` (an ``email.message.Message``), every
    occurrence; the names removed (for tests)."""
    names = sorted({k for k in headers if is_identity_header(k)})
    for name in names:
        del headers[name]
    return names


def _canonical(addr: str | None) -> str | None:
    try:
        ip = ipaddress.ip_address((addr or "").strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:  # a dual-stack socket's spelling
        ip = ip.ipv4_mapped
    return str(ip)


def host_header_name(value: str | None) -> str | None:
    """The hostname of a ``Host`` header (``name``, ``name:port``, ``[v6]:port``), lower-cased;
    None when absent or malformed."""
    if not value or any(c in value for c in "/@ \t"):
        return None
    try:
        name = urllib.parse.urlsplit(f"//{value.strip()}").hostname
    except ValueError:
        return None
    return name.rstrip(".") if name else None


def origin_name(value: str) -> str | None:
    """The hostname of an ``Origin`` header (``null`` and garbage -> None)."""
    try:
        parts = urllib.parse.urlsplit(value.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return parts.hostname.rstrip(".")


def host_allowed(host: str | None, origin: str | None, allowed: frozenset[str]) -> bool:
    """True when the Host hostname, and the Origin hostname if one was sent, are both allowed."""
    if host_header_name(host) not in allowed:
        return False
    return origin is None or origin_name(origin) in allowed


# What a refusal's log line may say about the request: these headers only (never Cookie,
# Authorization or the front-door secret header), each capped and stripped of control characters.
REFUSAL_HEADERS = ("Host", "Origin", "Sec-Fetch-Mode", "Sec-Fetch-Site", "X-Forwarded-Host")
REFUSAL_VALUE_MAX = 200
REFUSALS_PER_MINUTE = 10  # logged refusals per client per minute; the rest are only counted
REFUSALS_PER_MINUTE_ALL = 120  # and across all clients, so rotating addresses cannot multiply it
REFUSAL_CLIENTS_MAX = 1024  # clients the limiter remembers (oldest dropped), so it cannot grow
_UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def clean_value(value: object, limit: int = REFUSAL_VALUE_MAX) -> str:
    """``value`` with control characters (CR, LF, ESC, C1, line separators) removed and at most
    ``limit`` characters, so a hostile header cannot forge or split a log line."""
    return _UNPRINTABLE.sub("", str(value))[:limit]


class RefusalLimiter:
    """At most ``per_minute`` logged refusals per client per 60 s; the others are counted and the
    count is reported on that client's next logged line."""

    def __init__(
        self,
        per_minute: int = REFUSALS_PER_MINUTE,
        *,
        clock: Callable[[], float] = time.monotonic,
        clients: int = REFUSAL_CLIENTS_MAX,
        total: int = REFUSALS_PER_MINUTE_ALL,
    ):
        self.per_minute = per_minute
        self.total = total
        self._all: deque[float] = deque()
        self.clock = clock
        self.clients = clients
        self._lock = threading.Lock()
        self._seen: dict[str, deque[float]] = {}
        self._dropped: dict[str, int] = {}

    def take(self, client: str) -> tuple[bool, int]:
        """(log this one?, refusals suppressed since this client's last logged line)."""
        now = self.clock()
        with self._lock:
            q = self._seen.pop(client, None) or deque()
            while q and now - q[0] >= 60.0:
                q.popleft()
            self._seen[client] = q  # most recently used last
            while len(self._seen) > self.clients:
                gone = next(iter(self._seen))
                del self._seen[gone]
                self._dropped.pop(gone, None)
            while self._all and now - self._all[0] >= 60.0:
                self._all.popleft()
            if len(q) >= self.per_minute or len(self._all) >= self.total:
                self._dropped[client] = self._dropped.get(client, 0) + 1
                return False, 0
            q.append(now)
            self._all.append(now)
            return True, self._dropped.pop(client, 0)


class BoundedHTTPServer(ThreadingHTTPServer):
    """A :class:`ThreadingHTTPServer` that serves at most ``max_connections`` connections at
    once, and at most ``max_per_client`` from one client address (None: no per-client cap): one
    more is answered ``503`` on the accepting thread and closed, without a thread of its own, so
    clients that connect and send nothing cannot pin a thread and a socket each until the host
    runs out, and one host cannot take every slot.  ``deadline_s`` (None: none) bounds a whole
    connection: when it passes, the socket is shut down, however slowly the peer keeps sending
    (each handler's read timeout only bounds one read)."""

    daemon_threads = True
    #: the listen backlog (socketserver's default is 5): a burst of connects waits in the kernel
    #: for the fast accept loop instead of being dropped (SYN retries, seconds of delay)
    request_queue_size = LISTEN_BACKLOG

    def __init__(
        self,
        address,
        handler,
        *,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_per_client: int | None = None,
        deadline_s: float | None = None,
        tls: TLSSettings | ServerTLSSettings | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        if max_connections < 1:
            raise ValueError("max_connections is at least 1")
        if max_per_client is not None and max_per_client < 1:
            raise ValueError("max_per_client is at least 1")
        if deadline_s is not None and deadline_s <= 0:
            raise ValueError("deadline_s is positive")
        self.slots = threading.BoundedSemaphore(max_connections)
        self.max_per_client = max_per_client
        self.deadline_s = deadline_s
        self.per_client: dict[str, int] = {}
        self._clients = threading.Lock()
        #: the TLS listener's settings and context (None: plain HTTP); loaded before binding, so
        #: a bad certificate fails the start, never the first connection
        self.tls = tls
        self.clock = clock  # the refusal log's rate limit
        self.tls_refused = 0
        self._refusal_said: float | None = None
        self.tls_context = tls.context() if tls is not None else None
        super().__init__(address, handler)

    def get_request(self):
        """Accept, and over TLS wrap the socket without handshaking: the handshake runs on the
        connection's own thread (:meth:`_handshake`), never on this accepting one."""
        sock, addr = super().get_request()
        if self.tls_context is None:
            return sock, addr
        try:
            return (
                self.tls_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False),
                addr,
            )
        except (OSError, ValueError):
            sock.close()
            raise OSError("TLS wrap failed") from None

    def _handshake(self, request) -> bool:
        """The TLS handshake within :data:`HANDSHAKE_TIMEOUT_S`, then the client-name pin.  False
        (the connection is closed without a byte of HTTP) on any failure: no certificate, one
        from another CA, plain HTTP on the TLS port, a stalled peer, or a name not pinned."""
        try:
            request.settimeout(HANDSHAKE_TIMEOUT_S)
            request.do_handshake()
            peer = request.getpeername()
            if self.tls.name_allowed(request.getpeercert(), peer[0] if peer else None):
                return True
            why = "client certificate outside the pin (its name, or its source address)"
        except (OSError, ValueError) as exc:
            why = getattr(exc, "reason", None) or type(exc).__name__
            if isinstance(exc, ssl.SSLError):
                self._linger(request)
        self._refusal(why)
        return False

    @staticmethod
    def _linger(request) -> None:
        """After a TLS refusal (its alert already sent), read what the peer still sends until it
        closes, for at most a second: closing a socket that holds unread bytes resets the
        connection, and a TLS 1.3 client that sends its request before it reads the alert would
        see that reset (a broken pipe) instead of the alert, depending only on timing."""
        try:
            request.settimeout(1.0)
            request.shutdown(socket.SHUT_WR)
            while request.recv(65536):
                pass
        except (OSError, ValueError):
            pass

    def _refusal(self, why: str) -> None:
        """Count a refused TLS connection; say so on stderr at most once a minute (the count
        since, and the last reason), so a probe or a misconfigured edge is visible."""
        with self._clients:
            self.tls_refused += 1
            now = self.clock()
            said = self._refusal_said
            if said is not None and now - said < REFUSAL_LOG_EVERY_S:
                return
            self._refusal_said, count = now, self.tls_refused
        print(
            f"hnx status serve: {count} TLS connection(s) refused so far (last: {why})",
            file=sys.stderr,
            flush=True,
        )

    def _client(self, client_address) -> str:
        return str(client_address[0]) if client_address else ""

    def _take(self, client: str) -> bool:
        with self._clients:
            held = self.per_client.get(client, 0)
            if self.max_per_client is not None and held >= self.max_per_client:
                return False
            self.per_client[client] = held + 1
            return True

    def _give(self, client: str) -> None:
        with self._clients:
            left = self.per_client.get(client, 1) - 1
            if left > 0:
                self.per_client[client] = left
            else:
                self.per_client.pop(client, None)

    def _busy(self, request) -> None:
        with contextlib.suppress(OSError):
            request.setblocking(False)  # never block the accepting thread on this peer
            request.send(_BUSY)
        self.shutdown_request(request)

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            self._busy(request)
            return
        client = self._client(client_address)
        if not self._take(client):
            self.slots.release()
            self._busy(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._give(client)
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        lock, open_, cut_off = threading.Lock(), [True], threading.Event()

        def cut() -> None:  # the deadline: the handler's next read or write fails at once
            with lock:
                if open_[0]:
                    cut_off.set()
                    with contextlib.suppress(OSError):
                        request.shutdown(socket.SHUT_RDWR)

        timer = None
        if self.deadline_s is not None:
            timer = threading.Timer(self.deadline_s, cut)
            timer.daemon = True
            timer.start()
        try:
            if self.tls_context is not None and not self._handshake(request):
                return  # refused in the handshake (the finally below closes it)
            self.finish_request(request, client_address)
        except Exception:
            if (
                not cut_off.is_set()
            ):  # a handler failing on the socket the deadline shut is not news
                self.handle_error(request, client_address)
        finally:
            if timer is not None:
                timer.cancel()
            with lock:  # never shut down a descriptor that close has since handed to another
                open_[0] = False
            self.shutdown_request(request)
            self._give(self._client(client_address))
            self.slots.release()


#: how long one built document may be reused while its inputs are unchanged (s)
DOCUMENT_BUCKET_S = 15.0


def _stat(path: str | os.PathLike[str]) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


class DocumentMemo:
    """``build()`` reused while nothing it reads has changed: the key is the clock's
    ``bucket_s`` window and the identity, mtime and size of every path ``inputs()`` names (a
    missing file is part of the key too).  Each caller gets its own copy, so a request that
    changes its document cannot change the next one's.  Thread-safe; two requests racing on a
    changed key may both build (the later stores its build)."""

    def __init__(
        self,
        build: Callable[[], Mapping[str, Any]],
        inputs: Callable[[], Iterable[str | os.PathLike[str]]],
        clock: Callable[[], float],
        *,
        bucket_s: float = DOCUMENT_BUCKET_S,
    ) -> None:
        if bucket_s <= 0:
            raise ValueError("bucket_s must be positive")
        self._build, self._inputs, self._clock, self._bucket = build, inputs, clock, bucket_s
        self._lock = threading.Lock()
        self._key: tuple[Any, ...] | None = None
        self._doc: Mapping[str, Any] | None = None
        self.builds = 0  # how many times build() ran (observability, tests)

    def _key_now(self) -> tuple[Any, ...]:
        return (int(self._clock() // self._bucket), tuple(_stat(p) for p in self._inputs()))

    def __call__(self) -> Mapping[str, Any]:
        key = self._key_now()
        with self._lock:
            if self._key == key and self._doc is not None:
                return copy.deepcopy(self._doc)
        doc = self._build()
        with self._lock:
            self.builds += 1
            self._key, self._doc = key, doc
        return copy.deepcopy(doc)


def make_server(
    document: Callable[[], Mapping[str, Any]],
    *,
    host: str = LOOPBACK,
    port: int = 0,
    allow_remote: bool = False,
    allowed_hosts: Iterable[str] = (),
    docs_base: str = "docs",
    agents: Any = None,
    strategy: Any = None,
    baselines: Any = None,
    projects: Any = None,
    approvals: Any = None,
    orchestration: Any = None,
    registers: Any = None,
    brief: Any = None,
    changes: Any = None,
    approved: Any = None,
    work: Any = None,
    file_results: Any = None,
    attack_tests: Any = None,
    maps: Any = None,
    hud: Any = None,
    lab_map: Any = None,
    agent_runs: Any = None,
    app: Any = None,
    app_names: webapp.AppNames | None = None,
    settings: Any = None,
    sender: Any = None,
    memory: Any = None,
    answers: Any = None,
    closer: Any = None,
    releases: Any = None,
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    max_per_client: int | None = None,
    tls: TLSSettings | None = None,
    plain_http: bool = False,
) -> ThreadingHTTPServer:
    """A server for ``document()`` (called once per request).  ``port=0`` picks a free port;
    at most ``max_connections`` are served at once (:class:`BoundedHTTPServer`).

    ``allowed_hosts``: hostnames (no port) a request's ``Host``/``Origin`` may name besides the
    loopback names; required with ``allow_remote``.  ``agents``: an
    :class:`homelabnext.status.agents.pages.AgentSite` adds the agent pages (and, behind its
    trusted front door only, the private tier); ``strategy``: a
    :class:`homelabnext.strategy.pages.StrategySite` adds the strategy pages; ``baselines``: a
    :class:`homelabnext.compute.pages.BaselineSite` adds the Baselines page; ``approvals``: a
    :class:`homelabnext.status.approvals.ApprovalsSite` adds the Approvals page and its one
    ``POST`` route; ``maps``: a :class:`homelabnext.status.maps.MapSite` adds the generated maps
    (topology, dataflow, architecture, roadmap: ADR-0018); ``projects``: a
    :class:`homelabnext.projects.pages.ProjectsSite` adds the Projects page; ``orchestration``: an
    :class:`homelabnext.orchestration.pages.OrchestrationSite` adds the Orchestration page;
    ``registers``: a :class:`homelabnext.status.registers.RegistersSite` adds the register pages (Kanban,
    Lessons, Runbooks, Invariants); ``brief``: a
    :class:`homelabnext.status.brief.BriefSite` adds the daily brief and its archive; ``changes``:
    a :class:`homelabnext.status.changes.ChangesSite` adds the What changed page; ``approved``: an
    :class:`homelabnext.status.approved.ApprovedSite` adds the page of approved items that wait;
    ``work``: a :class:`homelabnext.status.work_page.WorkSite` adds who works on what;
    ``file_results``: a :class:`homelabnext.status.file_results_page.FileResultsSite` adds the
    malware sandbox's submissions; ``attack_tests``: a
    :class:`homelabnext.status.attack_tests_page.AttackTestsSite` adds the results of the site's
    own harmless attack tests.

    ``lab_map``: a :class:`homelabnext.status.lab_map.LabMapSite` adds the lab map (a withheld
    route).

    ``agent_runs``: a :class:`homelabnext.status.agent_runs.AgentRunsSite` adds the agent runs and
    the page of one run (withheld routes).

    ``hud``: a :class:`homelabnext.status.hud.HudSite`: the signed-in home page at ``/`` and its
    lists under ``/hud`` (a withheld route).  ``/`` answers by the viewer's grant: a request that
    passes the trusted front door and holds a viewer group gets the HUD (access-logged); every
    other request, and every request when no HUD or no front door is configured, gets the public
    page below, byte for byte.  ``/index.html`` answers by the same grant with
    the HUD's named view.  ``/status.json`` is never either.

    ``settings``: a :class:`homelabnext.status.settings_page.SettingsSite` adds ``/settings`` and
    its ``POST``.

    ``sender``: a :class:`homelabnext.status.send_site.SendSite` adds ``POST /item/dispatch``,
    served only while the sender's socket is there, and lets the HUD draw its button.

    ``memory``: a :class:`homelabnext.status.memory_page.MemorySite` adds ``/memory`` (approver
    group only) and, for an approver, its menu entry on every page; with its ``pick``, also
    ``POST /memory/pick``.

    ``closer``: a :class:`homelabnext.status.close_site.CloseSite` adds ``GET /hud/alert`` and
    ``POST /alert/close``, the latter served only while the closer's socket is there.

    ``answers``: a :class:`homelabnext.status.answers.AnswerSite` adds ``POST /question/answer``
    (approver group only) and draws the form on ``/kanban?question=`` and in the app.

    ``app``: a :class:`homelabnext.status.app.AppSite`: what those pages say as JSON, under
    ``/app`` (a withheld route), and with it the phone app's page and files
    (:mod:`homelabnext.status.appshell`).

    The public view: ``/`` and ``/index.html`` (for every request the HUD does not take) and
    ``/status.json`` are the document through its release transform
    (``releases``, default the hub's registry: ADR-0033 decision 7), for every request.  Their
    ceiling is ``clear``, so a request through the trusted front door gets the same fields (the
    private tier's grant shows only in the private menu group), and neither the bind address nor
    ``allowed_hosts`` changes what they hold.  A release that fails is a ``500`` with no body
    from the document.

    ``tls``: serve over TLS and require a client certificate (:mod:`homelabnext.status.tls`);
    ``plain_http``: the explicit opt-in to plain HTTP off loopback (refused together with
    ``tls``).  Over TLS a request is from a trusted proxy only with a verified, pinned certificate
    *and* a trusted source address; a request that is not has its identity headers removed."""
    extra = frozenset(h.strip().lower().rstrip(".") for h in allowed_hosts if h.strip())
    if allow_remote and not extra:
        raise ValueError("allow_remote needs allowed_hosts: the hostnames clients will use")
    if not is_loopback(host) and not allow_remote:
        raise ValueError(
            f"refusing to bind {host}: the status console is loopback-only unless allow_remote "
            "is set (put the forward-auth proxy in front of it)"
        )
    if isinstance(tls, ServerTLSSettings):
        raise ValueError("the console needs client certificates: server-only TLS is the ingest's")
    if tls is not None and plain_http:
        raise ValueError("plain_http and tls are exclusive: choose one listener")
    if tls is None and not is_loopback(host) and not plain_http:
        raise ValueError(
            f"refusing plain HTTP on {host}: off loopback the hub serves TLS with client "
            "certificates (tls) unless plain_http is set explicitly (tests, lab-in-a-box)"
        )
    allowed = LOOPBACK_NAMES | extra
    front = next(
        (fd for fd in (getattr(s, "front_door", None) for s in (agents, approvals)) if fd), None
    )
    trusted_proxies: frozenset[str] = front.trusted if front is not None else frozenset()

    def _public(doc: Mapping[str, Any], *, contract: bool = False) -> dict[str, Any] | None:
        """The one producer of the public document here: ``doc`` through its release transform,
        None when the release fails (fail closed: the caller answers ``500``)."""
        try:
            return public_status(doc, releases, contract=contract)
        except ReleaseError:
            return None

    if hud is not None:
        hud.docs_base = docs_base  # the named view (/hud/panels) links its items like /index.html

    from . import door  # here: the door uses this module's guard and limiter
    from .lab_map import ROUTES as lab_map_routes

    #: route to (a refusal before the form is read, the write): only routes of the closed list
    writers: dict[str, tuple[Callable[..., Any], Callable[..., Any]]] = {}
    if approvals is not None:

        def decide(client: str | None, headers: Any, read: Callable[[int], bytes]) -> Any:
            return approvals.decide(document(), client, headers, read)

        writers[door.DECIDE] = (lambda *a: approvals.refuse(*a), decide)
    dismissals = hud.dismissals if hud is not None else None
    if dismissals is not None:
        from . import dismiss

        for route, name in (
            (dismiss.DISMISS, dismiss.VIEW_DISMISS),
            (dismiss.UNDO, dismiss.VIEW_UNDO),
        ):
            writers[route] = (
                lambda *a, name=name: dismissals.refuse(name, *a),
                lambda *a, route=route: dismissals.write(route, document, *a),
            )
    if settings is not None:

        def notify(client: str | None, headers: Any, read: Callable[[int], bytes]) -> Any:
            return settings.write(document, client, headers, read)

        writers[door.NOTIFY] = (lambda *a: settings.refuse(*a), notify)
    if sender is not None:
        from .hud import SendCards

        def dispatch_item(client: str | None, headers: Any, read: Callable[[int], bytes]) -> Any:
            cards = SendCards(hud, document) if hud is not None else None
            return sender.write(client, headers, read, cards)

        writers[door.DISPATCH] = (sender.refuse, dispatch_item)
    if memory is not None and memory.pick:
        writers[door.PICK] = (memory.refuse, memory.write)
    if answers is not None:

        def answer(client: str | None, headers: Any, read: Callable[[int], bytes]) -> Any:
            return answers.write(client, headers, read, document=document)

        writers[door.ANSWER] = (answers.refuse, answer)
        if app is not None:
            app.answers = answers
        answers.registers.answers = answers
    if closer is not None:
        writers[door.CLOSE] = (lambda *a: closer.approvals.refuse(*a), closer.write)
        if app is not None:
            app.closer = closer
    if not set(writers) <= set(door.WRITES):
        raise ValueError("a write outside the closed list (door.WRITES)")

    limiter = RefusalLimiter()
    refusal_log = next(
        (lg for lg in (getattr(s, "access_log", None) for s in (approvals, agents)) if lg), None
    )

    class Handler(BaseHTTPRequestHandler):
        server_version = "hnx-status"
        sys_version = ""
        timeout = 30  # a client that stops mid-request (a form body) cannot hold a thread

        def _reply(self, code: int, ctype: str, body: bytes, extra: dict | None = None) -> None:
            # a hub with the phone app: every page a signed-in person can reach leads back to it
            if app is not None and not appshell.is_page(self.path.partition("?")[0]):
                ctype, body = self._dead_end(code, ctype, body)
                if ctype.startswith("text/html"):
                    body = webapp.way_back(body)
            if memory is not None and code == 200 and ctype.startswith("text/html"):
                body = memory.menu(body, self._client(), self.headers)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            headers = {**_HEADERS, **(extra or {})}
            csp = headers["Content-Security-Policy"]
            headers["Content-Security-Policy"] = webapp.page_csp(csp, ctype, body)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _dead_end(self, code: int, ctype: str, body: bytes) -> tuple[str, bytes]:
            """A bare error (a refused form, an address that is gone) a signed-in reader's browser
            would show as its whole window, put into the hub's page so that it has the way back.
            Every other reply, and what a script asked for, stays as it is."""
            if (
                code < 400
                or not ctype.startswith(("text/plain", "text/html"))
                or b"<body" in body
                or (self.headers.get("Sec-Fetch-Mode") or "").strip().lower() != "navigate"
                or not agents
                or not agents.authorize(self._client(), self.headers).allowed
            ):
                return ctype, body
            said = html.escape(body.decode("utf-8", "replace").strip())
            page = shell_html({}, "Not done", f"<p>{said}</p>", nav="")
            return "text/html; charset=utf-8", page.encode("utf-8")

        def _client(self) -> str | None:
            """The source address the front door judges, after dropping every identity header
            from a request that is not from a trusted proxy.  Over TLS the address counts only
            when the connection's verified certificate passes the pin (the handshake already
            refused a missing or foreign one); an address that is not a trusted proxy's, or no
            address, leaves a request that names nobody."""
            addr = self.client_address[0] if self.client_address else None
            if tls is not None:
                cert = (
                    self.request.getpeercert() if isinstance(self.request, ssl.SSLSocket) else None
                )
                if not tls.name_allowed(cert, addr):
                    addr = None
            if addr is None or _canonical(addr) not in trusted_proxies:
                strip_identity(self.headers)
            return addr

        def _guard(self) -> bool:
            """403 unless Host names an allowed host (DNS rebinding) and Origin, if sent, does too,
            except on a top-level navigation: a GET or HEAD the browser marks
            ``Sec-Fetch-Mode: navigate`` (a forbidden header name: a page's script cannot set it).
            A browser that reaches the hub at the end of a cross-site redirect chain (the IdP's
            sign-in form, then the front door's callback) sends ``Origin: null`` or the IdP's
            origin on that navigation, and refusing it would refuse every sign-in.  A script's
            cross-origin fetch is still refused, and every write (door.WRITES) keeps its own
            Origin check and its form token."""
            navigation = self.command in ("GET", "HEAD") and (
                (self.headers.get("Sec-Fetch-Mode") or "").strip().lower() == "navigate"
            )
            origin = None if navigation else self.headers.get("Origin")
            if host_allowed(self.headers.get("Host"), origin, allowed):
                return True
            self._log_refusal()
            self._reply(403, "text/plain; charset=utf-8", b"forbidden: host not allowed\n")
            return False

        def _log_refusal(self, *, journal: bool = True) -> None:
            """Log a refusal; whatever goes wrong while logging, the 403 is still sent."""
            try:
                self._log_refusal_line(journal=journal)
            except Exception:
                with contextlib.suppress(Exception):
                    print("hnx-status: refusal log failed", file=sys.stderr)

        def _log_refusal_line(self, *, journal: bool = True) -> None:
            """One line for a host-guard refusal, so the cause is not silent: method and route
            (no query), the :data:`REFUSAL_HEADERS` the guard judged, and the peer address, to
            stderr (the journal) and, as ``outcome: refused``, to the access log.  Rate-limited
            per client; never a cookie, credential or the front-door secret header."""
            peer = self.client_address[0] if self.client_address else "-"
            client = clean_value(peer, 64) or "-"
            fwd = ""
            if self._client() is not None and _canonical(peer) in trusted_proxies:
                # behind the trusted front door every peer is the proxy: judge (and name) the
                # client it forwarded, its own last X-Forwarded-For entry
                fwd = clean_value(
                    (self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip(), 64
                )
            key = f"{client}>{fwd}" if fwd else client
            ok, dropped = limiter.take(key)
            if not ok:
                return
            method = clean_value(self.command or "-", 16)
            route = clean_value(self.path.partition("?")[0].partition("#")[0]) or "-"
            seen = {h: clean_value(self.headers.get(h) or "") for h in REFUSAL_HEADERS}
            parts = [f"{h}={json.dumps(v)}" for h, v in seen.items()]
            extra = f" suppressed={dropped}" if dropped else ""
            line = (
                f"hnx-status: refused host not allowed: {method} {json.dumps(route)} "
                f"client={client}{' forwarded_for=' + json.dumps(fwd) if fwd else ''} "
                f"{' '.join(parts)}{extra}"
            )
            with contextlib.suppress(OSError, ValueError):
                print(line, file=sys.stderr, flush=True)
            if journal and refusal_log is not None:
                fields = {h.lower().replace("-", "_"): v for h, v in seen.items()}
                if dropped:
                    fields["suppressed"] = str(dropped)
                if fwd:
                    fields["forwarded_for"] = fwd
                try:
                    refusal_log.append(
                        "", route.lstrip("/") or "/", outcome="refused",
                        reason="host not allowed", method=method, client=client, **fields,
                    )  # fmt: skip
                except OSError as exc:
                    with contextlib.suppress(OSError, ValueError):
                        print(f"hnx-status: access log not written: {exc}", file=sys.stderr)

        def _get(self) -> None:
            if not self._guard():
                return
            route, _, query = self.path.partition("?")
            client = self._client()
            # a link never acts
            if route in writers and (
                route.startswith("/item/") or route in (door.ANSWER, door.CLOSE)
            ):
                self._reply(405, "text/plain; charset=utf-8", b"POST only\n", {"Allow": "POST"})
                return
            if route in ("/", "/index.html") and hud is not None and agents is not None:
                # the two routes with two readers: a request that passes the front door and holds
                # a viewer group is granted red and gets the HUD (/) or the named view
                # (/index.html); everyone else, and every request when no HUD is configured, gets
                # the public page below, untouched
                decision = agents.authorize(client, self.headers)
                if decision.allowed:
                    user, named = decision.user or "", route != "/"
                    if named:
                        reply = hud.panels(document(), at=route)
                    else:
                        actor = hud.actor(client, self.headers, user)
                        may = sender is not None and sender.approvals.may_decide(
                            client, self.headers, user
                        )
                        reply = hud.root(query, document(), user, actor=actor, may_send=may)
                    if agents.access_log is not None:
                        agents.access_log.append_throttled(user, "index.html" if named else "hud")
                    self._reply(*reply)
                    return
            if route in ("/", "/index.html", "/status.json"):
                doc = _public(document(), contract=route == "/status.json")
                if doc is None:
                    self._reply(500, "text/plain; charset=utf-8", b"withdrawn: release failed\n")
                    return
                if route == "/status.json":  # the public contract: no private group either
                    self._reply(200, "application/json", dumps(doc).encode("utf-8"))
                    return
                private = bool(agents) and agents.authorize(client, self.headers).allowed
                html = render_html(doc, docs_base=docs_base, live=True, private=private)
                self._reply(200, "text/html; charset=utf-8", html.encode("utf-8"))
            elif hit := self._page(route, query, client):
                self._reply(*hit)
            elif route.startswith("/private"):  # no activity store: still never served
                self._reply(403, "text/plain; charset=utf-8", b"forbidden: private view\n")
            else:
                self._reply(404, "text/plain; charset=utf-8", b"not found\n")

        def _page(self, route: str, query: str, client: str | None) -> Any:
            """The first page site's response for ``route``, or None; the document is built
            once, and only when some site is configured.

            A withheld route (:func:`homelabnext.status.views.withheld_route`: strategy,
            projects, orchestration, the registers, the daily brief, what changed, what is approved and waits, who works on what, the files handed in, the agent runs, baselines, the maps and the directory pages,
            which have no release transform, ADR-0033 decision 8) is judged **first**: a request that does not
            pass the trusted front door gets ``403`` before any site does any work, and the same
            ``403`` whether or not that site is configured (always, without an activity store's
            front door).  One that passes reaches only the withheld sites and is access-logged
            like every private view.  (The phone app's two routes about broker requests are judged
            as early, by the Approvals page's rule.)  The agent pages, which are public, get the released
            document only; the Approvals page, private, judges the caller itself.  A route with
            no declared ceiling (:func:`homelabnext.status.views.route_ceiling`) is ``404``
            before any site sees it, so a page a site adds without declaring it is never served."""
            if route_ceiling(route) is None:
                return None
            if withheld_route(route):
                decision = app.door(route, client, self.headers) if app is not None else None
                if decision is None and agents:
                    decision = agents.authorize(client, self.headers)
                if decision is None or not decision.allowed:
                    plain = 403, "text/plain; charset=utf-8", b"forbidden: private view\n"
                    return appshell.refused(route) or plain
                # an AgentSite has a board; the stand-in of a hub without an activity store has none
                board = getattr(agents, "board", None)
                if board is not None and (
                    hit := boardpage.handle(route) or board.handle(route, query)
                ):
                    if agents.access_log is not None:  # polled: one line an hour
                        agents.access_log.append_throttled(decision.user or "", "board")
                    return hit
                if app is not None:
                    log = agents.access_log if agents else None
                    if hit := app.handle(
                        route,
                        query,
                        document,
                        client,
                        self.headers,
                        user=decision.user or "",
                        log=log,
                    ):
                        return hit
                if lab_map is not None and route in lab_map_routes:
                    hit = lab_map.handle(route, query, document())
                    if agents.access_log is not None:  # it reloads itself: one line an hour
                        agents.access_log.append_throttled(decision.user or "", "lab-map")
                    return hit
                # packaged files: no site and no document
                if app is None:
                    hit = appshell.gone(route) or webapp.response(route, names=app_names)
                else:
                    hit = appshell.response(route, app.names, app.features)
                    hit = hit or webapp.response(route, app=True, names=app.names)
                if hit:
                    if agents.access_log is not None and hit[0] == 200:
                        # a browser asks again with every page it loads: one line an hour
                        agents.access_log.append_throttled(decision.user or "", route.lstrip("/"))
                    return hit
                withheld = [
                    s
                    for s in (
                        closer,  # its confirm page lies below the HUD's
                        hud,
                        strategy,
                        projects,
                        orchestration,
                        answers,  # one page of the registers', with a form: before them
                        registers,
                        brief,
                        changes,
                        approved,
                        work,
                        file_results,
                        attack_tests,
                        agent_runs,
                        baselines,
                        maps,
                    )
                    if s
                ]
                if not withheld:
                    return None
                doc = document()
                for site in withheld:
                    kw = {}
                    if site is closer:
                        user = decision.user or ""
                        may = closer.approvals.may_decide(client, self.headers, user)
                        kw = {"user": user, "may": may}
                    elif site is answers:
                        user = decision.user or ""
                        may = answers.approvals.may_decide(client, self.headers, user)
                        kw = {"user": user, "may": may}
                    elif site is hud:
                        user = decision.user or ""
                        kw = {"user": user, "actor": hud.actor(client, self.headers, user)}
                        if sender is not None:
                            kw["may_send"] = sender.approvals.may_decide(client, self.headers, user)
                    if hit := site.handle(route, query, doc, **kw):
                        if agents.access_log is not None:
                            agents.access_log.append(decision.user or "", route.lstrip("/"))
                        return hit
                return None
            sites = [s for s in (memory, settings, approvals, agents) if s is not None]
            if not sites:
                return None
            doc = document()
            for site in sites:
                view = doc
                if site is agents:  # the agent pages' shell: the released document only
                    view = _public(doc)
                    if view is None:
                        return 500, "text/plain; charset=utf-8", b"withdrawn: release failed\n"
                if hit := site.handle(route, query, view, client, self.headers):
                    return hit
            return None

        do_GET = _get
        do_HEAD = _get

        def _refuse(self) -> None:
            if not self._guard():
                return
            self._reply(
                405, "text/plain; charset=utf-8", b"read-only: GET only\n", {"Allow": "GET, HEAD"}
            )

        def do_POST(self) -> None:
            route = self.path.partition("?")[0]
            writer = writers.get(route)
            service = {door.DISPATCH: sender, door.CLOSE: closer}.get(route)
            if writer is not None and service is not None and not service.ready():
                if self._guard():  # as every POST that is not served, with the sentence why
                    self._reply(405, *service.away(), {"Allow": "GET, HEAD"})
                return
            if writer is None:
                self._refuse()
                return
            refuse, write = writer
            client = self._client()
            if not host_allowed(self.headers.get("Host"), self.headers.get("Origin"), allowed):
                # the same DNS-rebinding refusal as every route, and logged like every attempt
                self._log_refusal(journal=False)  # (the access record is the write's own)
                self._reply(*refuse(client, self.headers, 403, "host not allowed"))
                return
            self._reply(*write(client, self.headers, self.rfile.read))

        do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _refuse

        def log_message(self, *a: Any) -> None:  # quiet; the CLI prints the URL once
            pass

    return BoundedHTTPServer(
        (host, port),
        Handler,
        max_connections=max_connections,
        max_per_client=max_per_client,
        tls=tls,
        # a whole connection is bounded, plain HTTP too: a peer that sends one byte per read
        # timeout (or handshakes and then trickles) cannot hold a slot past the deadline
        deadline_s=CONNECTION_DEADLINE_S,
    )
