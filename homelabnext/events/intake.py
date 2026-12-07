# SPDX-License-Identifier: Apache-2.0
"""The events intake: the forwarder's server side (ADR-0009, docs/events.md "The intake").

Publishers never speak the bus: they POST an event to a forwarder (:class:`HttpForwarder`, the
orchestration controller's sender, the SIEM's and the dataflow's emitters).  This is that
forwarder.  It runs next to the bus (role ``events_bus``, ``hnx events intake``), so its own bus
user is the only identity that publishes what it accepts, and each HTTP caller is held to the
event types and sources its token was issued for.

``POST /v1/events`` (``Content-Type: application/cloudevents+json`` or ``application/json``,
``Authorization: Bearer <token>``, optional ``Idempotency-Key: <event id>``):

======  =====================================================================================
202     published: ``{"duplicate": false}``
200     already held (same id, same body): ``{"duplicate": true}``
400     not an event the schemas accept, or an ``Idempotency-Key`` other than the event's id
401     no token, or a token no publisher holds
403     the event's ``type`` or ``source`` is not one this token may publish
409     this id was published with a different body (an id collision: permanent)
411     no ``Content-Length`` (a chunked body is not read)
413     a body over :data:`MAX_BODY_BYTES`
415     another content type
503     the bus did not store it: retry the same event (nothing was recorded)
======  =====================================================================================

That is the forwarder contract of :class:`~homelabnext.events.forwarder.HttpForwarder`: a 401 or
403 leaves the event pending at the sender until the configuration is fixed, a 5xx retries.
``GET /healthz`` answers ``{"status": "ok", "bus": "ok"|"down"|"unknown"}`` without a credential
(``bus`` is the outcome of the last publish, never a probe).

**Idempotent by id, twice over.**  The bus dedupes a repeated message id (JetStream's
``Nats-Msg-Id`` within the stream's duplicate window), and the intake keeps the canonical body's
digest of the newest :data:`DEFAULT_MAX_IDS` ids it published, so a repeat with the same body is a
duplicate and one with a different body is refused (409), which the bus alone cannot see.  The
digest is recorded only after the bus acknowledged the event: a crash in between leaves no
record, the sender retries, and the bus answers the repeat as a duplicate.

**Nothing secret logged.**  Log lines name the publisher, the event id and type and the outcome,
never a body, a token or the bus credential (a secret name in the target file).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import logging
import re
import signal
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .consumer import decode_event
from .envelope import EventError, body_digest, canonical_body
from .producers import type_set_problems

log = logging.getLogger("homelabnext.events.intake")

#: Largest body accepted (the alert intake's bound): an event is a small JSON document, and the
#: bus's own 1 MiB payload limit must never be what refuses one.
MAX_BODY_BYTES = 256 * 1024
#: How many published ids keep their digest (the newest), for the 409 on a changed body.
DEFAULT_MAX_IDS = 5000
#: Seconds a connection may take to send its request (a slow client cannot hold a thread).
REQUEST_TIMEOUT_S = 10.0
PATH = "/v1/events"
CONTENT_TYPES = ("application/cloudevents+json", "application/json")
_SECRET_REF = re.compile(r"secret:[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*)*")
_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
_SOURCE = re.compile(r"[a-z][a-z0-9+.-]*:[A-Za-z0-9._~:/@+-]{1,200}")
_TYPE = re.compile(r"homelabnext(?:\.[a-z][a-z0-9_]*){2,}")


class IntakeConfigError(ValueError):
    """The intake's configuration is unusable (its message names the field, never a value)."""


@dataclass(frozen=True)
class Publisher:
    """One HTTP caller: the token it presents (a secret reference) and what it may publish."""

    name: str
    token: str
    types: frozenset[str]
    sources: frozenset[str]


@dataclass(frozen=True)
class IntakeConfig:
    publishers: tuple[Publisher, ...]
    state: str
    max_ids: int = DEFAULT_MAX_IDS


def _strings(value: Any, pattern: re.Pattern[str], what: str) -> frozenset[str]:
    if not isinstance(value, list) or not value:
        raise IntakeConfigError(f"{what} is a non-empty list")
    if not all(isinstance(v, str) and pattern.fullmatch(v) for v in value):
        raise IntakeConfigError(f"{what}: every entry must match {pattern.pattern}")
    return frozenset(value)


def parse_config(doc: Any) -> IntakeConfig:
    """The intake's settings from their JSON form (the role's ``intake.json``)."""
    if not isinstance(doc, dict):
        raise IntakeConfigError("the configuration is a JSON object")
    unknown = set(doc) - {"publishers", "state", "max_ids"}
    if unknown:
        raise IntakeConfigError(f"unknown keys: {sorted(unknown)}")
    state = doc.get("state")
    if not isinstance(state, str) or not state.startswith("/"):
        raise IntakeConfigError("state is an absolute path")
    max_ids = doc.get("max_ids", DEFAULT_MAX_IDS)
    if not isinstance(max_ids, int) or isinstance(max_ids, bool) or not 1 <= max_ids <= 1_000_000:
        raise IntakeConfigError("max_ids is an integer from 1 to 1000000")
    raw = doc.get("publishers")
    if not isinstance(raw, list) or not raw:
        raise IntakeConfigError("publishers is a non-empty list")
    pubs: list[Publisher] = []
    for i, p in enumerate(raw):
        if not isinstance(p, dict) or set(p) != {"name", "token", "types", "sources"}:
            raise IntakeConfigError(f"publishers[{i}] has exactly name, token, types, sources")
        if not isinstance(p["name"], str) or not _NAME.fullmatch(p["name"]):
            raise IntakeConfigError(f"publishers[{i}].name must match {_NAME.pattern}")
        if not isinstance(p["token"], str) or not _SECRET_REF.fullmatch(p["token"]):
            raise IntakeConfigError(
                f"publishers[{i}].token is a secret name (secret:<name>), never a value"
            )
        pubs.append(
            Publisher(
                name=p["name"],
                token=p["token"],
                types=_strings(p["types"], _TYPE, f"publishers[{i}].types"),
                sources=_strings(p["sources"], _SOURCE, f"publishers[{i}].sources"),
            )
        )
    for i, pub in enumerate(pubs):
        # a caller allowed part of a producer's set would hold that producer's outbox (403)
        problems = type_set_problems(pub.types)
        if problems:
            raise IntakeConfigError(f"publishers[{i}].types: {'; '.join(problems)}")
    if len({p.name for p in pubs}) != len(pubs):
        raise IntakeConfigError("publisher names are distinct")
    if len({p.token for p in pubs}) != len(pubs):
        raise IntakeConfigError("every publisher has a token of its own")
    return IntakeConfig(publishers=tuple(pubs), state=state, max_ids=max_ids)


def env_token_lookup(environ: Mapping[str, str] | None = None) -> Callable[[str], str]:
    """``secret:<name>`` -> the value of ``HNX_SECRET_<NAME>`` in ``environ`` (the process's
    environment by default: the unit's root-only environment file), ``""`` when unset."""
    import os

    from homelabnext.registry.model import secret_env_name

    env = os.environ if environ is None else environ
    return lambda ref: env.get(secret_env_name(ref), "")


@dataclass(frozen=True)
class Answer:
    status: int
    body: dict[str, Any]


class Intake:
    """The request logic, without HTTP: :meth:`handle` takes the headers and the body.

    ``bus_factory`` returns an :class:`~conformance.protocols.events.EventBus` (the standing
    stream, never created here); it is called lazily, and again after a failed publish (the
    connection is dropped and rebuilt).  Publishes are serialised: one bus connection, one
    publish at a time."""

    def __init__(
        self,
        config: IntakeConfig,
        bus_factory: Callable[[], Any],
        *,
        lookup: Callable[[str], str] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        from homelabnext.state import StateStore

        self.config = config
        self._factory = bus_factory
        self._clock = clock
        self._lookup = lookup or env_token_lookup()
        self._store = StateStore(config.state)
        self._bus: Any = None
        self._lock = threading.Lock()
        self.bus_state = "unknown"
        # every token must be readable at start: a publisher whose token is unset could never
        # be authenticated, and a 401 for it would read as the caller's fault
        for p in config.publishers:
            if not self._token(p):
                raise IntakeConfigError(f"publisher {p.name}: secret {p.token} is not set")

    def _token(self, p: Publisher) -> str:
        value = self._lookup(p.token) or ""
        if any(c in value for c in "\r\n\x00") or value != value.strip():
            raise IntakeConfigError(f"publisher {p.name}: secret {p.token} is not one clean line")
        return value

    def _caller(self, authorization: str | None) -> Publisher | None:
        """The publisher whose token the header carries (every token compared, constant time)."""
        if not authorization or not authorization.startswith("Bearer "):
            return None
        given = authorization[len("Bearer ") :].encode()
        found = None
        for p in self.config.publishers:
            want = self._token(p).encode()
            if hmac.compare_digest(hashlib.sha256(given).digest(), hashlib.sha256(want).digest()):
                found = found or p
        return found

    def handle(self, headers: Mapping[str, str], body: bytes) -> Answer:
        h = {k.lower(): v for k, v in headers.items()}
        caller = self._caller(h.get("authorization"))
        if caller is None:
            return Answer(401, {"error": "unauthorized"})
        ctype = h.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype not in CONTENT_TYPES:
            return Answer(415, {"error": f"content type must be one of {', '.join(CONTENT_TYPES)}"})
        try:
            event = decode_event(body)
        except EventError as exc:
            return Answer(400, {"error": str(exc), "problems": list(exc.problems)[:5]})
        eid, etype, source = event["id"], event["type"], event["source"]
        if etype not in caller.types or source not in caller.sources:
            log.warning(
                "refused %s %s from %s: not its type or source", eid[:80], etype, caller.name
            )
            return Answer(403, {"error": "this token may not publish that type from that source"})
        key = h.get("idempotency-key")
        if key is not None and key != eid:
            return Answer(400, {"error": "Idempotency-Key is not the event's id"})
        digest = body_digest(event)
        with self._lock:
            rec = self._store.get(eid)
            held = rec["digest"] if isinstance(rec, dict) else None
            if held is not None and held != digest:
                log.warning("refused %s %s from %s: id collision", eid[:80], etype, caller.name)
                return Answer(409, {"error": "this id was published with a different body"})
            try:
                if self._bus is None:
                    self._bus = self._factory()
                self._bus.publish(etype, canonical_body(event), msg_id=eid)
            except Exception as exc:  # the class only: a bus error can quote an endpoint
                self.bus_state = "down"
                self._drop()
                log.error("bus refused %s %s: %s", eid[:80], etype, type(exc).__name__)
                return Answer(503, {"error": "the bus did not store the event; retry it"})
            self.bus_state = "ok"
            if held is None:
                self._record(eid, digest)
        log.info(
            "%s %s %s from %s", "duplicate" if held else "published", eid[:80], etype, caller.name
        )
        return Answer(200, {"duplicate": True}) if held else Answer(202, {"duplicate": False})

    def _record(self, eid: str, digest: str) -> None:
        """Keep ``eid``'s digest and only the newest ``max_ids`` (the store sorts its keys, so
        each record carries its own time)."""
        now = self._clock()

        def fn(data: dict[str, Any]) -> bool:
            data[eid] = {"digest": digest, "at": now}
            extra = len(data) - self.config.max_ids
            if extra > 0:
                for k in sorted(data, key=lambda k: _at(data[k]))[:extra]:
                    del data[k]
            return True

        self._store.rewrite(fn)

    def _drop(self) -> None:
        bus, self._bus = self._bus, None
        if bus is not None:
            with contextlib.suppress(Exception):  # closing a connection that already failed
                bus.close()

    def close(self) -> None:
        with self._lock:
            self._drop()


def _at(rec: Any) -> float:
    at = rec.get("at") if isinstance(rec, dict) else None
    return float(at) if isinstance(at, int | float) else 0.0


def make_server(intake: Intake, host: str, port: int) -> ThreadingHTTPServer:
    """A threading HTTP server for ``intake`` on ``host:port`` (``serve_forever`` it)."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "hnx-events-intake"
        sys_version = ""
        timeout = REQUEST_TIMEOUT_S

        def _send(self, status: int, body: Mapping[str, Any]) -> None:
            out = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self) -> None:
            if self.path != "/healthz":
                self._send(404, {"error": "not found"})
                return
            self._send(200, {"status": "ok", "bus": intake.bus_state})

        def do_POST(self) -> None:
            if self.path != PATH:
                self._send(404, {"error": "not found"})
                return
            if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length") is None:
                self._send(411, {"error": "Content-Length is required"})
                return
            try:
                size = int(self.headers["Content-Length"])
            except ValueError:
                self._send(400, {"error": "Content-Length is not a number"})
                return
            if size < 0 or size > MAX_BODY_BYTES:
                # a body up to four times the bound is read and dropped, so the sender gets its
                # 413 rather than a reset; anything larger is not read at all
                if 0 < size <= 4 * MAX_BODY_BYTES:
                    self.rfile.read(size)
                self.close_connection = True
                self._send(413, {"error": f"body over {MAX_BODY_BYTES} bytes"})
                return
            body = self.rfile.read(size)
            try:
                ans = intake.handle(dict(self.headers.items()), body)
            except Exception as exc:  # never a crash, never a traceback to the caller
                log.error("intake failed: %s", type(exc).__name__)
                ans = Answer(503, {"error": "internal error; retry the event"})
            self._send(ans.status, ans.body)

        def log_message(self, *_a: Any) -> None:  # the intake logs its own lines
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def events_bus(target: str, *, stream: str, subject_prefix: str) -> Callable[[], Any]:
    """A factory for the bus the target file's ``events`` binding names, on the standing
    ``stream`` / ``subject_prefix``, which it never creates (the bus user holds no create)."""
    from dataclasses import replace

    from homelabnext.conform.target import load_target, make_factory

    binding = load_target(target).binding("events")
    if binding.builtin or not binding.adapter:
        raise IntakeConfigError(f"{target}: the events binding must name an adapter")
    config = {
        **binding.config,
        "scratch": False,
        "provision": False,
        "stream": stream,
        "subject_prefix": subject_prefix,
    }
    return make_factory(replace(binding, config=config))


def add_parser(sub: Any) -> None:
    p = sub.add_parser("intake", help="serve the events forwarder (HTTP in, the bus out)")
    p.add_argument("--config", required=True, help="the intake's JSON settings (publishers, state)")
    p.add_argument("--events-target", required=True, help="the target file binding `events`")
    p.add_argument("--stream", required=True)
    p.add_argument("--subject-prefix", required=True)
    p.add_argument("--listen", required=True, help="the address to bind (an IP address)")
    p.add_argument("--port", type=int, required=True)


def main(a: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="hnx-events-intake %(levelname)s %(message)s")
    try:
        config = parse_config(json.loads(Path(a.config).read_text(encoding="utf-8")))
        factory = events_bus(a.events_target, stream=a.stream, subject_prefix=a.subject_prefix)
        intake = Intake(config, factory)
        server = make_server(intake, a.listen, a.port)
    except (OSError, ValueError) as exc:
        print(f"hnx events intake: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    log.info(
        "listening on %s port %d for %d publisher(s)", a.listen, a.port, len(config.publishers)
    )
    try:
        stop.wait()
    finally:
        server.shutdown()
        server.server_close()
        intake.close()
    return 0


def publishers_types(config: IntakeConfig) -> Iterable[str]:
    """Every event type some publisher may send (what the bus user's grants must cover)."""
    return sorted({t for p in config.publishers for t in p.types})
