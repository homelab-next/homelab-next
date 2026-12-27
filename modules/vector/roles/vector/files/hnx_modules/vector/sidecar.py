# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: vector-sidecar
#   kind: service
#   purpose: Label and remap every event the Vector aggregator hands over, with the core library's own label rules, and forward the rows.
#   owner: platform
#   trigger: [role:vector]
#   inputs: the aggregator's events on a local socket and the rendered label tables
#   outputs: labelled OCSF rows on the forward socket and a status file
#   exit:
#     "0": stopped cleanly
"""The enrichment sidecar: every event the aggregator receives is labelled and remapped here.

Vector owns the transport (the listeners, the files it tails, the disk buffer, the object store
writes); this process owns the two things the ``log-pipeline`` contract is about, and it owns them
with the core library's own rules, not a port: ``homelabnext.logpipeline.enrich`` (the runtime
label from the address the collector saw) and ``enrich_tlp`` (the TLP label from the route's
declaration).  The deployment copies ``homelabnext/tlp.py``, ``homelabnext/logpipeline/``
verbatim beside this file (tests prove the copy is byte-identical and its closure complete), so the
rule that runs on the guest is the rule the conformance suite proved.

Envelope (one JSON object per line from Vector, written by its per-input ``remap`` stamp, which
holds only constants and fields the SOURCE component sets, never a field of the event body)::

    {"route": "<module>/<dataset>", "peer": "<address the socket source saw>" | null,
     "line": "<the raw text line>"}   or   {"route": ..., "event": {...}}

Output (one JSON object per line to Vector): ``{"table": T, "row": {...}}``, the labelled raw
event (table ``raw_archive``) and one row per OCSF class the event maps to (``ocsf.map_event``).

The observed address.  Per route, ``observe`` says where the collector's address comes from:
``peer`` (the peer of the connection), ``agent`` (the address the Wazuh manager recorded for the
agent that sent the event, ``agent.ip``: the manager's own record) or ``recorded`` (a service that
writes about its clients, trusted by the route's ``trusted`` addresses for syslog, or by the route
itself for the sensors: the client the router or sensor recorded).  Anything else the event says
about itself is never consulted.

Before anything is made of an event, ``become_env.clean`` takes the values of a rollout task's
environment out of every string of it (counted under ``hidden``); an event it fails on keeps only what says where it came
from (counted under ``hide_failed``).

A line that does not parse is archived whole (decoder ``unparsed``), never dropped; an event the
OCSF remap cannot map keeps its raw row and is counted.  A network monitor record opened by one of
``raw_only_sources`` gets its raw row only; the rows left out so are counted under ``raw_only``.
The sidecar also counts, per route, the
events it left without a runtime label: an unknown address and ``none`` read the same to the
detections, so that count is the only sign of a model runtime seen from an unlisted address.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import json
import os
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext.logpipeline import (  # the library's own rule (verbatim copy on the guest)
    RuntimeTable,
    SourceTable,
    enrich,
)
from homelabnext.logpipeline import tlp_labels as tl

from . import become_env, ocsf

CONFIG_SCHEMA = "hnx-vector.enrich/v1"
OBSERVE = ("peer", "agent", "recorded")
KINDS = tuple(ocsf.MAPPERS)
KNOWN_TABLES = {ocsf.RAW_TABLE, *ocsf.CLASSES}
MAX_LINE = 1 << 20  # a line over 1 MiB is archived truncated, never buffered whole
STOP_GRACE = 5.0  # seconds to finish what was handed over before a stop (the engine kills after 10)
TICK = 0.2  # no wait of the sender is longer before it looks whether it is to give up


class ConfigError(ValueError):
    """An enrich.json that is not a valid ``hnx-vector.enrich/v1`` document."""


def load_config(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, Mapping) or doc.get("schema") != CONFIG_SCHEMA:
        raise ConfigError(f"schema is not {CONFIG_SCHEMA!r}")
    routes = doc.get("routes")
    if not isinstance(routes, Mapping) or not routes:
        raise ConfigError("routes is not a non-empty object")
    for route, pol in routes.items():
        if tl._route(route) is None:
            raise ConfigError(f"{route!r} is not <module>/<dataset>")
        if not isinstance(pol, Mapping) or set(pol) - {
            "kind",
            "observe",
            "trusted",
            "only",
            "except",
        }:
            raise ConfigError(
                f"{route}: a policy holds kind, observe, trusted, only and except only"
            )
        if pol.get("kind") not in KINDS or pol.get("observe") not in OBSERVE:
            raise ConfigError(f"{route}: kind is one of {KINDS}, observe one of {OBSERVE}")
        if pol.get("kind") != "siem" and pol["observe"] == "agent":
            raise ConfigError(f"{route}: observe agent is for a siem route")
        trusted = pol.get("trusted", [])
        if not isinstance(trusted, list) or any(not isinstance(t, str) for t in trusted):
            raise ConfigError(f"{route}: trusted is a list of addresses")
        if "only" in pol and "except" in pol:
            raise ConfigError(f"{route}: only and except are alternatives")
        for key in ("only", "except"):
            names = pol.get(key, [])
            if not isinstance(names, list) or set(map(str, names)) - KNOWN_TABLES:
                raise ConfigError(f"{route}: {key} is a list of the pipeline's tables")
    ids = doc.get("detection_ids", {})
    if not isinstance(ids, Mapping) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in ids.items()
    ):
        raise ConfigError("detection_ids maps rule ids to det: ids")
    try:
        raw_only = ocsf.raw_only_sources(doc.get("raw_only_sources", []))
    except ValueError as exc:
        raise ConfigError(f"raw_only_sources: {exc}") from None
    return {
        "routes": {r: dict(p) for r, p in routes.items()},
        "detection_ids": dict(ids),
        "raw_only_sources": raw_only,
    }


# --------------------------------------------------------------------------- the rule
def label_event(
    event: Any,
    observed: str | None,
    route: str | None,
    runtimes: RuntimeTable,
    sources: SourceTable,
) -> Any:
    """One event through the two library rules, as the contract composes them: the runtime label
    from ``observed``, then the TLP label decided by the event **as it arrived** (an item label
    the first rule leaves in place still counts) and set over every spelling the event brought."""
    labelled = enrich(event, observed, runtimes)
    if not isinstance(event, Mapping):
        return labelled
    label = tl.label_for(event, route, sources)
    out = tl.enrich_tlp(labelled, None, SourceTable())
    out["labels"][tl.LABEL] = str(label)
    return out


def _bare_ip(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() == value and value else None


def observed_for(policy: Mapping[str, Any], envelope: Mapping[str, Any], event: Any) -> str | None:
    """The address the collector saw for this record (see the module doc); None when it saw none."""
    mode = policy["observe"]
    peer = _bare_ip(envelope.get("peer"))
    if mode == "peer":
        return peer
    if mode == "agent":
        agent = event.get("agent") if isinstance(event, Mapping) else None
        return _bare_ip(agent.get("ip")) if isinstance(agent, Mapping) else None
    # recorded: a service that writes about its clients
    kind = policy["kind"]
    if kind == "syslog":
        if peer is None or peer not in policy.get("trusted", []):
            return peer  # not a trusted recorder: only the connection's peer is evidence
        client = (
            ocsf.cef_client(str(event.get("full_log") or ""))
            if isinstance(event, Mapping)
            else None
        )
        return _bare_ip(client) or peer
    if isinstance(event, Mapping):  # a sensor: the client its capture recorded
        return _bare_ip(_first_str(event, ("src_ip", "id.orig_h")))
    return None


def _first_str(event: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for k in keys:
        if k in event:
            return event[k]
    nested = event.get("id")
    return nested.get("orig_h") if isinstance(nested, Mapping) else None


def _parse(
    policy: Mapping[str, Any], envelope: Mapping[str, Any], now: datetime
) -> tuple[Any, bool]:
    """The event of an envelope and whether it parsed."""
    if "event" in envelope and isinstance(envelope["event"], Mapping):
        return copy.deepcopy(dict(envelope["event"])), True
    line = envelope.get("line")
    if not isinstance(line, str):
        return {"full_log": "", "decoder": {"name": "unparsed"}}, False
    line = line[:MAX_LINE]
    if policy["kind"] == "syslog":
        peer = _bare_ip(envelope.get("peer")) or "unknown"
        return {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "full_log": line.rstrip("\r\n"),
            "location": f"syslog:{peer}",
            "decoder": {"name": "syslog"},
        }, True
    try:
        parsed = json.loads(line)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return parsed, True
    return {"full_log": line.rstrip("\r\n"), "decoder": {"name": "unparsed"}}, False


def keep_table(policy: Mapping[str, Any], table: str) -> bool:
    """Whether a route writes ``table``.  The manager writes each alert to its alert stream AND to its
    archive stream: the two routes split the tables between them, so an event is stored once."""
    if "only" in policy:
        return table in policy["only"]
    return table not in policy.get("except", ())


class Counters(dict):
    def bump(self, route: str, name: str, n: int = 1) -> None:
        r = self.setdefault(route, {})
        r[name] = r.get(name, 0) + n


def _withheld(event: Any) -> dict[str, Any]:
    """What stands for an event that could not be cleaned: where and when, no text of it, and the
    strictest label (its own may have been lost with the rest)."""
    out: dict[str, Any] = {
        "full_log": "[hidden: this event could not be cleaned]",
        "labels": {tl.LABEL: "red"},
    }
    if not isinstance(event, Mapping):
        return out
    for key, names in (
        ("agent", ("id", "name", "ip")),
        ("decoder", ("name",)),
        ("rule", ("id", "level")),
    ):
        if isinstance(part := event.get(key), Mapping):
            out[key] = {n: part[n] for n in names if isinstance(part.get(n), (str, int))}
    for key in ("id", "timestamp", "location"):
        if isinstance(event.get(key), str):
            out[key] = event[key][:128]
    return out


def process_envelope(
    envelope: Any,
    cfg: Mapping[str, Any],
    runtimes: RuntimeTable,
    sources: SourceTable,
    now: datetime,
    counters: Counters | None = None,
    marked: become_env.Marked | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """One envelope to its rows.  An envelope for a route the configuration does not hold is
    refused (counted under ``refused``), never labelled by a guess."""
    counters = counters if counters is not None else Counters()
    route = envelope.get("route") if isinstance(envelope, Mapping) else None
    policy = cfg["routes"].get(route) if isinstance(route, str) else None
    if policy is None:
        counters.bump("-", "refused")
        return []
    event, parsed = _parse(policy, envelope, now)
    counters.bump(route, "in")
    if not parsed:
        counters.bump(route, "unparsed")
    try:  # first: everything below, the row ids too, is made of the cleaned event
        marked = marked if marked is not None else become_env.Marked()
        cleaned = become_env.clean(event, marked, now.timestamp())
        if cleaned is not event and become_env.hidden_marks(cleaned) > become_env.hidden_marks(
            event
        ):
            counters.bump(route, "hidden")  # should fall to about zero once the cause is fixed
        event = cleaned
    except Exception as exc:
        counters.bump(route, "hide_failed")
        print(
            f"{route}: an event was withheld, cleaning failed: {type(exc).__name__}",
            file=sys.stderr,
        )
        event = _withheld(event)
    observed = observed_for(policy, envelope, event)
    labelled = label_event(event, observed, route, runtimes, sources)
    if not (labelled.get("labels") or {}).get("hnx_runtime"):
        counters.bump(route, "unlabelled")

    def left_out(table: str) -> None:
        if keep_table(policy, table):  # a route that would not have written it left nothing out
            counters.bump(route, "raw_only")

    try:
        rows = ocsf.map_event(
            labelled,
            policy["kind"],
            route,
            now,
            cfg["detection_ids"],
            cfg.get("endpoint_names"),
            on_mask_error=lambda: counters.bump(route, "mask_failed"),
            raw_only=cfg.get("raw_only_sources", frozenset()),
            on_raw_only=left_out,
        )
        if (
            parsed
        ):  # a line that is not JSON keeps its raw row on every route: nothing else shows it
            rows = [(t, r) for t, r in rows if keep_table(policy, t)]
            if keep_table(policy, "vulnerability_finding") and ocsf.scanner_finding_without_cve(
                labelled
            ):
                counters.bump(route, "vulnerability_without_cve")
    except Exception:
        counters.bump(route, "unmapped")
        labels = {k: v for k, v in labelled.items() if k in ("labels",)}
        # the event is kept as text, so it is masked first; the row id stays that of the event as it came
        rows = ocsf.map_event(
            labels | {"full_log": json.dumps(ocsf.safe_mask(event), default=str)[:8192]},
            "sensor",
            route,
            now,
            {},
            identity=labels | {"full_log": json.dumps(event, default=str)[:8192]},
        )[:1]
    counters.bump(route, "rows", len(rows))
    return rows


def handle_line(
    line: str,
    cfg: Mapping[str, Any],
    runtimes: RuntimeTable,
    sources: SourceTable,
    now: datetime,
    counters: Counters | None = None,
    marked: become_env.Marked | None = None,
) -> list[str]:
    """One input line to its output lines (JSON text).  A line that is not a JSON object is
    refused and counted, never forwarded."""
    counters = counters if counters is not None else Counters()
    try:
        env = json.loads(line)
    except ValueError:
        env = None
    if not isinstance(env, dict):
        counters.bump("-", "refused")
        return []
    rows = process_envelope(env, cfg, runtimes, sources, now, counters, marked)
    return [
        json.dumps({"table": t, "row": r}, sort_keys=True, separators=(",", ":"), default=str)
        for t, r in rows
    ]


# --------------------------------------------------------------------------- the daemon
def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_endpoint_names(path: Path) -> dict[str, str]:
    """The address to name map, read once at start (the role restarts the sidecar when it changes).
    A file that is missing or broken costs the names, never the rows, and is said once."""
    try:
        return ocsf.endpoint_names(json.loads(path.read_text(encoding="utf-8")))
    except Exception as exc:
        print(
            f"{path.name}: not loaded, no endpoint is named: {type(exc).__name__}: {exc}"[:300],
            file=sys.stderr,
        )
        return {}


class Tables:
    """The three tables the sidecar reads (runtime labels, TLP sources, routes), reloaded when
    their file changes.  A file that does not read keeps the table last loaded and is reported
    under ``error`` in the status: the digest in the status is the one in use, so a health check
    that compares it with the deployed file sees a stale or refused table."""

    def __init__(self, directory: Path):
        self.dir = directory
        self.runtimes = RuntimeTable()
        self.sources = SourceTable()
        self.cfg: dict[str, Any] = {"routes": {}, "detection_ids": {}}
        self.digests: dict[str, str] = {}
        self.errors: dict[str, str] = {}
        self._mtimes: dict[str, float] = {}
        # not one of the reloaded tables: no error of it may fail the health check or stop shipping
        self.endpoint_names = load_endpoint_names(directory / "endpoints.json")

    def refresh(self) -> bool:
        changed = False
        for name, load in (
            ("runtime-labels.json", lambda p: RuntimeTable.load(p)),
            ("tlp-sources.json", lambda p: SourceTable.load(p)),
            ("enrich.json", lambda p: load_config(json.loads(p.read_text(encoding="utf-8")))),
        ):
            path = self.dir / name
            try:
                mtime = path.stat().st_mtime_ns
            except OSError as exc:
                self.errors[name] = f"unreadable: {exc.strerror}"
                continue
            if self._mtimes.get(name) == mtime and name not in self.errors:
                continue
            self._mtimes[name] = mtime
            try:
                value = load(path)
                digest = _sha(path)
            except Exception as exc:
                self.errors[name] = f"{type(exc).__name__}: {exc}"[:300]
                continue
            self.errors.pop(name, None)
            self.digests[name] = digest
            changed = True
            if name == "runtime-labels.json":
                self.runtimes = value
            elif name == "tlp-sources.json":
                self.sources = value
            else:
                self.cfg = {**value, "endpoint_names": self.endpoint_names}
        return changed


def write_status(
    path: Path,
    tables: Tables,
    counters: Counters,
    extra: Mapping[str, Any],
    clock: Callable[[], float] = time.time,
) -> None:
    doc = {
        "schema": "hnx-vector.status/v1",
        "time": clock(),
        "tables": tables.digests,
        "errors": tables.errors,
        "counters": counters,
        **extra,
    }
    _publish(path, json.dumps(doc, sort_keys=True))


def _publish(path: Path, text: str) -> None:
    """Replace the status file whole (the health check reads a file that is never half-written).
    The sidecar's container has no homelabnext package beyond the label rules, so the shared
    state store is not importable here; the file is a liveness document the health check
    compares with the deployed tables, not checker state."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # its final mode, at creation
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


class Sender:
    """The connection to Vector's receiving socket: a line is sent whole or retried until it is
    (at-least-once; the lake's content key makes a replayed line a no-op).  While it cannot
    connect, or Vector does not read, the sidecar reads no more input, so the pressure lands in
    Vector's disk buffer."""

    def __init__(self, path: str, sleep: Callable[[float], None] = time.sleep):
        self.path, self.sleep, self.sock = path, sleep, None
        self.data, self.at = memoryview(b""), 0  # what is being sent, and how much of it is out

    def send(self, data: bytes, stop: Callable[[], bool] = lambda: False) -> bool:
        self.data, self.at = memoryview(data), 0
        return self.finish(stop)

    def finish(self, stop: Callable[[], bool] = lambda: False) -> bool:
        """Send what is left of the data `send` was given.  False when ``stop`` said so first: the
        rest is kept, and the next call goes on where this one ended, so no line is cut."""
        delay = TICK
        while self.at < len(self.data):
            if stop():
                return False
            try:
                if self.sock is None:
                    self._connect()
                self.at += self.sock.send(self.data[self.at :])
            except TimeoutError:
                continue  # Vector does not read just now
            except OSError:
                if self.sock is not None:
                    self.sock.close()
                self.sock, self.at = None, 0  # a new connection gets the whole of it
                until = time.monotonic() + delay
                while not stop() and (left := until - time.monotonic()) > 0:
                    self.sleep(min(left, TICK))
                delay = min(delay * 2, 1.0)  # so a stop's few seconds hold several tries
        self.data, self.at = memoryview(b""), 0
        return True

    def _connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(self.path)
        except OSError:
            s.close()
            raise
        s.settimeout(TICK)
        self.sock = s


def _drain(
    srv: socket.socket,
    listen: str,
    held: list[tuple[socket.socket, bytes]],
    handle: Callable[[bytes, Callable[[], bool]], bytes],
) -> None:
    """The end of a run.  Vector counts what it wrote to the socket as delivered, so from then on it
    is here and nowhere else: no more is taken (Vector keeps what it cannot write), and what was
    taken is handled and sent on, for ``STOP_GRACE`` seconds at most."""
    until = time.monotonic() + STOP_GRACE

    def late() -> bool:
        return time.monotonic() > until

    with contextlib.suppress(FileNotFoundError):
        os.unlink(listen)  # first: Vector connects again as soon as it is cut off
    srv.setblocking(False)
    with contextlib.suppress(BlockingIOError):
        while True:  # who is connected and was not looked at yet
            held.append((srv.accept()[0], b""))
    srv.close()
    for conn, _ in held:
        with contextlib.suppress(OSError):
            conn.shutdown(socket.SHUT_RD)  # the other side can write no more; what it wrote stays
    for conn, buf in held:
        buf = handle(buf, late)
        with conn, contextlib.suppress(OSError):
            while not late() and (chunk := conn.recv(65536)):
                buf = handle(buf + chunk, late)


def serve(
    directory: Path,
    listen: str,
    forward: str,
    status: Path,
    interval: float = 5.0,
    stop: threading.Event | None = None,
) -> int:
    tables = Tables(directory)
    counters = Counters()
    marked = become_env.Marked()
    stop = stop if stop is not None else threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError):  # not the main thread: the caller owns ``stop``
            signal.signal(sig, lambda *_: stop.set())
    tables.refresh()
    with contextlib.suppress(FileNotFoundError):
        os.unlink(listen)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o117)  # the socket is born 0660: owner and group only
    try:
        srv.bind(listen)
    finally:
        os.umask(old_umask)
    srv.listen(4)
    srv.settimeout(1.0)
    sender = Sender(forward)

    def handle(buf: bytes, given_up: Callable[[], bool]) -> bytes:
        """The whole lines of ``buf``, handled and sent on; what is left of it comes back."""
        while sender.finish(given_up) and b"\n" in buf and not given_up():
            raw, buf = buf.split(b"\n", 1)
            out = handle_line(
                raw.decode("utf-8", "replace"),
                tables.cfg,
                tables.runtimes,
                tables.sources,
                datetime.now(UTC),
                counters,
                marked,
            )
            if out:
                sender.send(("\n".join(out) + "\n").encode(), given_up)
        return buf

    held: list[tuple[socket.socket, bytes]] = []  # at a stop: the connection, and what was read
    last = 0.0
    while not stop.is_set():
        now = time.monotonic()
        if now - last >= interval:
            tables.refresh()
            write_status(status, tables, counters, {"listening": True})
            last = now
        try:
            conn, _ = srv.accept()
        except TimeoutError:
            continue
        conn.settimeout(1.0)
        buf = b""
        while not stop.is_set():
            try:
                chunk = conn.recv(65536)
            except TimeoutError:
                if time.monotonic() - last >= interval:
                    tables.refresh()
                    write_status(status, tables, counters, {"listening": True})
                    last = time.monotonic()
                continue
            if not chunk:
                conn.close()
                break
            # a stream that never pauses (a backlog being read) never reaches the timeout
            # branch: the status is written here too, or it reads stale while rows flow
            if time.monotonic() - last >= interval:
                tables.refresh()
                write_status(status, tables, counters, {"listening": True})
                last = time.monotonic()
            buf = handle(buf + chunk, stop.is_set)
            if len(buf) > 2 * MAX_LINE and not stop.is_set():
                counters.bump("-", "refused")  # no newline in 2 MiB: not our protocol
                buf = b""
        else:
            held.append((conn, buf))
    _drain(srv, listen, held, handle)
    write_status(status, tables, counters, {"listening": False})
    return 0


def healthcheck(status: Path, max_age: float = 30.0, clock: Callable[[], float] = time.time) -> int:
    """Exit 0 when the status file is fresh and no table is in error."""
    try:
        doc = json.loads(status.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 1
    if (
        clock() - float(doc.get("time", 0)) > max_age
        or doc.get("errors")
        or not doc.get("listening")
    ):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tables", default="/etc/hnx-vector", help="directory of the three tables")
    ap.add_argument("--listen", default="/run/hnx/in.sock")
    ap.add_argument("--forward", default="/run/hnx/out.sock")
    ap.add_argument("--status", default="/run/hnx/status.json")
    ap.add_argument("--healthcheck", action="store_true")
    a = ap.parse_args(argv)
    if a.healthcheck:
        return healthcheck(Path(a.status))
    return serve(Path(a.tables), a.listen, a.forward, Path(a.status))


if __name__ == "__main__":
    sys.exit(main())
