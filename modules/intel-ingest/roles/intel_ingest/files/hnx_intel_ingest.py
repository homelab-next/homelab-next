#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: intel-ingest
#   kind: job
#   purpose: Read the threat-intel platform's new and changed events and write their actionable indicators as graph nodes, keeping one record per event.
#   owner: operator
#   trigger: [timer:intel_ingest/intel-ingest, role:intel_ingest]
#   inputs: the platform's event index and attribute search and the graph store's query API over HTTPS (credentials and URLs from the environment), the state files
#   outputs: graph nodes, events.json and in_hand, backlog metrics (textfile), and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-intel-ingest
#   exit:
#     "0": nothing is left to read (single failed events are counted in the metrics and retried), or another run holds the lock
#     "1": the run failed (event list, state not understood, low disk, or 5 events failing in a row for the first time)
#     "2": paused at the wall-clock cap, on a signal, or because a service stayed away (progress, not failure)
"""Pulls actionable MISP indicators (attributes with to_ids=1) and writes them into Synapse Cortex
(the graph store of the module's site) as Storm graph nodes tagged #rep.misp.

The job walks events, not pages of attributes.  Each run lists every event (id, timestamp,
attribute_count, published: the signature), reads each new or changed event once per type with
restSearch ``eventid`` (no ``limit``, no ``order``: the platform then pages by id itself), writes the
rows that are new or changed, and only then records the event.  A search not narrowed to an event
counts every row of the type first (50 to 200 s a page, measured 2026-12), which is why there is no
type-wide search here; nor are there offsets, so a deletion cannot move an unread row out of sight.

Which rows of an event are written:
  * never read: all of them;
  * read before: id above the highest id of the type seen in that event, or attribute timestamp at or
    past the event's recorded timestamp (a row flagged later gets a new one).  An unchanged event
    read again writes only timestamps past it.
Writing a node twice is a no-op in the graph, so repeating work is safe.

State: ``events.json`` (one record per event) and ``in_hand`` (the event being read).  The earlier,
page-walking job's ``state.json`` beside them is neither read nor written: its offset walk could skip
rows for good, so it says nothing about what was written, and a rollback finds it as it left it.

Stdlib only (urllib), like this repository's other scheduled scripts.
"""

from __future__ import annotations

import argparse
import fcntl
import http.client
import json
import os
import shutil
import signal
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

# MISP attribute type -> Synapse node form. Anything not in this map is
# skipped -- deliberately conservative, only types with an obvious 1:1
# Synapse core-model form.  Each is asked for in its own request, per event.
TYPE_MAP = {
    "ip-src": "inet:ipv4",
    "ip-dst": "inet:ipv4",
    "domain": "inet:fqdn",
    "hostname": "inet:fqdn",
    "url": "inet:url",
    "email-src": "inet:email",
    "email-dst": "inet:email",
    "md5": "hash:md5",
    "sha1": "hash:sha1",
    "sha256": "hash:sha256",
}

STATE_DIR = Path(os.environ.get("INGEST_STATE_DIR", "/var/lib/hnx-modules/intel-ingest/state"))
EVENTS_VERSION = 1
LIST_PAGE = 5000  # events per index page
SAVE_EVERY_S = 5  # events.json is rewritten after an event, but not more often than this
FAILED_IN_A_ROW = 5  # this many events failing one after another ends the run
DEFAULT_REREAD_S = 600  # the safety net's share of an idle run
DEFAULT_OUTAGE_WAIT_S = 600  # how long a run waits for a service that is away
DEFAULT_MIN_FREE_GB = 0  # free space under the state directory below this ends the run (0: off)
PROBE_EVERY_S = 15  # while a service is away
PROGRESS_EVERY_S = 600  # the journal line and the metrics during a run

# Chained `[...]` edit statements per Storm ingest call. Confirmed live
# (2026-07-18) Cortex's own "Maximum Storm pipeline depth exceeded" ceiling
# sits somewhere between 300 (succeeded outright) and 500 (RecursionLimitHit)
# -- 250 keeps a real margin below the confirmed-working point. REDUCED to
# 100 on 2026-10-15 (LL-504): a 250-node inet:ipv4 batch reproducibly hit the
# per-call 180s HardTimeout under contention with Cortex's own background
# work, even though the same query ran in ~5-28s standalone. 100 both widens
# the margin below the recursion ceiling and divides each page's Cortex wait
# into shorter chunks, so a signal takes effect at a
# batch boundary within one HardTimeout window.
BATCH_SIZE = 100

# Retry policy for the HTTP calls below. 5xx and connection/timeout errors
# are retried with exponential backoff (10s, 30s, 90s), everything else
# fails fast so a 4xx (bad authkey, malformed body) does not get retried
# into an outage. The retry budget deliberately fits inside the per-call
# `hard_timeout` ceiling + a tolerable overall slowdown for a flaky link.
MAX_RETRIES = 3
RETRY_BACKOFF_BASE_S = 10

# Per-run wall-clock cap, checked between events: the event in hand is finished.  A run that
# reaches it pauses and the next one carries on.
DEFAULT_MAX_RUNTIME_S = 7200

# MISP restSearch body knobs that drop joins and extra per-row context
# fetches whenever MISP lets us. We only need (id, event_id, timestamp, value) -- no Event info, no AttributeTag, no
# correlations, no decay scoring, no sightings, no analyst metadata, no
# attachments. Set every known switch explicitly so a future MISP default
# flip (any of these turning ON upstream) does not silently re-break this.
MISP_LEAN_PARAMS = {
    "includeContext": 0,
    "includeEventUuid": 0,
    "metadata": 0,
    "enforceWarninglist": 0,
    "includeCorrelations": 0,
    "includeSightingdb": 0,
    "includeFullModel": 0,
    "includeDecayScore": 0,
    "excludeDecayed": 0,
    "includeAnalystData": 0,
    "withAttachments": 0,
    "includeTag": 0,
}

# TLS to the two services: ordinary verification, hostname checking on, against INGEST_CA_FILE (a
# bundle of the certificates to trust: the lab CA for the platform, and for the graph store either
# the CA that signed its certificate or, when it keeps its own self-signed one, that exact
# certificate). No pin, no unverified fallback: without a CA file the call is refused. The URL's
# host must be a name the certificate carries.
_PINNED_CTX_CACHE: dict[tuple[str, int], ssl.SSLContext] = {}


def _pinned_ctx_for(url: str, timeout: int = 10) -> ssl.SSLContext:
    parsed = urlparse(url)
    cache_key = (parsed.hostname, parsed.port or 443)
    if cache_key in _PINNED_CTX_CACHE:
        return _PINNED_CTX_CACHE[cache_key]
    ca_file = os.environ.get("INGEST_CA_FILE", "")
    if not ca_file:
        raise RuntimeError(
            f"no CA file (INGEST_CA_FILE) for {parsed.hostname!r} -- refusing to connect without verifying"
        )
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    _PINNED_CTX_CACHE[cache_key] = ctx
    return ctx


class HardTimeout(Exception):
    pass


@contextmanager
def hard_timeout(seconds: int, what: str):
    """A wall-clock deadline that fires regardless of WHY a call is stuck.

    WHY THIS EXISTS (2026-08-06, 2nd wedge in one day). Both HTTP calls below already
    pass urlopen(timeout=120) -- but that is a PER-READ socket timeout, not a call
    duration cap: a stream that keeps delivering bytes (even one byte every 100s) or a
    hang that never reaches the socket layer at all (DNS resolution, a half-closed
    connection urllib doesn't recognize as dead) never trips it. The second wedge this
    day showed zero open TCP sockets when checked -- inconsistent with "blocked inside
    a live read", which is exactly the class this per-read timeout cannot catch.
    signal.alarm() fires on the wall clock alone, independent of what the process is
    doing, so it is the backstop underneath the socket-level timeout rather than a
    replacement for it.
    """

    def _on_alarm(signum, frame):
        raise HardTimeout(f"{what} exceeded hard wall-clock timeout of {seconds}s")

    previous = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


# ---------------------------------------------------------------------------
# Graceful-exit + deadline tracking. SIGTERM/SIGINT request shutdown; the
# main loop checks `shutdown_requested()` between events and bails
# cleanly with state saved. This replaces the previous behaviour where a
# `systemctl stop` or a DB-restart-driven kill dropped the whole run.
# ---------------------------------------------------------------------------
_deadline_t: float | None = None
_exit_requested = False


def _request_graceful_exit(signum, frame):
    global _exit_requested
    _exit_requested = True


def shutdown_requested() -> bool:
    """True if either the wall-clock cap or a termination signal says to stop."""
    return _exit_requested or (_deadline_t is not None and time.monotonic() >= _deadline_t)


# ---------------------------------------------------------------------------
# State.  events.json: {"version": 1, "events": {event id: {"sig": [timestamp, attribute_count,
# published], "max": {type: id}, "read": epoch}}, "pending": {event id: {"since": epoch, "runs": n}},
# "failed": [event id], "first_pass_done": bool, "last_finished": epoch or null, "last_recorded":
# epoch}.  A file this script does not understand is refused and left alone, never replaced.
# ---------------------------------------------------------------------------
class StateError(RuntimeError):
    pass


def _whole(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _fresh() -> dict:
    return {
        "version": EVENTS_VERSION,
        "events": {},
        "pending": {},
        "failed": [],
        "first_pass_done": False,
        "last_finished": None,
        "last_recorded": int(time.time()),  # until a first event is: when the job began
    }


def _understood(doc) -> bool:
    try:
        return (
            set(doc) == set(_fresh())
            and doc["version"] == EVENTS_VERSION
            and isinstance(doc["failed"], list)
            and all(isinstance(e, str) for e in doc["failed"])
            and isinstance(doc["first_pass_done"], bool)
            and (doc["last_finished"] is None or _whole(doc["last_finished"]))
            and _whole(doc["last_recorded"])
            and all(_whole(p["since"]) and _whole(p["runs"]) for p in doc["pending"].values())
            and all(
                len(r["sig"]) == 3
                and _whole(r["sig"][0])
                and _whole(r["read"])
                and all(_whole(v) for v in r["max"].values())
                for r in doc["events"].values()
            )
        )
    except (AttributeError, KeyError, TypeError):
        return False


def read_events(path: Path) -> dict:
    """The records in ``path``, or StateError.  The role's hooks check a file with this too."""
    try:
        doc = json.loads(path.read_text())
    except ValueError:
        raise StateError(f"{path} is not JSON; refusing to start over") from None
    if not _understood(doc):
        raise StateError(f"{path} is not a form this script understands; refusing to start over")
    return doc


def write_atomic(path: Path, text: str) -> None:
    """Replace ``path`` so that it holds the old or the new text, also after a power loss."""
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w") as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


class Saver:
    def __init__(self, doc: dict):
        self.doc, self.at = doc, None

    def save(self, *, force: bool = False) -> None:
        if force or self.at is None or time.monotonic() - self.at >= SAVE_EVERY_S:
            write_atomic(STATE_DIR / "events.json", json.dumps(self.doc, separators=(",", ":")))
            self.at = time.monotonic()


# ---------------------------------------------------------------------------
# HTTP helpers with retry/backoff for transient 5xx + timeout classes.
# A 4xx fails fast -- a bad authkey or malformed body is not a transient.
# ---------------------------------------------------------------------------
def _request_with_retry(fn, *, what: str):
    last_err = None
    for attempt in range(MAX_RETRIES + 1):
        try:
            return fn()
        except urllib.error.HTTPError as e:
            if 500 <= e.code < 600 and attempt < MAX_RETRIES:
                last_err = e
                delay = RETRY_BACKOFF_BASE_S * (3**attempt)
                print(
                    f"[.] {what} -> HTTP {e.code}; retry {attempt + 1}/{MAX_RETRIES} in {delay}s",
                    file=sys.stderr,
                )
                time.sleep(delay)
                continue
            raise
        except (urllib.error.URLError, HardTimeout, TimeoutError) as e:
            last_err = e
            if attempt == MAX_RETRIES:
                raise
            delay = RETRY_BACKOFF_BASE_S * (3**attempt)
            print(
                f"[.] {what} failed ({e!r}); retry {attempt + 1}/{MAX_RETRIES} in {delay}s",
                file=sys.stderr,
            )
            time.sleep(delay)
    # Unreachable in practice: either return or raise above.
    raise last_err if last_err else RuntimeError(f"{what}: retry loop ended abnormally")


def http_json(url: str, headers: dict, body: dict, object_hook=None):
    def _one():
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode(),
            headers=headers,
            method="POST",
        )
        try:
            with (
                hard_timeout(180, f"POST {url}"),
                urllib.request.urlopen(req, context=_pinned_ctx_for(url), timeout=120) as resp,
            ):
                # decoded first, so the bytes are freed before the objects are built
                return json.loads(resp.read().decode(), object_hook=object_hook)
        except urllib.error.HTTPError as e:
            # 5xx is retryable; 4xx is a hard error -- surface the body for diagnosis then stop.
            if 500 <= e.code < 600:
                raise
            detail = e.read().decode(errors="replace")
            raise RuntimeError(f"POST {url} -> HTTP {e.code}: {detail[:2000]}") from None

    return _request_with_retry(_one, what=f"POST {url}")


# ---------------------------------------------------------------------------
# Fetch + Cortex ingest.
# ---------------------------------------------------------------------------
def _headers(authkey: str) -> dict:
    return {
        "Authorization": authkey,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def list_events(misp_url: str, authkey: str) -> dict[str, list]:
    """Every event the key may see: id -> [timestamp, attribute_count, published].  Pages are asked
    for until an EMPTY one: the platform drops protected events after cutting a page, so a short
    page need not be the last.  A page that brings nothing new means ``page`` was not applied."""
    events: dict[str, list] = {}
    page = 1
    while True:
        rows = http_json(
            f"{misp_url}/events/index",
            _headers(authkey),
            {"limit": LIST_PAGE, "page": page, "sort": "id", "direction": "asc"},
        )
        if not isinstance(rows, list):
            raise RuntimeError("the event index did not answer with a list")
        if not rows:
            return events
        before = len(events)
        for e in rows:
            events[str(int(e["id"]))] = [
                int(e["timestamp"]),
                int(e["attribute_count"]),
                e["published"] in (True, 1, "1"),
            ]
        if len(events) == before:
            raise RuntimeError(f"page {page} of the event index repeats events already listed")
        page += 1


def _slim(obj: dict):
    """Keep four fields of an attribute as it is parsed: an event can hold half a million."""
    if "value" in obj and "event_id" in obj and "id" in obj:
        event_id = sys.intern(str(obj["event_id"]))  # one string, not one per row
        return (int(obj["id"]), int(obj["timestamp"]), event_id, obj["value"])
    return obj


def fetch_event(misp_url: str, authkey: str, event_id: str, misp_type: str) -> list:
    """The actionable attributes of ONE type of ONE event, as (id, timestamp, event id, value).
    One type a request: the platform 500s when ``url`` and a hash type share a filter.  No
    ``limit`` and no ``order``: the platform then pages through the event by id itself."""
    body = dict(MISP_LEAN_PARAMS)
    body.update({"returnFormat": "json", "to_ids": 1, "type": misp_type, "eventid": event_id})
    data = http_json(
        f"{misp_url}/attributes/restSearch", _headers(authkey), body, object_hook=_slim
    )
    rows = data["response"]["Attribute"]  # no list is a failed read, never an empty event
    if any(not isinstance(r, tuple) or r[2] != event_id for r in rows):
        raise RuntimeError(f"asked for event {event_id}, got rows that are not its attributes")
    return rows


def storm_quote(value: str) -> str:
    # Storm's own string literal does NOT accept raw newlines; a value with an embedded \n
    # splits the chained `[...]` edit statement across lines and corrupts the whole batch,
    # so collapse any CR/LF to a space in the quoted form rather than passing it through.
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return f'"{escaped}"'


def attribute_to_form(misp_type: str, value: str) -> str | None:
    """Pick the Storm form for a given MISP attribute (type, value) pair, or None to skip.

    MISP's `ip-src`/`ip-dst` columns are documented as individual addresses in theory, but
    in practice the live feeds mix in CIDR ranges (a whole block of addresses, not one), bare
    IPv6 addresses, and the occasional malformed value. Storm's `inet:ipv4` form rejects
    non-dotted-quad input, and a reject that lands inside a 100-stmt chained edit batch
    turns the WHOLE batch into a long error-emitting storm run that pins Cortex's response
    stream (LL-504, 2026-10-15: this is the exact shape that made 100-node batches hit the
    180s HardTimeout even though an idle Cortex benchmarks at <1s/100-nodes). So:
      - value contains ':' AND form is inet:ipv4 -> route to inet:ipv6
      - value contains '/' AND form is inet:ipv4 -> route to inet:cidr4 / inet:cidr6
      - otherwise return the mapped form unchanged
    """
    form = TYPE_MAP[misp_type]
    if form == "inet:ipv4":
        if "/" in value:
            return "inet:cidr6" if ":" in value else "inet:cidr4"
        if ":" in value:
            return "inet:ipv6"
    return form


def _shape_ok(form: str, value: str) -> bool:
    """Whether a feed value can be a node of ``form`` at all.  Values come from public feeds (the
    lab treats them as untrusted) and ONE the graph store rejects, or a NUL that fails the parse,
    would abort the whole chained batch and, as the event is then never recorded, every later run
    would fail at the same value."""
    if not value or any((ord(c) < 32 and c not in "\t") or c == "\x7f" for c in value):
        return False
    if form == "inet:url":
        return "://" in value
    if form == "inet:email":
        return "@" in value
    return True


def attribute_to_storm_line(misp_type: str, value: str) -> str | None:
    form = attribute_to_form(misp_type, value)
    if form is None or not _shape_ok(form, value):
        return None
    return f"[{form}={storm_quote(value)} +#rep.misp]"


def chunked(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


class BadValue(RuntimeError):
    """The graph store takes writes, but one value in this one cannot be a node of its form."""


def cortex_storm_ingest(cortex_url: str, user: str, password: str, query: str) -> None:
    """Uses the plain streaming /api/v1/storm endpoint, NOT /api/v1/storm/call.
    Confirmed live (2026-07-18) that /storm/call combined with a trailing
    `return(...)` -- the originally-planned approach -- silently only
    creates the FIRST node in a multi-statement bulk-ingest query and then
    reports {"status":"ok"} regardless, since `return()` halts the entire
    query the first time any node reaches it rather than after all of
    them do. No trailing return() is used here at all; success is judged
    by consuming the whole jsonlines stream and confirming zero "err"
    messages appear.

    Also confirmed live: Cortex enforces a real "Maximum Storm pipeline
    depth exceeded" ceiling somewhere between 300 and 500 chained `[...]`
    edit statements in one query (300 succeeded outright, 500 hit
    RecursionLimitHit) -- see BATCH_SIZE's own comment for the margin
    kept below that. Idempotent: `[form=val +#rep.misp]` is set-semantics,
    so a re-ingest of the same (type, value) is a no-op in Cortex."""
    import base64

    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {basic}", "Content-Type": "application/json"}

    def _one():
        req = urllib.request.Request(
            f"{cortex_url}/api/v1/storm",
            data=json.dumps({"query": query, "stream": "jsonlines"}).encode(),
            headers=headers,
            method="POST",
        )
        try:
            with (
                hard_timeout(
                    180,
                    f"POST {cortex_url}/api/v1/storm (batch of {query.count(chr(10)) + 1} node(s))",
                ),
                urllib.request.urlopen(
                    req, context=_pinned_ctx_for(cortex_url), timeout=120
                ) as resp,
            ):
                last = None
                for line in resp:
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    last = msg[0]
                    if last == "err":
                        # its own name for a value that does not fit; anything else (IsReadOnly,
                        # AuthDeny, NoSuchForm) says that nothing of this kind is being written
                        kind = BadValue if msg[1][0] == "BadTypeValu" else RuntimeError
                        raise kind(f"the graph store refused a write: {msg[1]}")
                if last != "fini":  # a store that stops mid-answer has not taken the batch
                    raise ConnectionError("the graph store's answer ended before its end")
        except urllib.error.HTTPError as e:
            if 500 <= e.code < 600:
                raise
            detail = e.read().decode(errors="replace")
            raise RuntimeError(
                f"POST {cortex_url}/api/v1/storm -> HTTP {e.code}: {detail[:2000]}"
            ) from None

    _request_with_retry(_one, what=f"POST {cortex_url}/api/v1/storm")


# ---------------------------------------------------------------------------
# A service that is away, as against one event it cannot answer.
# ---------------------------------------------------------------------------
class Outage(Exception):
    """A service stayed away: the run pauses, and no event is blamed."""


def _maybe_away(error: Exception) -> bool:
    """Whether a failed read could be the service rather than the event."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= 500
    gone = (urllib.error.URLError, ConnectionError, TimeoutError, HardTimeout)
    return isinstance(error, (*gone, http.client.HTTPException))


def _answers(url: str, headers: dict, body: dict | None = None) -> bool:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with (
            hard_timeout(60, url),
            urllib.request.urlopen(req, context=_pinned_ctx_for(url), timeout=30) as resp,
        ):
            resp.read()
    except urllib.error.HTTPError as e:
        return e.code < 500
    except (OSError, http.client.HTTPException, HardTimeout):
        return False
    return True


def services_up(platform: tuple, graph: tuple) -> bool:
    index = f"{platform[0]}/events/index"
    return _answers(index, _headers(platform[1]), {"limit": 1, "page": 1}) and _answers(
        f"{graph[0]}/api/v1/active", {}
    )


# ---------------------------------------------------------------------------
# One event.
# ---------------------------------------------------------------------------
class Stopped(Exception):
    """A signal, or the run's limit, part way through an event: it is not recorded and is read again."""


def _check_signal() -> None:
    if _exit_requested:
        raise Stopped


def write_values(misp_type: str, values: list, graph: tuple, label: str) -> int:
    """Write the values as nodes in batches; returns how many were sent."""
    written = 0
    for batch in chunked(values, BATCH_SIZE):
        if shutdown_requested():  # the limit too: a big event's writes take half an hour
            raise Stopped
        lines = [attribute_to_storm_line(misp_type, v) for v in batch]
        lines = [ln for ln in lines if ln is not None]
        if not lines:
            continue
        try:
            cortex_storm_ingest(*graph, "\n".join(lines))
        except BadValue:
            # a value the store refuses fails its whole batch; land the rest one by one
            for ln in lines:
                try:
                    cortex_storm_ingest(*graph, ln)
                except BadValue as one:
                    print(f"[!] {label}: one value refused, skipped: {one}", file=sys.stderr)
        written += len(lines)
    return written


def read_event(
    platform: tuple, graph: tuple, event_id: str, sig: list, record: dict | None
) -> tuple[dict, int]:
    """Read every type of one event and write what is due.  Returns the event's new record and
    the number of rows written.  ``sig`` was listed before the rows are read, so a change made
    during the read shows as a new signature next run."""
    seen = dict(record["max"]) if record else {}
    since = record["sig"][0] if record else 0
    if record and record["sig"] == sig:
        since += 1  # unchanged: only what is newer than the event itself
    written = 0
    for misp_type in TYPE_MAP:
        _check_signal()
        if not sig[1]:
            break  # the index says the event holds no attribute
        rows = fetch_event(*platform, event_id, misp_type)
        if not rows:
            continue
        mark = seen.get(misp_type, 0)  # 0 in an event never read: every row
        due = [v for i, ts, _e, v in rows if v and (i > mark or (record and ts >= since))]
        seen[misp_type] = max(seen.get(misp_type, 0), max(r[0] for r in rows))
        del rows  # only the values to write are held while they are written
        written += write_values(misp_type, due, graph, f"event {event_id} {misp_type}")
        del due
    return {"sig": sig, "max": seen, "read": int(time.time())}, written


# ---------------------------------------------------------------------------
# One run.
# ---------------------------------------------------------------------------
def needs_read(doc: dict, event_id: str, sig: list, failed: set) -> bool:
    record = doc["events"].get(event_id)
    return record is None or record["sig"] != sig or event_id in failed


class Run:
    def __init__(self, platform: tuple, graph: tuple, doc: dict, events: dict, limits: dict):
        self.platform, self.graph, self.doc, self.events = platform, graph, doc, events
        self.outage_wait_s = limits["outage_wait_s"]
        self.min_free_gb = limits["min_free_gb"]
        self.paused = False  # a service stayed away
        self.low_disk = ""
        self.told: float | None = None
        self.saver = Saver(doc)
        self.failed = set(doc["failed"]) & set(events)
        self.failed_now: set[str] = set()
        self.error = ""
        self.in_a_row = 0
        self.written = 0
        self.reread_found = 0
        self.done: set[str] = set()  # read in this run
        # an id still in hand: the process was killed while it read that event
        in_hand = STATE_DIR / "in_hand"
        left = in_hand.read_text().strip() if in_hand.exists() else ""
        if left in events:
            print(f"[!] event {left}: the last run was killed while reading it", file=sys.stderr)
            self.failed.add(left)
            self.failed_now.add(left)
        self.failed_before = frozenset(self.failed)
        doc["failed"] = sorted(self.failed)
        now = int(time.time())
        doc["pending"] = {
            e: doc["pending"].get(e) or {"since": now, "runs": 0}
            for e, sig in events.items()
            if needs_read(doc, e, sig, self.failed)
        }
        self.saver.save(force=True)
        in_hand.unlink(missing_ok=True)

    def away(self) -> bool:
        """After a read that failed: False when both services answer now.  Otherwise wait for
        them and say True, or raise Outage when they stay away."""
        if services_up(self.platform, self.graph):
            return False
        print(f"[!] a service is away; waiting up to {self.outage_wait_s}s", file=sys.stderr)
        until = time.monotonic() + self.outage_wait_s
        while not services_up(self.platform, self.graph):
            _check_signal()
            if time.monotonic() >= until or shutdown_requested():
                raise Outage
            time.sleep(PROBE_EVERY_S)
        return True

    def read(self, event_id: str) -> tuple[dict, int]:
        """read_event, repeated when a service was away, and once when it may just have been."""
        tries = 0
        while True:
            try:
                return read_event(
                    self.platform,
                    self.graph,
                    event_id,
                    self.events[event_id],
                    self.doc["events"].get(event_id),
                )
            except Stopped:
                raise
            except Exception as e:
                if not _maybe_away(e):
                    raise
                if self.away():
                    if tries >= 3:
                        raise Outage from e  # it keeps going away: not this event's doing
                elif tries > 0:
                    raise
                tries += 1

    def one(self, event_id: str) -> int:
        """Read one event; a failure is counted and leaves its record as it was."""
        in_hand = STATE_DIR / "in_hand"
        in_hand.write_text(event_id)  # it outlives a killed process, which is all it is for
        try:
            record, n = self.read(event_id)
        except Stopped:
            why = "a signal" if _exit_requested else "the run's limit"
            short = "" if _exit_requested or self.done else "; no run this short can finish it"
            print(
                f"[!] event {event_id}: {why} stopped it part way; it is not recorded and is read "
                f"again{short}",
                file=sys.stderr,
            )
            raise
        except Outage:
            raise  # not the event's doing: it is read again, and not as one that failed
        except Exception as e:
            self.failed.add(event_id)
            self.failed_now.add(event_id)
            self.error = str(e)
            # an event known to fail says nothing about the platform: not counted in a row
            if event_id not in self.failed_before:
                print(f"[!] event {event_id}: {e}", file=sys.stderr)
                self.in_a_row += 1
            return 0
        else:
            self.failed.discard(event_id)
            self.done.add(event_id)
            self.doc["events"][event_id] = record
            self.doc["pending"].pop(event_id, None)
            self.doc["last_recorded"] = record["read"]
            self.in_a_row = 0
            self.written += n
            return n
        finally:
            self.doc["failed"] = sorted(self.failed)
            self.saver.save()
            in_hand.unlink(missing_ok=True)

    def progress(self) -> None:
        """Every ten minutes, the position: one journal line, and the metrics."""
        if self.told is not None and time.monotonic() - self.told < PROGRESS_EVERY_S:
            return
        self.told = time.monotonic()
        done = len(self.events) - len(self.doc["pending"])
        last = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.doc["last_recorded"]))
        print(
            f"[+] {done} of {len(self.events)} events done, {self.written} row(s) written, "
            f"last recorded {last}",
            file=sys.stderr,
        )
        write_metrics(metrics_text(self, int(time.time())))

    def stop(self) -> bool:
        """Asked between two events."""
        self.progress()
        free = shutil.disk_usage(STATE_DIR).free
        if free < self.min_free_gb * 10**9:
            self.low_disk = (
                f"only {free / 10**9:.1f} GB free under {STATE_DIR}, below the "
                f"{self.min_free_gb} GB floor; ending the run"
            )
        return shutdown_requested() or self.in_a_row >= FAILED_IN_A_ROW or bool(self.low_disk)

    def backlog(self) -> None:
        """Never-read events newest first, changed ones longest pending first.  Whichever of the
        two has had less of this run's time goes next, so a big event that changes every day cannot
        starve the events waiting for their first read.  Events that failed before are tried last."""
        todo = [e for e, sig in self.events.items() if needs_read(self.doc, e, sig, self.failed)]
        todo.sort(key=lambda e: (-self.events[e][0], -int(e)))
        retry = deque(e for e in todo if e in self.failed_before)
        fresh = [e for e in todo if e not in self.failed_before]
        since = self.doc["pending"]
        queues = {
            "changed": deque(
                sorted(
                    (e for e in fresh if e in self.doc["events"]), key=lambda e: since[e]["since"]
                )
            ),
            "new": deque(e for e in fresh if e not in self.doc["events"]),
        }
        spent = dict.fromkeys(queues, 0.0)
        print(
            f"[+] {len(self.events)} events: {len(queues['new'])} never read, "
            f"{len(queues['changed'])} changed, {len(retry)} failed before",
            file=sys.stderr,
        )
        while any(queues.values()) and not self.stop():
            name = min((q for q in queues if queues[q]), key=spent.__getitem__)
            start = time.monotonic()
            self.one(queues[name].popleft())
            spent[name] += time.monotonic() - start
        while retry and not self.stop():
            self.one(retry.popleft())
        again = sorted(self.failed & self.failed_now & self.failed_before, key=int)
        if again:
            print(
                f"[!] {len(again)} event(s) failed again: {', '.join(again[:20])} "
                f"(last error: {self.error})",
                file=sys.stderr,
            )

    def reread(self, seconds: int) -> None:
        """The safety net: with nothing left, read again the events read longest ago, in case rows
        changed without the signature changing."""
        until = time.monotonic() + seconds
        records = self.doc["events"]
        older = (
            e
            for e, sig in self.events.items()
            if sig[1] and e in records and e not in self.done and e not in self.failed
        )
        for event_id in sorted(older, key=lambda e: records[e]["read"]):
            if time.monotonic() >= until or self.stop():
                break
            self.reread_found += self.one(event_id)

    def finish(self) -> list:
        """Book what is still pending.  Returns the pending event ids."""
        now = int(time.time())
        doc = self.doc
        pending = [e for e, sig in self.events.items() if needs_read(doc, e, sig, self.failed)]
        # nothing read while something waits is no finished run, unless all that waits is known to
        # fail and was tried again
        read_nothing = (
            pending and not self.done and not set(pending) <= self.failed_before & self.failed_now
        )
        cut = _exit_requested or self.paused or self.low_disk
        finished = not (cut or self.in_a_row >= FAILED_IN_A_ROW or read_nothing)
        old, doc["pending"] = doc["pending"], {}
        for event_id in pending:
            entry = old.get(event_id) or {"since": now, "runs": 0}
            # runs are counted only after the first pass over all events is over
            if finished and doc["first_pass_done"]:
                entry["runs"] += 1
            doc["pending"][event_id] = entry
        if all(e in doc["events"] or e in self.failed for e in self.events):
            doc["first_pass_done"] = True
        if finished:
            doc["last_finished"] = now
        self.saver.save(force=True)
        write_metrics(metrics_text(self, now))
        return pending


def metrics_text(run: Run, now: int) -> str:
    doc = run.doc
    waiting = doc["pending"].values()
    gauges = [
        ("events_total", len(run.events), "Events the platform listed."),
        ("events_done", len(run.events) - len(waiting), "Events listed that nothing waits for."),
        ("events_pending", len(waiting), "Events new or changed that are not read yet."),
        (
            "oldest_pending_age_seconds",
            now - min((p["since"] for p in waiting), default=now),
            "How long the longest-waiting event had been pending when the run ended.",
        ),
        (
            "events_stale",
            sum(p["runs"] > 2 for p in waiting),
            "Events pending at the end of more than two finished runs after the first pass.",
        ),
        ("events_failed", len(run.failed_now), "Events that failed in the last run."),
        ("rows_written_last_run", run.written, "Rows written by the last run."),
        ("reread_rows_last_run", run.reread_found, "Rows the safety-net re-read found."),
        ("first_pass_done", int(doc["first_pass_done"]), "1: every event has been tried."),
        (
            "last_recorded_timestamp_seconds",
            doc["last_recorded"],
            "When an event was last read and recorded (before the first one: when the job began).",
        ),
    ]
    if doc["last_finished"]:
        gauges.append(
            (
                "last_finished_timestamp_seconds",
                doc["last_finished"],
                "End of the last finished run.",
            )
        )
    lines = []
    for name, value, text in gauges:
        metric = f"hnx_intel_ingest_{name}"
        lines += [f"# HELP {metric} {text}", f"# TYPE {metric} gauge", f"{metric} {value}"]
    return "\n".join(lines) + "\n"


def write_metrics(text: str) -> None:
    """Into the textfile the role made for the job (INGEST_METRICS_FILE).  In place: the file is
    the job's to write, its directory is not."""
    path = Path(os.environ.get("INGEST_METRICS_FILE") or STATE_DIR / "metrics.prom")
    try:
        path.write_text(text)
    except OSError as e:
        print(f"[!] the metrics could not be written: {e}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Entrypoint.
# ---------------------------------------------------------------------------
def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="MISP -> Synapse Cortex indicator ingest")
    parser.add_argument(
        "--full-resync",
        action="store_true",
        help="Forget every event and write all of them again. Default is incremental.",
    )
    parser.add_argument(
        "--check-events",
        metavar="FILE",
        help="Only say whether FILE is an events.json this script understands, and exit.",
    )
    args = parser.parse_args(argv)
    if args.check_events:
        read_events(Path(args.check_events))
        return 0
    # the timer's run and one started by hand must not both write the records
    with (STATE_DIR / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[!] another run of the ingest holds the lock; nothing done", file=sys.stderr)
            return 0
        return ingest(args.full_resync)


def ingest(full_resync: bool) -> int:
    global _deadline_t

    platform = (os.environ["INGEST_SOURCE_URL"], os.environ["INGEST_SOURCE_KEY"])
    graph = (
        os.environ["INGEST_GRAPH_URL"],
        os.environ["INGEST_GRAPH_USER"],
        os.environ["INGEST_GRAPH_PASSWORD"],
    )
    max_runtime = int(os.environ.get("INGEST_MAX_RUNTIME_SECONDS", DEFAULT_MAX_RUNTIME_S))
    first_pass = int(os.environ.get("INGEST_FIRST_PASS_MAX_RUNTIME_SECONDS") or max_runtime)
    limits = {
        "outage_wait_s": int(os.environ.get("INGEST_OUTAGE_WAIT_SECONDS", DEFAULT_OUTAGE_WAIT_S)),
        "min_free_gb": int(os.environ.get("INGEST_MIN_FREE_GB", DEFAULT_MIN_FREE_GB)),
    }
    reread_s = int(os.environ.get("INGEST_REREAD_SECONDS", DEFAULT_REREAD_S))

    signal.signal(signal.SIGTERM, _request_graceful_exit)
    signal.signal(signal.SIGINT, _request_graceful_exit)

    # before anything else: a state not understood stops here
    path = STATE_DIR / "events.json"
    doc = _fresh() if full_resync or not path.exists() else read_events(path)
    _deadline_t = time.monotonic() + (max_runtime if doc["first_pass_done"] else first_pass)
    events = list_events(*platform)
    if not events and doc["events"]:
        raise RuntimeError("the platform listed no event, yet events were ingested before")
    run = Run(platform, graph, doc, events, limits)
    try:
        run.backlog()
        if not run.stop() and reread_s > 0:
            run.reread(reread_s)
    except Stopped:
        pass  # said where it happened
    except Outage:
        run.paused = True
        print("[!] a service stayed away; the run pauses and the next one goes on", file=sys.stderr)
    finally:
        pending = run.finish()

    print(
        f"[+] wrote {run.written} row(s); {len(pending)} event(s) pending, {len(run.failed_now)} failed"
    )
    if run.low_disk:
        raise RuntimeError(run.low_disk)
    if run.in_a_row >= FAILED_IN_A_ROW:
        raise RuntimeError(f"{run.in_a_row} events failed in a row; ending the run")
    if run.paused or (shutdown_requested() and set(pending) - run.failed):
        return 2
    return 0


if __name__ == "__main__":
    try:
        rc = main()
        sys.exit(rc)
    except Exception as e:
        print(f"intel-ingest: failed: {e}", file=sys.stderr)
        sys.exit(1)
