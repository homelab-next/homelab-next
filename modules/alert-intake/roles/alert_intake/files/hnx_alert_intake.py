#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: alert-intake
#   kind: service
#   purpose: Receive the SIEM's alert events over an authenticated webhook, deduplicate them, record each as an alert in the case-management provider through the cases contract, page for high severity and, when a site sets an events intake, say that a new alert is there.
#   owner: operator
#   trigger: [role:alert_intake]
#   inputs: alert.created events posted to /v1/alerts (bearer token), the cases adapter named by the environment, the state file
#   outputs: a text file of when each serious alert entered the case store (only when one is named), alerts (and, by the promotion policy, cases) through the cases contract, notifications, one homelabnext.ops.alert.firing event per new alert, and a second one for an alert still new after a set time (only when an events intake is set; ids and a severity, never alert text), the state file, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-alert-intake
#   exit:
#     "0": stopped on SIGTERM
#     "2": refused to start (an input is missing or malformed)
"""alert-intake: the SIEM's alerts become alerts in the case store (ADR-0049 decision 5).

One event is one ``homelabnext.alert.created`` document (CloudEvents structured JSON, schema
``events/alert.created`` 1.4) posted to ``/v1/alerts`` with ``Authorization: Bearer <token>``.

* **Only the SIEM may raise an alert**: the event's ``source`` must equal the configured source,
  or it is refused (403), however valid the token.
* **Idempotent by event id**: a redelivery of an id already handled is answered from the state
  file and runs nothing again; the same id with a different body is refused (409).  The
  progress of each event (alert recorded, promoted, paged) is saved as it happens, so a retry
  after a downstream failure (502) resumes where it stopped and never double-counts or re-pages.
* **Deduplicated** on ``detection``, the sorted ``entities`` and the source's rule when the event names one: a repeat
  while the alert is still new collapses into it and raises its count (the contract's rule, done by
  the case store).  A repeat never pages.  An alert made by an attempt whose answer was lost is
  not a repeat when the same event comes again: no other event made it, so it is paged and announced.
* **Alerts, not cases**: the alert is recorded with ``create_alert``; ``promote`` runs only when
  the overlay's promotion policy names a severity and the alert reaches it (default: never).
* **Paging is conservative**: a NEW alert (not a repeat) at or above the paging severity (default
  ``high``) is sent once through the shared notification sender (``homelabnext.notify``).  Canary alerts (a detection id under the
  canary prefix) are recorded, dismissed with the reason ``canary`` and never page.
* **An event for an agent** (off unless ``ALERT_INTAKE_EVENT_URL`` is set): after a NEW alert that
  is not a canary is recorded and paged, one ``homelabnext.ops.alert.firing`` event goes to the
  events intake, so that a workflow rule can start a triage agent.  It names the case store's alert
  id, a severity and a time, never the title, an entity or other text of the alert: whoever caused
  the alert chose those.  The webhook is answered first, so in practice there is one attempt: a post
  that fails is one log line, and the SIEM does not deliver an answered event again.  The agent the
  next alert starts, or one on a schedule of its own, reads the waiting alerts itself.
* **A second look** (off unless ``ALERT_INTAKE_EVENT_SECOND_LOOK_MIN`` is above 0): that many minutes later
  the event is posted once more under an id of its own, when the alert is still new in the case store (or
  the store cannot be asked), for an agent whose first look came before the events behind the alert could be
  read.  Alerts close together share one.  What waits is kept in memory only: a restart loses it.

The cases adapter is the site's: ``ALERT_INTAKE_CASES_ADAPTER`` is ``package.module:factory`` and
its settings are the JSON object in ``ALERT_INTAKE_CASES_CONFIG_FILE``; the directory the adapter is
installed in is ``ALERT_INTAKE_ADAPTER_PATH`` and the one holding the shared libraries ``ALERT_INTAKE_LIB_PATH``.
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import hmac
import http.server
import importlib
import json
import logging
import os
import re
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

# the shared libraries (notify, state) are installed beside the adapter by the role
_LIB = os.environ.get("ALERT_INTAKE_LIB_PATH", "")
if _LIB:
    sys.path.insert(0, _LIB)
from homelabnext._http import check_plaintext, credential_opener, send_json  # noqa: E402
from homelabnext.notify import Message, default_sender  # noqa: E402
from homelabnext.state import StateStore  # noqa: E402

LOG = logging.getLogger("alert-intake")
EVENT_TYPE = "homelabnext.alert.created"
SEVERITY_RANK = {"info": 0, "low": 0, "medium": 1, "high": 2, "critical": 3}
#: the OCSF severity_id of each alert severity (ADR-0006 decision 3); the same table as
#: homelabnext.detections.severity.EVENT_SEVERITY, kept in step by a test (this script is standalone)
SEVERITY_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
CASE_SEVERITY = {
    "info": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
ALERT_EVENT_TYPE = "homelabnext.ops.alert.firing"
ALERT_EVENT_SOURCE = "svc:alert-intake"
ALERT_EVENT_NAME = "SecurityAlert"
#: the alert's severity in the three the event schema knows
ALERT_EVENT_SEVERITY = {
    "info": "info",
    "low": "info",
    "medium": "warning",
    "high": "warning",
    "critical": "critical",
}
ALERT_EVENT_TIMEOUT = 5  # seconds; the webhook is answered before the post
#: the second event: what its id adds to the SIEM event's ('#' is no character of an event id, so no
#: SIEM event makes the same one), how close together alerts share one, and the bounds of what waits
SECOND_LOOK_MARK = "#second-look"
SECOND_LOOK_FOLD_S = 60
SECOND_LOOK_BATCHES = 64  # an hour's delay in minute-long batches, and some
SECOND_LOOK_IDS = 100  # alerts of one batch whose status is asked
MAX_BODY = 256 * 1024
MAX_SEEN = 5000
#: how far back the metrics file lists serious alerts, and how often it is written without an event
METRICS_DAYS = 30
METRICS_EVERY_S = 600
_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_DET = re.compile(r"det:[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_ALERT_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
#: the schema's form of an alert's instance: the case store's alert id must fit it as it is
_INSTANCE = re.compile(r"[A-Za-z0-9_.:/-]{1,100}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")
_ENTITY_KINDS = ("host", "user", "ip", "domain", "hash", "process")


def severity_id(data: dict[str, Any]) -> Any:
    """The alert's OCSF severity_id: the event's own when it carries one, else from ``severity``."""
    return data.get("severity_id", SEVERITY_ID[data["severity"]])


class Refused(Exception):
    """The event is refused; ``status`` is the HTTP answer (400, 403 or 409)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Downstream(Exception):
    """A dependency failed; the sender should retry (HTTP 502)."""


def validate(event: Any, allowed_source: str) -> dict[str, Any]:
    """The event as a dict, or :class:`Refused`.  The checks are the schema's, spelled out."""

    def bad(why: str) -> Refused:
        return Refused(400, why)

    if not isinstance(event, dict):
        raise bad("the body is not a JSON object")
    if event.get("specversion") != "1.0":
        raise bad("specversion must be 1.0")
    if event.get("type") != EVENT_TYPE:
        raise bad(f"type must be {EVENT_TYPE}")
    if not isinstance(event.get("id"), str) or not _ID.fullmatch(event["id"]):
        raise bad("id is missing or malformed")
    if not isinstance(event.get("time"), str) or not _TIME.fullmatch(event["time"]):
        raise bad("time is missing or malformed")
    data = event.get("data")
    if not isinstance(data, dict):
        raise bad("data is missing")
    if not isinstance(data.get("alert_id"), str) or not _ALERT_ID.fullmatch(data["alert_id"]):
        raise bad("data.alert_id is missing or malformed")
    if not isinstance(data.get("detection"), str) or not _DET.fullmatch(data["detection"]):
        raise bad("data.detection must be a det: id")
    title = data.get("title")
    if not isinstance(title, str) or not 1 <= len(title) <= 200:
        raise bad("data.title must be 1 to 200 characters")
    if data.get("severity") not in SEVERITY_RANK:
        raise bad("data.severity is not one of info, low, medium, high, critical")
    sid = severity_id(data)
    if isinstance(sid, bool) or sid not in (0, 1, 2, 3, 4, 5, 6, 99):
        raise bad("data.severity_id is not an OCSF severity id (0 to 6, 99)")
    if not isinstance(data.get("observed_at"), str) or not _TIME.fullmatch(data["observed_at"]):
        raise bad("data.observed_at is missing or malformed")
    entities = data.get("entities", [])
    if not isinstance(entities, list) or len(entities) > 50:
        raise bad("data.entities must be a list of at most 50")
    for e in entities:
        if (
            not isinstance(e, dict)
            or e.get("kind") not in _ENTITY_KINDS
            or not isinstance(e.get("value"), str)
            or not 1 <= len(e["value"]) <= 256
        ):
            raise bad("data.entities holds a malformed entity")
    origin = data.get("origin", {})
    if (
        not isinstance(origin, dict)
        or set(origin) - {"rule", "level", "account"}
        or not isinstance(origin.get("rule", "x"), str)
        or not _ALERT_ID.fullmatch(origin.get("rule", "x"))
        or type(origin.get("level", 0)) is not int
        or not 0 <= origin.get("level", 0) <= 20
        or not isinstance(origin.get("account", "x"), str)
        or not 1 <= len(origin.get("account", "x")) <= 256
    ):
        raise bad("data.origin is malformed")
    # the source rule comes after the shape, but a foreign source never reaches the case store
    if event.get("source") != allowed_source:
        raise Refused(403, "the event's source is not the SIEM's")
    return event


def dedup_key(data: dict[str, Any]) -> str:
    """``detection`` plus the sorted entities, hashed (ADR-0049 decision 5), and the source's rule
    when the event names one: a detection may stand for several rules (a conflict and an outage of
    one device family), and those are not repeats of each other."""
    ents = sorted(f"{e['kind']}:{e['value']}" for e in data.get("entities", []))
    rule = data.get("origin", {}).get("rule")
    text = "\n".join([data["detection"], *ents, *([f"rule:{rule}"] if rule else [])])
    return "hnx-" + hashlib.sha256(text.encode()).hexdigest()[:40]


def _utc(value: str) -> str:
    """A schema timestamp as ``YYYY-MM-DDTHH:MM:SSZ``."""
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        when = datetime.datetime.fromisoformat(text)
    except ValueError:
        return value
    return when.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value)[:200]


def alert_details(data: dict[str, Any]) -> dict[str, str]:
    """What a person needs to know about one event, in names no case store owns: ``time``, ``host``,
    ``user``, ``ip``, ``domain``, ``process`` (the file name only), ``rule``, ``level``,
    ``detection`` and ``reference``.  Absent keys are left out.  Every case store adapter maps
    these; nothing else is taken from the event."""
    ents: dict[str, list[str]] = {}
    for e in data.get("entities", []):
        ents.setdefault(e["kind"], []).append(e["value"])
    origin = data.get("origin", {})
    when = _utc(data["observed_at"])
    out = {
        "time": when,
        "detection": data["detection"],
        "reference": f"siem:{when[:10]}:{data['alert_id']}",
        "rule": origin.get("rule", ""),
        "level": str(origin.get("level", "")),
        "host": ", ".join(ents.get("host", [])),
        "user": origin.get("account") or ", ".join(ents.get("user", [])),
        "ip": ", ".join(ents.get("ip", [])),
        "domain": ", ".join(ents.get("domain", [])),
        "process": ", ".join(re.split(r"[\\/]", v)[-1] for v in ents.get("process", [])),
    }
    return {k: _plain(v) for k, v in out.items() if v}


def alert_event(event: dict[str, Any], alert_id: str, mark: str = "") -> dict[str, Any] | None:
    """The ``homelabnext.ops.alert.firing`` document for a new alert, or None when the case store's
    id is not in the schema's form (nothing is rewritten).  Nothing of the SIEM's event but its
    severity and time goes in, and its id only hashed: the event starts an agent, and alert text is
    chosen by whoever caused the alert.  The id is the one
    ``homelabnext.events.envelope.derive_event_id`` makes of the SIEM event's id (a test holds the
    two equal), so a retry posts the same id.  ``mark`` gives the same document an id of its own."""
    alert_id = str(alert_id)
    if not _INSTANCE.fullmatch(alert_id):
        return None
    material = json.dumps(
        [ALERT_EVENT_TYPE, ALERT_EVENT_SOURCE, "", event["id"] + mark], separators=(",", ":")
    )
    when = _utc(event["time"])
    return {
        "specversion": "1.0",
        "id": "evt-" + hashlib.sha256(material.encode()).hexdigest()[:32],
        "source": ALERT_EVENT_SOURCE,
        "type": ALERT_EVENT_TYPE,
        "time": when,
        "data": {
            "alert_ref": f"alert:{ALERT_EVENT_NAME}@{alert_id}",
            "alertname": ALERT_EVENT_NAME,
            "instance": alert_id,
            "severity": ALERT_EVENT_SEVERITY[event["data"]["severity"]],
            "active_at": when,
        },
    }


def _digest(event: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class State:
    """Per-event progress in the shared state store (crash-safe, locked); bounded to the newest
    MAX_SEEN events.  A corrupt file is refused (the service does not start), never started empty:
    an empty state would let a redelivered event be counted twice."""

    def __init__(self, path: str):
        self.store = StateStore(path, quarantine=False)

    def get(self, event_id: str) -> dict[str, Any] | None:
        return self.store.get(event_id)

    def put(self, event_id: str, rec: dict[str, Any]) -> None:
        self.store.put(event_id, rec)
        if len(self.store.keys()) > MAX_SEEN + 100:
            self.store.rewrite(_prune)

    def first_seen_by_another(self, alert_id: str, event_id: str) -> bool:
        """Whether another event already stands as the one that made this alert.  When that event is
        older than the newest MAX_SEEN the answer is no: one page too many, not one too few."""
        return any(
            key != event_id and rec.get("alert") == alert_id and _is_new(rec)
            for key, rec in self.store.items().items()
        )


def _is_new(rec: dict[str, Any]) -> bool:
    """Whether the event made its alert (and so may page and be announced), not repeated it."""
    return bool(rec.get("new", rec.get("count", 1) == 1))


def _prune(data: dict[str, Any]) -> bool:
    drop = sorted(data, key=lambda k: data[k].get("at", 0))[: max(0, len(data) - MAX_SEEN)]
    for k in drop:
        del data[k]
    return bool(drop)


def entered_metrics(records: list[dict[str, Any]], now: float) -> str:
    """The text file of the serious alerts (severity_id 4 and up: the SIEM's level 12 and up) this
    service made in the case store in the last :data:`METRICS_DAYS`, and when.  Ids and times only,
    never a title, host or rule.  A canary and a repeat are no entry."""
    lines = [
        "# HELP hnx_alert_intake_metrics_timestamp_seconds when this file was written",
        "# TYPE hnx_alert_intake_metrics_timestamp_seconds gauge",
        f"hnx_alert_intake_metrics_timestamp_seconds {int(now)}",
        "# HELP hnx_alert_intake_entered_timestamp_seconds when a serious alert entered the case store",
        "# TYPE hnx_alert_intake_entered_timestamp_seconds gauge",
    ]
    first: dict[str, float] = {}
    for rec in records:
        alert, at = str(rec.get("alert", "")), rec.get("at", 0)
        serious = rec.get("severity_id") in (4, 5, 6) and not rec.get("dismissed")
        if (
            serious
            and _is_new(rec)
            and _ALERT_ID.fullmatch(alert)
            and at >= now - METRICS_DAYS * 86400
        ):
            first[alert] = min(at, first.get(alert, at))
    lines += [
        f'hnx_alert_intake_entered_timestamp_seconds{{alert="{a}"}} {int(t)}'
        for a, t in sorted(first.items())
    ]
    return "\n".join(lines) + "\n"


class _Batch:
    """What one second event stands for."""

    def __init__(self, opened: float, due: float):
        self.opened, self.due = opened, due
        self.docs: dict[str, dict[str, Any]] = {}  # the second event of each, by alert id
        self.more = False  # it also holds alerts that are not in docs


class SecondLook:
    """Posts an alert's event once more after ``delay_s``, if the alert is still new then.  One
    worker (:meth:`run`) over a bounded queue; alerts within :data:`SECOND_LOOK_FOLD_S` of a batch's
    first share its one event.  In memory only."""

    def __init__(self, store: Any, poster: Any, delay_s: float, clock: Any = time.monotonic):
        self.store, self.poster, self.delay_s, self.clock = store, poster, delay_s, clock
        self._batches: collections.deque[_Batch] = collections.deque()
        self._wake = threading.Condition()
        self._stopped = False

    def add(self, alert_id: str, doc: dict[str, Any]) -> None:
        with self._wake:
            now = self.clock()
            batch = self._batches[-1] if self._batches else None
            if batch is None or (
                now - batch.opened >= SECOND_LOOK_FOLD_S
                and len(self._batches) < SECOND_LOOK_BATCHES
            ):
                batch = _Batch(now, now + self.delay_s)
                self._batches.append(batch)
                self._wake.notify()
            if len(batch.docs) < SECOND_LOOK_IDS:
                batch.docs[alert_id] = doc
            else:
                batch.more = True

    def run_due(self) -> float | None:
        """Send what is due; the seconds until the next is, or None when nothing waits."""
        while True:
            with self._wake:
                if self._stopped or not self._batches:
                    return None
                wait = self._batches[0].due - self.clock()
                if wait > 0:
                    return wait
                batch = self._batches.popleft()
            self._send(batch)

    def _send(self, batch: _Batch) -> None:
        """One event for the batch: that of its first alert still new.  Never raises."""
        chosen = None
        for alert_id, doc in batch.docs.items():
            try:
                if self.store.get_alert(alert_id).status != "new":
                    continue
            except Exception as exc:
                # one agent run too many is harmless, a missed alert is not
                LOG.error(
                    "alert %s: status not read (%s), second event sent anyway",
                    alert_id, type(exc).__name__,
                )  # fmt: skip
            chosen = alert_id, doc
            break
        if chosen is None and batch.more:
            chosen = next(iter(batch.docs.items()))
        if chosen is None:
            return
        try:
            self.poster(chosen[1])
        except Exception as exc:
            LOG.error("second event for alert %s not posted: %s", chosen[0], _why(exc))

    def run(self) -> None:
        """The worker: until :meth:`stop`."""
        while not self._stopped:
            wait = self.run_due()
            with self._wake:
                if not self._stopped and (wait is not None or not self._batches):
                    self._wake.wait(wait)

    def stop(self) -> None:
        with self._wake:
            self._stopped = True
            if self._batches:
                LOG.info("%d second look(s) still waiting are dropped", len(self._batches))
            self._wake.notify_all()


def _why(exc: Exception) -> str:
    """The status or the class only: a message could carry a reply's body or the URL."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    return type(exc).__name__


class Intake:
    """The event handler: a case store, a pager, an optional event poster and the policy, with no
    network of its own."""

    def __init__(
        self,
        store: Any,
        pager: Any,
        state: State,
        *,
        allowed_source: str,
        page_min: str = "high",
        promote_min: str = "",
        canary_prefix: str = "det:canary",
        poster: Any = None,
        second_look: SecondLook | None = None,
    ):
        self.store, self.pager, self.state = store, pager, state
        self.poster = poster
        self.second_look = second_look
        self._posting: set[str] = set()  # event ids whose post is under way
        self.allowed_source = allowed_source
        if page_min not in SEVERITY_RANK or (promote_min and promote_min not in SEVERITY_RANK):
            raise ValueError("severity threshold is not one of info, low, medium, high, critical")
        self.page_min, self.promote_min, self.canary_prefix = page_min, promote_min, canary_prefix
        self._lock = threading.Lock()  # one event at a time: the dedup read-then-bump is not atomic

    def handle(self, body: Any) -> dict[str, Any]:
        event = validate(body, self.allowed_source)
        data, digest = event["data"], _digest(event)
        with self._lock:
            rec = self.state.get(event["id"])
            if rec and rec["digest"] != digest:
                raise Refused(409, "this event id was handled with a different body")
            duplicate = bool(rec and rec.get("done"))
            if rec is None:
                rec = {"digest": digest, "done": False, "at": time.time()}
            canary = data["detection"].startswith(self.canary_prefix)
            if not duplicate:
                self._run(event, rec, canary)
            return {
                "alert": rec["alert"], "severity_id": severity_id(data), "count": rec.get("count", 1), "paged": rec.get("paged", False),
                "case": rec.get("case"), "duplicate": duplicate,
            }  # fmt: skip

    def _run(self, event: dict[str, Any], rec: dict[str, Any], canary: bool) -> None:
        data, eid = event["data"], event["id"]
        try:
            if "alert" not in rec:
                # saved before the call: an answer that never comes leaves the attempt on record
                # (a record without the counter is a failed attempt of the version before it)
                rec["tries"] = rec.get("tries", 1 if self.state.get(eid) else 0) + 1
                self.state.put(eid, rec)
                alert = self.store.create_alert(
                    event["source"], data["title"], CASE_SEVERITY[data["severity"]],
                    dedup_key=dedup_key(data),
                )  # fmt: skip
                # an earlier attempt whose answer was lost may have made this alert: the count then
                # says "repeat" of an alert nobody was paged for
                new = alert.count == 1 or (
                    rec["tries"] > 1 and not self.state.first_seen_by_another(alert.id, eid)
                )
                rec.update(
                    alert=alert.id, count=alert.count, severity_id=severity_id(data), new=new
                )
                self.state.put(eid, rec)
            if canary:
                if not rec.get("dismissed"):
                    self.store.dismiss(rec["alert"], "canary")
                    rec["dismissed"] = True
            else:
                self._policy(eid, data, rec)
            # only an alert made while there is a poster owes an event: switching the events on
            # later must not announce the alerts already in the state
            if self.poster and not canary and _is_new(rec):
                rec.setdefault("event", "owed")
            rec["done"] = True
        except Refused:
            raise
        except Exception as exc:
            # whatever the case store or the pager raised: progress is kept, the sender retries
            self.state.put(eid, rec)
            raise Downstream(f"{type(exc).__name__}: {str(exc)[:160]}") from None
        self.state.put(eid, rec)

    def publish(self, path: str) -> None:
        """Write the metrics file.  In place, not by rename: its directory is not this service's to
        write, the file alone is (the role makes it).  Never raises: a page matters more."""
        if not path:
            return
        try:
            with self._lock:
                text = entered_metrics(list(self.state.store.items().values()), time.time())
                with open(path, "r+", encoding="utf-8") as f:
                    f.write(text)
                    f.truncate()
        except Exception as exc:
            LOG.error("metrics file not written: %s", type(exc).__name__)

    def announce(self, event: dict[str, Any]) -> None:
        """Post the event a handled alert still owes.  Never raises and holds no lock while it
        posts, so it can neither fail nor hold up the recording or the page."""
        if self.poster is None:
            return
        eid = event["id"]
        alert_id, mine = "?", False
        try:
            with self._lock:
                rec = self.state.get(eid)
                if not rec or rec.get("event") != "owed" or eid in self._posting:
                    return
                self._posting.add(eid)
                mine = True
            alert_id = rec["alert"]
            doc = alert_event(event, alert_id)
            if doc is None:
                LOG.error("event %s: the alert id is not in the event's form, nothing posted", eid)
                outcome = "skipped"
            else:
                if self.second_look:  # before the post: a failed one needs the second all the more
                    again = alert_event(event, alert_id, SECOND_LOOK_MARK)
                    self.second_look.add(str(alert_id), again)
                outcome = self.poster(doc)
            try:
                with self._lock:
                    rec = self.state.get(eid)
                    if rec:
                        self.state.put(eid, {**rec, "event": outcome})
            except Exception as exc:  # it stays owed: a redelivery posts the same id and body
                LOG.error("event %s: outcome %s not saved: %s", eid, outcome, type(exc).__name__)
        except Exception as exc:
            LOG.error("event for alert %s of event %s not posted: %s", alert_id, eid, _why(exc))
        finally:
            if mine:
                with self._lock:
                    self._posting.discard(eid)

    def _policy(self, eid: str, data: dict[str, Any], rec: dict[str, Any]) -> None:
        """Page, then the details, then the promotion (a case takes what the alert says by then)."""
        rank = SEVERITY_RANK[data["severity"]]
        if _is_new(rec) and rank >= SEVERITY_RANK[self.page_min] and not rec.get("paged"):
            self.pager(data, rec["alert"])
            rec["paged"] = True
            self.state.put(eid, rec)
        self._annotate(eid, data, rec)
        if self.promote_min and rank >= SEVERITY_RANK[self.promote_min] and "case" not in rec:
            rec["case"] = self.store.promote(rec["alert"]).id
            self.state.put(eid, rec)

    def _annotate(self, eid: str, data: dict[str, Any], rec: dict[str, Any]) -> None:
        """Best effort: a case store that refuses the details must not hold the event, or every
        later one the SIEM has queued waits behind it."""
        annotate = getattr(self.store, "annotate", None)
        if annotate is None:
            return
        try:
            annotate(rec["alert"], alert_details(data))
        except Exception as exc:
            LOG.error(
                "alert %s of event %s has no details: %s", rec["alert"], eid, type(exc).__name__
            )


def make_pager(base_url: str, topic: str, token: str, ca_file: str | None, plaintext: bool) -> Any:
    """The page: one message through the shared notification sender (bearer-authenticated, no
    redirect, a private CA for https), a failure raised as :class:`SendError`."""
    opener = None
    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
        op = urllib.request.build_opener(
            _NoRedirect, urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
        )
        opener = lambda req, timeout=None: op.open(req, timeout=timeout)  # noqa: E731
    sender = default_sender(
        endpoint=base_url,
        default_topic=topic,
        auth=(lambda: f"Bearer {token}") if token else None,
        opener=opener,
        allow_plaintext=plaintext,
    )

    def page(data: dict[str, Any], alert_id: str) -> None:
        ents = ", ".join(f"{e['kind']}={e['value']}" for e in data.get("entities", [])[:5])
        text = f"{data['detection']} ({data['severity']}, severity_id {severity_id(data)}): {data['title']}"
        if ents:
            text += f"\n{ents}"
        text += f"\ncase store alert {alert_id}"
        sender.send(
            Message(
                key=f"alert-{alert_id}",
                title=f"alert: {data['title']}",
                body=text,
                level="crit" if data["severity"] == "critical" else "warn",
                tags=("rotating_light", data["severity"]),
            )
        )

    return page


def make_poster(url: str, token: str, ca_file: str | None) -> Any:
    """The post to the events intake: the bearer token, https (or plain http to loopback only), a
    private CA when named, no redirect and no proxy.  Returns ``sent``, or ``conflict`` for a 409
    (the intake holds this id with another body: final); any other failure raises.  The URL, the
    token and the CA file are judged at each post, so a bad one is a log line and never stops the
    webhook."""

    def post(doc: dict[str, Any]) -> str:
        if not token or urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("the event intake needs a token and an https URL")
        check_plaintext(url, credentials=True, allow_plaintext=False)
        opener = credential_opener(ca_file)
        req = urllib.request.Request(
            url,
            data=json.dumps(doc, separators=(",", ":")).encode(),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/cloudevents+json",
                "Idempotency-Key": doc["id"],
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=ALERT_EVENT_TIMEOUT) as resp:
                if resp.status not in (200, 202):
                    raise urllib.error.HTTPError(url, resp.status, "", resp.headers, None)
        except urllib.error.HTTPError as exc:
            if exc.code != 409:
                raise
            return "conflict"
        return "sent"

    return post


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # a 3xx is the answer, never followed
        return None


def _handler(
    intake: Intake, token: str, metrics: str = ""
) -> type[http.server.BaseHTTPRequestHandler]:
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "alert-intake"
        sys_version = ""

        def _send(self, status: int, doc: dict[str, Any]) -> None:
            send_json(self, status, doc)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/alerts":
                self._send(404, {"error": "not found"})
                return
            given = self.headers.get("Authorization", "")
            if not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
                self._send(401, {"error": "unauthorised"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                self._send(413 if length > MAX_BODY else 400, {"error": "bad length"})
                return
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                self._send(400, {"error": "not JSON"})
                return
            try:
                self._send(202, intake.handle(body))
                intake.announce(body)  # after the answer: a slow events intake delays nobody
                intake.publish(metrics)
            except Refused as exc:
                self._send(exc.status, {"error": str(exc)})
            except Downstream as exc:
                LOG.error("downstream failure: %s", exc)
                self._send(502, {"error": "downstream failure, retry"})

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s %s", self.address_string(), fmt % args)

    return H


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        raise SystemExit(f"alert-intake: {name} is not set")
    return value


def build() -> tuple[Intake, http.server.ThreadingHTTPServer]:
    adapter_path = os.environ.get("ALERT_INTAKE_ADAPTER_PATH", "")
    if adapter_path:
        sys.path.insert(0, adapter_path)
    module, _, attr = _env("ALERT_INTAKE_CASES_ADAPTER").partition(":")
    with open(_env("ALERT_INTAKE_CASES_CONFIG_FILE"), encoding="utf-8") as f:
        config = json.load(f)
    store = getattr(importlib.import_module(module), attr)(**config)
    pager = make_pager(
        _env("ALERT_INTAKE_NOTIFY_URL"),
        _env("ALERT_INTAKE_NOTIFY_TOPIC"),
        os.environ.get("ALERT_INTAKE_NOTIFY_TOKEN", ""),
        os.environ.get("ALERT_INTAKE_NOTIFY_CA_FILE") or None,
        os.environ.get("ALERT_INTAKE_NOTIFY_PLAINTEXT", "") == "true",
    )
    event_url = os.environ.get("ALERT_INTAKE_EVENT_URL", "")
    poster = None
    minutes = int(os.environ.get("ALERT_INTAKE_EVENT_SECOND_LOOK_MIN") or 0)
    if not 0 <= minutes <= 60:
        raise ValueError("the second look is 0 to 60 minutes")
    if event_url:
        poster = make_poster(
            event_url,
            os.environ.get("ALERT_INTAKE_EVENT_TOKEN", ""),
            os.environ.get("ALERT_INTAKE_EVENT_CA_FILE") or None,
        )
    second_look = None
    if poster and minutes:
        second_look = SecondLook(store, poster, minutes * 60)
    intake = Intake(
        store, pager, State(_env("ALERT_INTAKE_STATE_FILE")),
        allowed_source=_env("ALERT_INTAKE_ALLOWED_SOURCE"),
        page_min=os.environ.get("ALERT_INTAKE_PAGE_MIN", "high"),
        promote_min=os.environ.get("ALERT_INTAKE_PROMOTE_MIN", ""),
        canary_prefix=os.environ.get("ALERT_INTAKE_CANARY_PREFIX", "det:canary"),
        poster=poster,
        second_look=second_look,
    )  # fmt: skip
    server = http.server.ThreadingHTTPServer(
        (_env("ALERT_INTAKE_LISTEN_HOST"), int(_env("ALERT_INTAKE_LISTEN_PORT"))),
        _handler(
            intake, _env("ALERT_INTAKE_TOKEN"), os.environ.get("ALERT_INTAKE_METRICS_FILE", "")
        ),
    )
    return intake, server


def _publish_forever(intake: Intake, path: str) -> None:
    while True:  # a quiet month still says the writer is alive
        intake.publish(path)
        time.sleep(METRICS_EVERY_S)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    try:
        intake, server = build()
    except (
        SystemExit,
        ValueError,
        OSError,
        ImportError,
        AttributeError,
        KeyError,
        TypeError,
    ) as exc:
        LOG.error("cannot start: %s", exc if isinstance(exc, SystemExit) else type(exc).__name__)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    metrics = os.environ.get("ALERT_INTAKE_METRICS_FILE", "")
    if metrics:
        threading.Thread(target=_publish_forever, args=(intake, metrics), daemon=True).start()
    if intake.second_look:
        threading.Thread(target=intake.second_look.run, daemon=True).start()
    LOG.info("listening on %s:%s", *server.server_address[:2])
    server.serve_forever()
    if intake.second_look:
        intake.second_look.stop()  # a daemon thread: nothing waits for it
    return 0


if __name__ == "__main__":
    sys.exit(main())
