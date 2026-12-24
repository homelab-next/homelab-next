#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: wazuh-alert-forward
#   kind: tool
#   purpose: Post each SIEM alert at or above the integration's level to the events forwarder as a homelabnext.alert.created event, and keep what could not be delivered for the next run.
#   owner: platform
#   trigger: [role:wazuh]
#   inputs: "ALERT_FILE API_KEY HOOK_URL (the integration daemon's arguments); hnx-alert.json (source, tlp, detections) and hnx-alert.auth (the Authorization header value) beside the script"
#   outputs: one CloudEvents JSON POST to HOOK_URL; undelivered events in the outbox directory; a line per outcome (sent, held, dropped, evicted; the event id, never the payload) in logs/integrations.log and on stderr
#   exit:
#     "0": delivered, held for the next run, or refused as permanent (the reason in the log)
#     "2": usage error or an unreadable alert
"""The alert webhook of the wazuh module (modules/wazuh/README.md, "The alert webhook").

Runs inside the manager container under the product's own Python (standard library only).  The
event id is ``evt-`` and the first 32 hex digits of the SHA-256 of the JSON array
[type, source, subject or "", alert id], the same function as ``homelabnext.events.derive_event_id``
(a test holds the two together), so a re-run of the same alert is the same event and the forwarder
answers *duplicate*.  The credential is read from ``hnx-alert.auth`` and goes only in the
Authorization header; the TLP label is the SIEM source's declaration (``hnx-alert.json``), never
the event's.  Redirects are never followed (a POST resent as a GET would read as delivered).
TLS is always verified, against the trust store the entry script names in ``SSL_CERT_FILE``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

_UTC = timezone(timedelta(0))  # the product's own Python is 3.10: no UTC alias
TYPE = "homelabnext.alert.created"
SCHEMA = "https://schemas.example.internal/homelabnext/events/alert.created/1.4"
HERE = os.path.dirname(os.path.abspath(__file__))
OUTBOX = os.environ.get("HNX_ALERT_OUTBOX", "/var/ossec/logs/hnx-alert-outbox")
OUTBOX_MAX = 500
LOG = os.environ.get("HNX_ALERT_LOG", "/var/ossec/logs/integrations.log")
RETRY = {
    408,
    425,
    429,
    401,
    403,
    404,
    421,
}  # transient or fixable by configuration: held, not dropped
ENTITY_FIELDS = (
    ("host", ("agent", "name")),
    ("host", ("data", "device_name")),  # a network controller's event names the device it is about
    ("ip", ("data", "srcip")),
    ("ip", ("data", "dstip")),
    ("user", ("data", "srcuser")),
    ("user", ("data", "dstuser")),
    ("domain", ("data", "query")),
    ("hash", ("syscheck", "sha256_after")),
    ("process", ("data", "win", "eventdata", "image")),
)


def derive_id(source: str, dedupe_key: str) -> str:
    material = json.dumps([TYPE, source, "", dedupe_key], separators=(",", ":"), ensure_ascii=True)
    return "evt-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


#: the OCSF severity_id of each severity name (ADR-0006 decision 3); the same table as
#: homelabnext.detections.severity.EVENT_SEVERITY, kept in step by a test (this script is standalone)
SEVERITY_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def severity(level: int) -> str:
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 8:
        return "medium"
    if level >= 5:
        return "low"
    return "info"


def _timestamp(value: str | None) -> str:
    if value and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?[+-]\d{4}", value):
        return value[:-2] + ":" + value[-2:]
    if value and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})", value
    ):
        return value
    return datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dig(obj: dict, path: tuple[str, ...]):
    for key in path:
        if not isinstance(obj, dict) or key not in obj:
            return None
        obj = obj[key]
    return obj if isinstance(obj, str) and obj else None


def entities(alert: dict) -> list[dict]:
    seen, out = set(), []
    for kind, path in ENTITY_FIELDS:
        value = _dig(alert, path)
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            out.append({"kind": kind, "value": value[:256]})
    return out[:50]


def origin(alert: dict) -> dict:
    """Where the record is in the source, so a person can find it again: rule number, level and, for a
    Windows event, the account (its entities carry none).  Shown to people; the rule also keeps two
    rules' events apart in the intake's dedup.  No command line and no log text."""
    rule = alert.get("rule") or {}
    out: dict = {}
    rid = re.sub(r"[^A-Za-z0-9._-]", "-", str(rule.get("id", "")))[:32]
    if rid:
        out["rule"] = rid
    level = str(rule.get("level", ""))
    if re.fullmatch(r"\d{1,2}", level) and int(level) <= 20:
        out["level"] = int(level)
    account = _dig(alert, ("data", "win", "eventdata", "user"))
    if account:
        out["account"] = account[:256]
    return out


#: the form of an alert id (the SIEM's own are "<epoch seconds>.<offset>")
ALERT_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
#: the form of an id made here; reserved (homelabnext.made_id holds the same rule)
MADE_ID = re.compile(r"x-[0-9a-f]{40}")


def content_id(alert: object, raw: bytes = b"") -> str:
    """``x-`` and 40 hex digits of the SHA-256 of the alert's canonical JSON (sorted keys, text that
    is not UTF-8 escaped), or of the file's bytes if it has no canonical form. Never raises."""
    try:
        material = json.dumps(
            alert, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError):
        material = raw
    return "x-" + hashlib.sha256(material).hexdigest()[:40]


def _as_unicode(value):
    """``value`` with every lone surrogate written out, so that the intake can take the text."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {_as_unicode(k): _as_unicode(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_unicode(v) for v in value]
    return value


def build(alert: dict, cfg: dict, raw: bytes = b"") -> dict:
    # an alert always goes. One whose id is missing or malformed gets an id made from its content:
    # never a repaired or stand-in one, which would give two alerts one event
    alert_id = alert.get("id")
    made = not (
        isinstance(alert_id, str)
        and ALERT_ID.fullmatch(alert_id)
        and not MADE_ID.fullmatch(alert_id)
    )
    if made:
        alert_id = content_id(alert, raw)
    with contextlib.suppress(RecursionError):  # nested past writing out: sent as it is
        alert = _as_unicode(alert)
    rule = alert.get("rule") or {}
    rid = str(rule.get("id", ""))
    source = cfg["source"]
    det = (cfg.get("detections") or {}).get(
        rid
    ) or f"det:wazuh-rule-{re.sub(r'[^0-9a-z]', '', rid) or 'unknown'}"
    sev = severity(int(rule.get("level", 0) or 0))
    data = {
        "alert_id": alert_id,
        "detection": det,
        "title": (str(rule.get("description") or f"Wazuh rule {rid}")[:200]) or "Wazuh alert",
        "severity": sev,
        "severity_id": SEVERITY_ID[sev],
        "observed_at": _timestamp(alert.get("timestamp")),
    }
    if made:
        data["alert_id_made"] = True
    where = origin(alert)
    if where:
        data["origin"] = where
    ents = entities(alert)
    if ents:
        data["entities"] = ents
    return {
        "specversion": "1.0",
        "id": derive_id(source, alert_id),
        "source": source,
        "type": TYPE,
        # the alert's own time, not the send's: an alert that two integration blocks match is sent twice,
        # and the intake answers a second identical body as a duplicate (a different one is refused).
        # Only with a usable timestamp in the alert: without one the second is refused (409)
        "time": data["observed_at"],
        "severity": sev,
        "datacontenttype": "application/json",
        "dataschema": SCHEMA,
        "tlp": cfg.get("tlp", "red"),
        "data": data,
    }


def url_problem(url: str) -> str:
    """Why the hook URL may not carry the bearer token ('' when it may): the credential goes only
    over https, or over http to this host's own loopback (the intake is reached through the edge,
    which serves the TLS)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return ""
    if parts.scheme == "http" and parts.hostname in (
        "127.0.0" + ".1",
        "::1",
        "localhost",
    ):
        return ""
    return "the hook URL is not https (or http to loopback): the bearer token never crosses a LAN in clear"


def _mark_delivered() -> None:
    """Touch <outbox>.delivered: the liveness timer reports its age. Never fails a delivery."""
    try:
        marker = OUTBOX + ".delivered"
        os.close(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
        os.utime(marker)
    except OSError as exc:
        print(f"hnx-alert: cannot mark the delivery ({type(exc).__name__})", file=sys.stderr)


class _MarkDelivered(urllib.request.BaseHandler):
    """Marks every answer that is a delivery, whichever caller posted it."""

    def http_response(self, request, response):
        if response.status in (200, 201, 202, 204):
            _mark_delivered()
        return response

    https_response = http_response


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a 3xx is an HTTPError for the caller to hold
        return None


def _log(event_id: str, outcome: str) -> bool:
    """One line per outcome, the event id only (never the payload or the credential), on stderr and
    appended to LOG (the daemon discards stderr).  True when LOG took it."""
    stamp = datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{stamp} custom-hnx-alert: {event_id} {outcome}"
    print(line, file=sys.stderr)
    try:
        fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        return False
    return True


def _attempt(url: str, auth: str, event: dict, timeout: float) -> tuple[str, str]:
    """(outcome, why): one POST, never raises on a refusal."""
    req = urllib.request.Request(
        url,
        data=json.dumps(event, sort_keys=True).encode(),
        method="POST",
        headers={
            "Content-Type": "application/cloudevents+json",
            "Idempotency-Key": event["id"],
            "Authorization": auth,
        },
    )
    no_proxy = urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(_NoRedirect, _MarkDelivered, no_proxy)
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status in (200, 201, 202, 204):
                return "sent", ""
            return "held", f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        if exc.code in RETRY or exc.code >= 500 or 300 <= exc.code < 400:
            return "held", f"HTTP {exc.code}"
        return "dropped", f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return "held", "TLS certificate verification failed"
        return "held", type(reason).__name__


def deliver(url: str, auth: str, event: dict, timeout: float = 10.0) -> tuple[str, bool]:
    """Post one event and log what became of it: (outcome, whether the log file took the line)."""
    outcome, why = _attempt(url, auth, event, timeout)
    return outcome, _log(event["id"], f"{outcome} ({why})" if why else outcome)


def post(url: str, auth: str, event: dict, timeout: float = 10.0) -> str:
    """'sent', 'held' (retry later) or 'dropped' (permanent)."""
    return deliver(url, auth, event, timeout)[0]


def _oldest_first() -> list[str]:
    """The outbox's events by age (the file's modification time); the names are hashes."""
    with os.scandir(OUTBOX) as entries:
        held = [(e.stat().st_mtime_ns, e.name) for e in entries if e.name.endswith(".json")]
    return [name for _mtime, name in sorted(held)]


def _spool(event: dict) -> None:
    os.makedirs(OUTBOX, mode=0o750, exist_ok=True)
    held = _oldest_first()
    for old in held[: max(0, len(held) - OUTBOX_MAX + 1)]:  # bounded: the oldest give way
        _log(old.removesuffix(".json"), "evicted")
        os.unlink(os.path.join(OUTBOX, old))
    path = os.path.join(OUTBOX, event["id"] + ".json")
    _write_private(path + ".tmp", event)
    _publish(path + ".tmp", path)


def _write_private(tmp: str, event: dict) -> None:
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(event, fh, sort_keys=True)


def _publish(tmp: str, final: str) -> None:
    os.replace(tmp, final)


def flush(url: str, auth: str) -> None:
    if not os.path.isdir(OUTBOX):
        return
    for name in _oldest_first():
        path = os.path.join(OUTBOX, name)
        with open(path, encoding="utf-8") as fh:
            event = json.load(fh)
        outcome, logged = deliver(url, auth, event)
        if outcome == "held":
            return  # the forwarder is unreachable: keep order, try again next run
        if outcome == "dropped" and not logged:
            continue  # a refused event never leaves the outbox without a record
        os.unlink(path)


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print("usage: custom-hnx-alert ALERT_FILE API_KEY HOOK_URL", file=sys.stderr)
        return 2
    alert_file, _api_key, url = argv[1], argv[2], argv[3]
    why = url_problem(url)
    if why:
        print(f"hnx-alert: {why}", file=sys.stderr)
        return 2
    try:
        with open(alert_file, "rb") as fh:
            raw = fh.read()
        # bytes that are not UTF-8 (they come from log lines) stay, as surrogates, to be written out
        alert = json.loads(raw.decode("utf-8", "surrogateescape"))
        with open(os.path.join(HERE, "hnx-alert.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        with open(os.path.join(HERE, "hnx-alert.auth"), encoding="utf-8") as fh:
            auth = fh.read().strip()
    except (OSError, ValueError) as exc:
        print(f"hnx-alert: cannot read an input ({type(exc).__name__})", file=sys.stderr)
        return 2
    event = build(alert, cfg, raw)
    if event["data"].get("alert_id_made"):
        _log(event["id"], "the alert's own id is missing or malformed: made from its content")
    flush(url, auth)
    outcome, logged = deliver(url, auth, event)
    if outcome == "held" or (outcome == "dropped" and not logged):
        _spool(event)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
