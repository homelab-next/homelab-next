# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: vector-ocsf
#   kind: tool
#   purpose: Remap one labelled event into the rows of its OCSF classes for the sidecar.
#   owner: platform
#   trigger: [role:vector]
#   inputs: a labelled event, its kind and a seed
#   outputs: rows per OCSF table
#   exit:
#     "0": imported
"""The OCSF remap: one labelled event in, the rows of its OCSF classes out (standard library only).

``map_event(event, kind, route, now, ids, names)`` returns ``[(table, row), ...]``.  The event is what the
enrichment stage produced: its ``labels`` hold the pipeline's labels (``hnx_tlp``,
``hnx_runtime``), which every row keeps so the lake writer can set the row's ``tlp`` column from
``labels.hnx_tlp`` (``homelabnext.lake.rows.row_from_event``) and never from the event's own word.

Severity.  ``severity_id`` is OCSF's own scale (0 unknown, 1 informational, 2 low, 3 medium,
4 high, 5 critical, 6 fatal) and is derived from the severity the SOURCE itself grades, through a
documented band table, never copied from a rule level (the old pipeline wrote Wazuh's 0-15
``rule_level`` into the column, so a level 12 read as "severity 12" to a reader and sorted
against a Suricata 3):

* Wazuh ``rule.level`` 0-3 informational, 4-6 low, 7-11 medium, 12-14 high, 15 critical
  (:func:`siem_severity`; level 12 is Wazuh's own "high importance" line and the paging line,
  ``severity_id >= 4``, is therefore the same events as the old level >= 12 integration);
* Suricata: the signature's own ``signature_severity`` grade when it has one, else the numeric
  ``alert.severity`` (1 high, 2 medium, 3 low) (:func:`ids_severity`);
* CEF (UniFi): the header's 0-10 severity (:func:`cef_severity`);
* a source with no severity of its own (a Zeek connection record, an access log) is informational.

The pinned lake classes (``schemas/ocsf``: authentication, detection_finding, dns_activity,
network_activity, vulnerability_finding) are written in exactly the columns of their schemas.
compliance_finding, file_activity, http_activity and process_activity are pinned by the lake writer
(its schemas directory): their rows follow the same flat conventions (docs/modules vector README,
"OCSF classes") and are staged under their own table names for the lake writer to take.

Endpoint names.  ``names`` maps an address to the site's name for it.  An endpoint the source named
no host for gets that name when its address is in the map (the same address, never a subnet or a
guess).  It is put on the finished row, so no ``uid`` depends on it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from .mask import redact_command_line, safe_mask, sign_on_fields

OCSF_VERSION = "1.3.0"
PRODUCT = "hnx-vector"

#: table -> (class_uid, category_uid)
CLASSES: dict[str, tuple[int, int]] = {
    "authentication": (3002, 3),
    "compliance_finding": (2003, 2),
    "detection_finding": (2004, 2),
    "dns_activity": (4003, 4),
    "file_activity": (1001, 1),
    "http_activity": (4002, 4),
    "network_activity": (4001, 4),
    "process_activity": (1007, 1),
    "vulnerability_finding": (2002, 2),
}


#: the staging layout, one definition: ``<prefix><table>/dt=%Y-%m-%d/hour=%H/`` (strftime of the write
#: time, UTC); the object store key is this plus ``<id>.ndjson.gz``.  The aggregator's sink renders
#: the same text (a test pins it) and the lake writer reads it.
STAGING_LAYOUT = "{prefix}{table}/dt=%Y-%m-%d/hour=%H/"


def staging_prefix(prefix: str, table: str) -> str:
    """The key prefix under which ``table``'s staged batches are written."""
    return STAGING_LAYOUT.format(prefix=prefix, table=table)


#: the table of the labelled raw event (every event, whatever its class)
RAW_TABLE = "raw_archive"
#: the classes the lake pins today (the rest are staged unpinned)
PINNED = frozenset(
    {"authentication", "detection_finding", "dns_activity", "network_activity",
     "vulnerability_finding"}
)  # fmt: skip

_TECHNIQUE = re.compile(r"T[0-9]{4}(\.[0-9]{3})?\Z")
_DETECTION = re.compile(r"det:[a-z0-9][a-z0-9-]{0,62}\Z")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
#: the logical detection id of a Wazuh alert no mapping names (never an engine rule number)
UNMAPPED_DETECTION = "det:siem-unmapped"


# ------------------------------------------------------------------------------- severity
def siem_severity(level: Any) -> int:
    """OCSF ``severity_id`` of a Wazuh rule level (see the module doc); 0 when unreadable."""
    try:
        n = int(level)
    except (TypeError, ValueError):
        return 0
    if isinstance(level, bool) or n < 0:
        return 0
    for ceiling, sev in ((3, 1), (6, 2), (11, 3), (14, 4)):
        if n <= ceiling:
            return sev
    return 5


_SIG_GRADES = {"informational": 2, "minor": 3, "major": 4, "critical": 5}


def ids_severity(alert: Mapping[str, Any]) -> int:
    """The signature's own author grade (``alert.metadata.signature_severity``) when it has a
    known one (many informational rules ship numeric severity 1), else numeric ``alert.severity``
    (1 high, 2 medium, 3 low); an unreadable one is low."""
    meta = alert.get("metadata")
    grade = meta.get("signature_severity") if isinstance(meta, Mapping) else None
    if isinstance(grade, list) and grade:
        grade = grade[0]
    if isinstance(grade, str) and grade.strip().lower() in _SIG_GRADES:
        return _SIG_GRADES[grade.strip().lower()]
    sev = alert.get("severity")
    if isinstance(sev, bool) or not isinstance(sev, (int, str)):
        return 2
    try:
        return {1: 4, 2: 3}.get(int(sev), 2)
    except ValueError:
        return 2


def cef_severity(value: Any) -> int:
    """OCSF ``severity_id`` of a CEF 0-10 severity (or its Low/Medium/High/Very-High names)."""
    names = {"unknown": 1, "low": 2, "medium": 3, "high": 4, "very-high": 5, "very high": 5}
    if isinstance(value, str) and value.strip().lower() in names:
        return names[value.strip().lower()]
    try:
        n = int(str(value).strip())
    except ValueError:
        return 0
    if n < 0 or n > 10:
        return 0
    return 1 if n == 0 else 2 if n <= 3 else 3 if n <= 6 else 4 if n <= 8 else 5


# ------------------------------------------------------------------------------- helpers
def _get(obj: Any, *path: str) -> Any:
    for p in path:
        if not isinstance(obj, Mapping):
            return None
        obj = obj.get(p)
    return obj


def _s(value: Any, limit: int = 256) -> str | None:
    if value is None or isinstance(value, (Mapping, list)):
        return None
    out = str(value).strip()
    return out[:limit] if out else None


def _int(value: Any) -> int | None:
    """An integer the lake can hold (64 bits, signed), else None: one column out of range would have
    the lake writer refuse the whole row."""
    if isinstance(value, bool):
        return None
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return n if -(2**63) <= n < 2**63 else None


def _win_address(value: Any) -> str | None:
    """A Windows logon's ``ipAddress`` or ``ipPort``: ``-`` and port 0 mean there is none."""
    text = _s(value)
    return None if text in ("-", "0") else text


def _rule_level(value: Any) -> int | None:
    """The manager's rule level, 0 to 16; anything else is left out (the lake refuses the whole raw
    row for a value outside it, and ``raw`` still holds what was sent)."""
    n = _int(value)
    return n if n is not None and 0 <= n <= 16 else None


def _first(*values: Any) -> Any:
    return next((v for v in values if v not in (None, "")), None)


_EXECVE_KEY = re.compile(r"a(\d+)(?:\[(\d+)\])?")


def _base_name(path: Any) -> str | None:
    """The base name of a path (POSIX or Windows separators), or None."""
    text = _s(path, 4096)
    if not text:
        return None
    return _s(text.rsplit("/", 1)[-1].rsplit("\\", 1)[-1], 1024)


def _argv0(cmd: str | None) -> str | None:
    """The first word of a command line; a leading double-quoted word (a Windows path with
    spaces) is taken whole."""
    if not cmd:
        return None
    cmd = cmd.lstrip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 1 else None
    return cmd.split(None, 1)[0] if cmd else None


def _execve_args(execve: Mapping[str, Any]) -> list[str]:
    """An auditd EXECVE record's arguments in order (a2 before a10); a long argument split as
    aN[0], aN[1], ... is joined back; argc and the aN_len markers are left out."""
    parts: dict[int, list[tuple[int, str]]] = {}
    for k, v in execve.items():
        m = _EXECVE_KEY.fullmatch(k) if isinstance(k, str) else None
        if m and v is not None:
            parts.setdefault(int(m.group(1)), []).append((int(m.group(2) or 0), str(v)))
    return ["".join(v for _, v in sorted(parts[i])) for i in sorted(parts)]


def parse_time(value: Any, fallback: datetime) -> str:
    """RFC 3339 UTC (``...Z``) of a timestamp: ISO 8601 (Wazuh's ``+0000``, Suricata's
    ``+0000``, ``Z``), epoch seconds (Zeek's ``ts``) or CEF's ``rt`` epoch milliseconds; the
    collector's receive time when the event has none (never a time from the future of that)."""
    when: datetime | None = None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            secs = float(value) / 1000.0 if value > 1e11 else float(value)
            when = datetime.fromtimestamp(secs, UTC)
        except (OverflowError, OSError, ValueError):
            when = None
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            if re.fullmatch(r"[0-9]+(\.[0-9]+)?", text):
                return parse_time(float(text), fallback)
            when = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
        except ValueError:
            when = None
    return (when or fallback).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def uid_for(seed: str, table: str) -> str:
    """The row's stable content id: the same event always gives the same id (the lake's replay
    key), and one event gives each of its classes a different one."""
    return hashlib.sha256(f"{table}\0{seed}".encode()).hexdigest()[:40]


def seed_of(route: str, event: Any) -> str:
    return route + "\0" + json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)


def _labels(event: Mapping[str, Any]) -> dict[str, Any]:
    lab = event.get("labels")
    return (
        {k: v for k, v in lab.items() if k in ("hnx_tlp", "hnx_runtime")}
        if isinstance(lab, Mapping)
        else {}
    )


def _row(
    table: str,
    event,
    seed,
    now,
    activity,
    severity,
    status=0,
    message=None,
    log_source=None,
    product=None,
):
    cls, cat = CLASSES[table]
    row: dict[str, Any] = {
        "uid": uid_for(seed, table),
        "time": event["_time"],
        "class_uid": cls,
        "category_uid": cat,
        "activity_id": activity,
        "type_uid": cls * 100 + activity,
        "severity_id": severity,
        "status_id": status,
        "metadata": {
            "version": OCSF_VERSION,
            "product": product or PRODUCT,
            "log_source": _s(log_source, 128) or "unknown",
        },
    }
    msg = _s(message, 4096)
    if msg:
        row["message"] = msg
    row["labels"] = _labels(event)
    return row


def _endpoint(ip: Any = None, port: Any = None, hostname: Any = None) -> dict[str, Any] | None:
    out: dict[str, Any] = {}
    if _s(ip, 64):
        out["ip"] = _s(ip, 64)
    p = _int(port)
    if p is not None and 0 <= p <= 65535:
        out["port"] = p
    if _s(hostname):
        out["hostname"] = _s(hostname)
    return out or None


def _detection_id(ids: Mapping[str, str], key: str, default: str) -> str:
    """The logical detection id a mapping gives ``key`` when it is a valid ``det:`` id, else ``default``."""
    value = ids.get(key)
    return value if isinstance(value, str) and _DETECTION.fullmatch(value) else default


def _direction(ext: Mapping[str, str]) -> str:
    """A CEF extension's vendor direction field (a key ending ``direction``), lower case, or ''."""
    for key, value in ext.items():
        if key.lower().endswith("direction"):
            return str(value).lower()
    return ""


def _drop_none(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if v is not None}


# ------------------------------------------------------------------------- endpoint names
ENDPOINT_NAMES_SCHEMA = "hnx-vector.endpoints/v1"


def endpoint_names(doc: Any) -> dict[str, str]:
    """The address to name map of an ``endpoints.json`` document, each address in its canonical
    spelling.  A document with anything wrong in it is refused whole (``ValueError``)."""
    if not isinstance(doc, Mapping) or doc.get("schema") != ENDPOINT_NAMES_SCHEMA:
        raise ValueError(f"schema is not {ENDPOINT_NAMES_SCHEMA}")
    names = doc.get("names")
    if not isinstance(names, Mapping):
        raise ValueError("names is not an object")
    out: dict[str, str] = {}
    for address, name in names.items():
        if not isinstance(name, str) or not name or len(name) > DNS_NAME_MAX:
            raise ValueError("a name is not 1 to 253 characters of text")
        key = ipaddress.ip_address(address).compressed
        if out.setdefault(key, name) != name:
            raise ValueError("two names for one address")
    return out


@lru_cache(maxsize=4096)
def _ipv6_spelling(value: str) -> str:
    """The canonical spelling of an IPv6 address (the map's keys); any other text as it is."""
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return value


def raw_only_sources(values: Any) -> frozenset[str]:
    """A list of addresses, each in its canonical spelling.  Anything else is refused whole
    (``ValueError``)."""
    # a set too: a loaded configuration may be loaded again
    if not isinstance(values, (list, frozenset)) or any(not isinstance(v, str) for v in values):
        raise ValueError("not a list of addresses")
    return frozenset(ipaddress.ip_address(v).compressed for v in values)


#: asked with a monitor record and its table: True leaves the typed row out
_Skip = Callable[[Mapping[str, Any], str], bool]


def _name_endpoints(rows: list[tuple[str, dict[str, Any]]], names: Mapping[str, str]) -> None:
    for _, row in rows:
        for key in ("src_endpoint", "dst_endpoint"):
            end = row.get(key)
            if not end or "hostname" in end or "ip" not in end:
                continue
            ip = end["ip"]
            name = names.get(_ipv6_spelling(ip) if ":" in ip else ip)
            if name:
                end["hostname"] = name


# ------------------------------------------------------------------------------- the mappers
def _edge_access(
    event: Mapping[str, Any],
    data: Mapping[str, Any],
    seed: str,
    now: datetime,
    log_source: Any,
    agent_name: Any,
) -> dict[str, Any] | None:
    """One line of the edge's access log (the proxy's JSON, read by the host's SIEM agent and decoded by
    the manager into ``data``): the client, the site it asked for, the method, the URI, the status
    and the bytes sent.  ``data.logger`` is the access logger's name, so an error-level line of the
    default logger (``http.log.error``, which also carries a ``request``) is not an access."""
    request = data.get("request")
    logger = data.get("logger")
    if not isinstance(request, Mapping) or not (
        isinstance(logger, str) and logger.startswith("http.log.access")
    ):
        return None
    client = _first(request.get("client_ip"), request.get("remote_ip"))
    if not _s(client, 64):
        return None
    status = _int(data.get("status"))
    status = status if status is not None and 100 <= status <= 599 else None
    agents = _get(request, "headers", "User-Agent")
    agent = agents[0] if isinstance(agents, list) and agents else None
    row = _row(
        "http_activity", event, seed, now, 0, 1, 0 if status is None else (1 if status < 400 else 2),
        None, log_source, "edge-access-log",
    )  # fmt: skip
    row.update(
        http_method=_s(request.get("method"), 16), url=_s(request.get("uri"), 2048),
        http_status=status, user_agent=_s(agent, 512), bytes_out=_int(data.get("size")),
        src_endpoint=_endpoint(client, request.get("remote_port")),
        dst_endpoint=_endpoint(hostname=request.get("host")), host_name=_s(agent_name),
    )  # fmt: skip
    return _drop_none(row)


#: the most answers one DNS row keeps (a Zeek record lists every RR; an mDNS response can list dozens)
DNS_MAX_ANSWERS = 64
#: the longest answer, query and resolver name the lake's dns_activity schema stores
DNS_NAME_MAX = 253


def _is_monitor_dns(rec: Any) -> bool:
    """A Zeek ``dns.log`` record: a query and a type or an answer code."""
    return (
        isinstance(rec, Mapping)
        and _s(rec.get("query"), DNS_NAME_MAX) is not None
        and ("qtype_name" in rec or "rcode" in rec)
    )


def _monitor_ids(rec: Mapping[str, Any]) -> tuple[Any, Any, Any, Any]:
    """(orig_h, orig_p, resp_h, resp_p) of a Zeek record, flat (``id.orig_h``, the log's own JSON) or
    nested (``id: {orig_h}``, the form the SIEM's JSON decoder gives)."""
    if rec.get("id.orig_h") is None and isinstance(rec.get("id"), Mapping):
        i = rec["id"]
        return i.get("orig_h"), i.get("orig_p"), i.get("resp_h"), i.get("resp_p")
    return rec.get("id.orig_h"), rec.get("id.orig_p"), rec.get("id.resp_h"), rec.get("id.resp_p")


def _monitor_row(
    kind: str, table: str, rec: Mapping[str, Any], event: Mapping[str, Any], now: datetime,
    activity: int, status: int, message: Any, log_source: Any,
) -> dict[str, Any]:  # fmt: skip
    """The common part of a row made of one Zeek record: its time is the record's own ``ts`` and its
    seed the record alone, never the pipeline's own keys, so every copy of a record is one row."""
    own = {k: v for k, v in rec.items() if k not in ("_time", "labels")}
    seed = f"monitor-{kind}\0" + json.dumps(own, sort_keys=True, separators=(",", ":"), default=str)
    ev = {"_time": parse_time(rec.get("ts"), now), "labels": event.get("labels")}
    return _row(table, ev, seed, now, activity, 1, status, message, log_source, "network-monitor")


def monitor_dns(
    rec: Mapping[str, Any], event: Mapping[str, Any], now: datetime, log_source: Any
) -> dict[str, Any] | None:
    """One Zeek ``dns.log`` record as an OCSF DNS Activity (4003) row, or None.

    The same record reaches the collector more than once (the SIEM's archive and, when a rule
    fires on it, its alert stream; or a sensor stream), so the row's time is the record's own
    ``ts`` and its uid is a digest of the record alone, never of the route or the wrapper: every
    copy is one row, and the lake writer's content key keeps it once.  ``activity_id`` is 6
    (traffic: a query and its response) when the record carries an answer code, else 1 (query,
    no response seen); ``status_id`` is 1 for NOERROR, 2 for any other code (NXDOMAIN is
    ``rcode_id`` 3), 0 when there was no response."""
    q = _s(rec.get("query"), DNS_NAME_MAX)
    if not q:
        return None
    orig, oport, resp, rport = _monitor_ids(rec)
    rcode = _int(rec.get("rcode"))
    if rcode is not None and not 0 <= rcode <= 99:
        rcode = None
    answers = rec.get("answers")
    if isinstance(answers, list):
        answers = [
            str(a).strip()[:DNS_NAME_MAX]
            for a in answers
            if isinstance(a, (str, int)) and not isinstance(a, bool) and str(a).strip()
        ][:DNS_MAX_ANSWERS] or None
    else:
        answers = None
    row = _monitor_row(
        "dns", "dns_activity", rec, event, now, 1 if rcode is None else 6,
        0 if rcode is None else (1 if rcode == 0 else 2), None, log_source,
    )  # fmt: skip
    src, dst = _endpoint(orig, oport), _endpoint(resp, rport)
    row.update(
        src_endpoint=src, dst_endpoint=dst, query_hostname=q,
        query_type=_s(_first(rec.get("qtype_name"), rec.get("qtype")), 16), rcode_id=rcode,
        answers=answers, connection_uid=_s(rec.get("uid"), 128),
    )  # fmt: skip
    return _drop_none(row)


# Zeek's conn_state: an established connection, one that never was, and (OTH, or none) not known
_CONN_UP = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
_CONN_FAILED = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})


def _is_monitor_conn(rec: Any) -> bool:
    """A Zeek ``conn.log`` record: a protocol and a connection's own fields."""
    return (
        isinstance(rec, Mapping)
        and "proto" in rec
        and any(k in rec for k in ("conn_state", "orig_bytes", "duration"))
    )


def _is_monitor_http(rec: Any) -> bool:
    """A Zeek ``http.log`` record: a method and what was asked for (``sip.log`` has both too, and a
    call id)."""
    return (
        isinstance(rec, Mapping)
        and "call_id" not in rec
        and _s(rec.get("method"), 16) is not None
        and ("uri" in rec or "host" in rec)
    )


def _monitor_direction(rec: Mapping[str, Any]) -> int:
    """1 inbound, 2 outbound, 3 lateral (both ends in the site's own networks), else 0."""
    orig, resp = rec.get("local_orig"), rec.get("local_resp")
    if not isinstance(orig, bool) or not isinstance(resp, bool):
        return 0
    return {(False, True): 1, (True, False): 2, (True, True): 3}.get((orig, resp), 0)


def monitor_conn(
    rec: Mapping[str, Any], event: Mapping[str, Any], now: datetime, log_source: Any
) -> dict[str, Any] | None:
    """One Zeek ``conn.log`` record as an OCSF Network Activity (4001) row, or None without two
    addresses.  The source is the side that opened the connection, ``bytes_out`` what it sent and
    ``bytes_in`` what it got back.  ``status_id`` is 1 for an established connection, 2 for one that
    was refused or never answered; the state itself, the service and the duration are in ``message``."""
    orig, oport, resp, rport = _monitor_ids(rec)
    if not _s(orig) or not _s(resp):
        return None
    src, dst = _endpoint(orig, oport), _endpoint(resp, rport)
    state = _s(rec.get("conn_state"), 16)
    took = rec.get("duration")
    if isinstance(took, float):
        took = round(took, 3)
    parts = (("service", _s(rec.get("service"), 128)), ("state", state), ("duration", took))
    row = _monitor_row(
        "conn", "network_activity", rec, event, now, 6,
        1 if state in _CONN_UP else (2 if state in _CONN_FAILED else 0),
        " ".join(f"{k}={v}" for k, v in parts if v not in (None, "")) or None, log_source,
    )  # fmt: skip
    row.update(
        src_endpoint=src, dst_endpoint=dst, protocol_name=_s(rec.get("proto"), 32),
        connection_uid=_s(rec.get("uid"), 128), direction_id=_monitor_direction(rec),
        bytes_out=_int(rec.get("orig_bytes")), bytes_in=_int(rec.get("resp_bytes")),
    )  # fmt: skip
    return _drop_none(row)


def monitor_http(
    rec: Mapping[str, Any], event: Mapping[str, Any], now: datetime, log_source: Any
) -> dict[str, Any] | None:
    """One Zeek ``http.log`` record as an OCSF HTTP Activity (4002) row, or None without two
    addresses.  As in the edge's rows, ``bytes_out`` is the response's body."""
    orig, oport, resp, rport = _monitor_ids(rec)
    if not _s(orig) or not _s(resp):
        return None
    src, dst = _endpoint(orig, oport), _endpoint(resp, rport)
    status = _int(rec.get("status_code"))
    row = _monitor_row("http", "http_activity", rec, event, now, 0, 0, None, log_source)
    row.update(
        http_method=_s(rec.get("method"), 16), url=_s(rec.get("uri"), 2048),
        http_status=status if status and 100 <= status <= 599 else None,
        user_agent=_s(rec.get("user_agent"), 512), src_endpoint=src, dst_endpoint=dst,
        host_name=_s(rec.get("host"), 253),
        bytes_in=_int(rec.get("request_body_len")), bytes_out=_int(rec.get("response_body_len")),
    )  # fmt: skip
    return _drop_none(row)


def monitor_record(
    rec: Any, event: Mapping[str, Any], now: datetime, log_source: Any, skip: _Skip | None = None
) -> tuple[str, dict[str, Any]] | None:
    """(table, row) of one Zeek record of a kind the lake has a table for, or None (also when
    ``skip`` says the row is left out)."""
    for test, table, build in (
        (_is_monitor_dns, "dns_activity", monitor_dns),
        (_is_monitor_http, "http_activity", monitor_http),
        (_is_monitor_conn, "network_activity", monitor_conn),
    ):
        if test(rec):
            row = build(rec, event, now, log_source)
            if not row or (skip is not None and skip(rec, table)):
                return None
            return table, row
    return None


def _siem_monitor_record(event: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The Zeek record a SIEM event carries, or None.  The sensor's agent ships Zeek's JSON logs to
    the SIEM, so the record is the event's ``full_log`` verbatim (whichever decoder the manager
    chose: ``zeek-dns`` keeps only a few fields in ``data``, ``json`` keeps them all as strings, so
    the line itself is the one complete, typed copy)."""
    line = event.get("full_log")
    if not isinstance(line, str) or not line.startswith("{") or 'orig_h"' not in line:
        return None
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    return rec if isinstance(rec, Mapping) and _monitor_ids(rec)[0] is not None else None


#: Sysmon's file events: created, stream created, deleted -> file_activity's create (1) / delete (4)
_SYSMON_FILE = {"11": 1, "15": 1, "23": 4}
_SHA256 = re.compile(r"(?:^|,)SHA256=([0-9A-Fa-f]{64})(?=,|$)")


def _sysmon_file_activity(data: Mapping[str, Any]) -> int | None:
    """The activity id of a Sysmon file event, or None for any other event."""
    if "sysmon" not in str(_get(data, "win", "system", "providerName") or "").lower():
        return None
    return _SYSMON_FILE.get(str(_get(data, "win", "system", "eventID")))


def _win_path(value: Any, limit: int) -> str | None:
    """A path of a Windows event as the file system spells it: the manager doubles each backslash."""
    text = _s(value, 2 * limit)
    return None if text is None else text.replace("\\\\", "\\")[:limit]


#: execve and execveat by the audit record's arch (x86_64, the default; aarch64; i386; arm)
_EXEC_SYSCALLS = {
    "c000003e": ("59", "322"),
    "c00000b7": ("221", "281"),
    "40000003": ("11", "358"),
    "40000028": ("11", "387"),
}


def _starts_program(audit: Mapping[str, Any], full_log: Any) -> bool:
    """Whether an audit record is a program start: an EXECVE part, a SYSCALL record of execve or
    execveat, or sudo's USER_CMD.  Logins, credentials, services and the rest start none."""
    text = str(full_log or "")
    kind = str(audit.get("type") or "").upper()
    if audit.get("execve") or kind in ("EXECVE", "USER_CMD"):
        return True
    if "type=EXECVE " in text or "type=USER_CMD " in text:
        return True
    if kind not in ("", "SYSCALL"):
        return False
    calls = _EXEC_SYSCALLS.get(str(audit.get("arch") or "").lower(), _EXEC_SYSCALLS["c000003e"])
    return str(audit.get("syscall") or "") in calls


def _scanner_score(data: Any) -> float:
    """The CVSS score of a network scanner's finding record (``ov_finding``), 0 for any other
    record or one with no readable score (the manager's decoder writes numbers as strings)."""
    if not isinstance(data, Mapping) or str(data.get("ov_finding")).lower() != "true":
        return 0.0
    try:
        score = float(data.get("ov_cvss"))
    except (TypeError, ValueError):
        return 0.0
    return score if 0 < score <= 10 else 0.0


def _scanner_cves(data: Mapping[str, Any]) -> list[str]:
    words = str(data.get("ov_cve") or "").split(",")
    return list(dict.fromkeys(w.strip() for w in words if _CVE.fullmatch(w.strip())))


def scanner_finding_without_cve(event: Mapping[str, Any]) -> bool:
    """A scanner finding with a severity that names no CVE: ``cve_uid`` is required and a CVE id,
    so it is no vulnerability_finding row (as the vulnerability feed's receiver does)."""
    data = event.get("data")
    return _scanner_score(data) > 0 and not _scanner_cves(data)


def _scanner_findings(
    event: Mapping[str, Any], data: Mapping[str, Any], seed: str, now: datetime, log_source: Any
) -> list[tuple[str, dict[str, Any]]]:
    """One vulnerability_finding row per CVE of a scanner finding with a severity above 0."""
    score = _scanner_score(data)
    if not score:
        return []
    band = 5 if score >= 9 else 4 if score >= 7 else 3 if score >= 4 else 2
    port, name = _s(data.get("ov_port"), 64), _s(data.get("ov_nvt_name"), 1024)
    host = _s(_first(data.get("ov_target_host"), data.get("ov_target_ip")), 253)
    out = []
    for cve in _scanner_cves(data):
        key = "\0".join(str(x) for x in (data.get("ov_target_ip"), port, name, cve))
        row = _row(
            "vulnerability_finding",
            event,
            f"{seed}\0{cve}",
            now,
            1,
            band,
            1,
            " ".join(x for x in (name, port) if x),
            log_source,
            "greenbone",
        )
        row.update(
            finding_uid=hashlib.sha256(key.encode()).hexdigest()[:40],
            cve_uid=cve[:64],
            cvss_score=score,
            host_name=host,
            severity=(_s(data.get("ov_threat"), 16) or "").upper() or None,
        )
        out.append(("vulnerability_finding", _drop_none(row)))
    return out


#: the sign-ins: a person's, a client's own.  Token exchanges, renewals and sign-outs make no row.
_SIGN_ON_TYPES = {"LOGIN": 1, "CLIENT_LOGIN": 1, "LOGIN_ERROR": 2, "CLIENT_LOGIN_ERROR": 2}
_SIGN_ON_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")


def _sign_on(
    fields: Mapping[str, str], event: Mapping[str, Any], seed: str, now: datetime, log_source: Any
) -> dict[str, Any] | None:
    """The authentication row of a sign-in at the identity provider.  It names the account by its id,
    or ``unknown`` when the provider knew none, never by name: that is a person's, or whatever was
    typed (:mod:`.mask` takes it out of the line).  The client, realm, id and error are in ``message``."""
    status = _SIGN_ON_TYPES.get(fields.get("type", ""))
    if status is None:
        return None

    def name(key: str) -> str | None:
        value = fields.get(key, "")
        return value if _SIGN_ON_NAME.match(value) else None

    account = name("userId")
    said = [("client", name("clientId")), ("realm", name("realmName")), ("account", account)]
    said.append(("error", name("error")))
    row = _row(
        "authentication", event, seed, now, 1, status, status,
        " ".join([fields["type"], *(f"{k}={v}" for k, v in said if v)]), log_source, "idp",
    )  # fmt: skip
    row.update(
        user_name=account or "unknown",
        src_endpoint=_endpoint(fields.get("ipAddress")),
        auth_protocol="sso",
    )
    return _drop_none(row)


#: what the line of a PAM or SSH event says, for a rule that is in no sign-in group.  A refusal is
#: looked for anywhere; a success or an end only right behind the program's name, because the rest of
#: a line holds what the caller typed as a name
_REFUSED = re.compile(
    r"(?i)\bfailed \S+ for\b|authentication failure|\b(?:invalid|illegal) user\b|\bbad username\b"
    r"|\buser (?:not known|unknown)\b|not allowed because|maximum authentication attempts"
    r"|\b(?:access|permission) denied\b|login refused|authentication tried for"
    r"|error retrieving information about user|failure setting user|login failures for user"
    r"|has expired|\bexpired password for\b|password check failed|invalid verification code"
    r"|could not identify password|\btally \d+, deny\b|\[preauth\]"
)
_HEAD = r"(?i)(?:[^:]*(?::(?! )[^:]*)*: )?(?:message repeated \d{1,9} times: \[ )?"
_PAM = r"(?:pam_\w{1,32}\([^)\s]{1,64}\): )?"
_LET_IN = re.compile(
    _HEAD
    + r"(?:accepted \S+ for |"
    + _PAM
    + r"(?:session opened for user |authentication success;))"
)
_ENDED = re.compile(
    _HEAD
    + r"(?:"
    + _PAM
    + r"session closed for user |close session: user "
    + r"|(?:disconnected from|connection (?:closed|reset) by|timeout, client not responding from) user )"
)
_UNDER_WAY = re.compile(_HEAD + r"postponed ")


def _sign_in(groups: set[str], line: str) -> tuple[int, int]:
    """``(activity_id, status_id)`` of an authentication row: 1 is a sign-in, 2 the end of a session;
    status 1 went well, 2 failed, 0 the event does not say.  The rule's groups decide first."""
    if groups & {"authentication_failed", "authentication_failures", "invalid_login"}:
        return 1, 2
    if "authentication_success" in groups:
        return 1, 1
    if _UNDER_WAY.match(line):
        return 1, 0
    if _REFUSED.search(line):
        return 1, 2
    if _LET_IN.match(line):
        return 1, 1
    if _ENDED.match(line):
        return 2, 1
    return 1, 0


def siem(
    event: Mapping[str, Any],
    seed: str,
    now: datetime,
    ids: Mapping[str, str],
    skip: _Skip | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """A Wazuh alerts.json / archives.json record."""
    out: list[tuple[str, dict[str, Any]]] = []
    rule = event.get("rule") if isinstance(event.get("rule"), Mapping) else {}
    agent_name = _first(_get(event, "agent", "name"), _get(event, "manager", "name"))
    groups = [str(g) for g in (rule.get("groups") or []) if isinstance(g, str)]
    data = event.get("data") if isinstance(event.get("data"), Mapping) else {}
    decoder = _s(_get(event, "decoder", "name"), 64) or ""
    sev = siem_severity(rule.get("level")) if rule else 1
    log_source = _first(agent_name, event.get("location"))
    full = _s(event.get("full_log"), 4096)

    if rule.get("id") is not None:
        rid = str(rule.get("id"))
        det = _detection_id(ids, rid, UNMAPPED_DETECTION)
        mitre = _get(rule, "mitre", "id")
        techs = [
            t
            for t in (mitre if isinstance(mitre, list) else [])
            if isinstance(t, str) and _TECHNIQUE.fullmatch(t)
        ]
        row = _row(
            "detection_finding",
            event,
            seed,
            now,
            1,
            sev,
            1,
            _first(rule.get("description"), full),
            log_source,
            "siem",
        )
        row.update(
            finding_uid=rid[:128],
            finding_title=_s(rule.get("description")),
            detection_id=det,
            attack_techniques=techs or None,
            host_name=_s(agent_name),
            risk_score=min(100, sev * 20) if sev else None,
        )
        out.append(("detection_finding", _drop_none(row)))

    gset = set(groups)
    sign_on = sign_on_fields(event.get("full_log"))
    if sign_on is not None:
        made = _sign_on(sign_on, event, seed, now, log_source)
        if made:
            out.append(("authentication", made))
    elif gset & {
        "authentication_success",
        "authentication_failed",
        "authentication_failures",
        "invalid_login",
    } or decoder in {"sshd", "pam"}:
        logon = _get(data, "win", "eventdata")  # a Windows logon (Security 4624, 4625)
        logon = logon if isinstance(logon, Mapping) else {}
        user = _first(data.get("dstuser"), data.get("srcuser"), logon.get("targetUserName"))
        activity, status = _sign_in(gset, full or "")
        if _s(user):
            row = _row(
                "authentication",
                event,
                seed,
                now,
                activity,
                2 if status == 2 else 1,
                status,
                _first(rule.get("description"), full),
                log_source,
                "siem",
            )
            row.update(
                user_name=_s(user, 128),
                src_endpoint=_endpoint(
                    _first(data.get("srcip"), _win_address(logon.get("ipAddress"))),
                    _first(data.get("srcport"), _win_address(logon.get("ipPort"))),
                ),
                auth_protocol=decoder or None,
                logon_type_id=_int(logon.get("logonType")),
            )
            out.append(("authentication", _drop_none(row)))

    vuln = data.get("vulnerability") if isinstance(data.get("vulnerability"), Mapping) else None
    if vuln and _s(vuln.get("cve")):
        score = _get(vuln, "cvss", "cvss3", "base_score")
        row = _row(
            "vulnerability_finding",
            event,
            seed,
            now,
            1,
            {"critical": 5, "high": 4, "medium": 3, "low": 2}.get(
                str(vuln.get("severity", "")).lower(), 1
            ),
            1,
            _s(vuln.get("title")),
            log_source,
            "siem",
        )
        row.update(
            finding_uid=_s(vuln.get("cve"), 128), cve_uid=_s(vuln.get("cve"), 64),
            cvss_score=float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
            package_name=_s(_get(vuln, "package", "name")), package_version=_s(_get(vuln, "package", "version")),
            host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("vulnerability_finding", _drop_none(row)))
    out.extend(_scanner_findings(event, data, seed, now, log_source))

    sca = data.get("sca") if isinstance(data.get("sca"), Mapping) else None
    if sca and (_s(_get(sca, "check", "id")) or _s(_get(sca, "check", "title"))):
        result = str(_get(sca, "check", "result") or "").lower()
        row = _row(
            "compliance_finding",
            event,
            seed,
            now,
            1,
            2 if result == "failed" else 1,
            {"passed": 1, "failed": 2}.get(result, 0),
            _s(_get(sca, "check", "title")),
            log_source,
            "siem",
        )
        row.update(
            finding_uid=_s(_get(sca, "check", "id"), 128), finding_title=_s(_get(sca, "check", "title")),
            compliance_status=result or None, standard=_s(_get(sca, "policy")), host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("compliance_finding", _drop_none(row)))

    sc = event.get("syscheck") if isinstance(event.get("syscheck"), Mapping) else None
    if sc and _s(sc.get("path")):
        act = {"added": 1, "modified": 3, "deleted": 4}.get(str(sc.get("event")), 0)
        row = _row(
            "file_activity",
            event,
            seed,
            now,
            act,
            sev if rule else 1,
            1,
            _first(rule.get("description")),
            log_source,
            "siem",
        )
        row.update(
            file_path=_s(sc.get("path"), 1024), file_name=_base_name(sc.get("path")),
            file_hash_sha256=_s(sc.get("sha256_after")), file_size=_int(sc.get("size_after")),
            user_name=_s(sc.get("uname_after")), host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("file_activity", _drop_none(row)))

    win = _get(data, "win", "eventdata")
    file_act = _sysmon_file_activity(data)
    if (
        file_act
        and isinstance(win, Mapping)
        and (path := _win_path(win.get("targetFilename"), 1024))
    ):
        hashed = _SHA256.search(str(_first(win.get("hashes"), win.get("hash")) or ""))
        user = _s(win.get("user"))
        row = _row(
            "file_activity", event, seed, now, file_act, sev if rule else 1, 1,
            _first(rule.get("description")), log_source, "siem",
        )  # fmt: skip
        row.update(
            file_path=path, file_name=_base_name(path),
            file_hash_sha256=hashed[1] if hashed else None,
            actor_process=_win_path(win.get("image"), 1024), actor_user=user, user_name=user,
            host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("file_activity", _drop_none(row)))

    audit = data.get("audit") if isinstance(data.get("audit"), Mapping) else None
    cmd = _first(
        _get(audit, "execve", "a0") and " ".join(_execve_args(audit["execve"])),
        _get(win, "commandLine"),
    )
    # some records keep the closing quote of exe="..." on the value
    exe = (_s(_first(_get(audit, "exe"), _get(win, "image")), 4096) or "").strip("\"'") or None
    # the lake requires process_name: the executable's base name, else the command line's argv[0]
    # (an auditd EXECVE record without its SYSCALL half carries a0..aN and no exe)
    name = _base_name(exe) or _base_name(_first(_get(audit, "execve", "a0"), _argv0(_s(cmd, 4096))))
    # a file event names the program that acted, and most audit records name one: neither starts it
    started = not file_act and (audit is None or _starts_program(audit, event.get("full_log")))
    if name and started:
        row = _row(
            "process_activity",
            event,
            seed,
            now,
            1,
            sev if rule else 1,
            1,
            _first(rule.get("description")),
            log_source,
            "siem",
        )
        row.update(
            process_name=name,
            process_path=_s(exe, 1024),
            # masked whole, then cut: a cut could open a quote the masking reads
            process_cmd_line=_s(redact_command_line(None if cmd is None else str(cmd)), 4096),
            process_pid=_int(_first(_get(audit, "pid"), _get(win, "processId"))),
            # auditd carries only the parent's pid; Sysmon (parentImage) and Security 4688 also its path
            parent_process_name=_base_name(
                _first(_get(win, "parentImage"), _get(win, "parentProcessName"))
            ),
            parent_process_pid=_int(_first(_get(audit, "ppid"), _get(win, "parentProcessId"))),
            user_name=_s(_first(_get(audit, "auid"), _get(win, "user"))), host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("process_activity", _drop_none(row)))

    access = _edge_access(event, data, seed, now, log_source, agent_name)
    if access:
        out.append(("http_activity", access))

    # Zeek's logs reach the lake through the SIEM (the sensor's agent ships them), not through the
    # sensor stream; a record nothing maps here leaves its table empty.
    mon = _siem_monitor_record(event)
    if mon is not None:
        made = monitor_record(mon, event, now, _first(agent_name, "network-monitor"), skip)
        if made:
            out.append(made)

    if (
        decoder in {"web-accesslog", "json"}
        and (data.get("url") or data.get("protocol"))
        and (data.get("srcip") or data.get("remote_ip"))
    ):
        status = _int(data.get("id"))
        row = _row("http_activity", event, seed, now, 0, 1, 0, full, log_source, "siem")
        row.update(
            http_method=_s(data.get("protocol"), 16) if str(data.get("protocol", "")).isalpha() else None,
            url=_s(data.get("url"), 2048), http_status=status if status and 100 <= status <= 599 else None,
            src_endpoint=_endpoint(_first(data.get("srcip"), data.get("remote_ip"))), host_name=_s(agent_name),
        )  # fmt: skip
        out.append(("http_activity", _drop_none(row)))
    return out


_CEF_HEADER = re.compile(
    r"CEF:(\d+)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|(.*)\Z",
    re.S,
)
_CEF_KEY = re.compile(r"(?:(?<=\s)|^)([A-Za-z][A-Za-z0-9_.]*)=")


def parse_cef(line: str) -> dict[str, Any] | None:
    """The CEF record inside a syslog line (``<PRI>... CEF:0|vendor|product|version|id|name|sev|ext``),
    or None.  Extension values run to the next `` key=``; ``\\|``, ``\\=`` and ``\\\\`` unescape."""
    at = line.find("CEF:")
    m = _CEF_HEADER.match(line, at) if at >= 0 else None
    if not m:
        return None

    def unesc(s: str) -> str:
        return re.sub(r"\\([|\\=])", r"\1", s)

    ext_text = m.group(8)
    keys = list(_CEF_KEY.finditer(ext_text))
    ext: dict[str, str] = {}
    for i, k in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(ext_text)
        ext[k.group(1)] = unesc(ext_text[k.end() : end].strip())
    return {
        "version": m.group(1), "vendor": unesc(m.group(2)), "product": unesc(m.group(3)),
        "product_version": unesc(m.group(4)), "signature_id": unesc(m.group(5)),
        "name": unesc(m.group(6)), "severity": unesc(m.group(7)), "ext": ext,
    }  # fmt: skip


def cef_client(line: str) -> str | None:
    """The client address a CEF record names as its source (``src``), for the collector's
    observed-address rule when the sender is a trusted recorder."""
    cef = parse_cef(line)
    src = cef["ext"].get("src") if cef else None
    return src.strip() if isinstance(src, str) and src.strip() else None


_QNAP_FIELD = re.compile(
    r"(?:^|[\s,\[])(Users?|Source IP|Connection type|Action)\s*:\s*([^,]*?)\s*(?=,|$)", re.I
)


def _qnap_login(
    event: Mapping[str, Any], seed: str, now: datetime
) -> list[tuple[str, dict[str, Any]]]:
    """A NAS connection-log line forwarded by syslog (``Users: <name>, Source IP: <ip>, Connection
    type: <proto>, ..., Action: Login OK|Login Fail``, QNAP's connection log) becomes an
    authentication row; any other syslog line stays in the raw archive only.  The field names are
    the connection log's own; check the first real lines from the device against this
    (``tests/modules/golden/log-pipeline/syslog-nas.in.json`` holds the shape the mapping assumes)."""
    text = str(event.get("full_log") or "")
    fields = {k.lower(): v for k, v in _QNAP_FIELD.findall(text)}
    user = fields.get("users") or fields.get("user")
    action = (fields.get("action") or "").lower()
    ip = fields.get("source ip")
    if not (user and ip and "login" in action) or not _s(ip, 64):
        return []
    fail = "fail" in action or "denied" in action or "invalid" in action
    ok = not fail and ("ok" in action or "success" in action)
    if not fail and not ok:
        return []
    loc = str(event.get("location") or "")
    peer = loc.removeprefix("syslog:") if loc.startswith("syslog:") else None
    row = _row(
        "authentication", event, seed, now, 1, 2 if fail else 1, 2 if fail else 1,
        text, "nas-syslog", "nas-syslog",
    )  # fmt: skip
    row.update(
        user_name=_s(user, 128), src_endpoint=_endpoint(ip),
        dst_endpoint=_endpoint(peer) if peer and _s(peer, 64) else None,
        auth_protocol=_s(fields.get("connection type"), 32),
    )  # fmt: skip
    return [("authentication", _drop_none(row))]


def syslog(
    event: Mapping[str, Any],
    seed: str,
    now: datetime,
    ids: Mapping[str, str],
    skip: _Skip | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """A syslog line: CEF (UniFi) becomes a network activity record; a CEF record that carries
    no flow (no ``src``/``dst``) becomes none (the raw archive still holds it)."""
    cef = parse_cef(str(event.get("full_log") or ""))
    if not cef:
        return _qnap_login(event, seed, now)
    ext = cef["ext"]
    sev = cef_severity(cef["severity"])
    src = _endpoint(ext.get("src"), ext.get("spt"), ext.get("shost"))
    dst = _endpoint(ext.get("dst"), ext.get("dpt"), ext.get("dhost"))
    if not src or not dst:
        return []
    row = _row(
        "network_activity",
        event,
        seed,
        now,
        6,
        sev,
        1,
        cef["name"],
        _first(ext.get("dvchost"), cef["product"]),
        cef["vendor"] + " " + cef["product"],
    )
    row.update(
        src_endpoint=src, dst_endpoint=dst, protocol_name=_s(ext.get("proto"), 32),
        direction_id={"in": 1, "out": 2}.get(_direction(ext), 0),
        bytes_in=_int(ext.get("in")), bytes_out=_int(ext.get("out")),
    )  # fmt: skip
    return [("network_activity", _drop_none(row))]


def sensor(
    event: Mapping[str, Any],
    seed: str,
    now: datetime,
    ids: Mapping[str, str],
    skip: _Skip | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """A Suricata EVE record or a Zeek JSON record."""
    et = event.get("event_type")
    if isinstance(et, str):  # Suricata
        src = _endpoint(event.get("src_ip"), event.get("src_port"))
        dst = _endpoint(event.get("dest_ip"), event.get("dest_port"))
        if et == "alert" and isinstance(event.get("alert"), Mapping):
            alert = event["alert"]
            sig = _s(alert.get("signature_id"), 128) or "0"
            row = _row(
                "detection_finding",
                event,
                seed,
                now,
                1,
                ids_severity(alert),
                1,
                alert.get("signature"),
                "ids-sensor",
                "ids-sensor",
            )
            row.update(
                finding_uid=sig, finding_title=_s(alert.get("signature")),
                detection_id=_detection_id(ids, "ids:" + sig, "det:ids-signature"),
                host_name=None,
            )  # fmt: skip
            return [("detection_finding", _drop_none(row))]
        if et == "http" and src and dst and isinstance(event.get("http"), Mapping):
            h = event["http"]
            row = _row("http_activity", event, seed, now, 0, 1, 0, None, "ids-sensor", "ids-sensor")
            row.update(
                http_method=_s(h.get("http_method"), 16),
                url=_s(h.get("url"), 2048),
                http_status=_int(h.get("status")),
                user_agent=_s(h.get("http_user_agent"), 512),
                src_endpoint=src,
                dst_endpoint=dst,
            )
            return [("http_activity", _drop_none(row))]
        if et == "flow" and src and dst:
            f = event.get("flow") if isinstance(event.get("flow"), Mapping) else {}
            row = _row(
                "network_activity", event, seed, now, 6, 1, 1, None, "ids-sensor", "ids-sensor"
            )
            row.update(
                src_endpoint=src,
                dst_endpoint=dst,
                protocol_name=_s(event.get("proto"), 32),
                bytes_in=_int(f.get("bytes_toclient")),
                bytes_out=_int(f.get("bytes_toserver")),
            )
            return [("network_activity", _drop_none(row))]
        return []
    # Zeek (JSON logs)
    made = monitor_record(event, event, now, "network-monitor", skip)
    return [made] if made else []


MAPPERS = {"siem": siem, "syslog": syslog, "sensor": sensor}


def event_time(event: Mapping[str, Any], kind: str, now: datetime) -> str:
    """The event's own time (its field for its kind), else the receive time."""
    if kind == "siem":
        raw = event.get("timestamp")
    elif kind == "syslog":
        cef = parse_cef(str(event.get("full_log") or ""))
        raw = cef["ext"].get("rt") if cef else None
        raw = raw or event.get("timestamp")
    else:
        raw = _first(event.get("timestamp"), event.get("ts"))
    return parse_time(raw, now)


def map_event(
    event: Mapping[str, Any],
    kind: str,
    route: str,
    now: datetime,
    ids: Mapping[str, str] | None = None,
    names: Mapping[str, str] | None = None,
    identity: Mapping[str, Any] | None = None,
    on_mask_error: Callable[[], None] | None = None,
    raw_only: frozenset[str] = frozenset(),
    on_raw_only: Callable[[str], None] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """The rows (table, row) for one enriched event of ``kind``.  The raw archive row comes
    first; a mapper that fails on an odd record never costs the raw row (the caller counts it).

    Every row is made from the event with its command lines masked (:mod:`.mask`); the row ids
    alone are made from the event as it came (``identity``, else ``event``), so a replay of an
    event stored before the masking adds no second row.

    A network monitor record opened by an address of ``raw_only`` (:func:`raw_only_sources`) gets
    no typed row; ``on_raw_only`` is told the table of each one left out."""
    source = event if identity is None else identity
    seed = seed_of(route, {k: v for k, v in source.items() if k != "labels"})
    when = event_time(event, kind, now)
    event = safe_mask(event, on_mask_error)
    ev = dict(event)
    ev["_time"] = when
    loc = event.get("location")
    raw = _drop_none({
        "uid": uid_for(seed, RAW_TABLE),
        "time": ev["_time"],
        "route": route,
        "source_kind": kind,
        # the census's source key: the manager's location, else the route (a sensor event has none)
        "location": _s(loc or route, 512),
        "decoder_name": _s(_get(event, "decoder", "name"), 128),
        "agent_id": _s(_get(event, "agent", "id"), 64),
        "agent_name": _s(_get(event, "agent", "name"), 256),
        "agent_ip": _s(_get(event, "agent", "ip"), 45),
        "rule_id": _s(_get(event, "rule", "id"), 64),
        "rule_level": _rule_level(_get(event, "rule", "level")),
        "full_log": _s(event.get("full_log"), 8192),
        "raw": json.dumps({k: v for k, v in event.items() if k != "labels"}, sort_keys=True, separators=(",", ":"), default=str)[:65536],
        "labels": _labels(event),
    })  # fmt: skip
    rows = [(RAW_TABLE, raw)]

    def skip(rec: Mapping[str, Any], table: str) -> bool:
        orig = _s(_monitor_ids(rec)[0])  # the originator only, never the responder
        if orig is None or _ipv6_spelling(orig) not in raw_only:
            return False
        if on_raw_only is not None:
            on_raw_only(table)
        return True

    rows += MAPPERS[kind](ev, seed, now, ids or {}, skip if raw_only else None)
    if names:
        _name_endpoints(rows, names)
    return rows
