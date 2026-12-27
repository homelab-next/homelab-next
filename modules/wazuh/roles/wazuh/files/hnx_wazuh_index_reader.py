#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: wazuh-index-reader
#   kind: service
#   purpose: Read events and findings from a version 5 indexer and write them as 4.x alerts.json and archives.json lines, for a manager release that writes neither file.
#   owner: platform
#   trigger: [role:wazuh]
#   installs_to: /usr/local/libexec/homelabnext/hnx-wazuh-index-reader
#   inputs: "--url (the indexer, by its certificate's name), --auth-file, --ca-file, --out DIR, --state FILE, [--connect ADDRESS], [--rules FILE], [--metrics-file FILE], [--limit-mb], [--keep], [--page], [--interval], [--once]; runs under the hnx runtime release's python"
#   outputs: lines in <out>/alerts/alerts.json and <out>/archives/archives.json (renamed past the size limit, the newest kept); the position in the state file; counts and times in the metrics file; journal lines that name indexes and counts, never an event's text
#   exit:
#     "0": stopped on SIGTERM, or --once done
#     "1": another reader holds the position; with --once, the indexer did not answer or the monitors' alerts could not be read
"""The index reader of the wazuh module (modules/wazuh/README.md, "The index reader").

A 4.x manager writes ``alerts.json`` and ``archives.json``, and the alert sender and the log pipeline read them. A version 5
manager writes neither. This reader writes the same two files again from the indexer (findings -> alerts/alerts.json, events
-> archives/archives.json), so what reads them stays as it is. Runs under the runtime release's python.

A 4.x rule that counts over time is a monitor in 5.0, and a monitor's alert is no finding: those are read from the Alerting
plugin and written as lines of alerts.json too. ``--rules`` (a JSON file with ``levels`` and ``numbers``) gives a site's own
rules their 4.x number and level back; without it five words stand for sixteen levels.

The position is the indexer's own write number (``_seq_no``) per shard, not a time. ``@timestamp`` is when the manager received
the event; a finding carries its event's time but is written later (WazuhEnrichedFindingService.java:984), and a manager that
could not reach the indexer writes old times late. A cursor on time plus id steps over both. Up to the shard's checkpoint every
number is written; after a refresh every one is visible, so "greater than the last one read, up to the checkpoint" has no gap.
The position is saved after the lines are on disk: a crash in between repeats, never drops.

The checkpoint counts only what the indexer has on disk (OpenSearch 3.6.0 TranslogWriter.java:585,
LocalCheckpointTracker.java:215). These indices sync their log every five seconds, so an event is up to five seconds late here,
and an indexer that crashes gives no number out again that was already read.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import http.client
import json
import os
import re
import signal
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from homelabnext.state import atomic_write_text

SCHEMA = "hnx-wazuh-index-reader/1"
STREAMS = {"wazuh-events-v5-": "archives/archives.json", "wazuh-findings-v5-": "alerts/alerts.json"}
RETENTION = 3600  # seconds an events index still stands after its last write (the vendor's policy): looked at within that, it was seen complete
LOOK_AGE = 300  # seconds: with nothing new, how old "last looked at" may get on disk
ADDRESS_AGE = 600  # seconds; the manager writes wazuh-metrics-agents every ten minutes
#: Sigma level -> 4.x rule level, the Sigma backend's own table (homelabnext/detections/backends/wazuh.py `_LEVEL`)
LEVEL = {"informational": 3, "low": 5, "medium": 8, "high": 12, "critical": 15}
#: severity of a monitor's trigger -> 4.x rule level, for a monitor whose name starts with no rule number we know
TRIGGER = {"1": 15, "2": 12, "3": 8, "4": 5, "5": 3}
ALERT_AGE = 15  # seconds between two looks at the monitors' alerts; a monitor runs once a minute
ALERT_LATE = 3_600_000  # ms: how much later than its own start time an alert may become readable
ALERT_PAGE, ALERT_MOST = 1000, 10_000  # the indexer's result window ends there
PAGE_BYTES = (
    32 << 20
)  # an answer past this is asked for again with fewer events: a page is held in memory about five times
PUBLISH = 15  # seconds between two writes of the metrics file while one pass runs
RETRY_MOST = 300  # seconds: the longest pause after a write that failed
NO_RULES: dict[str, dict[str, Any]] = {"levels": {}, "numbers": {}}


class Unavailable(Exception):
    """The indexer did not give a complete answer: nothing is concluded from it, the position stays."""


class TooLarge(Exception):
    """A page's answer is over PAGE_BYTES: nothing of it is used, it is asked for again smaller."""


# ---- one 5.0 document -> one 4.x record ---------------------------------------------------------------------------------------
def dig(doc: Any, path: str) -> Any:
    for key in path.split("."):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def one(value: Any) -> Any:
    return (value[0] if value else None) if isinstance(value, list) else value


def lean(value: Any) -> Any:
    """Without the empty parts (None, {}, [], '')."""
    if isinstance(value, dict):
        out = {k: lean(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v not in (None, {}, [], "")}
    return value


_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z\Z")


def when(value: Any) -> Any:
    """The manager's reception time: nine digits there, the lake's six here."""
    m = _TIME.match(value) if isinstance(value, str) else None
    return f"{m[1]}.{(m[2] or '0')[:6].ljust(6, '0')}Z" if m else value


_AUDIT_FIELD = re.compile(r"([A-Za-z][\w-]*(?:\[\d+\])?)=(\"[^\"]*\"|'[^']*'|\S+)")
_AUDIT_RECORD = re.compile(r"\btype=(\w+) msg=audit\((\d+\.\d+):(\d+)\): ?")
_AUDIT_LINE = re.compile(
    r"(?:node=\S+ )?type=\w+ msg=audit\("
)  # at the start only: a login name can hold such text too
_AUDIT_NAMES = {"ses": "session", "comm": "command"}


def audit(line: str) -> dict[str, Any]:
    """4.x `data.audit` from auditd's own text (5.0 keeps it whole in event.original); arguments stay as auditd wrote them."""
    out: dict[str, Any] = {}
    marks = list(_AUDIT_RECORD.finditer(line))
    for i, m in enumerate(marks):
        kind = m[1]
        out.setdefault("type", kind)
        out.setdefault("id", m[3])
        body = line[m.end() : marks[i + 1].start() if i + 1 < len(marks) else len(line)].split(
            "\x1d"
        )[0]
        inner = re.search(
            r"\bmsg='(.*)'", body
        )  # USER_* records carry their fields inside msg='...'
        if inner:
            body = body[: inner.start()] + inner[1]
        fields = {k: v.strip("\"'") for k, v in _AUDIT_FIELD.findall(body)}
        if kind == "EXECVE":
            out.setdefault("execve", {}).update(
                (k, v) for k, v in fields.items() if re.fullmatch(r"a\d+(\[\d+\])?|a\d+_len", k)
            )  # a long one spans records
        elif kind == "PATH":
            if "file" not in out and fields.get("nametype") != "PARENT":
                out["file"] = {k: fields[k] for k in ("name", "inode", "mode") if k in fields}
        elif kind == "CWD":
            out["cwd"] = fields.get("cwd")
        elif kind == "PROCTITLE":
            out["proctitle"] = fields.get("proctitle")
        else:
            for k, v in fields.items():
                if not re.fullmatch(r"a\d+", k):  # a SYSCALL's a0..a3 are registers, not arguments
                    out.setdefault(_AUDIT_NAMES.get(k, k), v)
    return out


def _first_low(name: str) -> str:
    return name[:1].lower() + name[1:]


def _xml_char(n: int) -> bool:
    return n in (9, 10, 13) or 32 <= n < 0xD800 or 0xE000 <= n < 0xFFFE or 0x10000 <= n < 0x110000


def _xml_reference(m: re.Match[str]) -> str:
    return m[0] if _xml_char(int(m[1][1:], 16) if m[1][0] == "x" else int(m[1])) else ""


def windows(xml: str) -> dict[str, Any]:
    """4.x `data.win` from the event's XML. The 4.x manager doubles each backslash; so does this."""
    if "<!" in xml:
        raise ValueError("a Windows event with a document type")
    # a command can hold characters XML 1.0 forbids; they go, or the parser refuses the whole event
    root = ET.fromstring(
        re.sub(
            r"&#(x[0-9a-fA-F]+|\d+);", _xml_reference, "".join(c for c in xml if _xml_char(ord(c)))
        )
    )
    system, data = {}, {}
    for part in root:
        tag = part.tag.rsplit("}", 1)[-1]
        for item in part.iter():
            name, text = (
                item.tag.rsplit("}", 1)[-1],
                (item.text or "").strip().replace("\\", "\\\\"),
            )
            if tag == "System" and item is not part:
                if name == "Provider":
                    system.update(providerName=item.get("Name"), providerGuid=item.get("Guid"))
                elif name == "TimeCreated":
                    system["systemTime"] = item.get("SystemTime")
                elif name == "Execution":
                    system.update(processID=item.get("ProcessID"), threadID=item.get("ThreadID"))
                elif text:
                    system["eventID" if name == "EventID" else _first_low(name)] = text
            elif tag != "System" and text:
                key = _first_low(item.get("Name") or name)
                data[key] = (
                    f"{data[key]}, {text}" if key in data else text
                )  # unnamed <Data> elements all have one name
    return {"win": lean({"system": system, "eventdata": data})}


def _texts(value: Any) -> Any:
    """The 4.x JSON decoder's form: every scalar is text, a dotted name is nested."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            *head, last = str(key).split(".")
            at = out
            for h in head:
                nxt = at.setdefault(h, {})
                if not isinstance(nxt, dict):
                    nxt = at[h] = {}
                at = nxt
            at[last] = _texts(item)
        return out
    if isinstance(value, list):
        return [_texts(v) for v in value]
    if isinstance(value, bool) or value is None:
        return {True: "true", False: "false", None: "null"}[value]
    return str(value) if isinstance(value, (int, float)) else value


#: the pipeline's mask knows a command by a name that ends in `CommandLine`; under these names it would reach the lake with its passwords
_COMMANDS = {
    "command_line": "commandLine",
    "args": "argsCommandLine",
    "argvs": "argvsCommandLine",
    "cmd": "cmdCommandLine",
    "title": "titleCommandLine",
}


def _commands(value: Any, keep: bool = True) -> Any:
    """The same with each command line under a name the mask knows, or (`keep` false) without them. Bare arguments get their program in front:
    the mask takes `-pVALUE` for a password only after a client it knows."""
    if isinstance(value, list):
        return [_commands(v, keep) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        name = _COMMANDS.get(key)
        if key in ("args", "argvs") and item:
            item = " ".join(
                map(
                    str,
                    [
                        value.get("name") or value.get("cmd") or value.get("executable") or "",
                        *(item if isinstance(item, list) else [item]),
                    ],
                )
            ).strip()
        if not name or not isinstance(item, str):
            out[key] = _commands(item, keep)
        elif keep:
            out[name] = item
    return out


def _is_fim(body: dict[str, Any]) -> bool:
    return body.get("module") == "fim" or (
        body.get("type") == "event"
        and isinstance(dig(body, "data.path"), str)
        and "version" in body["data"]
    )


def _fim(body: dict[str, Any]) -> dict[str, Any]:
    """4.x `syscheck` of a file or registry change, from the agent's own message: a 5.0 agent's (`data.file`, `data.registry`) or a 4.x agent's (flat, with
    `attributes`). Named fields only: the changed lines may hold a password, and the mask reads them in `syscheck.diff` alone."""
    d = body["data"]
    f = d.get("file") or d.get("registry") or d
    a = f["attributes"] if isinstance(f.get("attributes"), dict) else {}
    hashes = {
        k: dig(f, f"hash.{k}") or dig(f, f"data.hash.{k}") or a.get(f"hash_{k}")
        for k in ("md5", "sha1", "sha256")
    }
    return lean(
        {
            "path": f.get("path"),
            "value_name": f.get("value") or f.get("value_name"),
            "event": dig(d, "event.type") or d.get("type"),
            "size_after": f.get("size") or a.get("size"),
            "uname_after": f.get("owner") or a.get("user_name"),
            "gname_after": f.get("group") or a.get("group_name"),
            "uid_after": f.get("uid") or a.get("uid"),
            "gid_after": f.get("gid") or a.get("gid"),
            "perm_after": f.get("permissions") or a.get("perm"),
            "mtime_after": f.get("mtime") or a.get("mtime"),
            **{f"{k}_after": v for k, v in hashes.items()},
            "diff": f.get("content_changes"),
            "changed_attributes": dig(d, "event.changed_fields") or d.get("changed_attributes"),
        }
    )


def _title(src: dict[str, Any]) -> str:
    """A finding's title without the command in it. 178 of the 635 stock rules end in `{{process.command_line}}` or `{{process.args}}`; a 4.x title holds no
    command, and the alert builder sends a title on without a mask. TemplateInterpolator.java writes a list with blanks between."""
    title = str(dig(src, "wazuh.rule.title") or "")
    found = [
        dig(src, f"process.{p}{k}")
        for p in ("", "parent.")
        for k in ("command_line", "args", "title")
    ]
    for command in sorted(
        {" ".join(map(str, c)) if isinstance(c, list) else str(c) for c in found if c},
        key=len,
        reverse=True,
    ):
        title = re.sub(
            rf"(?<!\w){re.escape(command)}(?!\w)", "[command]", title
        )  # not inside a word: a command can be two letters
    return title


#: the last decoder of a 5.0 event -> the 4.x decoder's name, where they differ (the census and the remap know a source by the 4.x name)
_DECODERS = {
    "wazuh-it-hygiene-legacy": "syscollector",
    "wazuh-it-hygiene": "syscollector",
    "wazuh-sca": "sca",
    "wazuh-sca-legacy": "sca",
    "wazuh-rootcheck": "rootcheck",
    "apache-access": "web-accesslog",
    "nginx-access": "web-accesslog",
}
_FIM_DECODERS = {
    "added": "syscheck_new_entry",
    "modified": "syscheck_integrity_changed",
    "deleted": "syscheck_deleted",
}


def convert(
    src: dict[str, Any],
    addresses: dict[str, str] | None = None,
    doc_id: str | None = None,
    rules: dict[str, dict[str, Any]] = NO_RULES,
) -> dict[str, Any]:
    """The 4.x record of one 5.0 event or finding (`_source`). A finding is an event with `wazuh.rule`; each rule an event matches makes its own, all
    with the event's id. An alert's id has to be its own (alert intake refuses a second body under one id), so a finding goes by its document's."""
    wz, original = src.get("wazuh") or {}, dig(src, "event.original")
    line = original if isinstance(original, str) else ""
    agent, proc = wz.get("agent") or {}, src.get("process") or {}
    names = [
        str(d).split("/")[1]
        for d in dig(wz, "integration.decoders") or []
        if str(d).count("/") == 2
    ]
    last = names[-1] if names else ""
    decoder = None if last in ("", "core-wazuh-message", "syslog") else _DECODERS.get(last, last)
    message, full, as_sent = src.get("message"), line, False
    data: dict[str, Any] = {}
    out: dict[str, Any] = {}
    try:
        body = json.loads(line) if line.startswith("{") else None
    except ValueError:
        body = None
    body = body if isinstance(body, dict) else {}
    if str(body.get("Event")).startswith("<Event"):  # how a 4.x agent sends a Windows event
        line = body["Event"]
    # What a line is, the line says, not its decoder: with the undecoded events indexed too, a process list may come with no decoder but the first
    if line.startswith("<Event"):
        data, decoder = windows(line), "windows_eventchannel"
        full = json.dumps(data, separators=(",", ":"))
    elif _AUDIT_LINE.match(line):
        data, decoder = {"audit": audit(line)}, "auditd"
    elif _is_fim(body):
        sc = out["syscheck"] = _fim(body)
        registry = "registry" in body["data"] or str(sc.get("path")).startswith("HKEY")
        decoder = (
            f"syscheck_registry_{'value' if body.get('collector') == 'registry_value' or 'value_name' in sc else 'key'}_{sc.get('event')}"
            if registry
            else _FIM_DECODERS.get(sc.get("event"))
        )
        full = f"{'Registry' if registry else 'File'} '{sc.get('path')}' {sc.get('event')}"
    elif last in ("wazuh-sca", "wazuh-sca-legacy") and isinstance(src.get("check"), dict):
        c = src["check"]
        data = {
            "sca": lean(
                {
                    "type": "check",
                    "policy": dig(src, "policy.name"),
                    "policy_id": dig(src, "policy.id"),
                    "check": {
                        "id": c.get("id"),
                        "title": c.get("name"),
                        "description": c.get("description"),
                        "rationale": c.get("rationale"),
                        "remediation": c.get("remediation"),
                        "result": str(c.get("result") or "").lower(),
                        "previous_result": dig(c, "previous.result"),
                        "compliance": c.get("compliance"),
                    },
                }
            )
        }
    elif isinstance(src.get("vulnerability"), dict) and one(src["vulnerability"].get("id")):
        v, pkg = src["vulnerability"], src.get("package") or {}
        data = {
            "vulnerability": lean(
                {
                    "cve": one(v.get("id")),
                    "severity": v.get("severity"),
                    "title": v.get("description"),
                    "cvss": {"cvss3": {"base_score": dig(v, "score.base")}},
                    "package": {"name": pkg.get("name"), "version": pkg.get("version")},
                }
            )
        }
    elif body:
        as_sent, decoder = True, decoder or "json"
        if body.get("module") == "inventory" or str(body.get("type")).startswith("dbsync_"):
            decoder = "syscollector"  # a process list names every command: they stay in `data`, where the mask reads them, not in the line
            full = json.dumps(_commands(body, keep=False), separators=(",", ":"))
            body = _commands(body)
        data = _texts(body)
    if last == "system-auth":
        decoder = "pam" if "pam_" in str(message) else proc.get("name") or last
    if decoder == "web-accesslog":
        data.update(
            lean(
                {
                    "protocol": dig(src, "http.request.method"),
                    "url": dig(src, "url.original"),
                    "id": _texts(dig(src, "http.response.status_code"))
                    if dig(src, "http.response.status_code") is not None
                    else None,
                }
            )
        )
    if not data:
        acting, target = dig(src, "user.name"), dig(src, "user.effective.name")
        data = lean({"srcuser": acting if target else None, "dstuser": target or acting})
    for name, path in (
        ("srcip", "source.ip"),
        ("srcport", "source.port"),
        ("dstip", "destination.ip"),
        ("dstport", "destination.port"),
    ):
        value = one(dig(src, path))
        if value is not None and not as_sent and "audit" not in data and "win" not in data:
            data.setdefault(name, str(value))
    out.update(
        {
            "timestamp": when(src.get("@timestamp")),
            "id": (dig(wz, "rule") and doc_id) or dig(wz, "event.id"),
            "location": dig(wz, "protocol.location"),
            "full_log": full,
            "agent": {
                "id": agent.get("id"),
                "name": agent.get("name"),
                "ip": (addresses or {}).get(str(agent.get("id"))),
                "version": agent.get("version"),
            },
            "manager": {"name": dig(wz, "cluster.node")},
            "decoder": {"name": decoder},
            "data": data,
            "rule": _rule(src, rules),
        }
    )
    if dig(
        wz, "rule"
    ):  # Nothing of `wazuh.case`: a person's note writes the finding again, and with it in the line the lake would hold it twice
        out["finding_of"] = {"event_id": dig(wz, "event.id")}
    return lean(out)


def _pointer(
    hit: dict[str, Any], finding: bool, rules: dict[str, dict[str, Any]] = NO_RULES
) -> dict[str, Any]:
    """The record of a document that did not convert: where and when, and where to find it. None of its text: nothing says the mask would know it."""
    src, where = hit["_source"], f"[not converted: {hit['_index']}/{hit['_id']}]"
    rec = {
        "timestamp": when(src.get("@timestamp")),
        "id": hit["_id"] if finding else dig(src, "wazuh.event.id"),
        "location": dig(src, "wazuh.protocol.location"),
        "agent": {k: dig(src, f"wazuh.agent.{k}") for k in ("id", "name")},
        "full_log": where,
    }
    if finding:  # without a rule the pipeline makes no row of it
        number, level = None, None
        with contextlib.suppress(Exception):  # the rule itself may be what is odd
            number, level = _own(dig(src, "wazuh.rule"), rules)
        rec["rule"] = lean(
            {"id": str(number or "none"), "description": where, "level": level}
        )  # no level: the alert sender takes it for a serious one
    return rec


_NUMBER = re.compile(r"wazuh4\.rule\.(\d+)\Z")


def _own(rule: dict[str, Any], rules: dict[str, dict[str, Any]]) -> tuple[Any, int | None]:
    """A rule's id and level in the 4.x stream. A site's own rule has its 4.x number there: a native rule by its tag, a Sigma rule by its slug. So the detection
    map, the list of rules sent below the level, the intake's dedup key and the stored rule numbers stay as they are, and so does its level."""
    number = next(
        (m[1] for m in map(_NUMBER.match, map(str, rule.get("tags") or [])) if m), None
    ) or rules["numbers"].get(str(rule.get("sigma_id")))
    # the rule's own id changes with each move of the rule between spaces, sigma_id never (WazuhEnrichedFindingService.java, buildRuleObject)
    return number or rule.get("sigma_id") or rule.get("id"), rules["levels"].get(
        number, LEVEL.get(str(rule.get("level")).lower())
    )


def _rule(src: dict[str, Any], rules: dict[str, dict[str, Any]] = NO_RULES) -> dict[str, Any]:
    """A finding's rule in 4.x form; for a sign-in without one, only the group the remap reads its outcome from."""
    groups = []
    ev = src.get("event") or {}
    if set(ev.get("category") or []) & {"authentication", "session"} and ev.get("action") != "sudo":
        if ev.get("outcome") == "failure":
            groups = ["authentication_failed"]
        elif ev.get("outcome") == "success" and "end" not in (ev.get("type") or []):
            groups = ["authentication_success"]
    r = dig(src, "wazuh.rule")
    if not isinstance(r, dict):
        return {"groups": groups}
    m = r.get("mitre") or {}
    number, level = _own(r, rules)
    return {
        "id": number,
        "level": level,
        "description": _title(src),
        "groups": groups
        + [t for t in r.get("tags") or [] if not str(t).startswith("attack.") and t not in LEVEL],
        "mitre": {
            "id": (dig(m, "technique.id") or []) + (dig(m, "subtechnique.id") or []),
            "tactic": dig(m, "tactic.name"),
            "technique": dig(m, "technique.name"),
        },
    }


#: a monitor's group-by key (a dotted field name, dots as underscores) -> its place in a 4.x alert; the others go to `data` by their own name
_KEYS = {"source_ip": "srcip", "destination_ip": "dstip", "user_name": "dstuser"}


def monitor_line(
    alert: dict[str, Any], rules: dict[str, dict[str, Any]] = NO_RULES
) -> dict[str, Any]:
    """The 4.x alert of a monitor's alert. The monitor's name starts with the number of the 4.x rule it stands for: `900101 many failed logins`. It holds
    no event, only the group that was counted."""
    name, began = str(alert.get("monitor_name") or ""), int(alert["start_time"])
    m = re.match(r"(\d{3,6})\b[\s:,-]*(.*)", name, re.DOTALL)
    number, title = (m[1], m[2] or name) if m else (None, name)
    key = dig(alert, "agg_alert_content.bucket.key")
    key = {k: str(v) for k, v in key.items() if v is not None} if isinstance(key, dict) else {}
    agent = key.pop("wazuh_agent_name", None)
    return lean(
        {
            "timestamp": f"{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(began // 1000))}.{began % 1000:03d}000Z",
            "id": alert["id"],
            "location": "wazuh-monitor",
            "full_log": f"{name}: " + ", ".join(f"{k}={v}" for k, v in sorted(key.items())),
            "agent": {"name": agent},
            "decoder": {"name": "wazuh-monitor"},
            "data": {_KEYS.get(k, k): v for k, v in key.items()},
            "rule": {
                "id": number or name or alert.get("monitor_id"),
                "level": rules["levels"].get(number, TRIGGER.get(str(alert.get("severity")))),
                "description": title,
                "groups": ["monitor"],
            },
        }
    )


# ---- the indexer ----------------------------------------------------------------------------------------------------------------
def tls(ca_file: Path) -> ssl.SSLContext:
    """The chain and the name are checked, against the stack's own CA alone. Without the strict RFC 5280 form, which Python
    3.13 turns on: the CA the module has made (tasks/certs.yml, create-only) carries no key usage extension."""
    context = ssl.create_default_context(cafile=str(ca_file))
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


class _Connection(http.client.HTTPSConnection):
    """TLS checked against the certificate's name while the connection goes to another address (`--connect`)."""

    def __init__(self, host: str, port: int, dial: str, context: ssl.SSLContext, timeout: float):
        super().__init__(host, port, context=context, timeout=timeout)
        self._dial, self._ctx = dial or host, context

    def connect(self) -> None:
        sock = socket.create_connection((self._dial, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


class Indexer:
    def __init__(
        self, url: str, auth_file: Path, ca_file: Path, dial: str = "", timeout: float = 60
    ):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            raise SystemExit("the indexer's address is https")
        found = auth_file.stat()
        # root's own group may read: systemd hands a credential over as root:root 0440, the group bits being the mask of its access list
        if stat.S_IMODE(found.st_mode) & (0o037 if found.st_gid == 0 else 0o077):
            raise SystemExit(f"{auth_file}: readable by others")
        basic = base64.b64encode(auth_file.read_bytes().strip()).decode()
        self._headers = {"Authorization": f"Basic {basic}", "Content-Type": "application/json"}
        self._make = lambda: _Connection(
            parts.hostname,
            parts.port or 9200,
            dial,
            tls(ca_file),
            timeout,
        )
        self._conn: _Connection | None = None

    def call(self, method: str, path: str, body: Any = None, most: int = 0) -> dict[str, Any]:
        try:
            self._conn = self._conn or self._make()
            self._conn.request(
                method, path, json.dumps(body) if body is not None else None, self._headers
            )
            answer = self._conn.getresponse()
            raw = answer.read(most + 1) if most else answer.read()
            if most and len(raw) > most:
                self._conn.close()  # the rest of the answer is not read
                self._conn = None
                raise TooLarge
            doc = json.loads(raw)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if self._conn:
                self._conn.close()
            self._conn = None
            raise Unavailable(f"{method} {path.split('?')[0]}: {type(exc).__name__}") from None
        if answer.status != 200 or not isinstance(doc, dict):
            raise Unavailable(f"{method} {path.split('?')[0]}: HTTP {answer.status}")
        if doc.get("timed_out") or dig(doc, "_shards.failed"):
            raise Unavailable(f"{method} {path.split('?')[0]}: a partial answer")
        return doc

    def shards(self) -> list[dict[str, Any]]:
        """Every started primary shard of the two streams, all generations: index, shard, checkpoint, and whose numbers they are (the index's id and the
        shard's history id: a restore or an old copy put in charge starts a new history, and the same number is another event). With replicas only the
        global checkpoint outlives the loss of the primary; without, both say the same, but the global one moves up to 30 s later (IndexService.java:1711)."""
        doc = self.call(
            "GET",
            "/"
            + ",".join(f"{s}*" for s in STREAMS)
            + "/_stats?level=shards&filter_path=indices.*.uuid,"
            "indices.*.shards.*.routing.primary,indices.*.shards.*.seq_no,indices.*.shards.*.commit.user_data.history_uuid",
        )
        out = []
        for index, item in sorted((doc.get("indices") or {}).items()):
            for number, copies in (item.get("shards") or {}).items():
                limit = "global_checkpoint" if len(copies) > 1 else "local_checkpoint"
                for copy in copies:
                    if dig(copy, "routing.primary") and isinstance(
                        dig(copy, f"seq_no.{limit}"), int
                    ):
                        history = dig(copy, "commit.user_data.history_uuid")
                        out.append(
                            {
                                "index": index,
                                "shard": number,
                                "uuid": f"{item.get('uuid')}/{history}",
                                "upto": copy["seq_no"][limit],
                            }
                        )
        if not out:
            raise Unavailable("no events or findings index answered")
        return out

    def exists(self, index: str) -> bool:
        """Whether the index is still there (a shard that is only down is not in `shards` either). An answer that is neither yes nor no raises."""
        try:
            self.call("POST", f"/{index}/_search?filter_path=timed_out,took", {"size": 0})
        except Unavailable as exc:
            if str(exc).endswith("HTTP 404"):
                return False
            raise
        return True

    def refresh(self, index: str) -> None:
        self.call("POST", f"/{index}/_refresh")

    def page(
        self, index: str, shard: str, after: int, upto: int, size: int
    ) -> list[dict[str, Any]]:
        body = {
            "size": size,
            "query": {"range": {"_seq_no": {"gt": after, "lte": upto}}},
            "sort": [{"_seq_no": "asc"}],
            "seq_no_primary_term": True,
            "track_total_hits": False,
        }
        most = PAGE_BYTES if size > 1 else 0  # one event is read whatever its size
        return self.call("POST", f"/{index}/_search?preference=_shards:{shard}", body, most)[
            "hits"
        ]["hits"]

    def addresses(self) -> dict[str, str]:
        body = {
            "size": 1000,
            "sort": [{"@timestamp": "desc"}],
            "collapse": {"field": "wazuh.agent.id"},
            "_source": ["wazuh.agent.id", "wazuh.agent.host.ip"],
        }
        out = {}
        for hit in self.call("POST", "/wazuh-metrics-agents/_search", body)["hits"]["hits"]:
            agent = dig(hit, "_source.wazuh.agent") or {}
            ip = one(dig(agent, "host.ip"))
            if agent.get("id") and ip:
                out[str(agent["id"])] = ip
        return out

    def alerts(self, after: int) -> list[dict[str, Any]]:
        """The monitors' alerts, newest first: those begun at `after` (ms) or later, closed ones too if the indexer keeps them (`alert_history_enabled`),
        and every active one: after an error a monitor goes on under the alert, and the start time, it had."""
        recent = [a for a in self._alerts(after) if a["start_time"] >= after]
        have = {a["id"] for a in recent}
        return sorted(
            recent + [a for a in self._alerts(0, alertState="ACTIVE") if a["id"] not in have],
            key=lambda a: -a["start_time"],
        )

    def _alerts(self, after: int, **only: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        while len(out) < ALERT_MOST:
            q = urllib.parse.urlencode(
                {
                    "size": ALERT_PAGE,
                    "startIndex": len(out),
                    "sortString": "start_time",
                    "sortOrder": "desc",
                    **only,
                }
            )
            page = self.call("GET", f"/_plugins/_alerting/monitors/alerts?{q}").get("alerts")
            if not isinstance(page, list) or not all(
                isinstance(a, dict) and a.get("id") and isinstance(a.get("start_time"), int)
                for a in page
            ):
                raise Unavailable(
                    "the monitors' alerts: an answer without a list, or an alert without an id or a time"
                )
            out += page
            if len(page) < ALERT_PAGE or page[-1]["start_time"] < after:
                break
        return out


# ---- the files ------------------------------------------------------------------------------------------------------------------
def save(path: Path, doc: Any) -> None:
    """Replace the position file whole, on disk before it counts."""
    atomic_write_text(path, json.dumps(doc, sort_keys=True), mode=0o600)


class Lines:
    """One output file. Past `limit` bytes it is renamed to `<name>-<UTC time>.json` and a new one starts; the newest `keep` renamed ones stay.
    Written unbuffered: after a write that failed, `cut` takes the file back and nothing of it is written later."""

    def __init__(self, path: Path, limit: int, keep: int):
        self.path, self.limit, self.keep = path, limit, keep
        path.parent.mkdir(parents=True, exist_ok=True)
        self.f: Any = None
        self._open()

    def _open(self) -> None:
        f = open(self.path, "ab+", buffering=0)  # noqa: SIM115
        try:
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(size - 1)
                if (
                    f.read(1) != b"\n"
                ):  # killed inside a line: close it, or the next event is glued to it and both are lost
                    f.write(b"\n")
        except OSError:
            f.close()
            raise
        self.f = f

    def size(self) -> int:
        if self.f is None:
            self._open()
        return self.f.seek(0, os.SEEK_END)

    def write(self, lines: list[bytes]) -> None:
        if not lines:
            return
        if self.f is None:
            self._open()
        for line in lines:
            rest = memoryview(line)
            while rest:  # a full disk takes a part, then raises
                rest = rest[self.f.write(rest) :]
        os.fsync(self.f.fileno())

    def cut(self, size: int) -> None:
        """Back to the length before a page: no half line, and the page is not there twice when it is written again."""
        os.ftruncate(self.f.fileno(), size)

    def rotate(self) -> None:
        if self.size() < self.limit:
            return
        self.f.close()
        self.f = None
        now = time.time_ns()  # one reading: with two, a file renamed across a full second sorts before older ones, and `keep` drops the wrong one
        os.rename(
            self.path,
            self.path.with_name(
                f"{self.path.stem}-{time.strftime('%Y%m%dT%H%M%S', time.gmtime(now // 10**9))}-{now % 10**9:09d}.json"
            ),
        )
        for old in sorted(self.path.parent.glob(f"{self.path.stem}-*.json"))[: -self.keep]:
            old.unlink()
        self._open()


# ---- the reader -----------------------------------------------------------------------------------------------------------------
class Feed:
    def __init__(
        self,
        indexer: Any,
        out: Path,
        state: Path,
        page: int = 2000,
        limit: int = 1 << 29,
        keep: int = 8,
        rules: dict[str, dict[str, Any]] = NO_RULES,
    ):
        self.ix, self.state, self.page, self.rules = indexer, state, page, rules
        self.stop = threading.Event()
        self.counts: Counter[str] = Counter()
        self.addresses: dict[str, str] = {}
        self._addresses_at = -ADDRESS_AGE
        self.alerts: dict[str, Any] = {
            "seen": {},
            "upto": 0,
        }  # the monitors' alerts of the last hour that were read, and the newest start time
        self._alerts_at, self._alerts_why = -ALERT_AGE, ""
        self._saved = 0.0
        self.checked, self.last_event = (
            0.0,
            0.0,
        )  # when the indexer was last looked at whole; when a line was last written
        self._metrics_said = False
        self.metrics_path: Path | None = None
        self._published = 0.0
        self.complete = 0.0  # when the last whole pass ended
        self.files = {stream: Lines(out / name, limit, keep) for stream, name in STREAMS.items()}
        self.position: dict[str, Any] = {}
        if state.exists():  # a position that does not read stops the start: beginning anew by itself would repeat everything unasked
            doc = json.loads(state.read_text(encoding="utf-8"))
            if doc.get("schema") != SCHEMA:
                raise SystemExit(f"{state}: not a {SCHEMA} file")
            self.position, self.counts = doc["shards"], Counter(doc.get("counts") or {})
            self.alerts = doc.get("alerts") or self.alerts
            self.last_event = float(doc.get("last_event") or 0)

    def _save(self) -> None:
        try:
            save(
                self.state,
                {
                    "schema": SCHEMA,
                    "shards": self.position,
                    "alerts": self.alerts,
                    "counts": self.counts,
                    "last_event": self.last_event,
                    "time": time.time(),
                },
            )
        except OSError:
            self._saved = 0.0  # tried again at the next look
            raise
        self._saved = time.time()

    @contextlib.contextmanager
    def _page(self, lines: Lines, key: str = "") -> Iterator[None]:
        """Lines and position go to disk together: when either fails, the file is cut back and the memory is what it was."""
        length = lines.size()
        at = dict(self.position[key]) if key else {}
        alerts = {"seen": dict(self.alerts["seen"]), "upto": self.alerts["upto"]}
        counts, last = Counter(self.counts), self.last_event
        try:
            yield
        except OSError:
            # a save that failed after it replaced the file has moved the position: its lines stay, or they are lost
            if not self._on_disk(key, at, alerts):
                lines.cut(length)
                if key:
                    self.position[key] = at
                self.alerts, self.counts, self.last_event = alerts, counts, last
            raise

    def _on_disk(self, key: str, at: dict[str, Any], alerts: dict[str, Any]) -> bool:
        """Whether the position file already holds more than before this page."""
        try:
            doc = json.loads(self.state.read_text(encoding="utf-8"))
            if key:
                return doc["shards"][key]["seq"] == self.position[key]["seq"] != at["seq"]
            return doc["alerts"] == self.alerts != alerts
        except (OSError, ValueError, KeyError):
            return False

    def _progress(self) -> None:
        """A page is through: the reader is looking, however long the pass gets."""
        self.checked = time.time()
        if self.metrics_path and time.monotonic() - self._published >= PUBLISH:
            self.publish(self.metrics_path)

    def _lines(self, hits: list[dict[str, Any]]) -> list[bytes]:
        out = []
        for hit in hits:
            finding = "wazuh-findings-v5-" in hit["_index"]
            try:
                rec = convert(hit["_source"], self.addresses, hit["_id"], self.rules)
                if finding and "id" not in rec.get("rule", {}):
                    raise ValueError("a finding without a rule")
            except Exception as exc:
                self.counts["not_converted"] += 1
                print(
                    f"{hit['_index']}/{hit['_id']}: not converted: {type(exc).__name__}",
                    file=sys.stderr,
                )
                rec = _pointer(hit, finding, self.rules)
            out.append(
                json.dumps(rec, separators=(",", ":"), ensure_ascii=False).encode(
                    "utf-8", "replace"
                )
                + b"\n"
            )
        return out

    def _look(self, shards: list[dict[str, Any]]) -> None:
        """Write down how far each shard goes before any is read: what is deleted before its turn is then known to be lost, after a restart too. A pass that
        finds nothing new writes nothing, but for the time of the look every few minutes: an old one on disk would make a restart doubt what was seen."""
        new = time.time() - self._saved >= LOOK_AGE
        for s in shards:
            key = f"{s['index']}/{s['shard']}"
            at = self.position.get(key)
            if at and at["uuid"] != s["uuid"]:
                self._gone(key, "made again, or another history")
                at = None
            if not at:
                at = self.position[key] = {"uuid": s["uuid"], "seq": -1}
            new = new or at.get("seen") != s["upto"]
            at.update(seen=s["upto"], looked=time.time())
        if new:
            self._save()

    def _gone(self, key: str, why: str) -> None:
        at = self.position.pop(key)
        left, age = max(0, at["seen"] - at["seq"]), time.time() - at["looked"]
        self.counts["lost"] += left
        self.counts["lost_unknown"] += age > RETENTION
        print(
            f"{key}: {why}; read up to {at['seq']}, {left} known events not read"
            + (
                f"; last looked at {age / 3600:.1f} h ago, what came after that is not known"
                if age > RETENTION
                else ""
            ),
            file=sys.stderr,
        )
        self._save()

    def _shard(self, s: dict[str, Any], lines: Lines) -> int:
        key, upto, sent = f"{s['index']}/{s['shard']}", s["upto"], 0
        at = self.position[key]
        if (
            upto < at["seq"]
        ):  # should not happen within one history; if it does, what the old numbers mean is open
            self.counts["read_again"] += 1
            print(
                f"{key}: checkpoint {upto} is below the position {at['seq']}: read again from the start",
                file=sys.stderr,
            )
            at["seq"] = -1
        size = self.page
        while at["seq"] < upto and not self.stop.is_set():
            try:
                hits = self.ix.page(s["index"], s["shard"], at["seq"], upto, size)
            except TooLarge:
                size = max(1, size // 2)  # for the rest of this shard's turn
                continue
            out = self._lines(hits)
            with self._page(lines, key):
                lines.write(out)
                done = hits[-1]["_seq_no"] if len(hits) == size else upto
                self.counts["holes"] += (
                    done - at["seq"] - len(hits)
                )  # numbers with no document: a finding edited later (it comes again under its new number)
                self.counts[lines.path.name] += len(hits)
                if hits:
                    self.last_event = time.time()
                at["seq"] = done
                self._save()
            sent += len(hits)
            lines.rotate()
            self._progress()
        return sent

    def poll(self) -> int:
        """One pass over both streams; the number of lines written."""
        if time.monotonic() - self._addresses_at >= ADDRESS_AGE:
            try:
                self.addresses = self.ix.addresses()
                self._addresses_at = time.monotonic()
            except Unavailable as exc:  # costs the address of a row, never the row
                self.counts["no_addresses"] += 1
                print(f"agent addresses: {exc}", file=sys.stderr)
        shards = self.ix.shards()
        self._look(shards)
        sent = 0
        for s in shards:
            if s["upto"] == self.position[f"{s['index']}/{s['shard']}"]["seq"]:
                continue
            try:
                self.ix.refresh(
                    s["index"]
                )  # after the checkpoint was read: every number up to it is visible now
                sent += self._shard(s, self.files[next(p for p in STREAMS if p in s["index"])])
            except Unavailable as exc:  # one broken shard does not hold the others
                self.counts["unavailable"] += 1
                print(f"{s['index']}/{s['shard']}: {exc}", file=sys.stderr)
        self._deleted({f"{s['index']}/{s['shard']}" for s in shards})
        sent += self._monitors()
        self.checked = time.time()
        if not self.stop.is_set():
            self.complete = self.checked
        return sent

    def _monitors(self) -> int:
        """The new alerts of the monitors as lines of alerts.json. By id and start time, not by a write number: the plugin gives none out."""
        if time.monotonic() - self._alerts_at < ALERT_AGE:
            return 0
        self._alerts_at = time.monotonic()
        try:
            found = self.ix.alerts(self.alerts["upto"] - ALERT_LATE)
        except Unavailable as exc:
            self.counts["alerts_unavailable"] += 1
            if self._alerts_why != str(exc):
                print(f"monitors' alerts: {exc}", file=sys.stderr)
            self._alerts_why = str(exc)
            return 0
        self._alerts_why = ""
        self.counts["lost_unknown"] += len(found) >= ALERT_MOST
        seen, lines = dict(self.alerts["seen"]), []
        new = [
            (a, f"{a['id']} {a['state']}" if a.get("state") == "ERROR" else a["id"])
            for a in reversed(found)
        ]
        new = [(a, key) for a, key in new if key not in seen]
        errors = 0
        for a, key in new:
            seen[key] = a["start_time"]
            if (
                a.get("state") == "ERROR"
            ):  # the monitor itself failed: while it does, what it counts goes unseen
                errors += 1
                print(f"monitor {a.get('monitor_name')}: in error", file=sys.stderr)
            elif not a.get(
                "finding_ids"
            ):  # else a monitor on single findings, and each of them has its line already
                lines.append(
                    json.dumps(
                        monitor_line(a, self.rules), separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8", "replace")
                    + b"\n"
                )
        if new:
            out = self.files["wazuh-findings-v5-"]
            try:
                with self._page(out):
                    out.write(lines)
                    self.counts["monitor_alerts"] += len(lines)
                    self.counts["monitor_errors"] += errors
                    if lines:
                        self.last_event = time.time()
                    upto = max(self.alerts["upto"], *(a["start_time"] for a, _ in new))
                    here = {a["id"] for a in found if a.get("state") == "ACTIVE"}
                    self.alerts = {
                        "seen": {
                            k: t for k, t in seen.items() if t >= upto - ALERT_LATE or k in here
                        },
                        "upto": upto,
                    }
                    self._save()
            except OSError:
                self._alerts_at = -ALERT_AGE  # asked again with the next try
                raise
            out.rotate()
        return len(lines)

    def _deleted(self, here: set[str]) -> None:
        """Forget the shards of an index the indexer deleted (events: one hour after the roll-over), and say what of it was never read."""
        for key in [k for k in self.position if k not in here]:
            try:
                gone = not self.ix.exists(key.rsplit("/", 1)[0])
            except Unavailable as exc:  # not known whether it is gone: nothing is written off, and the others get their turn
                self.counts["unavailable"] += 1
                print(f"{key}: {exc}", file=sys.stderr)
                continue
            if gone:
                self._gone(key, "deleted by the indexer")

    def metrics(self) -> str:
        """What a watch needs, in the node exporter's textfile form: counts and times, nothing of any event."""
        out = []

        def add(name: str, kind: str, about: str, values: dict[str, float]) -> None:
            out.append(
                f"# HELP siem_index_reader_{name} {about}\n# TYPE siem_index_reader_{name} {kind}\n"
            )
            out.extend(
                f"siem_index_reader_{name}{label} {value}\n" for label, value in values.items()
            )

        add(
            "checked_timestamp_seconds",
            "gauge",
            "when a pass or a page of one was last through (0: none since the start)",
            {"": int(self.checked)},
        )
        add(
            "complete_pass_timestamp_seconds",
            "gauge",
            "when a pass last got through everything there was (0: none since the start)",
            {"": int(self.complete)},
        )
        add(
            "last_event_timestamp_seconds",
            "gauge",
            "when a line was last written (0: never)",
            {"": int(self.last_event)},
        )
        add(
            "lines_total",
            "counter",
            "lines written, the monitors' alerts not counted",
            {
                f'{{stream="{Path(name).stem}"}}': self.counts[Path(name).name]
                for name in STREAMS.values()
            },
        )
        for name, about in (
            ("monitor_alerts", "alerts of monitors written"),
            ("lost", "events an index was deleted with, unread"),
            ("lost_unknown", "times it is not known whether more was lost"),
            ("alerts_unavailable", "looks at the monitors' alerts that failed"),
            ("monitor_errors", "monitors found in error"),
            ("not_converted", "documents written as a pointer only"),
            ("read_again", "shards read again from the start"),
            ("unavailable", "answers of the indexer that were missing or partial"),
            ("write_errors", "writes of lines or position that failed"),
        ):
            add(f"{name}_total", "counter", about, {"": self.counts[name]})
        return "".join(out)

    def publish(self, path: Path) -> None:
        """Replace the metrics file in one move, readable for the exporter. A failure ends nothing: the old time in the file says it."""
        self._published = time.monotonic()
        try:
            atomic_write_text(
                path, self.metrics(), mode=0o644
            )  # the exporter reads it, whatever the umask
            self._metrics_said = False
        except OSError as exc:
            if not self._metrics_said:
                print(f"metrics file not written: {type(exc).__name__}", file=sys.stderr)
            self._metrics_said = True

    def run(self, interval: float, metrics: Path | None = None) -> None:
        wait, self.metrics_path = interval, metrics
        while not self.stop.is_set():
            try:
                self.poll()
                wait = interval
            except Unavailable as exc:
                self.counts["unavailable"] += 1
                print(f"indexer: {exc}", file=sys.stderr)
                wait = min(wait * 2, 30)
            except (
                OSError
            ) as exc:  # a full disk, most of all: nothing was moved past, so wait and go again
                self.counts["write_errors"] += 1
                wait = min(max(wait, interval) * 2, RETRY_MOST)
                print(
                    f"not written: {type(exc).__name__} errno {exc.errno}; next try in {wait:.0f} s",
                    file=sys.stderr,
                )
            if metrics:
                self.publish(metrics)
            self.stop.wait(wait)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True, help="the indexer, by its certificate's name")
    ap.add_argument(
        "--connect", default="", help="the address to dial when that name does not resolve here"
    )
    ap.add_argument(
        "--auth-file", type=Path, required=True, help="user:password, readable by this user alone"
    )
    ap.add_argument("--ca-file", type=Path, required=True)
    ap.add_argument(
        "--out",
        type=Path,
        required=True,
        help="the manager's logs folder: alerts/ and archives/ are written below it",
    )
    ap.add_argument("--state", type=Path, required=True, help="the position file")
    ap.add_argument(
        "--rules",
        type=Path,
        help="JSON with `levels` and `numbers`: the 4.x levels and numbers of the site's own rules",
    )
    ap.add_argument(
        "--metrics-file", type=Path, help="write counts and times here, for the node exporter"
    )
    ap.add_argument(
        "--limit-mb", type=int, default=512, help="an output file is renamed past this size"
    )
    ap.add_argument(
        "--keep", type=int, default=8, help="renamed files kept per stream; older ones are deleted"
    )
    ap.add_argument("--page", type=int, default=2000)
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--once", action="store_true", help="one pass, then a line of counts")
    a = ap.parse_args(argv)
    os.umask(0o027)
    a.state.parent.mkdir(parents=True, exist_ok=True)
    lock = open(a.state.with_name(f".{a.state.name}.lock"), "w")  # noqa: SIM115
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another reader holds this position", file=sys.stderr)
        return 1
    rules = json.loads(a.rules.read_text(encoding="utf-8")) if a.rules else NO_RULES
    if a.limit_mb < 1 or a.keep < 1:
        ap.error("--limit-mb and --keep are at least 1")
    feed = Feed(
        Indexer(a.url, a.auth_file, a.ca_file, a.connect),
        a.out,
        a.state,
        a.page,
        limit=a.limit_mb << 20,
        keep=a.keep,
        rules={k: rules[k] for k in NO_RULES},
    )
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: feed.stop.set())
    if a.once:
        began = time.monotonic()
        feed.metrics_path = a.metrics_file
        try:
            sent = feed.poll()
        except (Unavailable, OSError) as exc:
            print(
                f"indexer: {exc}"
                if isinstance(exc, Unavailable)
                else f"not written: {type(exc).__name__} errno {exc.errno}",
                file=sys.stderr,
            )
            if a.metrics_file:
                feed.publish(a.metrics_file)
            return 1
        took = time.monotonic() - began
        if a.metrics_file:
            feed.publish(a.metrics_file)
        print(
            json.dumps(
                {
                    "sent": sent,
                    "seconds": round(took, 3),
                    "per_second": round(sent / took) if took else 0,
                    "counts": feed.counts,
                }
            )
        )
        return int(feed.counts["alerts_unavailable"] > 0)  # the counting rules are silent then
    feed.run(a.interval, a.metrics_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
