# SPDX-License-Identifier: Apache-2.0
"""The single open alerts of the case store as one record (ADR-0072 part 2; docs/status.md,
"Close one alert"), and what of an alert a person saw.

``hnx cases alerts-record --config FILE --out FILE [--account LOGIN] [--context NAME,...]`` reads the case store with
the settings of ``hnx cases mcp`` (its read-only account: ``GET`` and nothing else) and writes the
record (``schemas/status/case_alerts.schema.json``): the open alerts, each with its id, title,
severity, status, customer, time, number of changes and whether it is in a case, and a
:func:`digest` of those a person decides on.  With ``--account``, also when that login changed an
alert, for the daily check (:mod:`homelabnext.status.close_check`).  With ``--context``, also the
named values of the alert's own context: which machine, which rule.  Those are shown, never decided
on, so the digest leaves them out.

The hub reads the record through its source (mapping ``case-alerts``), so it needs no key of the
case store.  The handler of ``alert.close`` reads one alert with the same :func:`facts`, so the two
digests agree as long as the alert is as it was shown."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from homelabnext.state import atomic_write_text

SCHEMA = "homelabnext.status.case-alerts/1.0"
#: the statuses of an alert nobody has decided about; every other one gets no button and no write
OPEN_STATUSES = ("New", "Assigned", "In progress", "Pending")
#: how long a record counts: an older one is not shown as current
VALID_S = 900
#: how far back the record says what the account changed
CHANGES_S = 30 * 86400
MAX_ALERTS = 1000
MAX_CHANGES = 5000
#: the reasons a person picks: the hub's words and the product's resolution, by name (decision 11).
#: "False Positive" is not among them: a wrong rule is tuned by a proposal
REASONS = {
    "harmless": ("Harmless", "Legitimate"),
    "own-test": ("Our own test", "True Positive Without Impact"),
    "repaired": ("Repaired", "True Positive Without Impact"),
}
NOTE_MAX = 500
_TITLE_CAP = 500
#: how many names ``--context`` takes, and how long a value may be in the record
CONTEXT_MAX = 20
_CONTEXT_CAP = 300
_CONTEXT_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
_PAGE = 50
_PAGES_MAX = 2000

Get = Callable[..., Any]
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\ud800-\udfff]")


def _name(value: Any, key: str) -> str:
    return str(value.get(key) or "") if isinstance(value, Mapping) else ""


def note_of(value: str) -> str | None:
    """The typed note with plain line breaks; None where it is too long or holds another control
    character.  It stays a string from here to the case store: data, never words to act on."""
    text = value.replace("\r\n", "\n")
    if len(text) > NOTE_MAX or _CONTROL.search(text):
        return None
    return text


def facts(doc: Mapping[str, Any]) -> dict[str, Any]:
    """What one alert of the product says, in the words of the record."""
    history, cases = doc.get("modification_history"), doc.get("cases")
    if not isinstance(history, Mapping | None) or not isinstance(cases, list):
        raise ValueError("the alert has no readable history or case list")
    customer = doc.get("alert_customer_id")
    return {
        "id": str(int(doc["alert_id"])),
        "title": str(doc.get("alert_title") or ""),
        "severity": _name(doc.get("severity"), "severity_name").lower() or "unspecified",
        "status": _name(doc.get("status"), "status_name"),
        "customer": _name(doc.get("customer"), "customer_name") or str(customer),
        "customer_id": int(customer),
        "time": str(doc.get("alert_source_event_time") or doc.get("alert_creation_time") or ""),
        "changes": len(history or {}),
        "in_case": bool(cases),
    }


def context_names(value: str) -> tuple[str, ...]:
    """The names of ``--context NAME,NAME``; :class:`ValueError` for anything else."""
    names = tuple(value.split(","))
    if len(names) > CONTEXT_MAX or not all(_CONTEXT_NAME.fullmatch(n) for n in names):
        raise ValueError(f"--context takes at most {CONTEXT_MAX} names of letters, digits and _")
    return names


def context_of(doc: Mapping[str, Any], names: Sequence[str]) -> dict[str, str]:
    """What the alert's context says under ``names``: text and numbers, each cut to length."""
    held = doc.get("alert_context")
    if not isinstance(held, Mapping):
        return {}
    return {
        name: str(held[name])[:_CONTEXT_CAP]
        for name in names
        if isinstance(held.get(name), str | int | float)
        and not isinstance(held[name], bool)
        and str(held[name]).strip()
    }


def digest(seen: Mapping[str, Any]) -> str:
    """Of what a person saw of an alert (ADR-0072 decision 10): id, title, status, severity and
    number of changes."""
    said = [seen[k] for k in ("id", "title", "status", "severity", "changes")]
    return hashlib.sha256(json.dumps(said).encode("ascii")).hexdigest()[:32]


def changed_at(doc: Mapping[str, Any], account: str) -> list[float]:
    """When ``account`` changed this alert, by the product's own history (keys are epoch
    seconds)."""
    history = doc.get("modification_history") or {}
    return [
        float(at)
        for at, entry in history.items()
        if isinstance(entry, Mapping) and entry.get("user") == account
    ]


def _alerts(get: Get) -> list[Mapping[str, Any]]:
    """Every alert of the store, whatever became of it."""
    out: dict[int, Mapping[str, Any]] = {}
    page = 1
    for _ in range(_PAGES_MAX):
        data = get("/alerts/filter", {"page": page, "per_page": _PAGE, "sort": "desc"})
        for doc in data["alerts"]:
            out[int(doc["alert_id"])] = doc
        if not data.get("next_page"):
            break
        page = int(data["next_page"])
    else:
        raise ValueError(f"more than {_PAGES_MAX} pages of alerts")
    # pages are ordered by the event time, which alerts share: one can be on no page
    ids = get("/alerts/filter", {"fields": "alert_id", "per_page": 1_000_000})
    for row in ids["alerts"]:
        ident = int(row["alert_id"])
        if ident not in out:
            out[ident] = get(f"/alerts/{ident}")
    return [out[i] for i in sorted(out, reverse=True)]


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(get: Get, account: str, now: float, context: Sequence[str] = ()) -> dict[str, Any]:
    """The record.  ``get(path, params=None)``: one read of the case store, the data of a
    successful answer.  ``context``: names of the alert's context to copy."""
    listed, changes = [], []
    for doc in _alerts(get):
        seen = facts(doc)
        if account:
            changes += [
                {"alert": seen["id"], "at": at}
                for at in changed_at(doc, account)
                if at >= now - CHANGES_S
            ]
        if seen["status"] in OPEN_STATUSES:
            row = {**seen, "title": seen["title"][:_TITLE_CAP], "digest": digest(seen)}
            del row["customer_id"]
            if said := context_of(doc, context):
                row["context"] = said
            listed.append(row)
    if len(changes) > MAX_CHANGES:
        raise ValueError(f"the account made more than {MAX_CHANGES} changes")
    return {
        "schema": SCHEMA,
        "generated_at": _iso(now),
        "valid_until": _iso(now + VALID_S),
        "open": len(listed),
        "alerts": listed[:MAX_ALERTS],
        "account": account,
        "changes_since": _iso(now - CHANGES_S),
        "changes": sorted(changes, key=lambda c: c["at"]),
    }


def write(path: str | os.PathLike[str], record: Mapping[str, Any]) -> None:
    """Replace ``path`` whole; its group may read it."""
    atomic_write_text(path, json.dumps(record, sort_keys=True), mode=0o640)
