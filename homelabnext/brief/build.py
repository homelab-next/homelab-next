# SPDX-License-Identifier: Apache-2.0
"""Rows in, document out (pure).

The reading rules.  Only earlier days that hold findings count (a day the lake holds nothing for
is not a day on which a rule was silent).  ``new``: the rule fired on none of them.
``chronic``: it fired on at least five sevenths of them and there are five or more.
``recurring``: the rest.  ``unknown``: there is no earlier day.  Trend: today's count against the
mean of those days; at least 1.5 times it is ``rising``, at most half ``falling``, else
``steady``.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from . import words
from .settings import BlindConfig, FiredConfig
from .sources import DAYS, PER_RULE, Alert, FiredRow, FiredWindow

__all__ = [
    "MAX_ALERT_BYTES",
    "MAX_SILENT",
    "NO_SOURCE",
    "blind_section",
    "document",
    "failed",
    "fired_section",
    "iso",
    "needs_you",
    "rules_shown",
    "with_alerts",
    "written_by_code",
]

NO_SOURCE: Mapping[str, str] = {"status": "no_source"}
MAX_SILENT = 50
#: what the alerts of all cards together may add to the file (the store writes 1 MiB at most)
MAX_ALERT_BYTES = 500_000
MAX_HOST_NAMES = 3
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")


def iso(t: datetime | None) -> str:
    return "" if t is None else t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def written_by_code() -> dict[str, Any]:
    """The ``ai_answer`` record of a text plain code wrote (ADR-0061 decision 8)."""
    return {"source": "code", "producer": "hnx.brief", "why": []}


def _written_by_operator() -> dict[str, Any]:
    return {"source": "human", "producer": "operator", "why": []}


def _cut(text: str, limit: int) -> str:
    """One line of at most ``limit`` characters, without control or formatting characters."""
    line = " ".join(text.split())
    return "".join(c for c in line if unicodedata.category(c)[0] != "C")[:limit]


def _marked(text: str, limit: int) -> str:
    """:func:`_cut`, with a mark where the text was longer than ``limit``."""
    cut = len(text) > limit
    return _cut(text, limit - 1) + "\u2026" if cut else _cut(text, limit)


def _rule_key(product: str, uid: str) -> str:
    return _cut(f"{product}:{uid}", 200)


def _names(hosts: Sequence[str]) -> list[str]:
    """The first names, a host that has none last."""
    ordered = sorted(hosts, key=lambda h: (not h, h))
    return [_cut(h, 253) or "(no name)" for h in ordered[:MAX_HOST_NAMES]]


def failed(reason: str) -> dict[str, Any]:
    return {"status": "failed", "error": _cut(reason, 300) or "unknown error"}


def _reading(
    days: int, today: int, total: int, available: int
) -> tuple[str, str]:  # (reading, trend)
    if not available:
        return "unknown", ""
    if not days:
        return "new", ""
    reading = "chronic" if available >= 5 and days * 7 >= available * 5 else "recurring"
    mean = (total - today) / available
    if today >= 1.5 * mean:
        return reading, "rising"
    return reading, "falling" if today <= 0.5 * mean else "steady"


def fired_section(
    per_window: Sequence[FiredWindow], end: datetime, cfg: FiredConfig
) -> dict[str, Any]:
    """``per_window``: newest first.  One row per rule that fired in the newest window."""
    today, earlier = per_window[0], per_window[1:]
    held = [w for w in earlier if w.rows or w.left_out]
    base = {
        "error": "",
        "newest": iso(max((w.newest for w in per_window if w.newest), default=None)),
        "rows": [],
        "more": 0,
        "new": 0,
        "new_high": 0,
        "left_out": today.left_out,
        "bar": cfg.bar,
        "history_days": len(held),
    }
    if not today.rows and not today.left_out:
        return {"status": "empty", **base}

    def rules(window: FiredWindow) -> dict[str, list[FiredRow]]:
        out: dict[str, list[FiredRow]] = {}
        for r in window.rows:
            out.setdefault(_rule_key(r.product, r.uid), []).append(r)
        return out

    private = {h.casefold() for h in cfg.private_hosts}

    def title(found: list[FiredRow]) -> str:
        shared = [r.title for r in found if r.title and r.host.casefold() not in private]
        if not shared and any(r.host.casefold() in private for r in found):
            return words.WITHHELD_TITLE
        return _cut(min(shared, default=""), 300)

    before = [rules(w) for w in held]
    rows = []
    for rule, found in rules(today).items():
        hosts = sorted({r.host for r in found})
        count = sum(r.n for r in found)
        seen = sum(1 for w in before if rule in w)
        total = count + sum(r.n for w in before for r in w.get(rule, ()))
        reading, trend = _reading(seen, count, total, len(before))
        techniques = sorted({t for r in found for t in r.techniques if _TECHNIQUE.fullmatch(t)})
        rows.append(
            {
                "rule": rule,
                "title": title(found),
                "severity_id": min(max(max(r.sev for r in found), 0), 6),
                "hosts": len(hosts),
                "host": _cut(hosts[0], 253) if len(hosts) == 1 else "",
                "host_names": _names(hosts),
                "count_24h": count,
                "count_8d": total,
                "days_seen": seen + 1,
                "first_in_window": iso(min(r.first for r in found)),
                "techniques": techniques[:5],
                "reading": reading,
                "trend": trend,
            }
        )
    rows.sort(key=lambda r: (-r["severity_id"], r["reading"] != "new", -r["count_24h"], r["rule"]))
    stale = today.newest is None or end - today.newest > timedelta(hours=cfg.stale_hours)
    return {
        **base,
        "status": "stale" if stale else "ok",
        "rows": rows[: cfg.show],
        "more": max(len(rows) - cfg.show, 0),
        "new": sum(1 for r in rows if r["reading"] == "new"),
        # counted over every row, before the list is cut to what is shown
        "new_high": sum(1 for r in rows if r["reading"] == "new" and r["severity_id"] >= 4),
    }


def rules_shown(section: Mapping[str, Any], today: FiredWindow) -> list[tuple[str, str]]:
    """The ``(product, uid)`` of each rule that has a card: what the alerts are read for."""
    shown = {row["rule"] for row in section["rows"]}
    pairs = {(r.product, r.uid) for r in today.rows if _rule_key(r.product, r.uid) in shown}
    return sorted(pairs)


def without_alerts(section: Mapping[str, Any], reason: str) -> dict[str, Any]:
    """The section with each card saying why its alerts are not there."""
    why = _cut(reason, 300) or "unknown error"
    return {**section, "rows": [{**row, "alerts_why": why} for row in section["rows"]]}


def with_alerts(
    section: Mapping[str, Any],
    found: Mapping[tuple[str, str], tuple[Sequence[Alert], int]],
    cfg: FiredConfig,
) -> dict[str, Any]:
    """The section with each card's alerts, newest first, and its count of different titles.
    Every card gets its newest before any gets its next, until the file's share is used up."""
    private = {h.casefold() for h in cfg.private_hosts}
    per_rule: dict[str, list[Alert]] = {}
    titles: dict[str, int] = {}
    for (product, uid), (alerts, count) in found.items():
        key = _rule_key(product, uid)
        per_rule.setdefault(key, []).extend(alerts)
        titles[key] = titles.get(key, 0) + count

    def stored(alert: Alert) -> dict[str, Any]:
        hidden = alert.host.casefold() in private
        out: dict[str, Any] = {
            "time": iso(alert.time),
            "host": _cut(alert.host, 253),
            "title": "" if hidden else _marked(alert.title, 500),
        }
        if hidden:
            out["withheld"] = True
        return out

    rows = [dict(row) for row in section["rows"]]
    waiting = []
    for row in rows:
        newest = sorted(per_rule.get(row["rule"], ()), key=lambda a: a.time, reverse=True)
        row["alerts"], row["titles"] = [], titles.get(row["rule"], 0)
        waiting.append([stored(a) for a in newest[:PER_RULE]])
    spent = 0
    for i in range(PER_RULE):
        for row, alerts in zip(rows, waiting, strict=True):
            if i < len(alerts):
                # 60: what the indented file adds to one alert
                spent += len(json.dumps(alerts[i], ensure_ascii=False).encode()) + 60
                if spent > MAX_ALERT_BYTES:
                    return {**section, "rows": rows}
                row["alerts"].append(alerts[i])
    return {**section, "rows": rows}


def blind_section(
    per_window: Sequence[tuple[Mapping[str, datetime], int]],
    end: datetime,
    cfg: BlindConfig,
) -> dict[str, Any]:
    """``per_window``: (sender -> newest, unnamed events), newest window first."""
    today, unnamed = per_window[0]
    week: dict[str, datetime] = {}
    for seen, _ in per_window[1:]:
        for name, newest in seen.items():
            week[name] = max(newest, week.get(name, newest))
    silent = sorted((name for name in week if name not in today), key=lambda n: (week[n], n))
    everyone = set(week) | set(today)
    newest = max([*today.values(), *week.values()], default=None)
    if not today and not unnamed:
        status = "empty"
    elif today and end - max(today.values()) > timedelta(hours=cfg.stale_hours):
        status = "stale"  # everyone reported early in the window, then nothing arrived
    else:
        status = "ok"
    return {
        "status": status,
        "error": "",
        "newest": iso(newest),
        "seen_24h": len(today),
        "seen_week": len(everyone),
        "unnamed": unnamed,
        "silent": [{"name": _cut(n, 253), "last_seen": iso(week[n])} for n in silent[:MAX_SILENT]],
        "silent_more": max(len(silent) - MAX_SILENT, 0),
        "not_covered": [
            {"text": _cut(t, 300), "written_by": _written_by_operator()} for t in cfg.not_covered
        ],
    }


def needs_you(
    sections: Mapping[str, Mapping[str, Any]], notices: Sequence[str] = ()
) -> list[dict[str, str]]:
    """What a person should look at, from what this brief can see."""
    out: list[dict[str, str]] = []

    def add(kind: str, **facts: Any) -> None:
        out.append({"kind": kind, "text": words.needs_text(kind, **facts), "page": ""})

    for name, section in sections.items():
        status = section["status"]
        if status in ("failed", "stale", "empty"):
            add(f"section-{status}", section=name)
    blind = sections["blind_spots"]
    if blind["status"] != "failed" and blind["silent"]:
        add("silent-hosts", count=len(blind["silent"]) + blind["silent_more"])
    high = sections["fired"].get("new_high", 0)
    if high:
        add("new-high", count=high)
    out += [{"kind": "notice", "text": said, "page": ""} for said in notices]
    return out


def document(
    *,
    end: datetime,
    generated_at: datetime,
    release: str,
    sections: Mapping[str, Mapping[str, Any]],
    notices: Sequence[str] = (),
) -> dict[str, Any]:
    full = {name: dict(sections.get(name, NO_SOURCE)) for name in words.NAMES}
    return {
        "schema": "homelabnext.brief/1",
        "date": end.astimezone(UTC).date().isoformat(),
        "window": {
            "start": iso(end - timedelta(hours=24)),
            "end": iso(end),
            "history_days": DAYS,
        },
        "generated_at": iso(generated_at),
        "producer": {"name": "hnx brief", "release": release[:64]},
        "tlp": "red",
        "summary": {"text": words.summary(full), "written_by": written_by_code()},
        "needs_you": needs_you(full, notices),
        "sections": full,
    }
