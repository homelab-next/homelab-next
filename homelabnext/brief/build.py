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

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from . import words
from .settings import BlindConfig, FiredConfig
from .sources import DAYS, FiredRow, FiredWindow

__all__ = [
    "MAX_SILENT",
    "NO_SOURCE",
    "blind_section",
    "document",
    "failed",
    "fired_section",
    "iso",
    "needs_you",
    "written_by_code",
]

NO_SOURCE: Mapping[str, str] = {"status": "no_source"}
MAX_SILENT = 50
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")


def iso(t: datetime | None) -> str:
    return "" if t is None else t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def written_by_code() -> dict[str, Any]:
    """The ``ai_answer`` record of a text plain code wrote (ADR-0061 decision 8)."""
    return {"source": "code", "producer": "hnx.brief", "why": []}


def _written_by_operator() -> dict[str, Any]:
    return {"source": "human", "producer": "operator", "why": []}


def _cut(text: str, limit: int) -> str:
    return " ".join(text.split())[:limit]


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
            out.setdefault(_cut(f"{r.product}:{r.uid}", 200), []).append(r)
        return out

    private = {h.casefold() for h in cfg.private_hosts}

    def title(found: list[FiredRow]) -> str:
        shared = [r.title for r in found if r.title and r.host.casefold() not in private]
        if not shared and any(r.host.casefold() in private for r in found):
            return "Title withheld (private host)"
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


def needs_you(sections: Mapping[str, Mapping[str, Any]]) -> list[dict[str, str]]:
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
    return out


def document(
    *,
    end: datetime,
    generated_at: datetime,
    release: str,
    sections: Mapping[str, Mapping[str, Any]],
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
        "needs_you": needs_you(full),
        "sections": full,
    }
