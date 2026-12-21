# SPDX-License-Identifier: Apache-2.0
"""The reducers (ADR-0059 decision 9): what the model is told of a tool's answer.

A reducer parses the answer and gives the model counts, ids, names and titles (each at most 120
characters), states and dates, at most 5 rows of a list and "more": N, at most 4 KiB in all. The
value of every indicator-bearing field (an IOC's value, an asset's address or host name) is a typed
placeholder (``[ipv4 3]``, ``[sha256 1]``) and so is every substring of any other text that is an
indicator (:mod:`.indicators`). A value split over two fields of a row, or a line end, is caught
too: such fields are withheld whole. A field a reducer does not name is never passed on, and an
answer that is not the expected shape raises, which :meth:`Dispatcher.dispatch` turns into "the
tool's answer could not be read": the model never receives a raw answer.

The untouched answer is kept in the turn's detail store by ``dispatch``; :func:`reduce_tool` is also
what the delivery step asks for its facts (did the answer hold an indicator, how many rows).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from homelabnext.parley.indicators import Placeholders, find, plain_text, scrub

__all__ = ["MAX_ROWS", "MODEL_BYTES", "REDUCERS", "Reducer", "Reduction", "reduce_tool"]

Reducer = Callable[[str], str]

MAX_ROWS = 5
MODEL_BYTES = 4000  # under the dispatcher's 4 KiB cap, which only marks a cut
_NAME_CAP = 120
_SCAN_CAP = 4000  # a value is cut here before it is scanned
_NOTE_CAP = 600
_DATE = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
)
_NOW_STATES = ("queued", "admitted", "running", "awaiting_inference")


@dataclass(frozen=True)
class Reduction:
    text: str  # what the model is told
    indicators: int  # indicator values and substrings replaced
    rows: int  # the longest list in the answer


class _Ctx:
    def __init__(self) -> None:
        self.names = Placeholders()
        self.hits = 0
        self.rows = 0

    def num(self, value: Any) -> int | None:
        return value if type(value) is int and 0 <= value < 10**9 else None

    def text(self, value: Any, cap: int = _NAME_CAP) -> str | None:
        """A name or title: plain, indicators replaced, cut to ``cap``."""
        if type(value) is int:
            value = str(value) if abs(value) < 10**6 else None
        if not isinstance(value, str):
            return None
        clean, n = scrub(value[:_SCAN_CAP], self.names)
        self.hits += n
        clean = " ".join(clean.split())
        return clean if len(clean) <= cap else clean[: cap - 1].rstrip() + "…"

    def date(self, value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        clean = plain_text(value[:64]).strip()
        return clean if _DATE.fullmatch(clean) else None

    def indicator(self, value: Any, kind: str) -> str | None:
        """An indicator-bearing field: always a placeholder, never the value."""
        if not isinstance(value, str) or not value.strip():
            return None
        clean, n = scrub(value[:_SCAN_CAP], self.names)
        self.hits += 1
        if n == 0 or not re.fullmatch(r"(?:\[[a-z0-9]+ \d+\]\s*)+", clean.strip()):
            return self.names.of(kind, plain_text(value[:_SCAN_CAP]).strip())
        return clean.strip()

    def row(self, raw: Mapping[str, Any], caps: Mapping[str, int]) -> dict[str, str | None]:
        """The named text fields of one row. When an indicator spans two of them (a value split
        over fields), every field it touches is withheld whole."""
        values = {
            k: plain_text(raw[k][:_SCAN_CAP]) if isinstance(raw.get(k), str) else "" for k in caps
        }
        joined, bounds, at = "", {}, 0
        for k, v in values.items():
            bounds[k] = (at, at + len(v))
            joined += v
            at += len(v)
        withheld: set[str] = set()
        for s in find(joined):
            touched = [k for k, (a, b) in bounds.items() if a < s.end and s.start < b and b > a]
            if len(touched) > 1:
                withheld.update(touched)
        out: dict[str, str | None] = {}
        for k, cap in caps.items():
            if k in withheld:
                self.hits += 1
                out[k] = "[withheld]"
            else:
                out[k] = self.text(raw.get(k), cap)
        return out


def _doc(raw: str) -> Mapping[str, Any]:
    doc = json.loads(raw)
    if not isinstance(doc, Mapping):
        raise ValueError("not an object")
    return doc


def _rows(doc: Mapping[str, Any], key: str, ctx: _Ctx) -> list[Mapping[str, Any]]:
    rows = doc.get(key, [])
    if not isinstance(rows, list):
        raise ValueError(f"{key} is not a list")
    ctx.rows = max(ctx.rows, len(rows))
    return [r for r in rows if isinstance(r, Mapping)]


def _count_map(value: Any, ctx: _Ctx) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    out: dict[str, int] = {}
    for k, v in sorted(value.items(), key=lambda kv: -(kv[1] if type(kv[1]) is int else 0))[
        :MAX_ROWS
    ]:
        name, n = ctx.text(k, 60), ctx.num(v)
        if name and n is not None:
            out[name] = n
    return out


def _shown(rows: list[Any]) -> tuple[list[Any], int]:
    return rows[:MAX_ROWS], max(0, len(rows) - MAX_ROWS)


def _clean(d: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


# ----------------------------------------------------------------------------- the status server
def _queue_now(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    now = doc.get("now")
    if not isinstance(now, Mapping):
        raise ValueError("no counts")
    active = _rows(doc, "active", ctx)
    shown, more = _shown(active)
    age = doc.get("oldest_queued_age_seconds")
    return _clean({
        "now": {s: ctx.num(now.get(s)) or 0 for s in _NOW_STATES},
        "active": [_clean({"agent": ctx.text(r.get("agent"), 60), "state": ctx.text(r.get("state"), 30),
                           "count": ctx.num(r.get("count"))}) for r in shown],
        "more": more or None,
        "oldest_queued_age_seconds": age if type(age) in (int, float) and 0 <= age < 10**9 else None,
    })  # fmt: skip


def _running(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    shown, more = _shown(_rows(doc, "running", ctx))
    return _clean({
        "running": [_clean({
            "agent": ctx.text(r.get("agent"), 60), "state": ctx.text(r.get("state"), 30),
            "started": ctx.date(r.get("started")), "age_seconds": ctx.num(r.get("age_seconds")),
            "backend": ctx.text(r.get("backend"), 60), "attempts": ctx.num(r.get("attempts"))})
            for r in shown],
        "more": more or None,
        "truncated": doc.get("truncated") if type(doc.get("truncated")) is bool else None,
    })  # fmt: skip


def _failures(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    shown, more = _shown(_rows(doc, "failures", ctx))
    return _clean({
        "window_minutes": ctx.num(doc.get("window_minutes")), "total": ctx.num(doc.get("total")),
        "by_agent": _count_map(doc.get("by_agent"), ctx),
        "by_failure_class": _count_map(doc.get("by_failure_class"), ctx),
        "failures": [_clean({
            "agent": ctx.text(r.get("agent"), 60), "state": ctx.text(r.get("state"), 30),
            "finished": ctx.date(r.get("finished")),
            "failure_class": ctx.text(r.get("failure_class"), 60),
            "attempts": ctx.num(r.get("attempts"))}) for r in shown],
        "more": more or None,
        "truncated": doc.get("truncated") if type(doc.get("truncated")) is bool else None,
    })  # fmt: skip


# ----------------------------------------------------------------------------- the case server
def _cases(raw: str, ctx: _Ctx) -> dict[str, Any]:
    shown, more = _shown(_rows(_doc(raw), "cases", ctx))
    out = []
    for r in shown:
        t = ctx.row(r, {"name": _NAME_CAP, "state": 40, "owner": 60})
        out.append(_clean({"id": ctx.num(r.get("id")), "name": t["name"],
                           "open_date": ctx.date(r.get("open_date")),
                           "close_date": ctx.date(r.get("close_date")),
                           "state": t["state"], "owner": t["owner"]}))  # fmt: skip
    return _clean({"cases": out, "more": more or None})


def _iocs(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    rows = _rows(doc, "iocs", ctx)
    shown, more = _shown(rows)
    types: dict[str, int] = {}
    for r in rows:
        t = ctx.text(r.get("type"), 40) or "unknown"
        types[t] = types.get(t, 0) + 1
    out = []
    for r in shown:
        kind = (ctx.text(r.get("type"), 40) or "ioc").split()[0].lower()
        kind = kind if re.fullmatch(r"[a-z0-9-]{2,16}", kind) else "ioc"
        out.append(_clean({"id": ctx.num(r.get("id")), "type": ctx.text(r.get("type"), 40),
                           "value": ctx.indicator(r.get("value"), kind),
                           "tlp": ctx.text(r.get("tlp"), 20)}))  # fmt: skip
    ctx.hits += max(0, len(rows) - len(shown))  # the values not shown are indicator-bearing too
    return _clean({"case_id": ctx.num(doc.get("case_id")), "count": len(rows),
                   "by_type": _count_map(types, ctx), "iocs": out, "more": more or None})  # fmt: skip


def _assets(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    rows = _rows(doc, "assets", ctx)
    shown, more = _shown(rows)
    out = []
    for r in shown:
        t = ctx.row(r, {"type": 40, "compromise_status": 40})
        out.append(_clean({"id": ctx.num(r.get("id")),
                           "name": ctx.indicator(r.get("name"), "host"),
                           "address": ctx.indicator(r.get("ip"), "address"),
                           "type": t["type"], "compromise_status": t["compromise_status"]}))  # fmt: skip
    ctx.hits += max(0, len(rows) - len(shown))
    return _clean({"case_id": ctx.num(doc.get("case_id")), "count": len(rows), "assets": out,
                   "more": more or None})  # fmt: skip


def _timeline(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    rows = _rows(doc, "events", ctx)
    rows = sorted(rows, key=lambda r: ctx.date(r.get("date")) or "", reverse=True)
    shown, more = _shown(rows)
    return _clean({
        "case_id": ctx.num(doc.get("case_id")), "count": len(rows),
        "events": [_clean({"id": ctx.num(r.get("id")), "title": ctx.text(r.get("title")),
                           "date": ctx.date(r.get("date"))}) for r in shown],
        "more": more or None,
    })  # fmt: skip


def _notes(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    rows = _rows(doc, "notes", ctx)
    shown, more = _shown(rows)
    out = []
    for r in shown:
        t = ctx.row(r, {"title": _NAME_CAP, "directory": 60})
        out.append(_clean({"id": ctx.num(r.get("id")), "title": t["title"],
                           "directory": t["directory"]}))  # fmt: skip
    return _clean({"case_id": ctx.num(doc.get("case_id")), "count": len(rows), "notes": out,
                   "more": more or None})  # fmt: skip


def _note(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)
    t = ctx.row(doc, {"title": _NAME_CAP, "content": _NOTE_CAP})
    return _clean({"case_id": ctx.num(doc.get("case_id")), "id": ctx.num(doc.get("id")),
                   "title": t["title"], "content": t["content"]})  # fmt: skip


def _alert(raw: str, ctx: _Ctx) -> dict[str, Any]:
    doc = _doc(raw)

    def named(value: Any, key: str) -> Any:
        return value.get(key) if isinstance(value, Mapping) else value

    cases = doc.get("cases")
    t = ctx.row(
        {"title": doc.get("alert_title"), "severity": named(doc.get("severity"), "severity_name"),
         "status": named(doc.get("status"), "status_name"), "source": doc.get("alert_source"),
         "description": doc.get("alert_description")},
        {"title": _NAME_CAP, "severity": 40, "status": 40, "source": 60, "description": _NOTE_CAP},
    )  # fmt: skip
    for key in ("alert_iocs", "alert_assets"):
        if isinstance(doc.get(key), list):
            ctx.rows = max(ctx.rows, len(doc[key]))
            ctx.hits += len(doc[key])  # their values are never passed on
    return _clean({
        "id": ctx.num(doc.get("alert_id")), **t,
        "created": ctx.date(doc.get("alert_creation_time")),
        "case_ids": [c for c in cases if type(c) is int][:MAX_ROWS] if isinstance(cases, list) else None,
        "iocs": len(doc["alert_iocs"]) if isinstance(doc.get("alert_iocs"), list) else None,
        "assets": len(doc["alert_assets"]) if isinstance(doc.get("alert_assets"), list) else None,
    })  # fmt: skip


# ----------------------------------------------------------------------------- the vault server
_LABEL = re.compile(r"[A-Z][A-Z-]{1,40}")


def _age_words(seconds: int) -> str:
    """An age the voice can say: "under a minute", "5 minutes", "2 hours", "3 days"."""
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return "under a minute"


def _proposals(raw: str, ctx: _Ctx) -> dict[str, Any]:
    """Proposals waiting on the operator: title, type, severity, age in words, and whether an
    adjudication verdict exists (its label). The titles are agent-written text, so they pass the
    same screening as a case name; the file name, the status and the dates are not passed on."""
    doc = _doc(raw)
    rows = _rows(doc, "proposals", ctx)
    total = ctx.num(doc.get("total"))
    shown = rows[:MAX_ROWS]
    out = []
    for r in shown:
        t = ctx.row(r, {"title": _NAME_CAP, "type": 40, "severity": 20})
        label = r.get("verdict")
        label = label if isinstance(label, str) and _LABEL.fullmatch(label) else None
        age = ctx.num(r.get("age_s"))
        out.append(_clean({"title": t["title"], "type": t["type"], "severity": t["severity"],
                           "age": _age_words(age) if age is not None else None,
                           "validated": label is not None,
                           "verdict": label}))  # fmt: skip
    count = total if total is not None and total >= len(rows) else len(rows)
    return _clean({
        "count": count,
        "validated": sum(1 for r in rows if isinstance(r.get("verdict"), str)
                         and _LABEL.fullmatch(r["verdict"])),
        "proposals": out,
        "more": (count - len(out)) or None,
    })  # fmt: skip


#: a broker action name (manifest ``actions[].action``): manifest text, not an agent's
_ACTION_NAME = re.compile(r"[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+")
#: a kind-prefixed id (``svc:tasks``, ``profile:planner``): the kind is dropped
_KIND_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}:([a-z0-9][a-z0-9._-]{0,95})")


def _words(name: Any) -> Any:
    """A manifest action name said as words (``ticket.open`` -> ``ticket open``), so it is neither
    read as a domain nor withheld; anything else is left for the screening."""
    if isinstance(name, str) and _ACTION_NAME.fullmatch(name):
        return " ".join(name.replace("-", " ").split("."))
    return name


def _bare(value: Any) -> Any:
    """The id without its kind; a target is the asking agent's text, so it is still screened."""
    m = _KIND_ID.fullmatch(value) if isinstance(value, str) else None
    return m.group(1) if m else value


def _approvals(raw: str, ctx: _Ctx) -> dict[str, Any]:
    """Requests waiting for the operator's approval: the action, the agent that asked (its profile
    name), the target, the age in words and whether it is approved. Each is screened like a case
    name; the broker sends no params, digest or note. Proposals filed again for their verdict are a
    number only: they are in the proposals list already."""
    doc = _doc(raw)
    rows = _rows(doc, "approvals", ctx)
    out = []
    for r in rows[:MAX_ROWS]:
        r = {**r, "action": _words(r.get("action")), "actor": _bare(r.get("actor")),
             "target": _bare(r.get("target"))}  # fmt: skip
        t = ctx.row(r, {"action": 80, "actor": 64, "target": 80})
        age = ctx.num(r.get("age_s"))
        out.append(_clean({"action": t["action"], "agent": t["actor"], "target": t["target"],
                           "age": _age_words(age) if age is not None else None,
                           "approved": r.get("approved") is True}))  # fmt: skip
    total = ctx.num(doc.get("total"))
    count = total if total is not None and total >= len(rows) else len(rows)
    return _clean({"count": count, "approvals": out, "more": (count - len(out)) or None,
                   "proposals_ready_for_a_verdict": ctx.num(doc.get("proposals_on_page"))})  # fmt: skip


_SHAPES: dict[str, tuple[Callable[[str, _Ctx], dict[str, Any]], str | None]] = {
    "orch_queue_now": (_queue_now, "active"),
    "orch_running": (_running, "running"),
    "orch_recent_failures": (_failures, "failures"),
    "iris_list_cases": (_cases, "cases"),
    "iris_list_case_iocs": (_iocs, "iocs"),
    "iris_list_case_assets": (_assets, "assets"),
    "iris_list_case_timeline": (_timeline, "events"),
    "iris_list_case_notes": (_notes, "notes"),
    "iris_get_case_note": (_note, None),
    "iris_get_alert": (_alert, None),
    "list_proposals_waiting": (_proposals, "proposals"),
    "list_approvals_waiting": (_approvals, "approvals"),
}


def _dump(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True)


def reduce_tool(tool: str, raw: str) -> Reduction:
    """The reduced form of ``tool``'s answer ``raw``; raises when it is not the expected shape."""
    shape = _SHAPES.get(tool)
    if shape is None:
        raise ValueError("no reducer")
    ctx = _Ctx()
    obj = shape[0](raw, ctx)
    text = _dump(obj)
    list_key = shape[1] or next((k for k, v in obj.items() if isinstance(v, list)), None)
    while len(text.encode()) > MODEL_BYTES and list_key and obj.get(list_key):
        obj[list_key] = obj[list_key][:-1]
        obj["more"] = int(obj.get("more") or 0) + 1
        text = _dump(obj)
    if len(text.encode()) > MODEL_BYTES:  # a long value in a single object: cut, never overflow
        text = _dump({"cut": True, "text": text[: MODEL_BYTES // 2]})
    return Reduction(text, ctx.hits, ctx.rows)


def _make(tool: str) -> Reducer:
    return lambda raw: reduce_tool(tool, raw).text


#: tool name -> reducer. ``iris_list_alerts`` has a free-text argument, so it cannot be granted
#: (``dispatch`` refuses to start with it) and has no reducer here.
REDUCERS: dict[str, Reducer] = {tool: _make(tool) for tool in _SHAPES}
