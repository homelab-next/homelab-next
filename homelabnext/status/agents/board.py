# SPDX-License-Identifier: Apache-2.0
"""The agent board's data (ADR-0067): the activity store's summary tier, answered in the JSON shape
the board's page draws (``RunInfo``, ``LaneInfo``, ``Agent``, ``Event``, the shape of wave-factory's
viewer, MIT or Apache-2.0; no code of it is here).

``GET /board/runs.json``
    a list of ``RunInfo``: ``now`` (everything heard in the last :data:`NOW_WINDOW_S`), then one
    run per workflow run (``w:<run>``) and one per session outside a workflow (``s:<session>``,
    with its subagents), newest first, at most :data:`MAX_RUNS`.
``GET /board/events.json?run=<id>&after=<cursor>``
    the run, all its agents, and its events that arrived after ``cursor`` (``0``: from the start),
    at most :data:`MAX_EVENTS` in one answer; ``next`` is the cursor for the next request and
    ``more`` says whether it is worth asking at once.  ``404`` for a run that is not there,
    ``400`` for a parameter that is not one.

Only the summary tier is read: this module never asks the store for a detail record, so no prompt,
command, input or output can be in an answer.  Every value is data in JSON, never markup.  States
are the hub's own (:data:`~homelabnext.status.agents.model.SESSION_STATES`).  What nobody reported
is ``"not reported"`` (a string field) or ``null`` (a number), never a guess and never ``0``.

The caller (:mod:`homelabnext.status.serve`) has judged the request at the front door: the routes
are withheld (:data:`~homelabnext.status.views.BOARD_ROUTES`)."""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from ..model import parse_iso
from .model import SESSION_SEVERITY, derive_sessions
from .store import ActivityStore

RUNS = "/board/runs.json"
EVENTS = "/board/events.json"
NOW = "now"
NOT_REPORTED = "not reported"
NOW_WINDOW_S = 6 * 3600
#: the newest events an answer is built from; older ones are not on the board
SCAN_LIMIT = 50_000
MAX_RUNS = 100
MAX_LANES = 24
MAX_AGENTS = 200
MAX_EVENTS = 2000
_JSON = "application/json"
_CURSOR = re.compile(r"[0-9]{1,18}")
_RUN = re.compile(r"now|w:[A-Za-z0-9][A-Za-z0-9._:-]{0,63}|s:[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

#: tool name -> (event kind, board part, phrase).  Exact names only; a name that is not here is
#: shown by its name alone, with no part, so nothing is guessed about what it touches
_TOOLS: dict[str, tuple[str, str, str]] = {
    **dict.fromkeys(
        ("Read", "Glob", "Grep", "LS", "NotebookRead"), ("read", "m:files", "act.reads_files")
    ),
    **dict.fromkeys(
        ("Edit", "MultiEdit", "Write", "NotebookEdit", "apply_patch"),
        ("write", "m:files", "act.tool"),
    ),
    **dict.fromkeys(("Bash", "shell", "exec_command"), ("app", "m:shell", "act.shell")),
    "WebFetch": ("web", "m:web", "act.tool"),
    "WebSearch": ("web", "m:web", "act.web_search"),
    **dict.fromkeys(("Agent", "Task"), ("msg", "", "act.starts_helper")),
}
_BROKER_PREFIX = "mcp__broker__"


def _say(key: str, **args: str) -> dict[str, Any]:
    return {"key": key, "args": args} if args else {"key": key}


def wave_event(ev: Mapping[str, Any]) -> dict[str, Any] | None:
    """One summary event as a board event; None for one the board does not show."""
    kind, outcome, tool = ev["kind"], ev.get("outcome"), ev.get("tool")
    out: dict[str, Any] = {
        "t": int(parse_iso(ev["time"]) * 1000),
        "who": ev["session_id"],
        "kind": "msg",
        "dir": "out",
        "target": "",
        "detail": "",
        "size": 0,
        "call": "",
    }
    if kind in ("tool_start", "tool_end"):
        name = tool or NOT_REPORTED
        known = _TOOLS.get(name)
        if known is None:
            part = "m:broker" if name.startswith(_BROKER_PREFIX) else ""
            known = ("other", part, "act.tool")
        out["kind"], out["target"], key = known
        out["say"] = _say(key, **({"name": name} if key == "act.tool" else {}))
        # the summary carries no call id: a result is paired with its call by the tool's name
        out["call"] = name
        if kind == "tool_end":
            out["dir"] = "back"
            if outcome in ("success", "error", "denied"):
                out["ok"] = outcome == "success"
    elif kind in ("session_start", "prompt"):
        out.update(dir="back", say=_say("act.item"))
    elif kind == "stop":
        out["say"] = _say("out.waiting")
    elif kind in ("session_end", "subagent_stop"):
        out["say"] = _say("out.done")
    elif kind in ("notification", "approval_request"):
        out.update(kind="wait", target="owner", say=_say("act.asks_owner"), call="approval")
    elif kind == "approval_response":
        out.update(kind="wait", dir="back", target="owner", say=_say("out.working"))
        out["call"] = "approval"
    elif kind == "error":
        out.update(dir="back", ok=False, say=_say("out.errored"))
    else:  # heartbeat, usage: they keep a session alive and count; there is nothing to draw
        return None
    return out


def _sessions(events: list[dict[str, Any]], now: float, store: ActivityStore) -> dict[str, dict]:
    """session_id -> the hub's session row (:func:`derive_sessions`) plus what the board adds:
    ``engine``, ``workflow`` (the newest of each), ``root`` and ``run``/``lane`` (its own, else
    the nearest parent's)."""
    rows = {r["session_id"]: r for r in derive_sessions(events, now, store.thresholds)}
    for r in rows.values():
        r.update(engine=None, workflow=None, costed=False)
    for ev in sorted(events, key=lambda e: (parse_iso(e["time"]), e["event_id"])):
        r = rows[ev["session_id"]]
        for k in ("engine", "workflow"):
            if ev.get(k):
                r[k] = ev[k]
        if "tokens_in" in ev or "tokens_out" in ev:
            r["costed"] = True
    for sid, r in rows.items():
        seen, at, inherited = {sid}, sid, r["workflow"]
        while (up := (rows.get(at) or {}).get("parent_session_id")) and up not in seen:
            seen.add(up)
            at = up
            if inherited is None and up in rows:
                inherited = rows[up]["workflow"]
        r["root"] = at
        r["run"] = inherited["run"] if inherited else None
        r["lane"] = inherited.get("lane") if inherited else None
    return rows


def _lane(row: Mapping[str, Any], rows: Mapping[str, dict], run: str) -> tuple[str, str]:
    """``(lane id, title)`` of a session on the board of ``run``."""
    root = row["root"]
    host = (rows.get(root) or {}).get("host") or row.get("host") or f"host {NOT_REPORTED}"
    alone = (f"s:{root}", f"{host} · {root[:8]}")
    if row["run"] is None:
        return alone
    if run == NOW:  # lanes of different runs share this board
        lane, title = (row["lane"], row["lane"]) if row["lane"] else alone
        return f"w:{row['run']}/{lane}", f"{row['run']} · {title}"
    return (row["lane"], row["lane"]) if row["lane"] else alone


def _members(rows: Mapping[str, dict], run: str, now: float) -> list[dict]:
    if run == NOW:
        recent = [r for r in rows.values() if now - parse_iso(r["last_seen"]) <= NOW_WINDOW_S]
        ids = {r["session_id"] for r in recent}
        # a parent that only waits for its subagent is still part of the picture
        ids |= {r["root"] for r in recent if r["root"] in rows}
        return [rows[i] for i in ids]
    kind, _, name = run.partition(":")
    if kind == "w":
        return [r for r in rows.values() if r["run"] == name]
    return [r for r in rows.values() if r["run"] is None and r["root"] == name]


def _state(states: list[str]) -> str:
    if "working" in states:
        return "working"
    return max(states, key=SESSION_SEVERITY.__getitem__, default="done")


def _board(rows: Mapping[str, dict], run: str, now: float) -> tuple[dict, list[dict], bool]:
    """``(RunInfo, agents, cut)``; ``cut`` when lanes or agents were left out for the caps."""
    members = sorted(_members(rows, run, now), key=lambda r: r["last_seen"], reverse=True)
    lanes: dict[str, str] = {}
    kept = []
    for r in members:  # the most recently heard first: they are the ones kept
        lane, title = _lane(r, rows, run)
        if len(kept) >= MAX_AGENTS or (lane not in lanes and len(lanes) >= MAX_LANES):
            continue
        lanes[lane] = title
        kept.append((r, lane))
    kept.sort(key=lambda p: (p[0]["first_seen"], p[0]["session_id"]))
    agents = []
    for r, lane in kept:
        wf = r["workflow"] or {}
        agents.append(
            {
                "id": r["session_id"],
                "label": r["agent"] or r["runtime"],
                "role": wf.get("role", ""),
                "lens": wf.get("lens", ""),
                "lane": lane,
                "post": False,
                "retry": False,
                "phase": wf.get("phase", ""),
                "model": r["model"] or NOT_REPORTED,
                "engine": r["engine"] or NOT_REPORTED,
                "runtime": r["runtime"],
                "host": r["host"] or NOT_REPORTED,
                "parent": r["parent_session_id"] or "",
                "start": int(parse_iso(r["first_seen"]) * 1000),
                "end": int(parse_iso(r["last_seen"]) * 1000),
                "state": r["state"],
                "outcome": _say(f"out.{r['state']}"),
                "tools": r["tool_calls"],
                "earlier": False,
                "context": None,
                "context_at": [],
                "compacted": [],
            }
        )
    order = list(dict.fromkeys(a["lane"] for a in agents))
    states = [a["state"] for a in agents]
    tokens = [r["tokens_in"] + r["tokens_out"] for r, _ in kept if r["costed"]]
    info = {
        "id": run,
        "wave": run.partition(":")[2] if run.startswith("w:") else "",
        "goal": "",
        "size": "",
        "status": _state(states),
        "start": min((a["start"] for a in agents), default=0),
        "end": max((a["end"] for a in agents), default=0),
        "phases": list(dict.fromkeys(a["phase"] for a in agents if a["phase"])),
        "lanes": [{"id": i, "title": lanes[i], "after": ""} for i in order],
        "integrator": "",
        "lenses": sorted({a["lens"] for a in agents if a["lens"]}),
        "tokens": sum(tokens) if tokens else None,
        "context_full": None,
        "live": any(s in ("working", "waiting") for s in states),
    }
    if not info["wave"]:
        info["wave"] = info["lanes"][0]["title"] if run.startswith("s:") and order else NOW
    return info, agents, len(kept) < len(members)


class BoardSite:
    """The two data routes over one activity store."""

    def __init__(self, store: ActivityStore, *, clock: Callable[[], float] = time.time):
        self.store = store
        self.clock = clock
        self._lock = threading.Lock()
        self._memo: tuple[Any, list[tuple[int, dict[str, Any]]]] | None = None

    def _numbered(self) -> list[tuple[int, dict[str, Any]]]:
        """The store's newest events, read again only when the store changed (a board that is
        polled does not parse every event at each poll).  Read only: never changed by a caller."""
        with self._lock:
            token = self.store.state_token()
            if self._memo is None or self._memo[0] != token:
                self._memo = (token, self.store.numbered_events(limit=SCAN_LIMIT))
            return self._memo[1]

    def handle(self, route: str, query: str) -> tuple[int, str, bytes, dict[str, str]] | None:
        """The answer for :data:`RUNS` or :data:`EVENTS`, or None for another route."""
        if route == RUNS:
            return self._reply(200, self.runs())
        if route != EVENTS:
            return None
        try:
            q = urllib.parse.parse_qs(query, keep_blank_values=True, max_num_fields=8)
        except ValueError:
            return self._reply(400, {"error": "too many parameters"})
        run, after = q.get("run", []), q.get("after", ["0"])
        if len(run) != 1 or not _RUN.fullmatch(run[0]):
            return self._reply(400, {"error": "run: one run id from /board/runs.json"})
        if len(after) != 1 or not _CURSOR.fullmatch(after[0]):
            return self._reply(400, {"error": "after: the number a previous answer gave as next"})
        said = self.events(run[0], int(after[0]))
        if said is None:
            return self._reply(404, {"error": "unknown run"})
        return self._reply(200, said)

    @staticmethod
    def _reply(code: int, doc: Any) -> tuple[int, str, bytes, dict[str, str]]:
        body = json.dumps(doc, allow_nan=False).encode("utf-8")
        return code, _JSON, body, {"Cache-Control": "no-store"}

    def runs(self) -> list[dict[str, Any]]:
        now = self.clock()
        rows = _sessions([e for _, e in self._numbered()], now, self.store)
        ids = dict.fromkeys(
            f"w:{r['run']}" if r["run"] is not None else f"s:{r['root']}"
            for r in sorted(rows.values(), key=lambda r: r["last_seen"], reverse=True)
        )
        found = [_board(rows, i, now)[0] for i in list(ids)[: MAX_RUNS - 1]]
        found.sort(key=lambda r: (-r["start"], r["id"]))
        return [_board(rows, NOW, now)[0], *found]

    def events(self, run: str, after: int = 0) -> dict[str, Any] | None:
        """One run's answer, or None when no event of it is on the board (``now`` always is)."""
        now = self.clock()
        numbered = self._numbered()
        rows = _sessions([e for _, e in numbered], now, self.store)
        info, agents, cut = _board(rows, run, now)
        if not agents and run != NOW:
            return None
        newest = numbered[-1][0] if numbered else 0
        reset = after > newest  # the store began again: the cursor means nothing any more
        if reset:
            after = 0
        wanted = {a["id"] for a in agents}
        events: list[dict[str, Any]] = []
        cursor, more = after, False
        for n, ev in numbered:
            if n <= after:
                continue
            if len(events) >= MAX_EVENTS:
                more = True
                break
            cursor = n
            if ev["session_id"] in wanted and (shown := wave_event(ev)):
                events.append(shown)
        events.sort(key=lambda e: e["t"])  # stable: arrival order within one second
        return {
            "run": info,
            "agents": agents,
            "events": events,
            "from": info["start"],
            "to": int(now * 1000) if info["live"] else info["end"],
            "skipped": 0,
            "noticed": [],
            "notes": [],
            "next": cursor,
            "more": more,
            "reset": reset,
            "truncated": cut or len(numbered) >= SCAN_LIMIT,
        }
