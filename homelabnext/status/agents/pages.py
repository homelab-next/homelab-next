# SPDX-License-Identifier: Apache-2.0
"""The agent pages of the hub: server-rendered, no script, filters in the query string.

Summary tier (every viewer of the hub; its ceiling is ``clear``, so every row these pages and
exports show has been through its release transform, :mod:`homelabnext.status.release`: the
``agent-sessions-public`` and ``agent-events-public`` transforms keep the fields they list and
nothing else, for every viewer, the trusted front door's included):

=================== ===============================================================================
``/agents``          sessions with state badges; filter chips by runtime and state
``/agents/session``  one session (``?id=``): its facts and the timeline of its summary events
``/activity``        the event stream, newest first, refreshing every 15 s (a meta refresh, no
                     script); filters by runtime, outcome, kind, session; ``?event=`` opens the
                     inspector pane beside the list; ``/activity.csv`` and ``/activity.jsonl``
                     export the same selection (summary tier only)
``/agent-analytics`` counts by outcome, runtime, tool and day
=================== ===============================================================================

The summary pages read the store only through :class:`PublicActivity`, the shared read path
(ADR-0033 decision 6): every session and event it returns has been through its release
transform, so a page cannot forget the release.  :class:`SummaryPages` holds that reader and
nothing else; the raw :class:`ActivityStore` stays with :class:`AgentSite` for the private tier
and for ``status.json``'s ``agents`` block (the full document, released by
:func:`homelabnext.status.views.public_status`).  A ``project`` or ``model`` filter or count
appears only when the transform keeps that field (the shipped one withdraws both).

Private tier (only through the trusted front door, :mod:`.auth`; every view is access-logged):
``/private/sessions``, ``/private/session?id=``, ``/private/event?id=``, ``/private/access-log``.

Everything is rendered as escaped text: a prompt or a tool output is put in a ``<pre>`` after
``html.escape``, never interpreted as HTML or markdown, and nothing here sends detail content
anywhere but the authorized response.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import re
import threading
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .. import release
from ..render import _e, nav_html, shell_html
from ..views import AGENT_ROUTES
from . import memorypass
from .auth import AccessLog, Decision, authorize
from .board import BoardSite
from .config import FrontDoor
from .model import DETAIL_TEXT, SESSION_STATES, state_counts
from .store import ActivityStore

Response = tuple[int, str, bytes]
HTML = "text/html; charset=utf-8"
_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_SUMMARY_COLUMNS = (
    "time", "event_id", "session_id", "parent_session_id", "runtime", "surface", "host",
    "project", "model", "agent", "kind", "tool", "outcome", "tokens_in", "tokens_out", "cost_usd",
)  # fmt: skip
STREAM_LIMIT = 200
EXPORT_LIMIT = 10000
REFRESH_S = 15


def _q(query: str) -> dict[str, str]:
    """Single-valued, shape-checked query parameters (anything else is ignored)."""
    out = {}
    for k, vals in urllib.parse.parse_qs(query, keep_blank_values=False).items():
        if len(vals) == 1 and _VALUE_RE.match(vals[0]):
            out[k] = vals[0]
    return out


def _href(path: str, **params: str | None) -> str:
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v})
    return f"{path}?{q}" if q else path


def _badge(state: str) -> str:
    return f'<span class="s {_e(state)}">{_e(state)}</span>'


def _chips(path: str, current: Mapping[str, str], key: str, values: Sequence[str]) -> str:
    """Filter links for ``key``: one per value plus ``all``; the active one is bold."""
    if not values:
        return ""
    others = {k: v for k, v in current.items() if k not in (key, "event")}
    parts = [f'<span class="muted">{_e(key)}:</span> ']
    for v in ("", *values):
        label = v or "all"
        if current.get(key, "") == v:
            parts.append(f"<b>{_e(label)}</b>")
        else:
            parts.append(
                f'<a href="{_e(_href(path, **{**others, key: v or None}))}">{_e(label)}</a>'
            )
    return f'<div class="chips">{"".join(parts)}</div>'


def _table(head: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """``rows`` hold already-escaped cell HTML."""
    if not rows:
        return '<p class="muted">nothing to show</p>'
    th = "".join(f"<th>{_e(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def _n(v: Any) -> str:
    return "" if v is None else _e(v)


def _csv_cell(v: Any) -> str:
    """CSV value that a spreadsheet will not run as a formula."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


#: how long a derived read is reused while the store files are unchanged (store-clock seconds)
READ_MEMO_BUCKET_S = 5.0


class PublicActivity:
    """The summary tier as a public reader may see it: the one read path of the summary pages and
    exports (ADR-0033 decision 6).  Every session and event it returns has been through its
    release transform for the named ``view`` (``agent-sessions-public``,
    ``agent-events-public``), and a :class:`homelabnext.status.release.ReleaseError` is raised,
    never a raw row returned, when the release fails."""

    def __init__(self, store: ActivityStore, releases: release.Releases):
        self._store = store
        self._releases = releases
        self._memo: dict[Any, tuple[Any, Any]] = {}
        self._memo_lock = threading.Lock()

    def _memoized(self, key: Any, build: Callable[[], Any]) -> Any:
        """``build()`` reused while the store's files are unchanged inside one clock bucket, so a
        burst of page reads cannot each load, parse and release every stored event.  Each caller
        gets its own copy."""
        token = self._store.state_token(READ_MEMO_BUCKET_S)
        with self._memo_lock:
            hit = self._memo.get(key)
            if hit is not None and hit[0] == token:
                return copy.deepcopy(hit[1])
        value = build()
        with self._memo_lock:
            self._memo[key] = (token, value)
        return copy.deepcopy(value)

    def keeps(self, tid: str, view: str, field: str) -> bool:
        return self._releases.transform(tid, view).keeps(field)

    def shown(self, tid: str, view: str, fields: str | tuple[str, ...]) -> bool:
        """Whether a column over ``fields`` has anything to show after the release."""
        names = (fields,) if isinstance(fields, str) else fields
        return any(self.keeps(tid, view, f) for f in names)

    def _event_rows(self, view: str, rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        return [self._releases.release(release.EVENTS_PUBLIC, view, e) for e in rows]

    def _session_rows(self, view: str, rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        return [self._releases.release(release.SESSIONS_PUBLIC, view, s) for s in rows]

    def sessions(self, view: str) -> list[dict[str, Any]]:
        """Every derived session, released for ``view``."""
        return self._memoized(
            ("sessions", view), lambda: self._session_rows(view, self._store.sessions())
        )

    def session(self, view: str, session_id: str) -> dict[str, Any] | None:
        """One derived session, released for ``view``; None when there is none (looked up in the
        memoized session list, not by deriving every session again)."""
        for s in self.sessions(view):
            if s.get("session_id") == session_id:
                return s
        return None

    def events(
        self,
        view: str,
        *,
        session: str | None = None,
        runtime: str | None = None,
        outcome: str | None = None,
        kind: str | None = None,
        limit: int | None = STREAM_LIMIT,
        oldest_first: bool = False,
    ) -> list[dict[str, Any]]:
        """Summary events, newest first (``oldest_first`` for a timeline), filtered, released."""
        if session is not None and not release.check_value("slug", session):
            # a public viewer selects by the id as released: a raw id the release would withhold
            # matches nothing, so an empty answer cannot confirm that such an id exists
            return []
        if limit is None and not (session or runtime or outcome or kind):
            return self._memoized(
                ("events", view, oldest_first),
                lambda: self._event_rows(
                    view, self._store.events(limit=None, oldest_first=oldest_first)
                ),
            )
        rows = self._store.events(
            session=session, runtime=runtime, outcome=outcome, kind=kind, limit=limit,
            oldest_first=oldest_first,
        )  # fmt: skip
        return self._event_rows(view, rows)

    def event(self, view: str, event_id: str) -> dict[str, Any] | None:
        """One summary event, released for ``view``; None when there is none."""
        raw = self._store.event(event_id)
        return None if raw is None else self._event_rows(view, [raw])[0]


def _shell(doc, title, main, decision, *, refresh=False) -> Response:
    nav = nav_html(doc, live=True, private=decision.allowed)
    html = shell_html(
        doc,
        title,
        main,
        nav=nav,
        refresh_s=REFRESH_S if refresh else None,
        app=decision.allowed,
    )
    return 200, HTML, html.encode("utf-8")


class SummaryPages:
    """The summary pages and exports.  They hold a :class:`PublicActivity` and no store, so
    every row they show has been released (fail closed: a failed release is ``500``)."""

    #: the routes served here: released routes of the hub, declared once in views
    ROUTES = AGENT_ROUTES

    def __init__(self, public: PublicActivity, memory_passes: str | None = None):
        self.public = public
        self.memory_passes = memory_passes

    def handle(
        self, route: str, q: Mapping[str, str], doc: Mapping[str, Any], decision: Decision
    ) -> Response | None:
        if route not in self.ROUTES:
            return None
        pages = {
            "/agents": self._sessions,
            "/agents/session": self._session,
            "/activity": self._activity,
            "/agent-analytics": self._analytics,
        }
        try:  # every summary page and export goes through its release transform (fail closed)
            if route in pages:
                return pages[route](q, doc, decision)
            if route in ("/activity.csv", "/activity.jsonl"):
                return self._export(route.rsplit(".", 1)[1], q)
        except release.ReleaseError:
            return 500, "text/plain; charset=utf-8", b"withdrawn: release failed\n"
        return None

    def _sessions(self, q, doc, decision) -> Response:
        all_rows = self.public.sessions("agents")
        rows = [  # after the release: a filter on a withdrawn field matches nothing
            s
            for s in all_rows
            if all(s.get(k) == q[k] for k in ("runtime", "state", "project") if k in q)
        ]
        counts = state_counts(all_rows)
        head = " ".join(f"{_badge(st)} {counts[st]}" for st in SESSION_STATES)
        chips = (
            _chips("/agents", q, "state", [s for s in SESSION_STATES if counts[s]])
            + _chips(
                "/agents", q, "runtime", sorted({s["runtime"] for s in all_rows if s["runtime"]})
            )
            + _chips(
                "/agents", q, "project",
                sorted({s["project"] for s in all_rows if s.get("project")}),
            )
        )  # fmt: skip
        cols = [
            ("State", "state", lambda s: _badge(s["state"])),
            ("Session", "session_id",
             lambda s: f'<a href="{_e(_href("/agents/session", id=s["session_id"]))}"><code>'
             f"{_e(s['session_id'])}</code></a>"),
            ("Runtime", "runtime",
             lambda s: _n(s.get("runtime")) + (f" ({_e(s['surface'])})" if s.get("surface") else "")),
            ("Where", ("host", "project"),
             lambda s: _e("/".join(x for x in (s.get("host"), s.get("project")) if x))),
            ("Model", "model", lambda s: _n(s.get("model"))),
            ("Agent", "agent", lambda s: _n(s.get("agent"))),
            ("Parent", "parent_session_id", lambda s: _n(s.get("parent_session_id"))),
            ("Last tool", "last_tool", lambda s: _n(s.get("last_tool"))),
            ("Tools", "tool_calls", lambda s: _n(s.get("tool_calls"))),
            ("Denied", "denials", lambda s: _n(s.get("denials"))),
            ("Approvals", "approvals", lambda s: _n(s.get("approvals"))),
            ("Tokens", ("tokens_in", "tokens_out"),
             lambda s: _e(f"{s.get('tokens_in') or 0}/{s.get('tokens_out') or 0}")
             if s.get("tokens_in") or s.get("tokens_out") else ""),
            ("Cost", "cost_usd", lambda s: _n(s.get("cost_usd"))),
            ("Last event", "last_seen", lambda s: _n(s.get("last_seen"))),
            ("Idle", "idle_s", lambda s: _e(f"{s['idle_s']}s") if s.get("idle_s") is not None else ""),
        ]  # fmt: skip
        cols = [c for c in cols if self.public.shown(release.SESSIONS_PUBLIC, "agents", c[1])]
        table = _table(
            [h for h, _, _ in cols], [tuple(cell(s) for _, _, cell in cols) for s in rows]
        )
        main = f"<h2>Agents</h2><p>{head}</p>{chips}{table}"
        if self.memory_passes and decision.allowed:  # red: never on the page anyone may open
            main += memorypass.section(self.memory_passes)
        return _shell(doc, "Agents", main, decision, refresh=True)

    def _session(self, q, doc, decision) -> Response:
        sid = q.get("id")
        events = (
            self.public.events("agents", session=sid, limit=None, oldest_first=True) if sid else []
        )
        s = self.public.session("agents", sid) if events else None
        if not events or s is None:
            return 404, HTML, b"unknown session\n"
        facts = "".join(
            f"<dt>{_e(k)}</dt><dd>{_n(s.get(k))}</dd>"
            for k in ("state", "runtime", "surface", "host", "project", "model", "agent",
                      "parent_session_id", "first_seen", "last_seen", "tool_calls", "denials",
                      "approvals", "errors", "tokens_in", "tokens_out", "cost_usd",
                      "stuck_after_s")
            if self.public.keeps(release.SESSIONS_PUBLIC, "agents", k)
        )  # fmt: skip
        link = ""
        if decision.allowed:
            href = _href("/private/session", id=sid)
            link = f'<p class="private"><a href="{_e(href)}">Private detail of this session</a></p>'
        rows = [
            (
                _n(e["time"]), _n(e["kind"]), _n(e.get("tool")), _n(e.get("outcome")),
                _e(f"{e.get('tokens_in', '')}/{e.get('tokens_out', '')}")
                if e.get("tokens_in") or e.get("tokens_out") else "",
                f'<a href="{_e(_href("/activity", session=s["session_id"], event=e["event_id"]))}">'
                f"<code>{_e(e['event_id'])}</code></a>",
            )
            for e in events
        ]  # fmt: skip
        main = (
            f"<h2>Session <code>{_e(s['session_id'])}</code> {_badge(s['state'])}</h2>"
            f'<div class="pane"><dl>{facts}</dl></div>{link}<h3>Timeline</h3>'
            + _table(("Time", "Kind", "Tool", "Outcome", "Tokens", "Event"), rows)
        )
        return _shell(doc, f"Session {s['session_id']}", main, decision)

    def _selection(self, view: str, q: Mapping[str, str], limit: int) -> list[dict[str, Any]]:
        return self.public.events(
            view,
            session=q.get("session"),
            runtime=q.get("runtime"),
            outcome=q.get("outcome"),
            kind=q.get("kind"),
            limit=limit,
        )

    def _activity(self, q, doc, decision) -> Response:
        events = self._selection("activity", q, STREAM_LIMIT)
        recent = self.public.events("activity", limit=2000)
        chips = "".join(
            _chips("/activity", q, key, sorted({e[key] for e in recent if e.get(key)}))
            for key in ("runtime", "outcome", "kind")
        )
        if q.get("session"):  # shown only as a released session id would be (the value checks)
            shown = q["session"] if release.check_value("slug", q["session"]) else None
            chips += _chips("/activity", q, "session", [shown or release.PLACEHOLDER])
        filters = {k: q.get(k) for k in ("runtime", "outcome", "kind", "session")}
        exports = (
            f'<p class="muted">export: <a href="{_e(_href("/activity.csv", **filters))}">CSV</a> '
            f'&middot; <a href="{_e(_href("/activity.jsonl", **filters))}">JSONL</a> '
            f"(summary tier, newest {EXPORT_LIMIT})</p>"
        )
        rows = [
            (
                _n(e["time"]),
                _n(e["runtime"]),
                f'<a href="{_e(_href("/agents/session", id=e["session_id"]))}">'
                f"<code>{_e(e['session_id'][:12])}</code></a>",
                _n(e["kind"]),
                _n(e.get("tool")),
                _n(e.get("outcome")),
                f'<a href="{_e(_href("/activity", **filters, event=e["event_id"]))}">inspect</a>',
            )
            for e in events
        ]
        listing = _table(("Time", "Runtime", "Session", "Kind", "Tool", "Outcome", ""), rows)
        selected = self.public.event("activity", q["event"]) if q.get("event") else None
        if selected:
            dl = "".join(f"<dt>{_e(k)}</dt><dd>{_n(v)}</dd>" for k, v in sorted(selected.items()))
            extra = ""
            if decision.allowed and selected.get("has_detail"):
                href = _href("/private/event", id=selected["event_id"])
                extra = f'<p class="private"><a href="{_e(href)}">Private detail</a></p>'
            inspector = f'<div class="pane"><h3>Event</h3><dl>{dl}</dl>{extra}</div>'
        else:
            inspector = '<div class="pane muted">Pick an event to inspect it.</div>'
        main = (
            f"<h2>Activity</h2>{chips}{exports}"
            f'<div class="split"><div>{listing}</div>{inspector}</div>'
        )
        return _shell(doc, "Activity", main, decision, refresh=not selected)

    def _export(self, fmt: str, q: Mapping[str, str]) -> Response:
        export = f"activity.{fmt}"
        events = self._selection(export, q, EXPORT_LIMIT)
        if fmt == "jsonl":
            body = "".join(json.dumps(e, sort_keys=True) + "\n" for e in events)
            return 200, "application/x-ndjson; charset=utf-8", body.encode("utf-8")
        columns = [
            c for c in _SUMMARY_COLUMNS if self.public.keeps(release.EVENTS_PUBLIC, export, c)
        ]
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(columns)
        for e in events:
            w.writerow([_csv_cell(e.get(c)) for c in columns])
        return 200, "text/csv; charset=utf-8", buf.getvalue().encode("utf-8")

    def _analytics(self, q, doc, decision) -> Response:
        events = self.public.events("agent-analytics", limit=None)

        def counts(title: str, key: Callable[[Mapping[str, Any]], Any], top: int = 25) -> str:
            c = Counter(k for k in map(key, events) if k)
            rows = [(_e(k), _e(n)) for k, n in c.most_common(top)]
            return f"<h3>{_e(title)}</h3>" + _table((title.split()[-1], "Events"), rows)

        days: dict[str, Counter] = {}
        for e in events:
            days.setdefault(e["time"][:10], Counter())[e.get("outcome") or "none"] += 1
        outcomes = ("success", "error", "denied", "pending", "approved", "info", "none")
        day_rows = [
            (_e(d), *(_e(days[d][o]) for o in outcomes), _e(sum(days[d].values())))
            for d in sorted(days, reverse=True)[:30]
        ]
        sessions = self.public.sessions("agent-analytics")
        st = state_counts(sessions)
        by = [("By outcome", "outcome"), ("By runtime", "runtime"), ("By model", "model"),
              ("By tool", "tool")]  # fmt: skip
        main = (
            "<h2>Agent analytics</h2>"
            f"<p>{len(events)} events in {len(sessions)} sessions &middot; "
            + " ".join(f"{_badge(k)} {v}" for k, v in st.items())
            + "</p>"
            + "".join(
                counts(title, lambda e, k=k: e.get(k))
                for title, k in by
                if self.public.keeps(release.EVENTS_PUBLIC, "agent-analytics", k)
            )
            + "<h3>By day</h3>"
            + _table(("Day", *outcomes, "Total"), day_rows)
        )
        return _shell(doc, "Agent analytics", main, decision)


class AgentSite:
    """The agent routes of ``hnx status serve`` over one :class:`ActivityStore`: the summary
    pages through :class:`SummaryPages` (released rows only), the private tier over the store."""

    def __init__(
        self,
        store: ActivityStore,
        *,
        front_door: FrontDoor | None = None,
        clock: Callable[[], float] = time.time,
        releases: release.Releases | None = None,
        memory_passes: str | None = None,
    ):
        self.store = store  # raw rows: the private tier and summary() only
        self.front_door = front_door
        self.clock = clock
        self.releases = release.registry() if releases is None else releases
        self.public = PublicActivity(store, self.releases)
        self.pages = SummaryPages(self.public, memory_passes)
        self.access_log = AccessLog(front_door.access_log, clock=clock) if front_door else None
        self.board = BoardSite(store, clock=clock)  # served by serve.py behind the front door

    def authorize(self, client: str | None, headers: Any) -> Decision:
        return authorize(self.front_door, client, headers)

    def summary(self, now: float | None = None) -> dict[str, Any]:
        """``status.json``'s ``agents`` block: sessions (summary tier) and counts by state.  The
        full document's, which :func:`homelabnext.status.views.public_status` releases."""
        sessions = self.store.sessions(now)
        return {"sessions": sessions, "counts": state_counts(sessions)}

    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], client: str | None, headers: Any
    ) -> Response | None:
        """The response for an agent route, or None when ``route`` is not one."""
        q = _q(query)
        if route.startswith("/private/") or route == "/private":
            return self._private(route, q, doc, client, headers)
        return self.pages.handle(route, q, doc, self.authorize(client, headers))

    def _page(self, doc, title, main, decision, *, refresh=False) -> Response:
        return _shell(doc, title, main, decision, refresh=refresh)

    # ---------------------------------------------------------------- private tier
    def _private(self, route, q, doc, client, headers) -> Response:
        decision = self.authorize(client, headers)
        if not decision.allowed or self.access_log is None:
            return 403, "text/plain; charset=utf-8", b"forbidden: private view\n"
        user = decision.user or ""
        if route == "/private/sessions":
            self.access_log.append(user, "sessions")
            rows = [
                (
                    _badge(s["state"]),
                    f'<a href="{_e(_href("/private/session", id=s["session_id"]))}">'
                    f"<code>{_e(s['session_id'])}</code></a>",
                    _n(s["runtime"]), _n(s["project"]), _n(s["last_seen"]),
                )
                for s in self.store.sessions()
            ]  # fmt: skip
            main = '<h2 class="private">Private: sessions</h2>' + _table(
                ("State", "Session", "Runtime", "Project", "Last event"), rows
            )
            return self._page(doc, "Private sessions", main, decision)
        if route == "/private/session" and q.get("id"):
            sid = q["id"]
            events = self.store.events(session=sid, limit=None, oldest_first=True)
            if not events:
                return 404, HTML, b"unknown session\n"
            self.access_log.append(user, "session", session=sid)
            details = self.store.details(sid)
            blocks = "".join(self._event_block(e, details.get(e["event_id"])) for e in events)
            main = f'<h2 class="private">Private: session <code>{_e(sid)}</code></h2>{blocks}'
            return self._page(doc, f"Private session {sid}", main, decision)
        if route == "/private/event" and q.get("id"):
            ev = self.store.event(q["id"])
            if ev is None:
                return 404, HTML, b"unknown event\n"
            self.access_log.append(user, "event", session=ev["session_id"], event=ev["event_id"])
            main = '<h2 class="private">Private: event</h2>' + self._event_block(
                ev, self.store.detail(ev["event_id"])
            )
            return self._page(doc, "Private event", main, decision)
        if route == "/private/access-log":
            self.access_log.append(user, "access-log")
            rows = [
                (_n(a.get("at")), _n(a.get("user")), _n(a.get("view")), _n(a.get("session")),
                 _n(a.get("event")), _n(a.get("request")),
                 _e(" ".join(str(a[k]) for k in ("outcome", "reason") if a.get(k))))
                for a in self.access_log.entries()
            ]  # fmt: skip
            main = '<h2 class="private">Private: access log</h2>' + _table(
                ("When", "Who", "View", "Session", "Event", "Request", "Outcome"), rows
            )
            return self._page(doc, "Private access log", main, decision)
        return 404, HTML, b"not found\n"

    @staticmethod
    def _event_block(ev: Mapping[str, Any], detail: Mapping[str, Any] | None) -> str:
        head = " ".join(
            _e(x) for x in (ev["time"], ev["kind"], ev.get("tool"), ev.get("outcome")) if x
        )
        parts = [f'<div class="pane"><h3>{head}</h3>']
        if not detail:
            parts.append('<p class="muted">no detail recorded</p>')
        else:
            for k in DETAIL_TEXT:
                if detail.get(k):
                    parts.append(f"<h4>{_e(k)}</h4><pre>{_e(detail[k])}</pre>")
            appr = detail.get("approval") or {}
            if appr:
                parts.append(f"<h4>approval: {_n(appr.get('decision'))}</h4>")
                if appr.get("payload"):
                    parts.append(f"<pre>{_e(appr['payload'])}</pre>")
            notes = []
            if detail.get("truncated"):
                notes.append("truncated: " + ", ".join(detail["truncated"]))
            red = {k: v for k, v in (detail.get("redactions") or {}).items() if v}
            if red:
                notes.append("redacted: " + ", ".join(f"{k} x{v}" for k, v in sorted(red.items())))
            if notes:
                parts.append(f'<p class="muted">{_e("; ".join(notes))}</p>')
        parts.append("</div>")
        return "".join(parts)
