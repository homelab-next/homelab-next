# SPDX-License-Identifier: Apache-2.0
"""The lab map: every machine in a fixed place around a circle, with one light (docs/status.md,
"Lab map page").

Signed in and read only: no form, no button, no script; it reloads itself.  The machines and their
places are the site's own file (``schemas/status/lab_map``, ``--lab-map``); what is wrong is what
the signed-in home page reads (:meth:`.hud.HudSite.context`), and which machine a reading is about
is worked out by :mod:`.lab_map_places`.

The rules of a light.  Red is ``fail``, yellow is ``warn``.  ``unknown``, ``stale`` and a machine
nothing measures are a dashed question mark, never the look of a healthy machine.  A warning
outranks the question mark: a machine with both shows the warning.  Every light has its own shape.  Nothing is dropped: each reading stands
on a machine or under "Whole lab", and the page says both counts.

With ``agent_cards`` in the layout the page also shows the scheduled agents (:mod:`.lab_map_agents`),
and with ``session_cards`` the working sessions (:mod:`.lab_map_sessions`).  The hub's start page
(:mod:`.start_page`) draws this map with problem cards over it.
"""

from __future__ import annotations

import base64
import hashlib
import math
import sys
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyLoader
from homelabnext.registry.model import Registry

from . import lab_map_agents as AG
from . import lab_map_sessions as SL
from . import webapp
from .clocktime import LocalClock
from .hud import HudSite
from .hud_words import esc
from .lab_map_places import Places
from .model import iso, parse_iso, schema_problems
from .products import ALERTS_BUILTIN

__all__ = [
    "CSP",
    "CSP_AGENTS",
    "CSP_SESSIONS",
    "ROUTE",
    "ROUTES",
    "LabMapSite",
    "Layout",
    "LayoutError",
    "load_layout",
]

ROUTE = "/lab-map"
ROUTES = (ROUTE,)
HTML = "text/html; charset=utf-8"
REFRESH_S = 30
#: how long a new red light pulses
PULSE_S = 60
#: the steps of the pulse's remaining seconds that the stylesheet has a class for
PULSE_STEP = 5
MAX_LAYOUT_BYTES = 256 * 1024
WHOLE = "Whole lab"
Response = tuple[int, str, bytes, dict[str, str]]

#: level -> (rank, word); a warning outranks a question mark
LEVELS = {"alert": (3, "Alert"), "warning": (2, "Warning"), "silent": (1, "No reading")}
_LEVEL = {"fail": "alert", "warn": "warning", "stale": "silent", "unknown": "silent", "ok": "fine"}
_STATE_WORD = {"alert": "Alert", "warning": "Warning", "silent": "No reading", "fine": "OK"}
NO_AGENT = "No agent on record there"
NOT_MEASURED = "No measurement of it reaches the hub"
SENT_UNREADABLE = "What was sent cannot be read"


class LayoutError(ValueError):
    """The layout file cannot be used."""


@dataclass(frozen=True)
class Machine:
    name: str
    group: int
    short: str = ""
    about: str = ""
    programs: tuple[str, ...] = ()
    planned: bool = False


@dataclass(frozen=True)
class Group:
    title: str
    short: str
    network: str
    machines: tuple[Machine, ...]


@dataclass(frozen=True)
class Layout:
    title: str
    groups: tuple[Group, ...]
    measured_by: tuple[str, ...] = ()
    places: Mapping[str, Sequence[str]] = field(default_factory=dict)
    notes: tuple[Mapping[str, str], ...] = ()
    cards: tuple[AG.Card, ...] = ()  # none: no scheduled agents on the page
    tools: Mapping[str, AG.Tool] = field(default_factory=dict)
    tool_words: Mapping[str, str] = field(default_factory=dict)
    session_cards: tuple[SL.Card, ...] = ()  # none: no working sessions on the page
    #: (check, source it counts): see ``counting_checks`` of the schema
    counting: tuple[tuple[str, str], ...] = ()
    #: (sources of alarms, sources of down targets and probes): see ``same_endpoint``
    endpoints: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())

    @property
    def machines(self) -> list[Machine]:
        return [m for g in self.groups for m in g.machines]


def load_layout(path: str | Path) -> Layout:
    """The layout of ``path`` (YAML or JSON), or :class:`LayoutError` saying what is wrong."""
    try:
        raw = Path(path).read_bytes()
        if len(raw) > MAX_LAYOUT_BYTES:
            raise LayoutError(f"larger than {MAX_LAYOUT_BYTES} bytes")
        doc = yaml.load(raw.decode("utf-8"), Loader=UniqueKeyLoader)
    except OSError as exc:
        raise LayoutError(f"cannot be read ({exc.strerror or type(exc).__name__})") from None
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise LayoutError(f"is not YAML ({type(exc).__name__})") from None
    if problems := schema_problems("lab_map.schema.json", doc):
        raise LayoutError("; ".join(problems[:5]))
    groups = tuple(
        Group(
            g["title"],
            g.get("short") or g["title"],
            g.get("network") or "",
            tuple(
                Machine(
                    m["name"],
                    i,
                    m.get("short") or m["name"],
                    m.get("about") or "",
                    tuple(m.get("programs") or ()),
                    bool(m.get("planned")),
                )
                for m in g["machines"]
            ),
        )
        for i, g in enumerate(doc["groups"])
    )
    layout = Layout(
        doc.get("title") or "Live lab map",
        groups,
        tuple(doc.get("measured_by") or ()),
        dict(doc.get("places") or {}),
        tuple(doc.get("notes") or ()),
        counting=tuple((c["check"], c["counts"]) for c in doc.get("counting_checks") or ()),
        endpoints=tuple(
            tuple((doc.get("same_endpoint") or {}).get(k) or ()) for k in ("alarms", "targets")
        ),
    )
    try:
        cards, tools = AG.cards_of(doc, [m.name for m in layout.machines])
        tool_words = AG.words_of(doc)
        session_cards = SL.cards_of(doc, [m.name for m in layout.machines])
    except ValueError as exc:
        raise LayoutError(str(exc)) from None
    layout = replace(
        layout, cards=cards, tools=tools, tool_words=tool_words, session_cards=session_cards
    )
    names = [m.name for m in layout.machines]
    if twice := sorted({n for n in names if names.count(n) > 1}):
        raise LayoutError(f"a machine is in it more than once: {', '.join(twice)}")
    used = {n for on in layout.places.values() for n in on} | {n["machine"] for n in layout.notes}
    if unknown := sorted(used - set(names)):
        raise LayoutError(f"places or notes name a machine that is not on it: {', '.join(unknown)}")
    return layout


# ---------------------------------------------------------------- what is where
@dataclass(frozen=True)
class Row:
    """One reading, or one source that has none."""

    key: str
    source: str
    words: str
    level: str  # "alert", "warning", "silent" or "fine"
    since: str
    machines: tuple[str, ...]
    alert: str = ""  # the alert rule's name, for a reading of a firing alert


@dataclass
class Light:
    """A machine as the map shows it."""

    machine: Machine
    rows: list[Row] = field(default_factory=list)
    level: str = ""  # also "never" (nothing measures it) and "" (planned, nothing read)
    measured: bool = True

    @property
    def wrong(self) -> list[Row]:
        return _worst_first([r for r in self.rows if r.level != "fine"])


@dataclass
class Board:
    now: float
    rows: list[Row]
    lights: dict[str, Light]
    agent: Callable[[str], str]  # "" where none is on record
    #: (agent, how long ago) where one was sent and is at it
    sent_to: Callable[[str], tuple[str, str] | None] = lambda key: None
    roster: AG.Roster | None = None  # None: the layout has no agent cards
    sessions: SL.Sessions | None = None  # None: the layout has no session cards
    #: the clock the page shows its times in
    clock: LocalClock = field(default_factory=LocalClock)

    @property
    def whole(self) -> list[Row]:
        return [r for r in self.rows if not r.machines]


def _ts(text: str) -> float | None:
    try:
        return parse_iso(text) if text else None
    except ValueError:
        return None


def _worst_first(rows: Sequence[Row]) -> list[Row]:
    """By light, then the newest first."""
    return sorted(rows, key=lambda r: (-LEVELS[r.level][0], -(_ts(r.since) or 0.0), r.key))


def age(now: float, since: str) -> str:
    """``new``, ``12 min``, ``3 h``, ``2 d``; empty for no time."""
    at = _ts(since)
    if at is None:
        return ""
    s = max(0, int(now - at))
    if s < 60:
        return "new"
    if s < 3600:
        return f"{s // 60} min"
    return f"{s // 3600} h" if s < 2 * 86400 else f"{s // 86400} d"


def _words(name: str, sentence: str) -> str:
    """A reading's name and what it says, the name once."""
    sentence = sentence.strip()
    if not sentence or sentence.casefold() == name.casefold():
        return name
    if name.casefold() in sentence.casefold():
        return sentence
    return f"{name}: {sentence}"


class LabMapSite:
    """``path``: the layout file, read once (a change needs a restart).  ``hud``: the signed-in
    home page's site, whose reading of the hub this is.  ``guests``: guest number to name.
    ``agents``: the agent pages' site (:class:`.agents.pages.AgentSite`), whose store and clock
    the agent cards are read with."""

    def __init__(
        self,
        path: str | Path,
        hud: HudSite,
        registry: Registry,
        *,
        guests: Mapping[int, str] | None = None,
        agents: Any = None,
        runs: Any = None,
        clock: LocalClock | None = None,
    ) -> None:
        """``runs``: the Agent runs pages (:class:`.agent_runs.AgentRunsSite`), so that the start
        page links a run that they have."""
        self.hud = hud
        self.agents = agents
        self.runs = runs
        self.clock = clock or LocalClock()
        self._events: tuple[Any, list[dict[str, Any]]] = (None, [])
        self._session_events: tuple[Any, list[dict[str, Any]]] = (None, [])
        self.layout: Layout | None = None
        self.error = ""
        try:
            self.layout = load_layout(path)
        except LayoutError as exc:
            self.error = str(exc)
            print(f"hnx status serve: --lab-map: {exc}", file=sys.stderr)
            return
        self.places = Places(
            registry,
            list(hud.specs.values()),
            [m.name for m in self.layout.machines],
            guests=guests,
            said=self.layout.places,
        )

    # ------------------------------------------------------------ what is read
    def board(self, doc: Mapping[str, Any], ctx: Any = None) -> Board:
        """``ctx``: the reading of the hub to draw, where the caller has one already."""
        assert self.layout is not None
        ctx = ctx or self.hud.context(doc)
        rows: list[Row] = []
        read: set[str] = set()
        for row in ctx.obs:
            r = ctx.of(row)
            read.add(r.source)
            facts = ctx.details.get(r.key)
            level = _LEVEL.get(r.state, "silent")
            rows.append(
                Row(
                    r.key,
                    r.source,
                    _words(r.name, ctx.names.text(r.sentence)),
                    level,
                    r.since,
                    self.places.of(
                        r.source,
                        r.item,
                        facts,
                        str(row.get("summary") or "") if level in ("alert", "warning") else "",
                    ),
                    self._alert(r.source, r.item) if level != "fine" else "",
                )
            )
        for s in ctx.sources:  # a source with nothing read from it is a reading of its own
            sid, state = s["id"], s["state"]
            if state == "ok" or sid in read:
                continue
            said = "not connected yet" if state == "unknown" else "the hub cannot read it"
            rows.append(
                Row(
                    f"{sid}/_source",
                    sid,
                    f"{ctx.source_title(sid)}: {said}",
                    _LEVEL.get(state, "silent"),
                    str(s.get("last_ok") or ""),
                    self.places.of(sid, "_source"),
                )
            )
        lights = {m.name: Light(m) for m in self.layout.machines}
        for row in rows:
            for name in row.machines:
                lights[name].rows.append(row)
        heartbeat = set(self.layout.measured_by)
        for light in lights.values():
            levels = {r.level for r in light.rows}
            light.measured = bool(light.rows) and (
                not heartbeat or any(r.source in heartbeat for r in light.rows)
            )
            if "alert" in levels:
                light.level = "alert"
            elif "warning" in levels:
                light.level = "warning"
            elif "silent" in levels or (light.rows and not light.measured):
                light.level = "silent"
            elif not light.rows:
                light.level = "" if light.machine.planned else "never"
            else:
                light.level = "fine"
        agent, sent_to = self._sent(ctx)
        roster, sessions = self._roster(), self._sessions()
        return Board(ctx.now, rows, lights, agent, sent_to, roster, sessions, self.clock)

    def _alert(self, source: str, item: str) -> str:
        """The alert rule a reading of the firing alerts is of, else ""."""
        spec = self.hud.specs.get(source)
        if spec is None or spec.mapping.get("builtin") != ALERTS_BUILTIN:
            return ""
        return item.partition(":")[0].partition("@")[0]

    def _roster(self) -> AG.Roster | None:
        """The scheduled agents as the hub's own agent list has them now.  A store that cannot
        be read is said on the cards; the lights go on."""
        assert self.layout is not None
        if not self.layout.cards:
            return None
        try:
            store = self.agents.store
            token = store.state_token()
            if token != self._events[0]:  # read again only after a write, or a minute on
                self._events = (token, store.events(limit=None))
            return AG.read(
                store,
                self._events[1],
                self.agents.clock(),
                self.layout.cards,
                self.layout.tools,
                self.layout.tool_words,
            )
        except Exception as exc:
            print(
                f"hnx status serve: lab map: the agents cannot be read ({type(exc).__name__})",
                file=sys.stderr,
            )
            return AG.Roster(self.layout.cards, error=AG.UNREADABLE)

    def events_of(self, session: str) -> list[dict[str, Any]]:
        """The events of one session, from the last read of the agents."""
        return [e for e in self._events[1] if e["session_id"] == session]

    def _sessions(self) -> SL.Sessions | None:
        """The working sessions of the last day; a store that cannot be read is said on the
        cards, and the rest of the page goes on."""
        assert self.layout is not None
        if not self.layout.session_cards:
            return None
        try:
            store = self.agents.store
            now = self.agents.clock()
            token = store.state_token()
            if token != self._session_events[0]:
                since = now - SL.SINCE_S
                events = store.events(limit=None, map_only=True, since=since)
                self._session_events = (token, events)
            return SL.read(
                store,
                self._session_events[1],
                now,
                self.layout.session_cards,
                {m.name for m in self.layout.machines},
                self.layout.tool_words,
            )
        except Exception as exc:
            print(
                f"hnx status serve: lab map: the sessions cannot be read ({type(exc).__name__})",
                file=sys.stderr,
            )
            return SL.Sessions(self.layout.session_cards, error=SL.UNREADABLE)

    def _sent(
        self, ctx: Any
    ) -> tuple[Callable[[str], str], Callable[[str], tuple[str, str] | None]]:
        """What the ledger of "Send an agent" says of a reading; never that it was repaired."""
        sender = self.hud.sender
        if sender is None or ctx.sent is None:
            return lambda key: "", lambda key: None
        try:
            sent_at = sender.last_sent()
        except Exception as exc:
            print(
                f"hnx status serve: lab map: the sender's ledger cannot be read "
                f"({type(exc).__name__})",
                file=sys.stderr,
            )
            return lambda key: SENT_UNREADABLE, lambda key: None

        def ago(key: str) -> str:
            since = age(ctx.now, iso(sent_at[key]))
            return "just now" if since == "new" else f"{since} ago"

        def at_it(key: str) -> tuple[str, str] | None:
            sent = ctx.sent(key) if key in sent_at else None
            return (sent.agent, ago(key)) if sent is not None and sent.state == "working" else None

        def of(key: str) -> str:
            if key not in sent_at:
                return ""
            sent = ctx.sent(key)
            if sent is None or sent.state == "offer":
                return ""  # sent for an earlier failure, not for this one
            if sent.state == "unreadable":
                return SENT_UNREADABLE
            if sent.state == "unsure":
                return f"Not known whether {sent.agent} got the job, sent {ago(key)}"
            return f"{sent.agent} was sent, {ago(key)}"

        return of, at_it

    # ------------------------------------------------------------ the route
    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route != ROUTE:
            return None
        if self.layout is None:
            return _page("Live lab map", f"<p>The map cannot be drawn: {esc(self.error)}</p>")
        cards = bool(self.layout.cards)
        try:
            params = urllib.parse.parse_qs(query, max_num_fields=4)
            machine = (params.get("machine") or [""])[0]
            board = self.board(doc)

            def out(body: str, **kw: Any) -> Response:
                return _page(self.layout.title, board.clock.said(body, board.now), **kw)

            if params.get("readings") == ["silent"]:
                return out(_unread(self.layout, board), cards=cards)
            if machine or "readings" in params:
                return out(_readings(self.layout, board, machine))
            return out(
                _map(self.layout, board),
                refresh=REFRESH_S,
                cards=cards,
                sessions=bool(self.layout.session_cards),
            )
        except Exception as exc:  # a page that cannot be built says so, it never becomes a 500
            print(f"hnx status serve: lab map: {type(exc).__name__}: {exc}", file=sys.stderr)
            return _page(
                "Live lab map", f"<p>This page could not be built ({type(exc).__name__}).</p>"
            )


# ---------------------------------------------------------------- drawing
_PLATE = (200.0, 220.0)
_CELL, _ROW, _PER, _RIM, _GAP = 223.0, 16.0, 10, 590.0, 0.55
_BOX = 640


def _polar(r: float, a: float) -> tuple[float, float]:
    return r * math.cos(a), r * math.sin(a)


def _n(x: float) -> str:
    return f"{x:.1f}"


def _ring(r0: float, r1: float, a0: float, a1: float) -> str:
    """A piece of a ring between two radii and two angles."""
    big = 1 if a1 - a0 > math.pi else 0
    (x0, y0), (x1, y1) = _polar(r0, a0), _polar(r1, a0)
    (x2, y2), (x3, y3) = _polar(r1, a1), _polar(r0, a1)
    return (
        f"M{_n(x0)} {_n(y0)}L{_n(x1)} {_n(y1)}A{_n(r1)} {_n(r1)} 0 {big} 1 {_n(x2)} {_n(y2)}"
        f"L{_n(x3)} {_n(y3)}A{_n(r0)} {_n(r0)} 0 {big} 0 {_n(x0)} {_n(y0)}Z"
    )


def _cells(m: Machine) -> list[str]:
    return ["System", *m.programs]


def _places(layout: Layout) -> tuple[dict[str, tuple[float, float]], list[tuple[float, float]]]:
    """Each machine's and each group's angles: fixed by the order of the file."""
    cols = {m.name: math.ceil(len(_cells(m)) / _PER) for m in layout.machines}
    unit = 2 * math.pi / (sum(cols.values()) + len(layout.groups) * _GAP)
    at = -math.pi / 2
    machines, groups = {}, []
    for g in layout.groups:
        start = at
        for m in g.machines:
            a0 = at + unit * 0.04
            at += unit * cols[m.name]
            machines[m.name] = (a0, at - unit * 0.04)
        groups.append((start, at))
        at += unit * _GAP
    return machines, groups


def lamp(level: str) -> str:
    """The light's own shape, drawn around 0 0."""
    if level == "fine":
        return '<circle r="4"/>'
    if level == "alert":
        return (
            '<circle class="glow" r="19"/><circle r="13.5"/>'
            '<path class="sign" d="M0-7V1.5M0 6V6.2"/>'
        )
    if level == "warning":
        return '<path d="M0-14L14 11H-14Z"/><path class="sign" d="M0-5V3M0 7V7.2"/>'
    return '<circle r="11"/><text class="q">?</text>'  # silent, never


def icon(level: str) -> str:
    """The same shapes for the list and the key."""
    return (
        f'<svg class="ic lamp {level}" viewBox="-20 -20 40 40" width="26" height="26" '
        f'aria-hidden="true">{lamp(level)}</svg>'
    )


def _pulse(level: str, since: str, now: float) -> str:
    """The classes of a red light that is new: it pulses for what is left of the minute."""
    at = _ts(since)
    if level != "alert" or at is None or not 0 <= now - at < PULSE_S:
        return ""
    left = math.ceil((PULSE_S - (now - at)) / PULSE_STEP) * PULSE_STEP
    return f" fresh p{left}"


def _href(machine: str) -> str:
    return f"{ROUTE}?" + urllib.parse.urlencode({"machine": machine})


def _newest_red(rows: Sequence[Row]) -> str:
    return max((r.since for r in rows if r.level == "alert"), key=lambda s: _ts(s) or 0, default="")


def _level_word(level: str) -> str:
    return {"never": "never measured", "": "planned", "fine": "no problem read"}.get(
        level, LEVELS.get(level, (0, ""))[1].lower()
    )


@dataclass(frozen=True)
class Middle:
    """What the middle of the map says in place of the readings of the whole lab."""

    level: str
    said: tuple[str, ...]  # the counts, one to a line; none: nothing is wrong
    newest: str = ""  # since when the newest red one is


def _svg(layout: Layout, board: Board, middle: Middle | None = None) -> str:
    angles, groups = _places(layout)
    out = [
        f'<svg class="map" viewBox="-{_BOX} -{_BOX} {2 * _BOX} {2 * _BOX}" role="group" '
        'aria-label="Every machine of the lab around a circle, each with its light">'
    ]
    roster = board.roster
    badges = session_badges = ""
    taken: list[tuple[float, float, float]] = []
    if roster is not None:  # the lines first: every machine is drawn over them
        threads, badges = AG.badges_svg(roster, angles, _BOX, taken=taken)
        out.append(threads)
    if board.sessions is not None:
        threads, session_badges = SL.badges_svg(board.sessions, angles, _BOX, taken)
        out.append(threads)
    for i, (g, (a0, a1)) in enumerate(zip(layout.groups, groups, strict=True)):
        mid = (a0 + a1) / 2
        low = math.sin(mid) > 0
        r = _RIM + (26 if low else 12)
        b0, b1 = (mid + 0.9, mid - 0.9) if low else (mid - 0.9, mid + 0.9)
        (x0, y0), (x1, y1) = _polar(r, b0), _polar(r, b1)
        out.append(
            f'<path id="rim{i}" fill="none" d="M{_n(x0)} {_n(y0)}A{_n(r)} {_n(r)} 0 0 '
            f'{0 if low else 1} {_n(x1)} {_n(y1)}"/>'
        )
        (p0, q0), (p1, q1) = _polar(_RIM, a0 + 0.005), _polar(_RIM, a1 - 0.005)
        out.append(
            f'<path class="garc" d="M{_n(p0)} {_n(q0)}A{_n(_RIM)} {_n(_RIM)} 0 0 1 '
            f'{_n(p1)} {_n(q1)}"/>'
        )
        room = (a1 - a0) * _RIM
        full = f"{g.title} \u00b7 {g.network}" if g.network else g.title
        wide = next((t for t in (full, g.title, g.short) if len(t) * 19 * 0.6 < room), "")
        narrow = g.short if len(g.short) * 30 * 0.6 < room * 1.5 else ""
        for look, words in (("wide", wide), ("narrow", narrow)):
            out.append(
                f'<text class="gname {look}"><textPath href="#rim{i}" startOffset="50%">'
                f"{esc(words)}</textPath></text>"
            )
    for m in layout.machines:
        light = board.lights[m.name]
        a0, a1 = angles[m.name]
        mid = (a0 + a1) / 2
        cells = _cells(m)
        cols = math.ceil(len(cells) / _PER)
        top = _CELL + min(_PER, len(cells)) * _ROW
        level = light.level
        wrong = light.wrong
        said = f"{m.name}: {_level_word(level)}"
        title = said + (f". {wrong[0].words}" if wrong else "")
        out.append(
            f'<a class="wedge {level}{" planned" if m.planned else ""}" href="{esc(_href(m.name))}" '
            f'data-machine="{esc(m.name)}" aria-label="{esc(said)}"><title>{esc(title)}</title>'
        )
        out.append(f'<path class="plate" d="{_ring(*_PLATE, a0, a1)}"/>')
        width = (a1 - a0) / cols
        for i in range(len(cells)):
            col = i // _PER
            r = _CELL + (i % _PER) * _ROW
            c0 = a0 + col * width + (0.004 if col else 0)
            out.append(
                f'<path class="cell" d="{_ring(r, r + _ROW - 3, c0, a0 + (col + 1) * width)}"/>'
            )
        left = math.cos(mid) < 0
        # a red or yellow light has a rim: its name begins behind it
        x, y = _polar(top + (45 if level in ("alert", "warning") else 35), mid)
        turn = math.degrees(mid) + (180 if left else 0)
        anchor = "end" if left else "start"
        for look, words in (("wide", m.name), ("narrow", m.short)):
            out.append(
                f'<text class="name {look}" text-anchor="{anchor}" '
                f'transform="translate({_n(x)} {_n(y)}) rotate({_n(turn)})">{esc(words)}</text>'
            )
        if level:
            out.append(
                f'<path class="halo {level}" d="{_ring(_PLATE[0] - 4, top + 2, a0 - 0.008, a1 + 0.008)}"/>'
            )
            lx, ly = _polar(top + 18, mid)
            out.append(
                f'<g class="lamp {level}{_pulse(level, _newest_red(wrong), board.now)}" '
                f'transform="translate({_n(lx)} {_n(ly)})" data-light="{level}">{lamp(level)}</g>'
            )
        out.append("</a>")
    if middle is None:
        whole = _worst_first([r for r in board.whole if r.level != "fine"])
        said = tuple(_counts(whole).split(_AND)) if whole else ()
        middle = Middle(whole[0].level if whole else "fine", said, _newest_red(whole))
    level = middle.level
    # with the agents' number in the middle too, "Whole lab" stands higher
    lamp_at, size, title, first, step = (
        (-52, 1.7, 14, 52, 34) if roster is None else (-92, 1.2, -52, AG.LINES_AT, AG.LINE_STEP)
    )
    out.append(
        f'<a class="whole" href="{ROUTE}?readings=all" aria-label="Whole lab">'
        f'<g class="lamp {level}{_pulse(level, middle.newest, board.now)}" '
        f'transform="translate(0 {lamp_at}) scale({size})" data-light="{level}">{lamp(level)}</g>'
        f'<text class="big" y="{title}">{WHOLE}</text>'
    )
    # a count to a line: one line of all of them would be wider than the ring's inside
    for i, said in enumerate(middle.said or ("nothing wrong",)):
        out.append(f'<text class="sub" y="{first + i * step}">{esc(said)}</text>')
    out.append("</a>")
    if roster is not None:
        out.append(AG.centre_svg(roster, len(middle.said) or 1) + badges + session_badges)
    out.append("</svg>")
    return "".join(out)


_AND = " \u00b7 "


def _counts(rows: Sequence[Row]) -> str:
    n = {k: sum(r.level == k for r in rows) for k in LEVELS}
    words = (
        ("alert", "alert", "alerts"),
        ("warning", "warning", "warnings"),
        ("silent", "without a reading", "without a reading"),
    )
    return _AND.join(f"{n[k]} {one if n[k] == 1 else more}" for k, one, more in words if n[k])


@dataclass(frozen=True)
class _Line:
    level: str
    who: str
    words: str
    since: str
    more: int
    agent: str
    href: str
    # with agent cards: how the agent stands to the problem, whose it is and what it is doing
    look: str = ""  # "on" or ""
    chip: str = ""
    doing: str = ""


def _with_agents(line: _Line, board: Board, wrong: Sequence[Row], machine: str) -> _Line:
    """The agent line of an alert.  "On this alert" only where the lab knows it: the agent was
    sent to it, or its own words of its current call name the alert.  Any other agent working
    with a program of that machine is there for other work."""
    roster = board.roster
    if roster is None:
        return line
    working = roster.working

    def said(words: str, agents: Sequence[AG.Agent], look: str, who: AG.Agent | None) -> _Line:
        more = f" (+{len(agents) - 1} more)" if len(agents) > 1 else ""
        doing = who.doing if who is not None and who.working else ""
        return replace(line, agent=words + more, look=look, chip=AG.chip(who), doing=doing)

    if wrong and (sent := board.sent_to(wrong[0].key)):
        name, ago = sent
        who = next((a for a in (*roster.agents.values(), *roster.extra) if a.name == name), None)
        return said(f"On this alert: {name}, sent {ago}", [], "on", who)
    for i, row in enumerate(wrong):
        if named := [a for a in working if AG.named_in(a.own, row.alert)]:
            words = "On this alert" if i == 0 else "On another problem here"
            return said(f"{words}: {named[0].name}", named, "on" if i == 0 else "", named[0])
    if line.agent:
        return line
    if there := [a for a in working if a.tool is not None and a.tool.machine == machine]:
        return said(f"Here for other work: {there[0].name}", there, "", there[0])
    return line


def _with_sessions(line: _Line, board: Board, wrong: Sequence[Row], machine: str) -> _Line:
    """A session on an alert that no agent is on: "On this alert" where its own words name it,
    "Here for other work" where its command names the machine."""
    if board.sessions is None or line.agent:
        return line
    working = board.sessions.working

    def said(words: str, hits: Sequence, look: str) -> _Line:
        card, s = hits[0]
        more = f" (+{len(hits) - 1} more)" if len(hits) > 1 else ""
        words = f"{words}: {card.title}{more}"
        return replace(line, agent=words, look=look, chip=AG.glyph(card, 17), doing=s.doing)

    if wrong and (named := [h for h in working if AG.named_in(h[1].own, wrong[0].alert)]):
        return said("On this alert", named, "on")
    if there := [h for h in working if h[1].read and h[1].machine == machine]:
        return said("Here for other work", there, "")
    return line


def _lines(board: Board) -> list[_Line]:
    """What is wrong, worst first: one line for each machine with its worst light, and one for
    each reading of the whole lab."""
    out = []
    for name, light in board.lights.items():
        wrong = light.wrong
        unmeasured = not light.measured and light.level == "silent"
        if wrong:
            top = wrong[0]
        elif unmeasured:
            top = Row("", "", NOT_MEASURED, "silent", "", (name,))
        else:
            continue
        words = top.words
        if wrong and unmeasured:
            words += f". {NOT_MEASURED}"
        agent = board.agent(top.key) if top.key else ""
        if not agent:
            for other in wrong[1:]:
                if said := board.agent(other.key):
                    agent = f"On another problem here: {said}"
                    break
        level = light.level if light.level in LEVELS else top.level
        line = _Line(level, name, words, top.since, max(0, len(wrong) - 1), agent, _href(name))
        line = _with_agents(line, board, wrong, name)
        out.append(_with_sessions(line, board, wrong, name))
    for r in board.whole:
        if r.level != "fine":
            line = _Line(
                r.level,
                WHOLE,
                r.words,
                r.since,
                0,
                board.agent(r.key),
                f"{ROUTE}?readings=all#whole",
            )
            line = _with_agents(line, board, [r], "")
            out.append(_with_sessions(line, board, [r], ""))
    return sorted(out, key=lambda x: (-LEVELS[x.level][0], -(_ts(x.since) or 0.0), x.who, x.words))


def _totals(board: Board) -> str:
    whole = len(board.whole)
    return (
        f"{len(board.rows)} readings: {len(board.rows) - whole} on machines, {whole} under {WHOLE}."
    )


def _map(layout: Layout, board: Board) -> str:
    lines = _lines(board)
    wrong = [r for r in board.rows if r.level != "fine"]
    unmeasured = sum(
        not x.measured and x.level == "silent" and not x.wrong for x in board.lights.values()
    )
    chips = []
    count = {k: sum(r.level == k for r in wrong) for k in LEVELS}
    count["silent"] += unmeasured
    for level, one, more in (
        ("alert", "alert", "alerts"),
        ("warning", "warning", "warnings"),
        ("silent", "without a reading", "without a reading"),
    ):
        n = count[level]
        look = level if n else "fine"
        chips.append(
            f'<span class="n{"" if n else " zero"}">{icon(look)}{n} {one if n == 1 else more}</span>'
        )
    cards = []
    for x in lines:
        more = f" (+{x.more} more)" if x.more else ""
        agent = x.agent or (NO_AGENT if x.who != WHOLE else "No agent on record for it")
        # with agent cards a wide window cuts the words to two lines: the whole of them on hover
        full = f' title="{esc(x.words + more)}"' if board.roster is not None else ""
        their = (
            f'<span class="their" title="{esc(x.doing)}">{esc(x.doing)}</span>' if x.doing else ""
        )
        cards.append(
            f'<li><a class="light {x.level}" href="{esc(x.href)}">{icon(x.level)}<span class="body">'
            f'<span class="top"><b>{esc(x.who)}</b><span class="say"{full}><span class="sr">'
            f"{LEVELS[x.level][1]}: </span>{esc(x.words)}{more}</span>"
            f'<span class="ago">{age(board.now, x.since)}</span></span>'
            f'<span class="here{" on" if x.look else ""}">{x.chip}{esc(agent)}</span>'
            f"{their}</span></a></li>"
        )
    listed = (
        f'<ul id="wrong" aria-label="What is wrong, the worst first">{"".join(cards)}</ul>'
        if cards
        else '<p id="wrong" class="none">Nothing is wrong right now.</p>'
    )
    gaps = []
    never = [n for n, x in board.lights.items() if x.level == "never"]
    if never:
        gaps.append(f"<p>Never measured, so nobody knows: {esc(', '.join(never))}.</p>")
    for note in layout.notes:
        light = board.lights[note["machine"]]
        source = note.get("without")
        if not source or not any(r.source == source for r in light.rows):
            gaps.append(f"<p><b>{esc(note['machine'])}</b>: {esc(note['text'])}.</p>")
    stage = f'<section class="stage" aria-label="Map of the lab">{_svg(layout, board)}</section>'
    if board.roster is not None:
        cards_of_agents = AG.cards_html(board.roster)
        gaps.append(AG.gaps_html(board.roster))
        if board.sessions is None:
            stage = f'<div class="lower">{stage}{cards_of_agents}</div>'
        else:  # the sessions first: left of the map, and before the agents on a narrow screen
            left = SL.cards_html(board.sessions)
            stage = f'<div class="lower three">{left}{stage}{cards_of_agents}</div>'
            gaps.append(SL.gaps_html(board.sessions))
    stamp = board.clock.now_words(board.now)
    key = "".join(
        f'<span class="key">{icon(level)}{word}</span>'
        for level, word in (
            ("alert", "Alert"),
            ("warning", "Warning"),
            ("silent", "No reading"),
            ("never", "Never measured"),
            ("fine", "No problem read"),
        )
    )
    return (
        f'<header><h1>{esc(layout.title)}</h1><a class="home" href="/">Hub</a>'
        f'<p class="counts">{"".join(chips)}</p><span class="clock">As of {stamp}</span></header>'
        f"<main>{listed}{stage}</main>"
        f'<footer><p class="keys">{key}</p>{"".join(gaps)}'
        f'<p>{_totals(board)} <a href="{ROUTE}?readings=all">See every reading</a></p></footer>'
    )


def _table(board: Board, rows: Sequence[Row]) -> str:
    wrong = _worst_first([r for r in rows if r.level != "fine"])
    fine = sorted((r for r in rows if r.level == "fine"), key=lambda r: (r.words, r.key))
    out = []
    for r in [*wrong, *fine]:
        said = board.agent(r.key) if r.level != "fine" else ""
        when = age(board.now, r.since) if r.level != "fine" else ""
        under = " \u00b7 ".join(x for x in (when, said) if x)
        out.append(
            f'<li class="reading {r.level}" data-key="{esc(r.key)}">{icon(r.level)}'
            f'<span class="body"><span class="sr">{_STATE_WORD[r.level]}: </span>{esc(r.words)}'
            f'<span class="here">{esc(under)}</span>'
            "</span></li>"
        )
    return f'<ul class="all">{"".join(out)}</ul>' if out else "<p>Nothing is read about it.</p>"


def unread(board: Board) -> tuple[list[tuple[str, str]], list[Row]]:
    """What has no reading: ``(machine, why)`` for each machine with a question mark, or whose
    red or yellow light stands over one, and the readings that belong to no single machine and
    cannot be read."""
    machines = []
    for name, light in board.lights.items():
        silent = [r for r in light.rows if r.level == "silent"]
        if light.level in ("alert", "warning"):
            if silent or not light.measured:
                why = "; ".join(r.words for r in silent) if silent else NOT_MEASURED
                machines.append((name, why))
            continue
        if light.level not in ("silent", "never"):
            continue
        if light.level == "never":
            why = "Nothing measures it"
        elif not light.measured:
            why = NOT_MEASURED
        else:
            why = "; ".join(r.words for r in light.wrong)
        machines.append((name, why))
    return machines, [r for r in board.whole if r.level == "silent"]


def _unread(layout: Layout, board: Board) -> str:
    machines, whole = unread(board)
    rows = [(_href(name), name, why) for name, why in machines]
    rows += [(f"{ROUTE}?readings=all#whole", WHOLE, r.words) for r in whole]
    items = "".join(
        f'<li class="reading silent">{icon("silent")}<span class="body">'
        f'<a href="{esc(href)}">{esc(who)}</a><span class="here">{esc(why)}</span></span></li>'
        for href, who, why in rows
    )
    return (
        f'<header><h1>{esc(layout.title)}</h1><a class="home" href="/">Hub</a>'
        f'<span class="clock">As of {board.clock.now_words(board.now)}</span></header>'
        f'<main class="readings"><h2>Without a reading</h2>'
        f"{f'<ul>{items}</ul>' if items else '<p>Everything has a reading.</p>'}</main>"
    )


def _readings(layout: Layout, board: Board, machine: str) -> str:
    """Every reading under the machine it stands on, or one machine's."""
    out = [
        f'<header><h1>{esc(layout.title)}</h1><a class="home" href="{ROUTE}">Back to the map</a>'
        f'<a class="home" href="/">Hub</a><span class="clock">As of {board.clock.now_words(board.now)}</span>'
        '</header><main class="readings">'
    ]
    names = [machine] if machine in board.lights else list(board.lights)
    if machine and machine not in board.lights:
        out.append(f"<p>There is no machine {esc(machine)} on the map. All of them:</p>")
    else:
        if not machine:
            out.append(f"<p>{_totals(board)}</p>")
    for name in names:
        light = board.lights[name]
        about = f"<p>{esc(light.machine.about)}</p>" if light.machine.about else ""
        out.append(
            f"<section><h2>{icon(light.level) if light.level else ''}{esc(name)}</h2>{about}"
            f"<p>{len(light.rows)} {'reading' if len(light.rows) == 1 else 'readings'}, "
            f"light: {_level_word(light.level)}"
            f"{'. ' + NOT_MEASURED if not light.measured and light.rows else ''}.</p>"
            f"{_table(board, light.rows)}</section>"
        )
    if machine not in board.lights:
        out.append(
            f'<section id="whole"><h2>{WHOLE}</h2><p>{len(board.whole)} readings that belong '
            f"to no single machine.</p>{_table(board, board.whole)}</section>"
        )
    out.append("</main>")
    return "".join(out)


_CSS = """
:root{color-scheme:dark;--bg:#09090b;--panel:#0e0e11;--up:#19191c;--line:#27272a;--ink:#fafafa;
--mute:#a1a1aa;--link:#7dd3fc;--red:#ff4d4f;--yellow:#facc15}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);overflow-x:clip;
font:15px/1.45 "DejaVu Sans",Verdana,system-ui,sans-serif}
a{color:var(--link)}:focus-visible{outline:2px solid var(--link);outline-offset:1px}
header{display:flex;flex-wrap:wrap;align-items:center;gap:6px 16px;padding:8px 16px}
h1{font-size:20px;margin:0}h2{font-size:18px;margin:16px 0 2px;overflow-wrap:anywhere}
.home{font-size:14px;padding:8px 0}
.counts{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 0 auto;font-weight:600}
.n{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.n.zero{color:var(--mute);font-weight:400}
.clock{color:var(--mute);font-variant-numeric:tabular-nums}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
ul{list-style:none;margin:0;padding:0}
#wrong{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;padding:0 8px 8px;margin:0}
#wrong.none{display:block;padding:0 16px 8px;color:var(--mute)}
.light{display:flex;gap:8px;align-items:center;height:100%;min-height:72px;padding:6px 10px;
border:1px solid var(--line);background:var(--panel);border-radius:8px;color:var(--ink);text-decoration:none}
.light:hover{border-color:#52525b}
.light.alert{border-color:var(--red);background:#2a0d0f}.light.warning{border-color:#7a6410;background:#1b170a}
.light.silent{border-style:dashed;border-color:#71717a}
.body{flex:1;display:block;overflow-wrap:anywhere}.ic{flex:none}
.top{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 9px}.top b{font-size:15px}
.say{flex:1 1 100%;order:3;font-size:14px}.ago{margin-left:auto;font-size:13px;color:var(--mute);white-space:nowrap}
.here{display:block;font-size:13px;color:var(--mute)}
main{border-top:1px solid var(--line);padding-top:8px}
.stage{display:flex;justify-content:center}
.map{display:block;width:100%;max-width:max(640px,min(100%,96vh));height:auto;
font-family:"DejaVu Sans",Verdana,system-ui,sans-serif}
.plate{fill:#27272a}.cell{fill:var(--up);stroke:#2f2f34;stroke-width:1}
.planned .plate,.planned .cell{fill:none;stroke:#3f3f46;stroke-dasharray:4 4}
.wedge:hover .cell,.wedge:focus-visible .cell{stroke:#a1a1aa}
.name{fill:var(--mute);dominant-baseline:central;font-size:20px}
.alert .name{fill:#ff8587;font-weight:700}.warning .name{fill:#fde047;font-weight:700}
.silent .name{fill:var(--ink)}
.gname{fill:var(--mute);text-anchor:middle;font-size:19px}.garc{fill:none;stroke:#3f3f46;stroke-width:2}
.narrow{display:none}
.halo{fill:none;stroke:none;pointer-events:none}.halo.alert{stroke:var(--red);stroke-width:4}
.halo.warning{stroke:var(--yellow);stroke-width:3}.halo.silent{stroke:var(--mute);stroke-width:2;stroke-dasharray:3 5}
.lamp circle,.lamp path{fill:#52525b}
.lamp.alert circle,.lamp.alert path{fill:var(--red)}.lamp.warning path{fill:var(--yellow)}
.lamp.silent circle,.lamp.never circle{fill:var(--bg);stroke:var(--mute);stroke-width:2;stroke-dasharray:4 3}
.lamp.never circle{stroke:#52525b}.lamp .glow{fill-opacity:.3}
.lamp .sign{fill:none;stroke:var(--bg);stroke-width:3.4;stroke-linecap:round}
.lamp .q{font-size:15px;font-weight:700;fill:#e4e4e7;text-anchor:middle;dominant-baseline:central}
.lamp.never .q{fill:#71717a}
.big{fill:var(--ink);text-anchor:middle;dominant-baseline:central;font-weight:700;font-size:40px}
.sub{fill:var(--mute);text-anchor:middle;dominant-baseline:central;font-size:19px}
.fresh{animation-name:pulse;animation-duration:1s;animation-timing-function:ease-in-out;
animation-direction:alternate;animation-iteration-count:infinite}
@keyframes pulse{to{opacity:.3}}
footer{border-top:1px solid var(--line);background:var(--panel);padding:8px 16px;color:var(--mute);font-size:13px}
footer p{margin:4px 0;overflow-wrap:anywhere}.keys{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:14px;color:var(--ink)}
.key{display:inline-flex;align-items:center;gap:6px}
.readings{padding:8px 16px 24px;max-width:70rem}
.readings h2{display:flex;align-items:center;gap:8px}.readings p{margin:2px 0;color:var(--mute);font-size:14px}
.reading{display:flex;gap:8px;align-items:center;padding:4px 0;border-bottom:1px solid var(--line);font-size:14px}
@media (min-width:1100px){
body{display:flex;flex-direction:column;min-height:100vh}
main{flex:1 0 auto;display:flex;flex-direction:column}.stage{flex:1 0 620px;position:relative}
.map{position:absolute;inset:0;height:100%;max-width:none}}
@media (max-width:1699px){#wrong{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:1099px){
main{display:flex;flex-direction:column}.stage{order:1}#wrong{order:2;grid-template-columns:minmax(0,1fr);padding-top:8px}
.counts{margin:0;flex:1 0 100%;order:4}.clock{margin-left:auto}
.map{max-width:min(100%,80vh)}}
@media (max-width:700px){
.wide{display:none}.narrow{display:inline}
.name.narrow{display:none;font-size:36px}
.alert .name.narrow,.warning .name.narrow,.silent .name.narrow{display:inline}
.gname.narrow{font-size:30px}.big{font-size:52px}.sub{font-size:30px}}
"""
_CSS += "".join(
    f".p{s}{{animation-iteration-count:{s}}}" for s in range(PULSE_STEP, PULSE_S + 1, PULSE_STEP)
)
# after the steps, so that it wins: no pulse for a reader who asks for less motion
_CSS += "\n@media (prefers-reduced-motion:reduce){.lamp.fresh{animation:none}}\n"
_CSS += webapp.BACK_CSS

_CSS_AGENTS = _CSS + AG.CSS


def _policy(css: str) -> str:
    """The hub's policy with a page's one stylesheet: no script, no outside resource, no form."""
    return (
        "default-src 'none'; style-src 'sha256-"
        + base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
        + "'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )


CSP = _policy(_CSS)
#: of the map with agent cards
CSP_AGENTS = _policy(_CSS_AGENTS)
_CSS_SESSIONS = _CSS_AGENTS + SL.CSS
#: of the map with session cards too
CSP_SESSIONS = _policy(_CSS_SESSIONS)


def _page(
    title: str, body: str, *, refresh: int = 0, cards: bool = False, sessions: bool = False
) -> Response:
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    css, csp = (_CSS_AGENTS, CSP_AGENTS) if cards else (_CSS, CSP)
    if sessions:
        css, csp = _CSS_SESSIONS, CSP_SESSIONS
    page = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
        f"<title>{esc(title)}</title>{webapp.HEAD}<style>{css}</style>"
        f"</head><body>{body}</body>"
        "</html>\n"
    )
    return 200, HTML, page.encode("utf-8"), {"Content-Security-Policy": csp}
