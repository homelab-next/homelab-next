# SPDX-License-Identifier: Apache-2.0
"""The scheduled agents on the lab map (docs/status.md, "Lab map page"): cards beside the map, a
badge at the machine whose program a working agent uses, and the agent line of an alert.

Nothing new is collected.  The agents are those of the hub's own agent list: the same store and
the same :func:`.agents.model.derive_sessions`, with the store's thresholds and the agent pages'
clock.  Only the summary tier is read, plus, where the store has it, the one private line an agent
gives of what it is doing (``store.doing``).  The layout says which agent stands on which card,
which program and machine a tool is of and the plain words for what it does; without
``agent_cards`` nothing here is drawn.

The text of a card is plain, escaped.  No command and no tool argument is ever shown.
"""

from __future__ import annotations

import math
import re
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from string import Template
from typing import Any

from .agents.model import derive_sessions
from .hud_words import esc
from .model import iso, parse_iso

__all__ = [
    "CSS",
    "Card",
    "Roster",
    "Tool",
    "cards_of",
    "named_in",
    "read",
    "tool_of",
    "words_of",
]

PLACES = 2
MAX_DOING = 80
NOT_RECORDED = "What it\u2019s doing isn\u2019t recorded"
UNREADABLE = "The agents\u2019 reports cannot be read."
NO_MACHINE = "machine not known"
#: the sizes of the wide layout in px, the same in the stylesheet: a card's head, one of its
#: places, its border, the gap between cards and above the first
HEAD_PX, PLACE_PX, BORDER_PX, GAP_PX = 32, 64, 1, 6
CARD_PX = HEAD_PX + PLACES * PLACE_PX + 2 * BORDER_PX
#: the map's height on a wide window: the smaller, and the one for a large window.  A line from a
#: badge to its card needs it, so each badge has one line for each
MAP_PX = (744, 960)
#: the radius of the badge's circle and of its number's, and how far the number stands from the
#: badge (toward the middle, so that neither reaches the machines)
_DOT, _NUMBER, _OUT = 17, 10, 18.0
#: what the words in the middle cover (left, top, right, bottom): the lamp, then the lines under it
_WORDS = ((-26.0, -118.0, 26.0, -70.0), (-112.0, -80.0, 112.0, 145.0))
#: where the first line of counts stands above the agents' number, and the step to the next
LINES_AT, LINE_STEP = -20, 26

#: the colours a card may have; red and yellow stay for the lights
COLOURS = {
    "teal": "#5ceec3",
    "tan": "#b9a08c",
    "green": "#008f76",
    "purple": "#b03fae",
    "blue": "#45b4fb",
    "violet": "#b98eff",
}
#: drawn in a box of 24 by 24
ICONS = {
    "pulse": "M3 12h4l3-7 4 14 3-7h4",
    "shield": "M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6Z",
    "clipboard": "M6 5h12v16H6ZM9 3h6v4H9ZM9 13l2 2 4-4",
    "terminal": "M5 7l5 5-5 5M13 17h6",
    "people": "M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM3 19c0-7 12-7 12 0M17 11a3 3 0 0 0 0-6M17 14c3 0 4 2 4 5",
    "monitor": "M4 5h16v11H4ZM9 20h6M12 16v4",
    "globe": (
        "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"
    ),
}
#: a session that has stopped short of its end: what is said before its last step
_LAST = {"stuck": "Last, stuck: ", "waiting": "Last, waiting: "}


@dataclass(frozen=True)
class Card:
    id: str
    title: str
    colour: str
    icon: str
    #: (name, job) in the layout's order
    agents: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Tool:
    program: str
    machine: str


def _server_key(name: str) -> str:
    """A tool server's name as the runtime spells it inside a tool's name."""
    return name.replace("-", "_")


def cards_of(doc: Mapping[str, Any], machines: Collection[str]) -> tuple[tuple[Card, ...], dict]:
    """``(cards, tools)`` of a layout that passed its schema; ``ValueError`` says what is wrong."""
    cards = tuple(
        Card(
            c["id"],
            c["title"],
            c["colour"],
            c["icon"],
            tuple((a["name"], a["job"]) for a in c["agents"]),
        )
        for c in doc.get("agent_cards") or ()
    )
    ids = [c.id for c in cards]
    if twice := sorted({i for i in ids if ids.count(i) > 1}):
        raise ValueError(f"agent_cards: a card id is used more than once: {', '.join(twice)}")
    names = [n for c in cards for n, _job in c.agents]
    if twice := sorted({n for n in names if names.count(n) > 1}):
        raise ValueError(f"agent_cards: an agent stands there more than once: {', '.join(twice)}")
    tools = {k: Tool(v["program"], v["machine"]) for k, v in _by_tool(doc, "agent_tools").items()}
    if off := sorted({t.machine for t in tools.values()} - set(machines)):
        raise ValueError(f"agent_tools name a machine that is not on the map: {', '.join(off)}")
    return cards, tools


def _by_tool(doc: Mapping[str, Any], table: str) -> dict[str, Any]:
    """A table of the layout that is keyed by tool, each key in the runtime's spelling."""
    out: dict[str, Any] = {}
    for key, value in (doc.get(table) or {}).items():
        server, slash, tool = key.partition("/")
        spelled = _server_key(server) + slash + tool
        if spelled in out:
            raise ValueError(f"{table}: {key} is there twice, in two spellings")
        out[spelled] = value
    return out


def words_of(doc: Mapping[str, Any]) -> dict[str, str]:
    """The plain words for what a tool does, by server or ``server/tool``; ``ValueError`` as
    :func:`cards_of`."""
    return _by_tool(doc, "agent_tool_words")


def tool_of(name: str, tools: Mapping[str, Any]) -> tuple[Any, str]:
    """``(table entry or None, the server's or the tool's own name)`` for a reported tool."""
    parts = name.split("__", 2)
    if len(parts) == 3 and parts[0] == "mcp":
        server = _server_key(parts[1])
        return tools.get(f"{server}/{parts[2]}") or tools.get(server), parts[1]
    return tools.get(_server_key(name)), name


@dataclass
class Agent:
    name: str
    job: str = ""
    card: Card | None = None
    reported: bool = False
    working: bool = False
    state: str = ""
    started: float = 0.0
    seen: float = 0.0
    used: str = ""  # the server or tool of its latest call; "" before the first
    tool: Tool | None = None
    own: str = ""  # its own words for exactly that call
    words: str = ""  # the layout's words for that call's tool
    over: str = ""  # "Finished ... ago" or "Failed ... ago" once its session is over
    session: str = ""
    last: str = ""  # "last run 12:10Z": what a resting place says where no steps are recorded

    @property
    def doing(self) -> str:
        if self.own or self.words:
            return self.own or self.words
        if not self.used:
            return NOT_RECORDED
        return f"Using {self.tool.program if self.tool else self.used}, reason not recorded"

    @property
    def line(self) -> str:
        """The doing line of a card's place."""
        if self.over:
            return self.over
        if self.working or (not self.used and not self.own):
            return self.doing
        return _LAST[self.state] + self.doing


@dataclass
class Roster:
    cards: tuple[Card, ...]
    agents: dict[str, Agent] = field(default_factory=dict)  # every agent of a card
    extra: list[Agent] = field(default_factory=list)  # reports, and stands on no card
    error: str = ""

    def of(self, card: Card) -> list[Agent]:
        """A card's agents: the working ones first, the newest first, then the most recently
        active, then those that never reported, in the layout's order."""
        rows = [self.agents[n] for n, _job in card.agents]
        return sorted(
            rows,
            key=lambda a: (not a.working, -(a.started if a.working else a.seen), not a.reported),
        )

    @property
    def working(self) -> list[Agent]:
        """Every working agent the page knows of, the newest first."""
        rows = [a for a in (*self.agents.values(), *self.extra) if a.working]
        return sorted(rows, key=lambda a: (-a.started, a.name))


def event_order(event: Mapping[str, Any]) -> tuple[float, int, str]:
    tail = str(event["event_id"]).rpartition(":")[2]
    return parse_iso(event["time"]), int(tail) if tail.isdigit() else 0, event["event_id"]


def latest_call(events: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The latest tool call of a session: its start, or else its end."""
    for kind in ("tool_start", "tool_end"):
        hits = [e for e in events if e["kind"] == kind and e.get("tool")]
        if hits:
            return max(hits, key=event_order)
    return None


def read(
    store: Any,
    events: Sequence[Mapping[str, Any]],
    now: float,
    cards: Sequence[Card],
    tools: Mapping[str, Tool],
    words: Mapping[str, str] | None = None,
) -> Roster:
    """Every agent of a card, and every other that reports, at ``now``."""
    roster = Roster(tuple(cards))
    for card in cards:
        for name, job in card.agents:
            roster.agents[name] = Agent(name, job, card)
    by_session: dict[str, list[Mapping[str, Any]]] = {}
    for e in events:
        by_session.setdefault(e["session_id"], []).append(e)
    chosen: dict[str, dict[str, Any]] = {}
    for s in derive_sessions(events, now, store.thresholds):
        name = s.get("agent") or f"unnamed ({s.get('runtime')})"
        best = chosen.get(name)
        if best is None or _rank(s) > _rank(best):
            chosen[name] = s
    calls = {name: latest_call(by_session[s["session_id"]]) for name, s in chosen.items()}
    own = own_words(store, [s["session_id"] for s in chosen.values()])
    for name, s in chosen.items():
        agent = roster.agents.get(name)
        if agent is None:
            agent = Agent(name)
            roster.extra.append(agent)
        agent.reported = True
        agent.session = s["session_id"]
        agent.state = s["state"]
        agent.working = s["state"] == "working"
        agent.started = parse_iso(s["first_seen"])
        agent.seen = parse_iso(s["last_seen"])
        seen = iso(agent.seen)
        day = f"{seen[:10]} " if now - agent.seen >= 86400 else ""
        agent.last = f"last run {day}{seen[11:16]}Z"
        if not agent.working and agent.state not in _LAST:
            ended = "Failed" if agent.state == "errored" else "Finished"
            agent.over = f"{ended} {_ago(now - agent.seen)}"
        if call := calls[name]:
            agent.tool, agent.used = tool_of(call["tool"], tools)
            agent.own = own.get(call["event_id"], "")
            agent.words = tool_of(call["tool"], words or {})[0] or ""
    roster.extra.sort(key=lambda a: a.name)
    return roster


def _ago(seconds: float) -> str:
    """``just now``, ``12 min ago``, ``3 h ago``, ``2 days ago``."""
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 2 * 86400:
        return f"{int(seconds // 3600)} h ago"
    return f"{int(seconds // 86400)} days ago"


def _rank(session: Mapping[str, Any]) -> tuple[bool, float]:
    """Which session of an agent stands for it: a working one (the newest), else the latest."""
    working = session["state"] == "working"
    return working, parse_iso(session["first_seen" if working else "last_seen"])


def own_words(store: Any, sessions: Sequence[str]) -> dict[str, str]:
    """event_id -> the agent's own line, one line of at most 80 characters; empty where the
    store keeps none."""
    doing = getattr(store, "doing", None)
    if doing is None or not sessions:
        return {}
    try:
        found = doing(sessions)
    except Exception as exc:  # the cards go on with the lines the lab makes itself
        print(
            f"hnx status serve: lab map: the agents' own lines cannot be read "
            f"({type(exc).__name__})",
            file=sys.stderr,
        )
        return {}
    out = {}
    for event_id, text in found.items():
        line = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
        if line:
            out[event_id] = line[:MAX_DOING]
    return out


def named_in(text: str, alert: str) -> bool:
    """Whether ``alert`` stands in ``text`` as a whole word, in any case."""
    return bool(alert) and bool(re.search(rf"(?<!\w){re.escape(alert)}(?!\w)", text, re.I))


# ---------------------------------------------------------------- drawing
def glyph(card: Any, size: int) -> str:
    return (
        f'<svg class="chip c-{card.colour}" viewBox="-16 -16 32 32" width="{size}" '
        f'height="{size}" aria-hidden="true"><circle r="16"/><path class="glyph" '
        f'transform="translate(-9.6 -9.6) scale(.8)" d="{ICONS[card.icon]}"/></svg>'
    )


def chip(agent: Agent | None) -> str:
    return glyph(agent.card, 17) if agent is not None and agent.card is not None else ""


def _place(agent: Agent | None) -> str:
    if agent is None:
        return '<li class="slot empty"></li>'
    where = ""
    if agent.used:
        where = f"{agent.tool.machine} \u00b7 {agent.tool.program}" if agent.tool else NO_MACHINE
    look = "working" if agent.working else "rest"
    line = agent.line
    if not agent.working and line == NOT_RECORDED:  # nothing to say of a resting one's steps
        line = agent.last
    doing = f'<span class="doing" title="{esc(line)}">{esc(line)}</span>' if line else ""
    return (
        f'<li class="slot {look}" data-agent="{esc(agent.name)}">'
        f'<span class="job" title="{esc(agent.job)}">{esc(agent.job)}</span>'
        f"{doing}"
        f'<span class="place">{f"<b>{esc(where)}</b>" if where else ""}'
        f'<span class="who" title="{esc(agent.name)}">{esc(agent.name)}</span></span></li>'
    )


def cards_html(roster: Roster) -> str:
    if roster.error:
        return (
            f'<section class="cards" aria-label="Scheduled agents"><p>{roster.error}</p></section>'
        )
    out = ['<section class="cards" aria-label="Scheduled agents">']
    for card in roster.cards:
        rows = roster.of(card)
        busy = sum(a.working for a in rows)
        hidden = busy - sum(a.working for a in rows[:PLACES])
        state = "resting" if not busy else f"{busy} working"
        if hidden:
            state += f", {hidden} not shown"
        shown = [*rows[:PLACES], *[None] * (PLACES - len(rows[:PLACES]))]
        out.append(
            f'<article class="card c-{card.colour}{"" if busy else " quiet"}" '
            f'data-card="{esc(card.id)}"><h2>{glyph(card, 24)}<span class="title">'
            f'{esc(card.title)}</span><span class="state">{state}</span></h2>'
            f"<ul>{''.join(_place(a) for a in shown)}</ul></article>"
        )
    out.append("</section>")
    return "".join(out)


def gaps_html(roster: Roster) -> str:
    """The agents that report and stand on no card: counted and named, never dropped."""
    if not roster.extra:
        return ""
    n = len(roster.extra)
    names = ", ".join(a.name + (" (working)" if a.working else "") for a in roster.extra)
    return f"<p>{n} more agent{'' if n == 1 else 's'} not on a card: {esc(names)}.</p>"


def centre_svg(roster: Roster, lines: int = 1) -> str:
    """The number in the middle of the circle, under the ``lines`` of counts."""
    if roster.error:
        return ""
    busy = sum(a.working for a in roster.agents.values())
    y = max(46, LINES_AT + (lines - 1) * LINE_STEP + 52)
    return (
        f'<g class="tally"><text class="busy" y="{y}">{busy}</text>'
        f'<text class="sub" y="{y + 46}">of {len(roster.agents)} working</text></g>'
    )


def _polar(r: float, a: float) -> tuple[float, float]:
    return r * math.cos(a), r * math.sin(a)


def _free(circles: Sequence[tuple[float, float, float]], taken: Sequence) -> bool:
    """Whether a badge of these circles covers neither another badge nor the words in the middle."""
    for x, y, r in circles:
        for left, top, right, bottom in _WORDS:
            if math.hypot(x - max(left, min(right, x)), y - max(top, min(bottom, y))) < r:
                return False
        if any(math.hypot(x - u, y - v) < r + w + 2 for u, v, w in taken):
            return False
    return True


def _circles(x: float, y: float, counted: bool) -> list[tuple[float, float, float]]:
    """What a badge at ``(x, y)`` covers: its circle and, with a number, the number's."""
    near = 1 - _OUT / math.hypot(x, y)
    return [(x, y, _DOT), (x * near, y * near, _NUMBER)][: 1 + counted]


def _spot(
    mid: float, counted: bool, taken: Sequence[tuple[float, float, float]]
) -> tuple[float, float]:
    """A badge's place inside the ring: as near the foot of its machine as is still free."""
    near = sorted(
        ((r, step) for r in (171, 134, 97, 60) for step in range(-30, 31)),
        key=lambda c: (171 - c[0]) + 30 * abs(c[1]),
    )
    for r, step in near:
        x, y = _polar(r, mid + step * 19 / r)
        if _free(_circles(x, y, counted), taken):
            return x, y
    return _polar(171, mid)  # no room left anywhere near: at the machine all the same


def _threads(x: float, y: float, index: int, edge: int, colour: str) -> str:
    """The line from a badge to the head of card ``index``, for each size of the map: to the
    map's right edge and on to the cards (the stage cuts it off there)."""
    out = []
    for size, px in zip(("small", "large"), MAP_PX, strict=True):
        head = GAP_PX + index * (CARD_PX + GAP_PX) + BORDER_PX + HEAD_PX / 2
        to = -edge + head * 2 * edge / px
        out.append(
            f'<path class="thread {size} c-{colour}" d="M{x:.1f} {y:.1f}C{x + 260:.1f} '
            f'{y:.1f} {edge - 200} {to:.1f} {edge} {to:.1f}H{6 * edge}"/>'
        )
    return "".join(out)


def badge(
    card: Any,
    names: Sequence[str],
    machine: str,
    mid: float,
    taken: list[tuple[float, float, float]],
    label: Callable[[str], str] = esc,
) -> tuple[float, float, str]:
    """``(x, y, drawing)`` of one card's badge at a machine whose middle angle is ``mid``, with
    the number of those there; what it covers is added to ``taken``."""
    counted = len(names) > 1
    x, y = _spot(mid, counted, taken)
    circles = _circles(x, y, counted)
    taken += circles
    count = ""
    if counted:
        nx, ny = circles[1][0] - x, circles[1][1] - y
        count = (
            f'<circle class="count" cx="{nx:.1f}" cy="{ny:.1f}" r="{_NUMBER}"/>'
            f'<text class="countn" x="{nx:.1f}" y="{ny:.1f}">{len(names)}</text>'
        )
    drawing = (
        f'<g class="badge c-{card.colour}" data-badge="{esc(card.id)}" '
        f'data-at="{esc(machine)}" transform="translate({x:.1f} {y:.1f})">'
        f"<title>{label(f'{card.title} at {machine}: ' + ', '.join(names))}</title>"
        f'<circle class="dot" r="{_DOT}"/><path class="glyph" '
        f'transform="translate(-10.8 -10.8) scale(.9)" d="{ICONS[card.icon]}"/>'
        f"{count}</g>"
    )
    return x, y, drawing


def badges_svg(
    roster: Roster,
    angles: Mapping[str, tuple[float, float]],
    edge: int,
    label: Callable[[str], str] = esc,
    taken: list[tuple[float, float, float]] | None = None,
) -> tuple[str, str]:
    """``(lines, badges)`` for the map: a badge for each card with a working agent at a machine,
    inside the ring at the machine's foot, and a line from it to the card.  No badge covers
    another or the words in the middle, and the lines are drawn under the machines, so that no
    name and no light is covered.  ``angles``: machine to its two angles; ``edge``: half the
    width of the map's box; ``taken``: what badges cover, added to."""
    if roster.error:
        return "", ""
    at: dict[str, dict[str, list[Agent]]] = {}
    for a in roster.working:
        if a.card is not None and a.tool is not None:
            at.setdefault(a.tool.machine, {}).setdefault(a.card.id, []).append(a)
    lines, badges = [], []
    taken = [] if taken is None else taken
    order = [c.id for c in roster.cards]
    for machine, (a0, a1) in angles.items():
        here = at.get(machine, {})
        for cid in sorted(here, key=order.index):
            agents = here[cid]
            card = agents[0].card
            assert card is not None
            names = [a.name for a in agents]
            x, y, drawn = badge(card, names, machine, (a0 + a1) / 2, taken, label)
            lines.append(_threads(x, y, order.index(cid), edge, card.colour))
            badges.append(drawn)
    return "".join(lines), "".join(badges)


#: added to the page's stylesheet only when the layout has ``agent_cards``
CSS = "".join(f".c-{name}{{--c:{value}}}" for name, value in COLOURS.items()) + Template(
    """
.cards{display:flex;flex-direction:column;gap:${gap}px;padding:${gap}px 8px}
.card{flex:none;background:var(--panel);border:${border}px solid var(--line);
border-left:5px solid var(--c);border-radius:8px;overflow:hidden}
.card h2{display:flex;align-items:center;gap:9px;margin:0;padding:0 10px;height:${head}px;
font-size:16px}
.card .title{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.state{font-size:13px;font-weight:400;white-space:nowrap}.quiet .state{color:var(--mute)}
.slot{padding:4px 12px;border-top:1px solid var(--line);height:${place}px;overflow:hidden}
.slot span,.slot b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.slot.rest{opacity:.5}.slot .job{font-size:14px;line-height:19px;font-weight:600}
.slot .doing{font-size:13.5px;line-height:18px}
.slot .place{display:flex;gap:0 10px;font-size:13px;line-height:18px;color:#d4d4d8}
.slot .place b{flex:none;font-weight:400}.slot .who{color:var(--mute)}
.chip{flex:none;vertical-align:-4px}.chip circle{fill:var(--c)}
.glyph{fill:none;stroke:var(--bg);stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round}
.badge .dot{fill:var(--c)}.count{fill:var(--bg);stroke:var(--ink);stroke-width:1.5}
.countn{fill:var(--ink);font-size:13px;font-weight:700;text-anchor:middle;dominant-baseline:central}
.thread{fill:none;stroke:var(--c);stroke-width:2;opacity:.55;pointer-events:none}
.thread.large{display:none}
.name,.gname,.big,.sub,.busy{paint-order:stroke;stroke:var(--bg);stroke-width:6px;
stroke-linejoin:round}
.busy{fill:var(--ink);text-anchor:middle;dominant-baseline:central;font-weight:700;font-size:58px}
.here.on{color:var(--ink)}.here .chip{margin-right:6px}
.their{display:block;font-size:13px;color:var(--mute);overflow-wrap:anywhere}
.here.on+.their{color:var(--ink)}
@media (min-width:1100px){
.lower{display:grid;grid-template-columns:minmax(0,1fr) clamp(320px,27vw,480px);align-items:start}
.lower .stage{display:block;height:${small}px;position:relative;overflow:hidden}
.lower .map{overflow:visible}
.lower .cards{padding-left:0}
.light{min-height:0}.top{flex-wrap:nowrap}.top b{white-space:nowrap}
.say{flex:1;order:0;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;
overflow:hidden;overflow-wrap:anywhere}
.light .here,.light .their{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
@media (min-width:1400px) and (min-height:1300px){
.lower .stage{height:${large}px}.thread.small{display:none}.thread.large{display:inline}}
@media (max-width:1099px){
.lower{display:contents}.cards{order:3}.thread.small,.thread.large{display:none}
.slot{height:auto}.slot span,.slot b{white-space:normal;overflow-wrap:anywhere}
.slot .place{flex-wrap:wrap}.slot .who{margin-left:auto}}
@media (max-width:700px){.whole .sub,.tally .sub{font-size:24px}.busy{font-size:64px}}
"""
).substitute(
    gap=GAP_PX,
    border=BORDER_PX,
    head=HEAD_PX,
    place=PLACE_PX,
    small=MAP_PX[0],
    large=MAP_PX[1],
)
