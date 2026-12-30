# SPDX-License-Identifier: Apache-2.0
"""The scheduled agents on the lab map (docs/status.md, "Lab map page"): cards beside the map, a
badge at the machine whose program a working agent uses, and the agent line of an alert.

Nothing new is collected.  The agents are those of the hub's own agent list: the same store and
the same :func:`.agents.model.derive_sessions`, with the store's thresholds and the agent pages'
clock.  Only the summary tier is read, plus, where the store has it, the one private line an agent
gives of what it is doing (``store.doing``).  The layout says which agent stands on which card
and which program and machine a tool is of; without ``agent_cards`` nothing here is drawn.

The words of a card are plain text, escaped.  No command and no tool argument is ever shown.
"""

from __future__ import annotations

import math
import re
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .agents.model import derive_sessions
from .hud_words import esc
from .model import parse_iso

__all__ = ["CSS", "Card", "Roster", "Tool", "cards_of", "named_in", "read", "tool_of"]

PLACES = 2
MAX_DOING = 80
NOT_RECORDED = "What it\u2019s doing isn\u2019t recorded"
UNREADABLE = "The agents\u2019 reports cannot be read."
NO_MACHINE = "machine not known"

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
    "globe": (
        "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"
    ),
}
#: a session that is not working: what is said before its last step
_LAST = {"errored": "Last, failed: ", "stuck": "Last, stuck: ", "waiting": "Last, waiting: "}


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
    tools: dict[str, Tool] = {}
    for key, value in (doc.get("agent_tools") or {}).items():
        server, slash, tool = key.partition("/")
        spelled = _server_key(server) + slash + tool
        if spelled in tools:
            raise ValueError(f"agent_tools: {key} is there twice, in two spellings")
        tools[spelled] = Tool(value["program"], value["machine"])
    if off := sorted({t.machine for t in tools.values()} - set(machines)):
        raise ValueError(f"agent_tools name a machine that is not on the map: {', '.join(off)}")
    return cards, tools


def tool_of(name: str, tools: Mapping[str, Tool]) -> tuple[Tool | None, str]:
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

    @property
    def doing(self) -> str:
        if self.own:
            return self.own
        if not self.used:
            return NOT_RECORDED
        return f"Using {self.tool.program if self.tool else self.used}, reason not recorded"

    @property
    def line(self) -> str:
        """The doing line of a card's place."""
        if self.working or (not self.used and not self.own):
            return self.doing
        return _LAST.get(self.state, "Last: ") + self.doing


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


def _order(event: Mapping[str, Any]) -> tuple[float, int, str]:
    tail = str(event["event_id"]).rpartition(":")[2]
    return parse_iso(event["time"]), int(tail) if tail.isdigit() else 0, event["event_id"]


def _call(events: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The latest tool call of a session: its start, or else its end."""
    for kind in ("tool_start", "tool_end"):
        hits = [e for e in events if e["kind"] == kind and e.get("tool")]
        if hits:
            return max(hits, key=_order)
    return None


def read(
    store: Any,
    events: Sequence[Mapping[str, Any]],
    now: float,
    cards: Sequence[Card],
    tools: Mapping[str, Tool],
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
    calls = {name: _call(by_session[s["session_id"]]) for name, s in chosen.items()}
    words = _own_words(store, [s["session_id"] for s in chosen.values()])
    for name, s in chosen.items():
        agent = roster.agents.get(name)
        if agent is None:
            agent = Agent(name)
            roster.extra.append(agent)
        agent.reported = True
        agent.state = s["state"]
        agent.working = s["state"] == "working"
        agent.started = parse_iso(s["first_seen"])
        agent.seen = parse_iso(s["last_seen"])
        if call := calls[name]:
            agent.tool, agent.used = tool_of(call["tool"], tools)
            agent.own = words.get(call["event_id"], "")
    roster.extra.sort(key=lambda a: a.name)
    return roster


def _rank(session: Mapping[str, Any]) -> tuple[bool, float]:
    """Which session of an agent stands for it: a working one (the newest), else the latest."""
    working = session["state"] == "working"
    return working, parse_iso(session["first_seen" if working else "last_seen"])


def _own_words(store: Any, sessions: Sequence[str]) -> dict[str, str]:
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
def _glyph(card: Card, size: int) -> str:
    return (
        f'<svg class="chip c-{card.colour}" viewBox="-16 -16 32 32" width="{size}" '
        f'height="{size}" aria-hidden="true"><circle r="16"/><path class="glyph" '
        f'transform="translate(-9.6 -9.6) scale(.8)" d="{ICONS[card.icon]}"/></svg>'
    )


def chip(agent: Agent | None) -> str:
    return _glyph(agent.card, 17) if agent is not None and agent.card is not None else ""


def _place(agent: Agent | None) -> str:
    if agent is None:
        return '<li class="slot empty"></li>'
    where = ""
    if agent.used:
        where = f"{agent.tool.machine} \u00b7 {agent.tool.program}" if agent.tool else NO_MACHINE
    look = "working" if agent.working else "rest"
    return (
        f'<li class="slot {look}" data-agent="{esc(agent.name)}">'
        f'<span class="job" title="{esc(agent.job)}">{esc(agent.job)}</span>'
        f'<span class="doing" title="{esc(agent.line)}">{esc(agent.line)}</span>'
        f'<span class="place">{f"<b>{esc(where)}</b>" if where else ""}'
        f'<span class="who">{esc(agent.name)}</span></span></li>'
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
            f'data-card="{esc(card.id)}"><h2>{_glyph(card, 24)}<span class="title">'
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


def centre_svg(roster: Roster) -> str:
    """The number in the middle of the circle."""
    if roster.error:
        return ""
    busy = sum(a.working for a in roster.agents.values())
    return (
        f'<g class="tally"><text class="busy" y="46">{busy}</text>'
        f'<text class="sub" y="92">of {len(roster.agents)} working</text></g>'
    )


def _polar(r: float, a: float) -> tuple[float, float]:
    return r * math.cos(a), r * math.sin(a)


def badges_svg(
    roster: Roster,
    angles: Mapping[str, tuple[float, float]],
    edge: int,
    label: Callable[[str], str] = esc,
) -> tuple[str, str]:
    """``(lines, badges)`` for the map: a badge for each card with a working agent at a machine,
    at the machine's foot, and a line from it to the map's right edge at the card's height (the
    cards beside the map share its height in equal parts).  The lines are drawn under the
    machines, so that no name and no light is covered.  ``angles``: machine to its two angles;
    ``edge``: half the width of the map's box."""
    if roster.error:
        return "", ""
    at: dict[str, dict[str, list[Agent]]] = {}
    for a in roster.working:
        if a.card is not None and a.tool is not None:
            at.setdefault(a.tool.machine, {}).setdefault(a.card.id, []).append(a)
    lines, badges = [], []
    order = [c.id for c in roster.cards]
    for index, (machine, (a0, a1)) in enumerate(angles.items()):
        here = at.get(machine)
        if not here:
            continue
        mid = (a0 + a1) / 2
        ids = sorted(here, key=order.index)
        for i, cid in enumerate(ids):
            agents = here[cid]
            card = agents[0].card
            assert card is not None
            # two beside each other, the rows going inwards; a lone one stands in the middle,
            # every other machine a little deeper, so that neighbours do not touch
            side = 0 if len(ids) == 1 else (-18 if i % 2 == 0 else 18)
            r = 180 - (i // 2) * 36 - (index % 2) * 30 * (len(ids) == 1)
            x, y = _polar(r, mid + side / r)
            y_card = -edge + 2 * edge * (order.index(cid) / len(order)) + 34
            lines.append(
                f'<path class="thread c-{card.colour}" d="M{x:.1f} {y:.1f}C{x + 260:.1f} '
                f'{y:.1f} {edge - 200} {y_card:.1f} {edge} {y_card:.1f}"/>'
            )
            names = ", ".join(a.name for a in agents)
            count = ""
            if len(agents) > 1:
                count = (
                    '<circle class="count" cx="13" cy="-12" r="10"/>'
                    f'<text class="countn" x="13" y="-12">{len(agents)}</text>'
                )
            badges.append(
                f'<g class="badge c-{card.colour}" data-badge="{esc(cid)}" '
                f'data-at="{esc(machine)}" transform="translate({x:.1f} {y:.1f})">'
                f"<title>{label(f'{card.title} at {machine}: {names}')}</title>"
                f'<circle class="dot" r="17"/><path class="glyph" '
                f'transform="translate(-10.8 -10.8) scale(.9)" d="{ICONS[card.icon]}"/>'
                f"{count}</g>"
            )
    return "".join(lines), "".join(badges)


#: added to the page's stylesheet only when the layout has ``agent_cards``
CSS = (
    "".join(f".c-{name}{{--c:{value}}}" for name, value in COLOURS.items())
    + """
.cards{display:flex;flex-direction:column;gap:6px;padding:6px 8px}
.slot .place{display:flex;flex-wrap:wrap}
.card{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--c);
border-radius:8px;overflow:hidden;display:flex;flex-direction:column}
.card h2{display:flex;align-items:center;gap:9px;margin:0;padding:4px 10px 2px;font-size:16px}
.card .title{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.state{font-size:13px;font-weight:400;white-space:nowrap}.quiet .state{color:var(--mute)}
.card ul{display:flex;flex-direction:column;flex:1;min-height:0}
.slot{flex:1;padding:2px 12px;border-top:1px solid var(--line);min-height:58px}
.slot span,.slot b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.slot.rest{opacity:.5}.slot .job{font-size:14px;font-weight:600}.slot .doing{font-size:13.5px}
.place{display:flex;gap:0 10px;font-size:13px;color:#d4d4d8}.slot .place b{font-weight:400}
.slot .who{color:var(--mute);flex:0 1 auto}
.chip{flex:none;vertical-align:-4px}.chip circle{fill:var(--c)}
.glyph{fill:none;stroke:var(--bg);stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round}
.badge .dot{fill:var(--c)}.count{fill:var(--bg);stroke:var(--ink);stroke-width:1.5}
.countn{fill:var(--ink);font-size:13px;font-weight:700;text-anchor:middle;dominant-baseline:central}
.thread{fill:none;stroke:var(--c);stroke-width:2;opacity:.55;pointer-events:none}
.name{paint-order:stroke;stroke:var(--bg);stroke-width:6px;stroke-linejoin:round}
.busy{fill:var(--ink);text-anchor:middle;dominant-baseline:central;font-weight:700;font-size:58px}
.here.on{color:var(--ink)}.here .chip{margin-right:6px}
.their{display:block;font-size:13px;color:var(--mute);overflow-wrap:anywhere}
.here.on+.their{color:var(--ink)}
@media (min-width:1100px){
.lower{display:grid;justify-content:center;
grid-template-columns:minmax(0,max(800px,calc(100vh - 220px))) clamp(320px,27vw,480px)}
.lower .stage{display:block;width:100%;aspect-ratio:1;position:relative;align-self:start}
.lower .cards{height:0;min-height:100%;display:grid;grid-auto-rows:minmax(0,1fr);padding:0 8px 0 0}}
@media (max-width:1099px){
.lower{display:contents}.cards{order:3}.thread{display:none}
.slot span,.slot b{white-space:normal;overflow-wrap:anywhere}.slot .who{margin-left:auto}}
@media (max-width:700px){.badge .dot{r:24px}.busy{font-size:76px}}
"""
)
