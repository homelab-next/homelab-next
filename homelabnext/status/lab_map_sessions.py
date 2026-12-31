# SPDX-License-Identifier: Apache-2.0
"""The working sessions on the lab map (docs/status.md, "Session cards"): cards left of the map, a
place for each session, and a badge at the machine a working one's command names.

Read from the rows of the senders with ``agents_pages: false`` alone, the last
:data:`SINCE_S` seconds of them, plus the one private line a call may carry (``store.doing``).
No command, path or text of a task reaches the hub from those senders, and nothing here shows one.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from string import Template
from typing import Any

from . import lab_map_agents as AG
from .hud_words import esc
from .model import parse_iso

__all__ = ["CSS", "SINCE_S", "Card", "Sessions", "cards_of", "read"]

#: how far back a session is read
SINCE_S = 86400
UNREADABLE = "The sessions\u2019 reports cannot be read."
NOT_READ = "machine not read"
#: the tools that run a command: only for these can a machine be named or missed
_SHELL = frozenset({"Bash", "PowerShell", "exec", "exec_command", "shell", "shell_command"})
_OVER = ("session_end", "stop")
_PROGRAM = {"claude-code": "Claude Code", "codex": "Codex"}


@dataclass(frozen=True)
class Card:
    id: str
    title: str
    colour: str
    icon: str
    host: str
    helpers: bool = False
    places: int = 1


@dataclass
class Session:
    id: str
    host: str = ""
    helper: bool = False
    name: str = ""
    program: str = ""
    working: bool = False
    failed: bool = False
    started: float = 0.0
    seen: float = 0.0
    used: str = ""
    machine: str = ""  # the one its latest command names, else its own
    read: bool = False  # that machine was read from the command
    own: str = ""
    words: str = ""

    @property
    def doing(self) -> str:
        if self.own or self.words:
            return self.own or self.words
        return f"Using {self.used}, reason not recorded" if self.used else AG.NOT_RECORDED

    @property
    def line(self) -> str:
        if self.working or self.doing == AG.NOT_RECORDED:
            return self.doing
        return ("Failed: " if self.failed else "Last: ") + self.doing

    @property
    def where(self) -> str:
        missed = self.used in _SHELL and not self.read
        return f"{self.machine} \u00b7 {NOT_READ}" if missed else self.machine


@dataclass
class Sessions:
    cards: tuple[Card, ...]
    by_card: dict[str, list[Session]] = field(default_factory=dict)
    extra: int = 0  # sessions no card is for
    error: str = ""

    def of(self, card: Card) -> list[Session]:
        """The working ones first, the newest first, then the most recently active."""
        rows = self.by_card.get(card.id, [])
        return sorted(rows, key=lambda s: (not s.working, -(s.started if s.working else s.seen)))

    @property
    def working(self) -> list[tuple[Card, Session]]:
        return [(c, s) for c in self.cards for s in self.of(c) if s.working]


def cards_of(doc: Mapping[str, Any], machines: Collection[str]) -> tuple[Card, ...]:
    """The session cards of a layout that passed its schema; ``ValueError`` says what is wrong."""
    cards = tuple(
        Card(
            c["id"],
            c["title"],
            c["colour"],
            c["icon"],
            c["host"],
            bool(c.get("helpers")),
            int(c.get("places", 1)),
        )
        for c in doc.get("session_cards") or ()
    )
    ids = [c.id for c in cards]
    if len(set(ids)) != len(ids):
        raise ValueError("session_cards: a card id is used more than once")
    if len({(c.host, c.helpers) for c in cards}) != len(cards):
        raise ValueError("session_cards: two cards are for the same sessions of one host")
    if off := sorted({c.host for c in cards} - set(machines)):
        raise ValueError(f"session_cards name a machine that is not on the map: {', '.join(off)}")
    return cards


def read(
    store: Any,
    events: Sequence[Mapping[str, Any]],
    now: float,
    cards: Sequence[Card],
    machines: Collection[str],
    words: Mapping[str, str] | None = None,
) -> Sessions:
    """Every session of ``events`` at ``now``, each on the card for its host and kind."""
    out = Sessions(tuple(cards))
    by_session: dict[str, list[Mapping[str, Any]]] = {}
    for e in events:
        by_session.setdefault(e["session_id"], []).append(e)
    own = AG.own_words(store, list(by_session))
    for sid, evs in by_session.items():
        evs = sorted(evs, key=AG.event_order)
        first, last = evs[0], evs[-1]
        runtime = last["runtime"]
        helper = runtime == "codex" or any(e.get("parent_session_id") for e in evs)
        host = next((e["host"] for e in reversed(evs) if e.get("host")), "")
        card = next((c for c in cards if c.host == host and c.helpers == helper), None)
        if card is None:
            out.extra += 1
            continue
        agent = next((e["agent"] for e in reversed(evs) if e.get("agent")), "")
        local = any(e.get("engine") == "local" for e in evs)
        program = _PROGRAM.get(runtime, runtime)
        seen = parse_iso(last["time"])
        s = Session(
            sid,
            host,
            helper,
            name=agent or program,
            program=f"{program}, local model" if local else program,
            working=last["kind"] not in _OVER
            and now - seen < store.thresholds.for_session(runtime, None),
            failed=last.get("outcome") == "error",
            started=parse_iso(first["time"]),
            seen=seen,
            machine=host,
        )
        if call := AG.latest_call(evs):
            s.used = call["tool"]
            s.own = own.get(call["event_id"], "")
            s.words = AG.tool_of(call["tool"], words or {})[0] or ""
            if call.get("target") in machines:
                s.machine, s.read = call["target"], True
        out.by_card.setdefault(card.id, []).append(s)
    return out


# ---------------------------------------------------------------- drawing
def _place(s: Session | None) -> str:
    if s is None:
        return '<li class="slot empty"></li>'
    look = "working" if s.working else "rest"
    where = f"<b>{esc(s.where)}</b>" if s.used else ""
    return (
        f'<li class="slot {look}" data-session="{esc(s.id)}">'
        f'<span class="job" title="{esc(s.name)}">{esc(s.name)}</span>'
        f'<span class="doing" title="{esc(s.line)}">{esc(s.line)}</span>'
        f'<span class="place">{where}<span class="who">{esc(s.program)}</span></span></li>'
    )


def cards_html(sessions: Sessions) -> str:
    opening = '<section class="cards sessions" aria-label="Working sessions">'
    if sessions.error:
        return f"{opening}<p>{sessions.error}</p></section>"
    out = [opening]
    for card in sessions.cards:
        rows = sessions.of(card)
        shown = rows[: card.places]
        busy = sum(s.working for s in rows)
        hidden = busy - sum(s.working for s in shown)
        state = "resting" if not busy else f"{busy} working"
        if hidden:
            state += f", {hidden} not shown"
        places = [*shown, *[None] * (card.places - len(shown))]
        out.append(
            f'<article class="card c-{card.colour}{"" if busy else " quiet"}" '
            f'data-card="{esc(card.id)}"><h2>{AG.glyph(card, 24)}<span class="title">'
            f'{esc(card.title)}</span><span class="state">{state}</span></h2>'
            f"<ul>{''.join(_place(s) for s in places)}</ul></article>"
        )
    out.append("</section>")
    return "".join(out)


def gaps_html(sessions: Sessions) -> str:
    if not sessions.extra:
        return ""
    n = sessions.extra
    return f"<p>{n} more session{'' if n == 1 else 's'} not on a card.</p>"


def _threads(x: float, y: float, head: float, edge: int, colour: str) -> str:
    """The line from a badge to a card head ``head`` px down the left column, for each size of
    the map: to the map's left edge and on to the cards (the stage cuts it off there)."""
    out = []
    for size, px in zip(("small", "large"), AG.MAP_PX, strict=True):
        to = -edge + head * 2 * edge / px
        out.append(
            f'<path class="thread left {size} c-{colour}" d="M{x:.1f} {y:.1f}C{x - 260:.1f} '
            f'{y:.1f} {200 - edge} {to:.1f} {-edge} {to:.1f}H{-6 * edge}"/>'
        )
    return "".join(out)


def badges_svg(
    sessions: Sessions,
    angles: Mapping[str, tuple[float, float]],
    edge: int,
    taken: list[tuple[float, float, float]],
    label: Callable[[str], str] = esc,
) -> tuple[str, str]:
    """``(lines, badges)``: a badge for each card with a working session at a machine, placed
    clear of the badges already ``taken``."""
    if sessions.error:
        return "", ""
    heads: dict[str, float] = {}
    top = AG.GAP_PX
    for card in sessions.cards:
        heads[card.id] = top + AG.BORDER_PX + AG.HEAD_PX / 2
        top += AG.HEAD_PX + card.places * AG.PLACE_PX + 2 * AG.BORDER_PX + AG.GAP_PX
    at: dict[str, dict[str, list[str]]] = {}
    for card, s in sessions.working:
        at.setdefault(s.machine, {}).setdefault(card.id, []).append(s.name)
    cards = {c.id: c for c in sessions.cards}
    lines, badges = [], []
    for machine, (a0, a1) in angles.items():
        for cid, names in at.get(machine, {}).items():
            card = cards[cid]
            x, y, drawn = AG.badge(card, names, machine, (a0 + a1) / 2, taken, label)
            lines.append(_threads(x, y, heads[cid], edge, card.colour))
            badges.append(drawn)
    return "".join(lines), "".join(badges)


#: added to the stylesheet only when the layout has ``session_cards``.  Three columns from 1400 px,
#: where the map still has room; below that the session cards stand in a row under it
CSS = Template(
    """
.thread.left{display:none}
@media (min-width:1100px){
.lower.three{grid-template-areas:"stage cards" "sessions sessions"}
.lower.three .stage{grid-area:stage}.lower.three .cards{grid-area:cards}
.lower.three .sessions{grid-area:sessions;flex-direction:row;flex-wrap:wrap;padding:${gap}px 8px}
.sessions .card{flex:1 1 300px}}
@media (min-width:1400px){
.lower.three{grid-template-columns:${side} minmax(0,1fr) ${side};
grid-template-areas:"sessions stage cards"}
.lower.three .sessions{flex-direction:column;flex-wrap:nowrap;padding:${gap}px 0 ${gap}px 8px}
.sessions .card{flex:none}
.thread.left.small{display:inline}}
@media (min-width:1400px) and (max-width:1799px) and (min-height:1300px){
.lower.three .stage{height:${small}px}
.lower.three .thread.small{display:inline}.lower.three .thread.large{display:none}}
@media (min-width:1800px) and (min-height:1300px){
.thread.left.small{display:none}.thread.left.large{display:inline}}
"""
).substitute(gap=AG.GAP_PX, side="clamp(300px,23vw,420px)", small=AG.MAP_PX[0])
