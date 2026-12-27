# SPDX-License-Identifier: Apache-2.0
"""What a person reads: ``top``, ``explain`` and ``coverage``, from the ledger alone.

Nothing here touches the lake.  Scores shown here are recomputed from the stored observations
(:mod:`homelabnext.risk.run` says what a snapshot holds), with the settings given, so the parts of
a tree always add up to the score printed above them.  Every piece of text that came from data (a
host name, a rule key, a title, a reason) is passed through :func:`~homelabnext.risk.text.plain`
before it reaches a terminal.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .coverage import render_rows
from .entities import group_by_entity
from .expected import HEADING, split_expected
from .ledger import Ledger
from .model import Coverage, Observation, Score, Sight, hour_of, utc
from .score import Settings
from .score import score as score_entity
from .text import plain

__all__ = [
    "ExpectedLine",
    "Explanation",
    "NotScored",
    "blind_rows",
    "coverage_view",
    "explain",
    "render_coverage",
    "render_explain",
    "render_top",
    "top",
]

HOUR = timedelta(hours=1)
_BLIND = (Sight.DARK, Sight.NEVER_SEEN, Sight.UNKNOWN)
TOLERANCE = 1e-6


def _stamp(t: datetime) -> str:
    return utc(t).strftime("%Y-%m-%d %H:%M")


def _observations(
    ledger: Ledger, canon: Mapping[str, str], *, since: datetime, until: datetime
) -> dict[str, list[Observation]]:
    return group_by_entity(ledger.observations(since=since, until=until), canon)


def _latest_rows(ledger: Ledger) -> tuple[list[Coverage], dict[str, Any] | None, datetime | None]:
    found = ledger.latest_coverage_run()
    if found is None:
        return [], None, None
    return ledger.latest_coverage(), found[3], found[2]


# ----------------------------------------------------------------------------- coverage
def blind_rows(rows: list[Coverage]) -> list[Coverage]:
    return [c for c in rows if c.sight in _BLIND]


def coverage_view(ledger: Ledger) -> dict[str, Any]:
    """The newest coverage as data: the rows, the counts of their run and whether it was ok."""
    rows, summary, finished = _latest_rows(ledger)
    return {
        "run_finished": None if finished is None else finished.isoformat(),
        "run_ok": None if summary is None else summary.get("ok"),
        "problems": [] if summary is None else summary.get("problems", []),
        "counts": {} if summary is None else (summary.get("coverage") or {}),
        "source_stale": bool(summary and summary.get("source_stale")),
        "unlisted_alarm": bool(summary and summary.get("unlisted_alarm")),
        "rows": [
            {
                "entity": c.entity,
                "state": c.sight.value,
                "newest": None if c.newest is None else c.newest.isoformat(),
                "reason": c.reason,
            }
            for c in rows
        ],
        "blind": [c.entity for c in blind_rows(rows)],
        "_rows": rows,
    }


def render_coverage(view: Mapping[str, Any]) -> str:
    if view["run_finished"] is None:
        return "no run has recorded coverage yet: every expected host is unproved\n"
    head = f"from the run that finished {view['run_finished'][:16].replace('T', ' ')}Z"
    if view["run_ok"] is False:
        head += "; that run was NOT ok: " + plain("; ".join(view["problems"]))
    return (
        head
        + "\n"
        + render_rows(
            view["_rows"],
            view["counts"],
            stale=view["source_stale"],
            alarm=view["unlisted_alarm"],
        )
    )


# ----------------------------------------------------------------------------- explain
@dataclass(frozen=True)
class ExpectedLine:
    """One rule's expected observations in the window: shown, never scored."""

    rule: str
    count: int
    last: datetime
    title: str


@dataclass(frozen=True)
class Explanation:
    entity: str
    window_hours: int
    at: datetime
    score: Score
    stored: float | None  # the snapshot of exactly this time, if one exists
    state: Coverage | None  # the newest coverage row of the entity
    expected: tuple[ExpectedLine, ...] = ()  # file changes the rollout explains: no points

    @property
    def differs(self) -> bool:
        return self.stored is not None and abs(self.stored - self.score.value) > TOLERANCE

    @property
    def base(self) -> float:
        return sum(c.points for c in self.score.contributions)


class NotScored(Exception):
    """The entity has no score to explain (unknown name, or blind): the message says which."""


def _expected_lines(
    observations: Sequence[Observation], at: datetime, window_hours: int
) -> tuple[ExpectedLine, ...]:
    """The expected observations the score would have counted (the same window test), by rule."""
    by_rule: dict[str, ExpectedLine] = {}
    for o in observations:
        if o.last > at or (at - o.last).total_seconds() / 3600 > window_hours:
            continue
        cur = by_rule.get(o.rule)
        if cur is None:
            by_rule[o.rule] = ExpectedLine(o.rule, o.count, o.last, o.title)
        else:
            newer = o.last > cur.last
            by_rule[o.rule] = ExpectedLine(
                o.rule,
                cur.count + o.count,
                max(cur.last, o.last),
                o.title if newer else cur.title,
            )
    return tuple(sorted(by_rule.values(), key=lambda x: (-x.count, x.rule)))


def explain(
    ledger: Ledger,
    settings: Settings,
    entity: str,
    *,
    window_hours: int = 24,
    at: datetime | None = None,
) -> Explanation:
    """The score of ``entity`` over ``window_hours`` at ``at`` (default: its newest snapshot),
    recomputed from the stored observations."""
    folded = entity.casefold()
    rows, _summary, _finished = _latest_rows(ledger)
    state = next((c for c in rows if c.entity.casefold() == folded), None)
    snaps = {
        s.entity: s for s in ledger.latest_snapshots(window_hours) if s.entity.casefold() == folded
    }
    name = state.entity if state else (next(iter(snaps)) if snaps else None)
    if name is None:
        raise NotScored(f"{plain(entity)}: no such entity in the ledger")
    if state is not None and state.sight is Sight.EXERCISE_TARGET:  # not even at a past time
        raise NotScored(f"{plain(name)}: no score. State exercise-target: {plain(state.reason)}.")
    if state is not None and not state.scored and at is None:
        raise NotScored(
            f"{plain(name)}: no score. State {state.sight.value}: {plain(state.reason)}. "
            "A host that cannot be seen has no score, never a score of zero."
        )
    history = ledger.snapshots(name, window_hours)
    when = utc(at) if at is not None else (history[-1].at if history else None)
    if when is None:
        raise NotScored(f"{plain(name)}: no snapshot has been stored yet; give --at")
    obs = _observations(
        ledger,
        {folded: name},
        since=hour_of(when - window_hours * HOUR),
        until=when + HOUR,
    )
    scored, expected = split_expected(obs.get(name, ()))
    sc = score_entity(name, scored, window_hours, when, settings)
    stored = next((s.value for s in history if s.at == when), None)
    return Explanation(
        name, window_hours, when, sc, stored, state, _expected_lines(expected, when, window_hours)
    )


def render_explain(x: Explanation) -> str:
    sc = x.score
    seen = ""
    if x.state is not None:
        seen = f"state {x.state.sight.value}"
        if x.state.sight is Sight.UNLISTED:
            seen += " (not in the expected list)"
    lines = [
        f"{plain(x.entity)}  window {x.window_hours}h  at {_stamp(x.at)}Z  {seen}".rstrip(),
        f"score {sc.value:.2f} = points {x.base:.2f} x breadth factor {sc.factor:.2f} "
        f"(breadth {sc.breadth} tactics)",
    ]
    if x.stored is not None:
        lines.append(
            f"stored value {x.stored:.2f}"
            + (
                "  DIFFERS: the settings changed or a late read replaced an hour since it was stored"
                if x.differs
                else "  (the same)"
            )
        )
    else:
        lines.append("no snapshot was stored for exactly this time; shown from the observations")
    if not sc.contributions:
        if x.expected:
            lines.append("no finding in the window that scores: the score is 0")
            lines.extend(_render_expected(x))
        else:
            lines.append("no finding in the window: seen and quiet, so the score is 0")
        return "\n".join(lines) + "\n"
    tree: dict[str, dict[str, list[tuple[Any, float]]]] = defaultdict(lambda: defaultdict(list))
    for c in sc.contributions:
        for tactic, tech, pts in c.parts:
            tree[tactic][tech].append((c, pts))
    totals = {t: sum(p for ts in tree[t].values() for _, p in ts) for t in tree}
    for tactic in sorted(tree, key=lambda t: (-totals[t], t)):
        lines.append(f"  {plain(tactic)}  {totals[tactic]:.2f}")
        techs = tree[tactic]
        for tech in sorted(techs, key=lambda k: (-sum(p for _, p in techs[k]), k)):
            lines.append(
                f"    {plain(tech) or '(no technique)'}  {sum(p for _, p in techs[tech]):.2f}"
            )
            for c, pts in sorted(techs[tech], key=lambda cp: (-cp[1], cp[0].rule)):
                title = f'  "{plain(c.title)}"' if c.title else ""
                lines.append(
                    f"      {plain(c.rule)}  {pts:.2f} pts  x{c.count} findings  "
                    f"last {_stamp(c.last)}Z{title}"
                )
    lines.extend(_render_expected(x))
    return "\n".join(lines) + "\n"


def _render_expected(x: Explanation) -> list[str]:
    if not x.expected:
        return []
    lines = [f"  {HEADING}"]
    for e in x.expected:
        title = f'  "{plain(e.title)}"' if e.title else ""
        lines.append(f"      {plain(e.rule)}  x{e.count} findings  last {_stamp(e.last)}Z{title}")
    return lines


# ----------------------------------------------------------------------------- top
def top(ledger: Ledger, settings: Settings, *, window_hours: int = 24) -> dict[str, Any]:
    """The newest picture as data: blind hosts, hosts that cannot be scored, then scored hosts by
    value.  Only hosts the newest coverage says are scored appear with a score."""
    rows, summary, finished = _latest_rows(ledger)
    scored_names = {c.entity: c for c in rows if c.scored}
    snaps = [s for s in ledger.latest_snapshots(window_hours) if s.entity in scored_names]
    canon = {c.casefold(): c for c in scored_names}
    obs: dict[str, list[Observation]] = {}
    if snaps:
        obs = _observations(
            ledger,
            canon,
            since=hour_of(min(s.at for s in snaps) - window_hours * HOUR),
            until=max(s.at for s in snaps) + HOUR,
        )
    scores = []
    for s in snaps:
        sc = score_entity(
            s.entity, split_expected(obs.get(s.entity, ()))[0], window_hours, s.at, settings
        )
        scores.append(
            {
                "entity": s.entity,
                "value": s.value,
                "breadth": s.breadth,
                "factor": sc.factor,
                "at": s.at.isoformat(),
                "unlisted": scored_names[s.entity].sight is Sight.UNLISTED,
                "findings_in_window": bool(sc.contributions),
                "recomputed_differs": abs(sc.value - s.value) > TOLERANCE,
                "contributions": [
                    {
                        "rule": c.rule,
                        "points": c.points,
                        "count": c.count,
                        "last": c.last.isoformat(),
                        "tactics": list(c.tactics),
                        "techniques": list(c.techniques),
                        "title": c.title,
                    }
                    for c in sc.contributions[:3]
                ],
            }
        )
    return {
        "window_hours": window_hours,
        "run_finished": None if finished is None else finished.isoformat(),
        "run_ok": None if summary is None else summary.get("ok"),
        "problems": [] if summary is None else summary.get("problems", []),
        "blind": [
            {"entity": c.entity, "state": c.sight.value, "reason": c.reason}
            for c in rows
            if c.sight in _BLIND
        ],
        "cannot_be_scored": [
            {"entity": c.entity, "state": c.sight.value, "reason": c.reason}
            for c in rows
            if c.sight in (Sight.NO_SENSOR, Sight.EXERCISE_TARGET)
        ],
        "scores": scores,
    }


def render_top(view: Mapping[str, Any]) -> str:
    w = view["window_hours"]
    if view["run_finished"] is None:
        return "no run has been recorded yet: nothing is known about any host\n"
    lines = [
        f"risk, window {w}h; newest run finished {view['run_finished'][:16].replace('T', ' ')}Z"
    ]
    if view["run_ok"] is False:
        lines.append(
            "THE NEWEST RUN WAS NOT OK (" + plain("; ".join(view["problems"])) + "): scores below "
            "are from the last good run"
        )
    if view["blind"]:
        lines.append("")
        lines.append("BLIND: not seen, so NO SCORE (this is not zero)")
        for b in view["blind"]:
            lines.append(f"  {plain(b['entity'])}  {b['state']}  {plain(b['reason'])}")
    if view["cannot_be_scored"]:
        lines.append("")
        lines.append("cannot be scored (declared without a sensor, or a range target)")
        for b in view["cannot_be_scored"]:
            lines.append(f"  {plain(b['entity'])}  {plain(b['reason'])}")
    lines.append("")
    if not view["scores"]:
        lines.append("no host has a score yet")
        return "\n".join(lines) + "\n"
    table = [("HOST", "SCORE", "BREADTH", "FACTOR", "AS OF", "TOP CONTRIBUTIONS")]
    for s in view["scores"]:
        name = plain(s["entity"]) + (" [unlisted]" if s["unlisted"] else "")
        if s["contributions"]:
            why = "; ".join(f"{plain(c['rule'])} {c['points']:.1f}" for c in s["contributions"])
        else:
            why = "seen, no finding in the window"
        if s["recomputed_differs"]:
            why += "  (settings changed since)"
        table.append(
            (
                name,
                f"{s['value']:.2f}",
                str(s["breadth"]),
                f"x{s['factor']:.2f}",
                s["at"][5:16].replace("T", " "),
                why,
            )
        )
    widths = [max(len(t[i]) for t in table) for i in range(5)]
    for t in table:
        lines.append(("  ".join(t[i].ljust(widths[i]) for i in range(5)) + "  " + t[5]).rstrip())
    return "\n".join(lines) + "\n"
