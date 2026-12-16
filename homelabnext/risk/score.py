# SPDX-License-Identifier: Apache-2.0
"""The scoring function: observations of one entity in, one ``Score`` out.  Pure: no I/O, no clock
(the moment is an argument), no state.  Every number is a field of ``Settings`` with its default.

Method, in order:

1. Observations of another entity, later than ``at``, or older than the window (by ``last``) are
   ignored, so any past moment can be recomputed.
2. All hours of one rule are folded into one: count summed, highest severity, age from the latest
   ``last``.  Findings behind it are shown (``count``) and never scored: 1 finding and 500 findings
   of one rule are worth the same.
3. points = weight x confidence, then decayed by 0.5 ** (age / half-life).  The weight comes from
   the severity (0 and any unlisted value count as 1) unless the rule has its own; the confidence is
   the default unless the rule has its own.  The half-life belongs to the tactic and is multiplied
   by ``long_window_factor`` when the window is longer than ``long_window_after_hours`` (so the
   7 day score still sees a slow sequence).  A rule whose decayed points are under
   ``minimum_points`` is dropped.
4. One rule is never paid twice.  Its points are split evenly over its distinct tactics (a technique
   may have several; a rule may name several techniques), and a tactic's share is split evenly over
   the rule's techniques in that tactic.  A rule with no technique, or only unknown ones, sits in the
   tactic ``unknown`` (an unknown id next to known ones is left out; the tactic is only for rules
   that have no known tactic).  Each tactic share decays with that tactic's half-life.
5. Cap per technique: within one tactic, the best rule on a technique in full plus 30 % of the
   others, at most ``technique_cap``.  A rule with no technique is its own group.
6. Cap per tactic: the techniques of a tactic add up to at most ``tactic_cap``.  A capped group or
   tactic is scaled down evenly, so each rule's contribution is what it kept.
7. Base = the sum over tactics; it is the sum of the contributions.
8. Breadth counts the tactics with ``breadth_floor`` points or more, never ``unknown``, and never
   more than there are different rules to account for them: a tactic is counted only when it can be
   matched to its own rule that has points in it, so one finding spread over three tactics is one
   thing and has breadth 1.  The factor is 1 + ``breadth_step`` x (breadth - 1), at most
   ``breadth_maximum``; value = base x factor.

Left out on purpose for now: habit, chain, criticality.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

from homelabnext.risk.model import Contribution, Observation, Score, utc
from homelabnext.risk.tactics import UNKNOWN, tactics_of

#: Hours for points to halve, by tactic: design range 12 to 72.  Discovery is noisy and short,
#: persistence and resource development stay for days; the others sit between.
DEFAULT_HALF_LIFE_HOURS: Mapping[str, float] = {
    "reconnaissance": 48.0,
    "resource-development": 72.0,
    "initial-access": 48.0,
    "execution": 24.0,
    "persistence": 72.0,
    "privilege-escalation": 48.0,
    "defense-evasion": 36.0,
    "credential-access": 48.0,
    "discovery": 12.0,
    "lateral-movement": 36.0,
    "collection": 36.0,
    "command-and-control": 48.0,
    "exfiltration": 36.0,
    "impact": 48.0,
    UNKNOWN: 24.0,
}
DEFAULT_WEIGHTS: Mapping[int, float] = {1: 5.0, 2: 15.0, 3: 30.0, 4: 60.0, 5: 90.0}


def _finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    if value < 0:
        raise ValueError(f"{name} must not be negative, got {value!r}")
    return float(value)


@dataclass(frozen=True)
class Settings:
    """Every number of the scorer.  Refused at construction: a negative or non-finite number, a
    confidence outside 0 to 1, a half-life of 0.  Do not mutate the mappings after construction."""

    weight_by_severity: Mapping[int, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    confidence: float = 0.5
    rule_confidence: Mapping[str, float] = field(default_factory=dict)
    rule_weight: Mapping[str, float] = field(default_factory=dict)
    half_life_hours: Mapping[str, float] = field(
        default_factory=lambda: dict(DEFAULT_HALF_LIFE_HOURS)
    )
    default_half_life_hours: float = 24.0  # a tactic the table above does not list
    long_window_after_hours: float = 24.0
    long_window_factor: float = 4.0
    minimum_points: float = 0.5
    technique_cap: float = 100.0
    technique_others_share: float = 0.3
    tactic_cap: float = 120.0
    breadth_floor: float = 10.0
    breadth_step: float = 0.5
    breadth_maximum: float = 3.0

    def __post_init__(self) -> None:
        for name in (
            "confidence",
            "default_half_life_hours",
            "long_window_after_hours",
            "long_window_factor",
            "minimum_points",
            "technique_cap",
            "technique_others_share",
            "tactic_cap",
            "breadth_floor",
            "breadth_step",
            "breadth_maximum",
        ):
            _finite(name, getattr(self, name))
        for name, mapping in (
            ("weight_by_severity", self.weight_by_severity),
            ("rule_confidence", self.rule_confidence),
            ("rule_weight", self.rule_weight),
            ("half_life_hours", self.half_life_hours),
        ):
            for key, value in mapping.items():
                _finite(f"{name}[{key!r}]", value)
        for value in (self.confidence, *self.rule_confidence.values()):
            if not 0 <= value <= 1:
                raise ValueError(f"a confidence must be between 0 and 1, got {value!r}")
        if self.technique_others_share > 1:
            raise ValueError("technique_others_share must be at most 1")
        if self.breadth_maximum < 1:
            raise ValueError("breadth_maximum must be at least 1")
        for value in (self.default_half_life_hours, *self.half_life_hours.values()):
            if value <= 0:
                raise ValueError("a half-life must be above 0")
        if self.long_window_factor <= 0:
            raise ValueError("long_window_factor must be above 0")

    def weight_of(self, rule: str, severity: int) -> float:
        if rule in self.rule_weight:
            return float(self.rule_weight[rule])
        return float(self.weight_by_severity.get(severity, self.weight_by_severity.get(1, 1.0)))

    def confidence_of(self, rule: str) -> float:
        return float(self.rule_confidence.get(rule, self.confidence))

    def half_life_of(self, tactic: str, window_hours: int) -> float:
        base = float(self.half_life_hours.get(tactic, self.default_half_life_hours))
        return base * (
            self.long_window_factor if window_hours > self.long_window_after_hours else 1.0
        )


@dataclass
class _Rule:
    rule: str
    count: int
    severity: int
    last: datetime
    title: str
    techniques: set[str]


def _fold(
    observations: Iterable[Observation], entity: str, at: datetime, window_hours: int
) -> list[_Rule]:
    folded: dict[str, _Rule] = {}
    for o in observations:
        if o.entity != entity or o.last > at or (at - o.last).total_seconds() / 3600 > window_hours:
            continue
        cur = folded.get(o.rule)
        if cur is None:
            folded[o.rule] = _Rule(o.rule, o.count, o.severity, o.last, o.title, set(o.techniques))
            continue
        cur.count += o.count
        cur.severity = max(cur.severity, o.severity)
        cur.techniques |= set(o.techniques)
        if o.last > cur.last:
            cur.last, cur.title = o.last, o.title
    return [folded[k] for k in sorted(folded)]


def _tactic_map(techniques: set[str]) -> dict[str, list[str]]:
    """tactic -> the rule's techniques in it (sorted).  ``unknown`` only if nothing is known."""
    out: dict[str, list[str]] = {}
    for tech in sorted(techniques):
        for tactic in tactics_of(tech):
            if tactic != UNKNOWN:
                out.setdefault(tactic, []).append(tech)
    if not out:
        out[UNKNOWN] = sorted(techniques)
    return out


def _matching(edges: dict[str, list[str]]) -> int:
    """Size of the largest set of tactics that each get their own rule (Kuhn's algorithm)."""
    owner: dict[str, str] = {}

    def place(tactic: str, seen: set[str]) -> bool:
        for rule in edges[tactic]:
            if rule in seen:
                continue
            seen.add(rule)
            if rule not in owner or place(owner[rule], seen):
                owner[rule] = tactic
                return True
        return False

    return sum(place(t, set()) for t in sorted(edges))


def score(
    entity: str,
    observations: Iterable[Observation],
    window_hours: int,
    at: datetime,
    settings: Settings | None = None,
) -> Score:
    """The score of ``entity`` over the ``window_hours`` before ``at``.  See the module text."""
    cfg = settings or Settings()
    at = utc(at)
    if window_hours < 1:
        raise ValueError("window_hours must be at least 1")

    # cells: (tactic, technique-group) -> [(rule, points)]
    cells: dict[tuple[str, str], list[list]] = {}
    meta: dict[str, _Rule] = {}
    for r in _fold(observations, entity, at, window_hours):
        base = cfg.weight_of(r.rule, r.severity if r.severity >= 1 else 1) * cfg.confidence_of(
            r.rule
        )
        age = (at - r.last).total_seconds() / 3600
        tmap = _tactic_map(r.techniques)
        parts: list[tuple[str, str, float]] = []
        for tactic, techs in tmap.items():
            share = base / len(tmap) * 0.5 ** (age / cfg.half_life_of(tactic, window_hours))
            groups = techs or [f"rule:{r.rule}"]
            parts += [(tactic, g, share / len(groups)) for g in groups]
        if sum(p for _, _, p in parts) < cfg.minimum_points or base <= 0:
            continue
        meta[r.rule] = r
        for tactic, group, pts in parts:
            cells.setdefault((tactic, group), []).append([r.rule, pts])

    kept: dict[tuple[str, str, str], float] = {}  # (tactic, group, rule) -> points after caps
    tactic_total: dict[str, float] = {}
    by_tactic: dict[str, list[tuple[str, str]]] = {}
    for key in cells:
        by_tactic.setdefault(key[0], []).append(key)
    for tactic, keys in by_tactic.items():
        group_sums: dict[tuple[str, str], float] = {}
        for key in keys:
            ranked = sorted((c[1] for c in cells[key]), reverse=True)
            total = ranked[0] + cfg.technique_others_share * sum(ranked[1:])
            total = min(total, cfg.technique_cap)
            raw = sum(ranked)
            scale = total / raw if raw > 0 else 0.0
            # the others' 30 % is shared by scaling every rule of the group by the same factor
            for rule, pts in cells[key]:
                kept[(tactic, key[1], rule)] = pts * scale
            group_sums[key] = total
        tsum = sum(group_sums.values())
        if tsum > cfg.tactic_cap:
            f = cfg.tactic_cap / tsum
            for key in keys:
                for rule, _ in cells[key]:
                    kept[(tactic, key[1], rule)] *= f
            tsum = cfg.tactic_cap
        tactic_total[tactic] = tsum

    rule_points: dict[str, float] = {}
    rule_tactics: dict[str, dict[str, float]] = {}
    rule_parts: dict[str, list[tuple[str, str, float]]] = {}
    for (tactic, group, rule), pts in sorted(kept.items()):
        rule_points[rule] = rule_points.get(rule, 0.0) + pts
        rule_parts.setdefault(rule, []).append(
            (tactic, "" if group.startswith("rule:") else group, pts)
        )
        rule_tactics.setdefault(rule, {})
        rule_tactics[rule][tactic] = rule_tactics[rule].get(tactic, 0.0) + pts

    candidates = {t: v for t, v in tactic_total.items() if t != UNKNOWN and v >= cfg.breadth_floor}
    edges = {
        t: sorted(r for r, ts in rule_tactics.items() if ts.get(t, 0.0) >= cfg.minimum_points)
        for t in candidates
    }
    breadth = _matching(edges)
    factor = min(1.0 + cfg.breadth_step * (breadth - 1), cfg.breadth_maximum) if breadth else 1.0

    contributions = tuple(
        Contribution(
            rule=rule,
            tactics=tuple(sorted(rule_tactics[rule])),
            techniques=tuple(sorted(meta[rule].techniques)),
            points=pts,
            count=meta[rule].count,
            last=meta[rule].last,
            title=meta[rule].title,
            parts=tuple(rule_parts[rule]),
        )
        for rule, pts in sorted(rule_points.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    value = sum(rule_points.values()) * factor
    return Score(
        entity=entity,
        window_hours=window_hours,
        at=at,
        value=value,
        breadth=breadth,
        factor=factor,
        contributions=contributions,
    )
