# SPDX-License-Identifier: Apache-2.0
"""The values the parts of the risk scorer hand to each other.  No I/O and no clock here."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum


def utc(value: datetime) -> datetime:
    """``value`` in UTC; a time without a zone is refused, never guessed."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("a time without a zone was given")
    return value.astimezone(UTC)


def hour_of(value: datetime) -> datetime:
    """The start of the hour ``value`` falls in (UTC)."""
    return utc(value).replace(minute=0, second=0, microsecond=0)


@dataclass(frozen=True)
class Observation:
    """One rule on one entity in one hour.  (``entity``, ``rule``, ``hour``) is its identity: reading
    the hour again replaces it, so nothing is ever counted twice."""

    entity: str
    rule: str  # "<product>:<finding uid>"
    hour: datetime  # the start of the hour, UTC
    count: int
    severity: int  # the highest OCSF severity_id in the hour
    first: datetime
    last: datetime
    techniques: tuple[str, ...] = ()  # ATT&CK ids, sorted, no duplicates
    title: str = ""  # text from a log: shown to a person, never sent anywhere
    # every finding in it is a file change the site's own rollout explains: stored and shown, never
    # scored (decided by :mod:`homelabnext.risk.expected`, before the score's arithmetic)
    expected: bool = False

    def __post_init__(self) -> None:
        if not self.entity or not self.rule:
            raise ValueError("an observation needs an entity and a rule")
        if self.count < 1:
            raise ValueError("an observation counts at least one finding")
        for name in ("hour", "first", "last"):
            object.__setattr__(self, name, utc(getattr(self, name)))
        if self.hour != hour_of(self.hour):
            raise ValueError("an observation's hour is the start of an hour")
        object.__setattr__(self, "techniques", tuple(sorted(set(self.techniques))))


@dataclass(frozen=True)
class Contribution:
    """What one rule added to one score, after every cap.  The contributions of a score, summed and
    multiplied by its breadth factor, are the score."""

    rule: str
    tactics: tuple[str, ...]
    techniques: tuple[str, ...]
    points: float
    count: int  # findings behind it, shown and never scored
    last: datetime
    title: str = ""
    # where the points went: (tactic, technique or "" for a rule with none, points after caps);
    # the points of the parts add up to ``points``
    parts: tuple[tuple[str, str, float], ...] = ()


@dataclass(frozen=True)
class Score:
    """One entity over one window, at one moment."""

    entity: str
    window_hours: int
    at: datetime
    value: float
    breadth: int  # tactics with enough points to count
    factor: float  # the multiplier that breadth earned
    contributions: tuple[Contribution, ...]


class Sight(StrEnum):
    """Whether the scorer can see an expected entity.  Only ``SEEN`` and ``UNLISTED`` are scored."""

    SEEN = "seen"
    DARK = "dark"
    NEVER_SEEN = "never-seen"
    NO_SENSOR = "no-sensor"
    UNLISTED = "unlisted"
    UNKNOWN = "unknown"  # the source itself is stale, so nothing can be said about any entity
    EXERCISE_TARGET = "exercise-target"  # a range guest the drills attack: never scored


@dataclass(frozen=True)
class Coverage:
    entity: str
    sight: Sight
    newest: datetime | None  # the newest event, None when there is none
    reason: str = ""

    @property
    def scored(self) -> bool:
        return self.sight in (Sight.SEEN, Sight.UNLISTED)
