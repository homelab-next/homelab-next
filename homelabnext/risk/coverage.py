# SPDX-License-Identifier: Apache-2.0
"""Proof, on every run, of which expected hosts the scorer can see.

A host nobody can see gets no score, never a zero: a silent host must read as a finding, not as
quiet.  This module reads who is sending (one grouped statement over the raw archive), judges the
expected list against it (:func:`judge`, pure: no I/O, no clock) and prints the blind hosts first.

States (:class:`~homelabnext.risk.model.Sight`):

``seen``        events arrived inside the silence limit.
``dark``        has a sensor, newest event older than the limit.
``never-seen``  has a sensor, nothing at all in the window.
``no-sensor``   declared without one (with its reason).  If events do arrive under that name it is
                ``seen``, and the reason says the list is wrong.
``unlisted``    in the data, not in the list: kept (loudest first) up to a cap, then counted and
                alarmed.
``unknown``     the source itself is stale, so nothing can be said about any host.
``exercise-target``  listed with that kind: a range guest the drills attack.  Never scored, so a
            drill cannot become part of a score or a baseline.

Names are compared exactly except for letter case.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext.lake.ceiling import RedGrant, raw_query
from homelabnext.lake.dialect import dialect_of
from homelabnext.lake.errors import LakeError
from homelabnext.lake.sqlparams import quote_table
from homelabnext.risk.model import Coverage, Sight, utc
from homelabnext.risk.text import plain

__all__ = [
    "CoverageError",
    "CoverageResult",
    "Expected",
    "Sighting",
    "Sightings",
    "judge",
    "load_expected",
    "read_sightings",
    "read_source_newest",
    "render",
    "render_rows",
]

CLOCK_SKEW = timedelta(minutes=10)
SOURCE_WINDOW = timedelta(hours=2)
MAX_NAMES = 5000  # distinct names one read may return; reaching it is an error
# the raw-archive read is counts, agent names and times: no row content
_GRANT = RedGrant("risk-score", "agent names, counts and newest times only; no row content is read")
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}\Z")
_KEYS = {"name", "sensor", "reason", "kind"}
#: ``exercise-target``: a range guest of ``hnx exercise``; listed, and never scored
_KINDS = ("host", "exercise-target")


class CoverageError(LakeError):
    """The coverage could not be proved (a bad list, an unreadable table, too many names)."""


@dataclass(frozen=True)
class Expected:
    """A host the scorer must be able to see.  ``sensor`` false means it has no SIEM agent on
    purpose, and ``reason`` says why."""

    name: str
    sensor: bool
    reason: str = ""
    kind: str = "host"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME.match(self.name):
            raise CoverageError(f"not a plain host name: {self.name!r}")
        if self.kind not in _KINDS:
            raise CoverageError(f"{self.name}: kind is one of {', '.join(_KINDS)}")
        if not isinstance(self.sensor, bool):
            raise CoverageError(f"{self.name}: sensor is true or false")
        if not isinstance(self.reason, str):
            raise CoverageError(f"{self.name}: reason is text")
        if not self.sensor and not self.reason.strip():
            raise CoverageError(f"{self.name}: declared without a sensor, so it needs a reason")


def load_expected(path: str | Path) -> tuple[Expected, ...]:
    """The expected list from a YAML or JSON file: a list of ``{name, sensor, reason?, kind?}``.
    Unknown keys, duplicate names (letter case aside), an empty list and a missing reason on a
    host without a sensor are refused."""
    from homelabnext._yaml import load_unique

    p = Path(path)
    try:
        doc = load_unique(p, CoverageError)
    except UnicodeDecodeError as exc:
        raise CoverageError(f"cannot read the expected list {p.name}: {exc}") from None
    if not isinstance(doc, list):
        raise CoverageError(f"{p.name}: the expected list is a list of hosts")
    if not doc:
        raise CoverageError(f"{p.name}: the expected list is empty; nothing would be proved")
    out: list[Expected] = []
    seen: dict[str, int] = {}
    for i, entry in enumerate(doc):
        where = f"{p.name}: entry {i}"
        if not isinstance(entry, Mapping):
            raise CoverageError(f"{where} is not a mapping")
        unknown = sorted(set(map(str, entry)) - _KEYS)
        if unknown:
            raise CoverageError(f"{where}: unknown key(s) {', '.join(unknown)}")
        for key in ("name", "sensor"):
            if key not in entry:
                raise CoverageError(f"{where}: missing {key}")
        try:
            exp = Expected(
                entry["name"], entry["sensor"], entry.get("reason", ""), entry.get("kind", "host")
            )
        except CoverageError as exc:
            raise CoverageError(f"{where}: {exc}") from None
        folded = exp.name.casefold()
        if folded in seen:
            raise CoverageError(f"{where}: {exp.name} repeats entry {seen[folded]}")
        seen[folded] = i
        out.append(exp)
    return tuple(out)


@dataclass(frozen=True)
class Sighting:
    name: str
    count: int
    newest: datetime


@dataclass(frozen=True)
class Sightings:
    hosts: tuple[Sighting, ...]
    unnamed: int  # events with no agent name: counted, never a host


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise CoverageError(f"not a time: {value!r}") from None
    if not isinstance(value, datetime):
        raise CoverageError(f"not a time: {value!r}")
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _table(catalog: str, name: str) -> str:
    try:
        return quote_table(f"{catalog}.soc.{name}")
    except LakeError as exc:
        raise CoverageError(str(exc)) from None


def sightings_sql(catalog: str, limit: int) -> str:
    """The one grouped statement: who sent events since ``:since`` (counts and times only)."""
    return (
        f'SELECT "agent_name" AS agent_name, count(*) AS n, max("time") AS newest '
        f'FROM {_table(catalog, "raw_archive")} WHERE "time" >= :since '
        f'GROUP BY "agent_name" LIMIT {int(limit) + 1}'
    )


def read_sightings(
    lake: Any, catalog: str, now: datetime, hours: int = 24, *, max_names: int = MAX_NAMES
) -> Sightings:
    """Who sent events in the last ``hours``: one statement, counts and newest times only.
    Reaching ``max_names`` distinct names is an error (a truncated read would hide hosts)."""
    now = utc(now)
    if hours < 1 or max_names < 1:
        raise CoverageError("hours and max_names are at least 1")
    dialect_of(lake)
    sql = sightings_sql(catalog, max_names)
    try:
        rows = raw_query(lake, _GRANT, sql, {"since": now - timedelta(hours=hours)})
    except LakeError as exc:
        raise CoverageError(f"cannot read the raw archive: {exc}") from None
    if len(rows) > max_names:
        raise CoverageError(
            f"more than {max_names} distinct agent names in {hours} hours: refusing a partial read"
        )
    hosts: list[Sighting] = []
    unnamed = 0
    for r in rows:
        name, n, newest = r.get("agent_name"), int(r.get("n") or 0), _time(r.get("newest"))
        if not isinstance(name, str) or not name.strip():
            unnamed += n
        elif newest is not None:
            hosts.append(Sighting(name, n, newest))
    return Sightings(tuple(hosts), unnamed)


def read_source_newest(lake: Any, catalog: str, now: datetime) -> datetime | None:
    """The newest time in ``soc.detection_finding`` in the last 2 hours, or None."""
    now = utc(now)
    dialect_of(lake)
    sql = (
        f'SELECT max("time") AS newest FROM {_table(catalog, "detection_finding")} '
        f'WHERE "time" >= :since'
    )
    try:
        rows = raw_query(lake, _GRANT, sql, {"since": now - SOURCE_WINDOW})
    except LakeError as exc:
        raise CoverageError(f"cannot read the detection findings: {exc}") from None
    return _time(rows[0].get("newest")) if rows else None


# ----------------------------------------------------------------------------- the judgement
@dataclass(frozen=True)
class CoverageResult:
    hosts: tuple[Coverage, ...]  # one per expected host, in the list's order
    unlisted: tuple[Coverage, ...]  # kept, loudest first
    unlisted_dropped: int
    unlisted_alarm: bool
    unnamed: int
    source_stale: bool
    expected: int
    seen: int
    dark: int
    never_seen: int
    no_sensor: int
    unknown: int
    exercise_target: int = 0

    def __post_init__(self) -> None:
        judged = self.seen + self.dark + self.never_seen + self.no_sensor + self.unknown
        if judged + self.exercise_target != self.expected:
            raise AssertionError("the counts of the expected hosts do not add up to the list")

    @property
    def counts(self) -> dict[str, int]:
        return {
            "expected": self.expected,
            "seen": self.seen,
            "dark": self.dark,
            "never-seen": self.never_seen,
            "no-sensor": self.no_sensor,
            "unknown": self.unknown,
            "unlisted": len(self.unlisted),
            "unlisted-dropped": self.unlisted_dropped,
            "unnamed-events": self.unnamed,
            **({"exercise-target": self.exercise_target} if self.exercise_target else {}),
        }

    @property
    def blind(self) -> tuple[str, ...]:
        """Dark, never-seen and unknown names: hosts that could not be scored and should have been."""
        bad = (Sight.DARK, Sight.NEVER_SEEN, Sight.UNKNOWN)
        return tuple(c.entity for c in (*self.hosts, *self.unlisted) if c.sight in bad)

    @property
    def exit_code(self) -> int:
        return 0 if not self.blind else 1


def _merge(sightings: Iterable[Sighting]) -> dict[str, Sighting]:
    """One sighting per case-folded name: counts added, newest kept, the loudest spelling named."""
    parts: dict[str, list[Sighting]] = {}
    for s in sightings:
        parts.setdefault(s.name.casefold(), []).append(s)
    out: dict[str, Sighting] = {}
    for key, group in parts.items():
        loud = sorted(group, key=lambda s: (-s.count, s.name))[0]
        out[key] = Sighting(
            loud.name, sum(s.count for s in group), max(utc(s.newest) for s in group)
        )
    return out


def judge(
    expected: Sequence[Expected],
    sightings: Iterable[Sighting],
    source_newest: datetime | None,
    now: datetime,
    silence_hours: float = 6,
    stale_minutes: float = 60,
    max_unlisted: int = 50,
    *,
    unnamed: int = 0,
) -> CoverageResult:
    """One :class:`Coverage` per expected host, plus the unlisted names, and the counts."""
    now = utc(now)
    if silence_hours <= 0 or stale_minutes <= 0 or max_unlisted < 0:
        raise CoverageError("the limits are positive")
    silence = timedelta(hours=silence_hours)
    merged = _merge(sightings)
    stale = source_newest is None or now - utc(source_newest) > timedelta(minutes=stale_minutes)
    listed = {e.name.casefold() for e in expected}

    def clock(newest: datetime) -> bool:
        return newest - now > CLOCK_SKEW

    hosts: list[Coverage] = []
    for e in expected:
        s = merged.get(e.name.casefold())
        newest = s.newest if s else None
        if e.kind == "exercise-target":  # before anything else: no evidence makes it scored
            c = Coverage(e.name, Sight.EXERCISE_TARGET, newest, "a range target: never scored")
        elif stale:
            c = Coverage(e.name, Sight.UNKNOWN, newest, "source stale")
        elif s is not None and e.sensor is False and now - s.newest <= silence:
            c = Coverage(
                e.name, Sight.SEEN, newest,
                "declared without a sensor but events arrive: the expected list is wrong",
            )  # fmt: skip
        elif not e.sensor:
            c = Coverage(e.name, Sight.NO_SENSOR, newest, e.reason)
        elif s is None:
            c = Coverage(e.name, Sight.NEVER_SEEN, None, "no event in the window")
        elif clock(s.newest):
            c = Coverage(
                e.name, Sight.SEEN, newest, "newest event is in the future: clock is wrong"
            )
        elif now - s.newest <= silence:
            c = Coverage(e.name, Sight.SEEN, newest)
        else:
            c = Coverage(e.name, Sight.DARK, newest, f"silent for over {silence_hours:g} hours")
        hosts.append(c)

    extra = sorted(
        (s for k, s in merged.items() if k not in listed), key=lambda s: (-s.count, s.name)
    )
    kept = extra[:max_unlisted]
    unlisted = []
    for s in kept:
        if stale:
            unlisted.append(Coverage(s.name, Sight.UNKNOWN, s.newest, "source stale"))
            continue
        why = f"{s.count} events, not in the expected list"
        if clock(s.newest):
            why += "; newest event is in the future: clock is wrong"
        unlisted.append(Coverage(s.name, Sight.UNLISTED, s.newest, why))
    dropped = len(extra) - len(kept)

    def n(sight: Sight) -> int:
        return sum(1 for c in hosts if c.sight is sight)

    return CoverageResult(
        hosts=tuple(hosts),
        unlisted=tuple(unlisted),
        unlisted_dropped=dropped,
        unlisted_alarm=dropped > 0,
        unnamed=int(unnamed),
        source_stale=stale,
        expected=len(expected),
        seen=n(Sight.SEEN),
        dark=n(Sight.DARK),
        never_seen=n(Sight.NEVER_SEEN),
        no_sensor=n(Sight.NO_SENSOR),
        unknown=n(Sight.UNKNOWN),
        exercise_target=n(Sight.EXERCISE_TARGET),
    )


# ----------------------------------------------------------------------------- the table
def render(result: CoverageResult, now: datetime | None = None) -> str:
    """A short plain text table for a person at a terminal, blind hosts first.  Names and reasons
    come from data and files: control characters are removed."""
    return render_rows(
        [*result.hosts, *result.unlisted],
        result.counts,
        stale=result.source_stale,
        alarm=result.unlisted_alarm,
    )


def render_rows(
    rows: Sequence[Coverage], counts: Mapping[str, int], *, stale: bool = False, alarm: bool = False
) -> str:
    """The table of :func:`render` from stored rows and the counts of the run that wrote them."""
    bad = {Sight.DARK, Sight.NEVER_SEEN, Sight.UNKNOWN}
    rows = sorted(rows, key=lambda c: 0 if c.sight in bad else 1)  # stable
    c = counts
    lines = [
        "coverage: "
        + ", ".join(
            f"{k} {c.get(k, 0)}"
            for k in ("expected", "seen", "dark", "never-seen", "no-sensor", "unknown")
        )
        + (f", exercise-target {c['exercise-target']}" if c.get("exercise-target") else ""),
        f"unlisted {c.get('unlisted', 0)} kept, {c.get('unlisted-dropped', 0)} dropped"
        + ("  ALARM: too many unlisted names" if alarm else "")
        + f"; events with no agent name: {c.get('unnamed-events', 0)}",
    ]
    if stale:
        lines.append("SOURCE STALE: nothing can be said about any host")
    table = [("HOST", "STATE", "NEWEST", "REASON")]
    for r in rows:
        newest = r.newest.strftime("%Y-%m-%d %H:%M") if r.newest else "-"
        table.append((plain(r.entity), r.sight.value, newest, plain(r.reason)))
    widths = [max(len(t[i]) for t in table) for i in range(3)]
    for t in table:
        lines.append("  ".join(t[i].ljust(widths[i]) for i in range(3)) + "  " + t[3])
    return "\n".join(line.rstrip() for line in lines) + "\n"
