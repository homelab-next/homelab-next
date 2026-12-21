# SPDX-License-Identifier: Apache-2.0
"""Intake: the lake's detection findings, read as hourly buckets into the ledger.

One SQL statement reads one span of at most six hours and groups on the server by host, product,
finding id and hour, so a day is a few hundred rows however many findings the lake holds.  Only
findings worth a score are read: a severity of at least ``min_severity``, or at least one ATT&CK
technique.  A second small statement counts what that left out, so a run can say so.

Every run starts three hours before where the last one stopped (late rows) and goes to ``now``,
span by span.  A span is stored in one ledger transaction (a re-read replaces it), and the cursor
moves only to the end of the last COMPLETE hour, so the partial hour is read again next time.  After
an outage the same loop catches up; a first run reads ``history_hours`` back.  A failing read stops
the loop, is recorded, and keeps what was stored before it.

Findings of a rule in ``unattributed_rules`` (somebody else's traffic that carries the sensor's
name) and findings with no host name are counted and never stored.  Time is the ``now`` argument;
nothing here reads a clock.  Names are validated identifiers and every value is a bound parameter.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ..lake.dialect import dialect_of, field_expr, hour_expr
from ..lake.errors import LakeError
from ..lake.sqlparams import quote_table
from .ledger import Ledger
from .model import Observation, hour_of, utc

__all__ = [
    "IntakeConfig",
    "IntakeError",
    "IntakeResult",
    "read_range",
    "read_span_sql",
    "run_intake",
]

HOUR = timedelta(hours=1)


class IntakeError(Exception):
    """A span could not be read whole (a bad setting, a row limit hit, an answer that makes no sense)."""


@dataclass(frozen=True)
class IntakeConfig:
    catalog: str
    source: str = "lake:detection_finding"  # the ledger's name for this reader
    min_severity: int = 2
    history_hours: int = 168  # how far back a first run reads
    overlap_hours: int = 3  # re-read from this long before the cursor
    span_hours: int = 6  # at most: a longer statement may pass the engine time limit
    max_spans: int = 12  # per run
    max_rows: int = 20_000  # per statement; hitting it is an error, never a short answer
    unattributed_rules: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        quote_table(self.table)  # names are plain identifiers
        if not self.source:
            raise IntakeError("a source name")
        if not 1 <= self.span_hours <= 6:
            raise IntakeError("span_hours is 1 to 6")
        for name in ("history_hours", "max_spans", "max_rows"):
            if getattr(self, name) < 1:
                raise IntakeError(f"{name} is at least 1")
        if self.overlap_hours < 0:
            raise IntakeError("overlap_hours is not negative")
        object.__setattr__(self, "unattributed_rules", frozenset(self.unattributed_rules))

    @property
    def table(self) -> str:
        return f"{self.catalog}.soc.detection_finding"


@dataclass
class IntakeResult:
    spans_read: int = 0
    spans_planned: int = 0
    rows_kept: int = 0  # findings behind the buckets read
    left_out: int = 0  # findings below the severity bar and with no technique
    unattributed: int = 0  # findings of an unattributed rule: counted, never stored
    nameless: int = 0  # findings with no host name: counted, never stored
    observations: int = 0  # buckets stored
    cursor: datetime | None = None
    behind_hours: float = 0.0  # how far the cursor is behind ``now`` after this run
    more_to_read: bool = False  # spans were left for the next run (the per-run limit)
    error: str = ""  # why the loop stopped early

    @property
    def ok(self) -> bool:
        return not self.error

    def summary(self) -> dict[str, Any]:
        return {
            "spans_read": self.spans_read,
            "spans_planned": self.spans_planned,
            "rows_kept": self.rows_kept,
            "left_out": self.left_out,
            "unattributed": self.unattributed,
            "nameless": self.nameless,
            "observations": self.observations,
            "cursor": None if self.cursor is None else self.cursor.isoformat(),
            "behind_hours": round(self.behind_hours, 2),
            "more_to_read": self.more_to_read,
            "error": self.error,
        }


# ----------------------------------------------------------------------------- the statements
def _has_technique(dialect: str) -> str:
    """True when the finding has at least one technique; never NULL (a NULL list is just false)."""
    if dialect == "json-text":
        return "json_extract(\"attack_techniques\", '$[0]') IS NOT NULL"
    return 'coalesce(cardinality("attack_techniques"), 0) > 0'


def _keep(dialect: str) -> str:
    """Rows worth reading.  The technique test is never NULL (a NULL list is false), so a severity 3
    row with NULL techniques is TRUE OR FALSE, kept; a NULL severity with no technique is
    NULL OR FALSE, NULL, which a WHERE drops and the left-out count (via coalesce) counts."""
    return f'("severity_id" >= :min_severity OR {_has_technique(dialect)})'


def finding_columns(dialect: str) -> tuple[str, str, str, str, str, str]:
    """The finding table's expressions: host, product, rule uid, time, title, and the hour."""
    time = field_expr(dialect, ["time"])
    return (
        field_expr(dialect, ["host_name"]),
        field_expr(dialect, ["metadata", "product"]),
        field_expr(dialect, ["finding_uid"]),
        time,
        field_expr(dialect, ["finding_title"]),
        hour_expr(dialect, time),
    )


def read_span_sql(lake: Any, cfg: IntakeConfig) -> tuple[str, str]:
    """(the grouped read, the count of what it leaves out) for one span; the values are
    ``:since``, ``:until``, ``:min_severity``; the row limit is inlined (an int)."""
    d = dialect_of(lake)
    table = quote_table(cfg.table)
    host, product, uid, time, title, hr = finding_columns(d)
    if d == "json-text":
        techs = 'group_concat("attack_techniques")'  # '[..],[..]': read as JSON by the caller
    else:
        techs = (
            'array_distinct(flatten(array_agg("attack_techniques") '
            'FILTER (WHERE "attack_techniques" IS NOT NULL)))'
        )
    window = f"{time} >= :since AND {time} < :until"
    read = (
        f"SELECT {host} AS host, {product} AS product, {uid} AS uid, {hr} AS h, "
        f'count(*) AS n, max("severity_id") AS sev, min({time}) AS first_t, max({time}) AS last_t, '
        f"{techs} AS techs, min({title}) AS title "
        f"FROM {table} WHERE {window} AND {_keep(d)} "
        f"GROUP BY {host}, {product}, {uid}, {hr} LIMIT {cfg.max_rows + 1}"
    )
    left = f"SELECT count(*) AS n FROM {table} WHERE {window} AND NOT coalesce({_keep(d)}, false)"
    return read, left


# ----------------------------------------------------------------------------- reading
def _time(value: Any) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime):
        raise IntakeError(f"the lake returned {value!r} where a time was expected")
    return value.replace(tzinfo=UTC) if value.tzinfo is None else utc(value)  # the lake is UTC


def _hour(text: Any) -> datetime:
    try:
        return datetime.strptime(str(text)[:13], "%Y-%m-%d %H").replace(tzinfo=UTC)
    except ValueError:
        raise IntakeError(f"the lake returned an hour {text!r}, not 'YYYY-MM-DD HH'") from None


def _techniques(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):  # the in-memory lake: '[..],[..]'
        value = json.loads("[" + value + "]")
    found: set[str] = set()

    def walk(v: Any) -> None:
        if isinstance(v, str):
            if v:
                found.add(v)
        elif isinstance(v, Iterable):
            for x in v:
                walk(x)

    walk(value)
    return tuple(sorted(found))


def _read_one_span(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    cfg: IntakeConfig,
    start: datetime,
    end: datetime,
    res: IntakeResult,
) -> list[Observation]:
    read, left = read_span_sql(lake, cfg)
    base = {"since": start, "until": end}
    rows = run(read, {**base, "min_severity": cfg.min_severity})
    if len(rows) > cfg.max_rows:
        raise IntakeError(
            f"the span {start.isoformat()} to {end.isoformat()} has more than {cfg.max_rows} "
            "buckets: not read (a shorter answer would be silently wrong)"
        )
    out_left = run(left, {**base, "min_severity": cfg.min_severity})
    kept = unattributed = nameless = 0
    found: list[Observation] = []
    for r in rows:
        n = int(r["n"])
        kept += n
        host = r["host"]
        if host is None or not str(host).strip():
            nameless += n
            continue
        rule = f"{r['product'] or 'unknown'}:{r['uid'] or 'unknown'}"
        if rule in cfg.unattributed_rules:
            unattributed += n
            continue
        found.append(
            Observation(
                entity=str(host),
                rule=rule,
                hour=_hour(r["h"]),
                count=n,
                severity=int(r["sev"] or 0),
                first=_time(r["first_t"]),
                last=_time(r["last_t"]),
                techniques=_techniques(r["techs"]),
                title=str(r["title"] or ""),
            )
        )
    # counted only when the whole span was read and parsed
    res.rows_kept += kept
    res.unattributed += unattributed
    res.nameless += nameless
    res.left_out += int(out_left[0]["n"]) if out_left else 0
    return found


def plan_spans(
    cfg: IntakeConfig, cursor: datetime | None, now: datetime
) -> list[tuple[datetime, datetime]]:
    """The spans a run at ``now`` would read: from ``cursor`` minus the overlap (a first run:
    ``history_hours`` before now) to ``now``, each at most ``span_hours``, half open, so an event on
    an edge belongs to exactly one."""
    now = utc(now)
    if cursor is None:
        start = hour_of(now - timedelta(hours=cfg.history_hours))
    else:
        start = hour_of(cursor) - timedelta(hours=cfg.overlap_hours)
    spans = []
    step = timedelta(hours=cfg.span_hours)
    while start < now:
        end = min(start + step, now)
        spans.append((start, end))
        start = end
    return spans


def _read_spans(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    cfg: IntakeConfig,
    ledger: Ledger,
    spans: list[tuple[datetime, datetime]],
    now: datetime,
    res: IntakeResult,
) -> None:
    for start, end in spans:
        try:
            observations = _read_one_span(run, lake, cfg, start, end, res)
        except (LakeError, IntakeError, ValueError, KeyError, TypeError) as exc:
            res.error = f"{type(exc).__name__}: {exc}"[:500]
            ledger.record_failure(cfg.source, res.error)
            break
        position = hour_of(end)
        if res.cursor is not None:
            position = max(position, res.cursor)
        res.observations += ledger.store_span(
            cfg.source, start, end, observations, position, at=now
        )
        res.cursor = position
        res.spans_read += 1


def run_intake(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    cfg: IntakeConfig,
    ledger: Ledger,
    *,
    now: datetime,
) -> IntakeResult:
    """Read the lake into the ledger up to ``now``.  ``run(sql, params)`` is the read path (the
    lake client's ``query``); ``lake`` declares the SQL dialect."""
    now = utc(now)
    res = IntakeResult()
    before = ledger.cursor(cfg.source).position
    spans = plan_spans(cfg, before, now)
    res.spans_planned = len(spans)
    res.cursor = before
    todo = spans[: cfg.max_spans]
    _read_spans(run, lake, cfg, ledger, todo, now, res)
    res.more_to_read = res.ok and len(spans) > len(todo)
    if res.cursor is not None:
        res.behind_hours = max(0.0, (hour_of(now) - res.cursor) / HOUR)
    return res


def read_range(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    cfg: IntakeConfig,
    ledger: Ledger,
    *,
    start: datetime,
    now: datetime,
) -> IntakeResult:
    """Read every hour from ``start`` (rounded down to the hour) to ``now``, span by span, whatever
    the cursor says and with no per-run span limit (a backfill).  Spans already in the ledger are
    replaced, so reading a range twice leaves the same rows.  The cursor never moves backwards.  A
    failing span stops the loop and is recorded; the spans before it stay."""
    now = utc(now)
    first = hour_of(start)
    res = IntakeResult()
    res.cursor = ledger.cursor(cfg.source).position
    spans = []
    step = timedelta(hours=cfg.span_hours)
    at = first
    while at < now:
        spans.append((at, min(at + step, now)))
        at = spans[-1][1]
    res.spans_planned = len(spans)
    _read_spans(run, lake, cfg, ledger, spans, now, res)
    if res.cursor is not None:
        res.behind_hours = max(0.0, (hour_of(now) - res.cursor) / HOUR)
    return res
