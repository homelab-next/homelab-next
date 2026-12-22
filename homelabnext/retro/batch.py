# SPDX-License-Identifier: Apache-2.0
"""One stored batch of indicators swept against the lake's history, inside fixed bounds.

Per event table the batch is joined once per hunt and span in a *summary* statement (one row per
indicator, so its row limit cannot be reached by honest data); for the values that sit on few
entities the per-entity detail is read with R1's :func:`~.sweep.sweep_sql`.  A value on more
entities than ``max_entities`` becomes one noisy row, never a flood.  Every value is bound, every
statement passes ``select_only`` and goes through a :class:`Meter` (statement budget, time budget).
Nothing here writes: it returns the sighting rows for the caller to store.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from math import ceil
from typing import Any

from homelabnext.lake.dialect import dialect_of, field_expr
from homelabnext.lake.readonly import select_only

from .model import Indicator, RetroError, SightingRow, TooManyRows, digest
from .sweep import (
    HUNTS,
    Hunt,
    _params,
    _table,
    _time,
    bare_url,
    fold_window,
    match_key,
    new_window,
    plan_spans,
    sweep_sql,
    url_column,
    window_sql,
)

__all__ = [
    "BatchOutcome",
    "BatchRef",
    "Meter",
    "OutOfStatements",
    "OutOfTime",
    "summary_sql",
    "sweep_batch",
    "worst_case",
]

#: the status a stored indicator has when it goes into a sweep
SEARCH = "search"
UNKNOWN_ENTITY = "(unknown)"


class OutOfTime(Exception):
    """The run's time budget is spent; the batch in hand is not written and stays waiting."""


class OutOfStatements(Exception):
    """The run's statement budget is spent."""


class Meter:
    """Every read of a sweep goes through here: the time budget is checked before each statement and
    each one is counted against the statement budget."""

    def __init__(
        self,
        run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
        *,
        statements: int,
        until: datetime,
        clock: Callable[[], datetime],
    ):
        self._run, self.left, self._until, self._clock = run, statements, until, clock
        self.sent = 0

    def __call__(self, sql: str, params: Mapping[str, Any]) -> list[dict[str, Any]]:
        if self._clock() >= self._until:
            raise OutOfTime
        if self.left < 1:
            raise OutOfStatements
        self.left -= 1
        self.sent += 1
        return self._run(sql, params)


@dataclass(frozen=True)
class BatchRef:
    """A queued batch: what the state remembers of it."""

    batch_id: str
    kind: str
    count: int
    seen_at: datetime  # when the job first read its indicators (the sightings' ``intel_at``)

    @property
    def seen_day(self) -> tuple[datetime, datetime]:
        d = self.seen_at.astimezone(UTC).date()
        lo = datetime.combine(d, datetime.min.time(), UTC)
        return lo, lo + timedelta(days=1)


@dataclass
class BatchOutcome:
    sightings: list[SightingRow] = field(default_factory=list)
    statements: int = 0
    noisy: int = 0
    window: tuple[datetime, datetime] | None = None


def worst_case(kind: str, *, spans: int, batch_size: int, chunk_size: int) -> int:
    """The most statements one batch of ``kind`` can need: a window read per table and span, and per
    hunt and span one summary plus the detail chunks a full batch could need."""
    hunts = [h for h in HUNTS if h.kind == kind]
    tables = len({h.table for h in hunts})
    detail = ceil(batch_size / chunk_size)
    return (tables + len(hunts) * (1 + detail)) * spans


def _fold(expr: str) -> str:
    # one trailing dot removed, in a form every engine has (no one-argument-only trim function)
    low = f"lower({expr})"
    return (
        f"CASE WHEN substr({low}, -1) = '.' THEN substr({low}, 1, length({low}) - 1) ELSE {low} END"
    )


def summary_sql(
    hunt: Hunt,
    *,
    lake: Any,
    event_catalog: str,
    indicator_catalog: str,
    batch_size: int,
    namespace: str = "soc",
) -> str:
    """One event table joined to one stored batch over one span (``:since`` to ``:until``); the
    batch is ``:batch`` of kind ``:kind`` stored on the day ``:seen_lo`` to ``:seen_hi``, so the
    indicator table is read by partition too.  One row per indicator."""
    d = dialect_of(lake)
    if type(batch_size) is not int or batch_size < 1:
        raise RetroError("a batch holds at least one indicator")
    t = field_expr(d, ["time"])
    col = url_column(d, hunt.match) if hunt.url else field_expr(d, hunt.match)
    ent = field_expr(d, hunt.entity)
    m = _fold(col) if hunt.fold else col
    stored = bare_url("i.value") if hunt.url else "i.value"
    sql = (
        f"SELECT i.value AS value, count(DISTINCT coalesce({ent}, '')) AS entities, "
        f"count(*) AS events, min({t}) AS first_event, max({t}) AS last_event "
        f"FROM {_table(event_catalog, hunt.table, namespace)} e "
        f"JOIN {_table(indicator_catalog, 'indicator', 'retro')} i ON {m} = {stored} "
        f"WHERE {t} >= :since AND {t} < :until "
        f"AND i.batch_id = :batch AND i.kind = :kind AND i.status = '{SEARCH}' "
        f"AND i.seen_at >= :seen_lo AND i.seen_at < :seen_hi "
        f"GROUP BY i.value LIMIT {int(batch_size) + 1}"
    )
    return select_only(sql)


@dataclass
class _Found:
    hunt: Hunt
    value: str
    events: int = 0
    first: datetime | None = None
    last: datetime | None = None
    entities_seen: int = 0  # the most one span's summary counted
    noisy: bool = False
    by_entity: dict[str, dict[str, Any]] = field(default_factory=dict)


def _widen(cur: _Found | dict, events: int, first: datetime, last: datetime) -> None:
    if isinstance(cur, dict):
        cur["events"] += events
        cur["first"], cur["last"] = min(cur["first"], first), max(cur["last"], last)
        return
    cur.events += events
    cur.first = first if cur.first is None else min(cur.first, first)
    cur.last = last if cur.last is None else max(cur.last, last)


def window_stats(
    meter: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    table: str,
    spans: Sequence[tuple[datetime, datetime]],
    *,
    lake: Any,
    catalog: str,
) -> dict[str, Any]:
    """What a table really held over the window: rows, oldest, newest."""
    totals = new_window()
    for since, until in spans:
        rows = meter(
            window_sql(table, lake=lake, catalog=catalog), {"since": since, "until": until}
        )
        fold_window(totals, rows)
    return totals


def sweep_batch(
    meter: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    batch: BatchRef,
    *,
    now: datetime,
    run_id: str,
    catalog: str,
    write_catalog: str,
    tables: dict[str, dict[str, Any]],
    days: int,
    span_days: int,
    batch_size: int,
    chunk_size: int,
    max_entities: int,
) -> BatchOutcome:
    """Sweep one stored batch.  ``tables`` caches each table's window stats for the run (filled
    here).  Raises :class:`~.model.TooManyRows` when a statement hits its row limit; the caller
    writes nothing then."""
    spans = plan_spans(now, days, span_days)
    window = (spans[0][0], spans[-1][1])
    out = BatchOutcome(window=window)
    sent_before = getattr(meter, "sent", 0)
    hunts = [h for h in HUNTS if h.kind == batch.kind]
    for table in dict.fromkeys(h.table for h in hunts):
        if table not in tables:
            tables[table] = window_stats(meter, table, spans, lake=lake, catalog=catalog)
    seen_lo, seen_hi = batch.seen_day
    found: dict[tuple[str, str], _Found] = {}  # (hunt key, value)
    for hi, hunt in enumerate(hunts):
        hkey = f"{hi}"
        for since, until in spans:
            sql = summary_sql(
                hunt,
                lake=lake,
                event_catalog=catalog,
                indicator_catalog=write_catalog,
                batch_size=batch_size,
            )
            rows = meter(
                sql,
                {
                    "since": since,
                    "until": until,
                    "batch": batch.batch_id,
                    "kind": batch.kind,
                    "seen_lo": seen_lo,
                    "seen_hi": seen_hi,
                },
            )
            if len(rows) > batch_size:
                raise TooManyRows(
                    f"{hunt.table}.{'.'.join(hunt.match)} {since:%Y-%m-%d}..{until:%Y-%m-%d}: "
                    f"more than {batch_size} summary rows; the batch was not searched whole"
                )
            few: list[str] = []
            for r in rows:
                value = str(r["value"])
                f = found.setdefault((hkey, value), _Found(hunt, value))
                _widen(f, int(r["events"]), _time(r["first_event"]), _time(r["last_event"]))
                n = int(r["entities"])
                f.entities_seen = max(f.entities_seen, n)
                if n > max_entities:
                    f.noisy = True
                else:
                    few.append(value)
            few = [v for v in few if not found[(hkey, v)].noisy]
            for k in range(0, len(few), chunk_size):
                chunk = [Indicator(batch.kind, v) for v in few[k : k + chunk_size]]
                limit = len(chunk) * max_entities
                sql = sweep_sql(hunt, len(chunk), lake=lake, catalog=catalog, max_rows=limit)
                got = meter(sql, _params(hunt, chunk, since, until))
                if len(got) > limit:
                    raise TooManyRows(
                        f"{hunt.table}.{'.'.join(hunt.match)} {since:%Y-%m-%d}..{until:%Y-%m-%d}: "
                        f"more than {limit} entity rows; not searched whole"
                    )
                wanted: dict[str, list[str]] = {}
                for v in few[k : k + chunk_size]:  # an http and an https URL share one key
                    wanted.setdefault(match_key(hunt, v), []).append(v)
                for r in got:
                    value = str(r["value"]).rstrip(".") if hunt.fold else str(r["value"])
                    ent = str(r.get("entity") or "") or UNKNOWN_ENTITY
                    first, last = _time(r["first_event"]), _time(r["last_event"])
                    # never trust the engine to return only what was asked
                    for v in wanted.get(value, ()):
                        by_entity = found[(hkey, v)].by_entity
                        cur = by_entity.get(ent)
                        if cur is None:
                            by_entity[ent] = {
                                "events": int(r["events"]), "first": first, "last": last,
                            }  # fmt: skip
                        else:
                            _widen(cur, int(r["events"]), first, last)
    out.statements = getattr(meter, "sent", 0) - sent_before
    for f in found.values():
        out.sightings.extend(_rows(f, batch, now=now, run_id=run_id, tables=tables, window=window,
                                   max_entities=max_entities))  # fmt: skip
    out.noisy = sum(1 for s in out.sightings if s.noisy)
    out.sightings.sort(key=lambda s: (s.value, s.event_table, s.event_column, s.entity))
    return out


def _rows(
    f: _Found,
    batch: BatchRef,
    *,
    now: datetime,
    run_id: str,
    tables: Mapping[str, Mapping[str, Any]],
    window: tuple[datetime, datetime],
    max_entities: int,
) -> list[SightingRow]:
    hunt = f.hunt
    base = {
        "indicator_id": digest(batch.kind, f.value), "kind": batch.kind, "value": f.value,
        "event_table": hunt.table, "event_column": ".".join(hunt.match),
        "entity_kind": hunt.entity_kind, "window_from": window[0], "window_to": window[1],
        "table_oldest": tables[hunt.table].get("oldest"), "intel_at": batch.seen_at,
        "found_at": now.astimezone(UTC), "batch_id": batch.batch_id, "run_id": run_id,
    }  # fmt: skip
    assert f.first is not None and f.last is not None
    distinct = len(f.by_entity)
    if f.noisy or distinct > max_entities:
        if f.noisy:
            events, first, last, n = f.events, f.first, f.last, f.entities_seen
        else:
            events = sum(e["events"] for e in f.by_entity.values())
            first = min(e["first"] for e in f.by_entity.values())
            last = max(e["last"] for e in f.by_entity.values())
            n = distinct
        return [
            SightingRow(
                **base,
                entity="*",
                events=events,
                entities=n,
                noisy=True,
                first_event=first,
                last_event=last,
            )
        ]
    if not f.by_entity:  # the summary saw events the detail did not (late rows): keep the count
        return [
            SightingRow(
                **base,
                entity=UNKNOWN_ENTITY,
                events=f.events,
                entities=1,
                noisy=False,
                first_event=f.first,
                last_event=f.last,
            )
        ]
    return [
        SightingRow(
            **base,
            entity=ent,
            events=e["events"],
            entities=1,
            noisy=False,
            first_event=e["first"],
            last_event=e["last"],
        )
        for ent, e in f.by_entity.items()
    ]
