# SPDX-License-Identifier: Apache-2.0
"""The sweep: which tables answer which indicator kind, the spans, the statements, the sightings.

One statement reads one event table for one span of whole UTC days and one chunk of indicators,
grouped on the server per indicator and entity (only the matched column, the entity and the time
are read).  Every value is a bound parameter; a statement that does not pass
:func:`homelabnext.lake.readonly.select_only` is never sent.  A statement that returns more than
``max_rows`` rows raises :class:`TooManyRows`; it is never cut short.

Hits are "look at this": they say an indicator appears in old events, not that anything happened.
This module writes nothing and calls no one; ``namespace`` only names the schema it reads.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from homelabnext.lake.dialect import dialect_of, field_expr
from homelabnext.lake.readonly import select_only
from homelabnext.lake.sqlparams import quote_table

from .model import (
    DEFAULT_LOOKBACK_DAYS,
    MAX_LOOKBACK_DAYS,
    Indicator,
    RetroError,
    Sighting,
    TooManyRows,
)

__all__ = [
    "HUNTS",
    "Hunt",
    "SweepResult",
    "check_days",
    "plan_spans",
    "sweep",
    "sweep_sql",
    "window_sql",
]

DEFAULT_SPAN_DAYS = 7
DEFAULT_MAX_ROWS = 10_000
DEFAULT_BATCH_SIZE = 200


class Hunt(NamedTuple):
    """Where one indicator kind is looked for: ``match`` and ``entity`` are column paths."""

    kind: str
    table: str
    match: tuple[str, ...]
    entity: tuple[str, ...]
    entity_kind: str
    fold: bool  # compare lower case, with and without a trailing dot
    url: bool = False  # compare without the scheme, a path-only row joined to its host name


_SRC = ("src_endpoint", "ip")
_DST = ("dst_endpoint", "ip")
HUNTS: tuple[Hunt, ...] = (
    Hunt("domain", "dns_activity", ("query_hostname",), _SRC, "src_ip", True),
    Hunt("domain", "http_activity", ("host_name",), _SRC, "src_ip", True),
    Hunt("ip", "network_activity", _DST, _SRC, "src_ip", False),
    Hunt("ip", "network_activity", _SRC, _DST, "dst_ip", False),
    Hunt("ip", "http_activity", _DST, _SRC, "src_ip", False),
    Hunt("ip", "http_activity", _SRC, _DST, "dst_ip", False),
    Hunt("sha256", "file_activity", ("file_hash_sha256",), ("host_name",), "host_name", True),
    Hunt("url", "http_activity", ("url",), _SRC, "src_ip", False, url=True),
)


def bare_url(expr: str) -> str:
    """The text expression ``expr`` without an ``http://`` or ``https://`` in front, in a form
    every engine has."""
    return (
        f"CASE WHEN lower(substr({expr}, 1, 7)) = 'http://' THEN substr({expr}, 8) "
        f"WHEN lower(substr({expr}, 1, 8)) = 'https://' THEN substr({expr}, 9) "
        f"ELSE {expr} END"
    )


def url_column(dialect: str, path: Sequence[str]) -> str:
    """The URL of an event without its scheme.  A sensor commonly stores only the path in ``url``
    and the host in ``host_name``; such a row is compared as host and path together."""
    url = field_expr(dialect, path)
    host = f"lower({field_expr(dialect, ['host_name'])})"
    return (
        f"CASE WHEN substr({url}, 1, 1) = '/' THEN coalesce({host}, '') || {url} "
        f"ELSE {bare_url(url)} END"
    )


def match_key(hunt: Hunt, value: str) -> str:
    """``value`` as the hunt's column expression would show it."""
    if not hunt.url:
        return value
    scheme, sep, rest = value.partition("://")
    return rest if sep and scheme.lower() in ("http", "https") else value


def check_days(days: int, *, maximum: int = MAX_LOOKBACK_DAYS) -> int:
    if type(days) is not int or days < 1:
        raise RetroError("the look-back is a whole number of days, at least 1")
    if days > maximum:
        raise RetroError(f"a look-back of {days} days is refused: at most {maximum}")
    return days


def plan_spans(
    now: datetime, days: int, span_days: int = DEFAULT_SPAN_DAYS
) -> list[tuple[datetime, datetime]]:
    """Whole UTC days, oldest first: ``days`` days ending at the end of today's UTC date, cut into
    spans of at most ``span_days``.  Every bound is a UTC midnight, so only whole day partitions
    are read."""
    check_days(days)
    if type(span_days) is not int or span_days < 1:
        raise RetroError("a span is a whole number of days, at least 1")
    if now.tzinfo is None:
        raise RetroError("the clock is timezone-aware")
    end = datetime.combine(now.astimezone(UTC).date() + timedelta(days=1), datetime.min.time(), UTC)
    start = end - timedelta(days=days)
    spans = []
    lo = start
    while lo < end:
        hi = min(lo + timedelta(days=span_days), end)
        spans.append((lo, hi))
        lo = hi
    return spans


def _table(catalog: str, table: str, namespace: str = "soc") -> str:
    return quote_table(f"{catalog}.{namespace}.{table}")


def sweep_sql(
    hunt: Hunt, count: int, *, lake: Any, catalog: str, max_rows: int, namespace: str = "soc"
) -> str:
    """The grouped read for ``count`` indicator values; the values are ``:v0 ..``, the time range
    ``:since`` and ``:until``.  The time bound is on the partition column, as plain comparisons."""
    d = dialect_of(lake)
    if type(count) is not int or count < 1:
        raise RetroError("a statement holds at least one indicator")
    t = field_expr(d, ["time"])
    col = url_column(d, hunt.match) if hunt.url else field_expr(d, hunt.match)
    ent = field_expr(d, hunt.entity)
    m = f"lower({col})" if hunt.fold else col
    slots = count * 2 if hunt.fold else count
    marks = ", ".join(f":v{i}" for i in range(slots))
    sql = (
        f"SELECT {m} AS value, coalesce({ent}, '') AS entity, count(*) AS events, "
        f"min({t}) AS first_event, max({t}) AS last_event "
        f"FROM {_table(catalog, hunt.table, namespace)} "
        f"WHERE {t} >= :since AND {t} < :until AND {m} IN ({marks}) "
        f"GROUP BY {m}, coalesce({ent}, '') LIMIT {int(max_rows) + 1}"
    )
    return select_only(sql)


def window_sql(table: str, *, lake: Any, catalog: str, namespace: str = "soc") -> str:
    """What the table really holds in a span, so a zero is not read as clean days it never had."""
    t = field_expr(dialect_of(lake), ["time"])
    return select_only(
        f"SELECT count(*) AS n, min({t}) AS oldest, max({t}) AS newest "
        f"FROM {_table(catalog, table, namespace)} WHERE {t} >= :since AND {t} < :until"
    )


def _params(hunt: Hunt, chunk: Sequence[Indicator], since: datetime, until: datetime) -> dict:
    values: list[str] = []
    for ind in chunk:
        values.append(match_key(hunt, ind.value))
        if hunt.fold:
            values.append(ind.value + ".")
    out: dict[str, Any] = {f"v{i}": v for i, v in enumerate(values)}
    return {**out, "since": since, "until": until}


def _time(value: Any) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime):
        raise RetroError(f"the lake returned {value!r} where a time was expected")
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@dataclass
class SweepResult:
    sightings: list[Sighting] = field(default_factory=list)
    statements: int = 0
    spans: list[tuple[datetime, datetime]] = field(default_factory=list)
    #: per table: rows held across the window, oldest and newest time (a zero hit in a table that
    #: holds less than the window is not clean days)
    tables: dict[str, dict[str, Any]] = field(default_factory=dict)
    indicators: int = 0

    def short(self, window_from: datetime) -> list[str]:
        """Tables that held nothing, or nothing from the first day of the window."""
        out = []
        for name, w in sorted(self.tables.items()):
            oldest = w.get("oldest")
            if not w.get("n") or oldest is None or oldest >= window_from + timedelta(days=1):
                out.append(name)
        return out


def new_window() -> dict[str, Any]:
    """An empty account of what a table held over a window: rows, oldest, newest."""
    return {"n": 0, "oldest": None, "newest": None}


def fold_window(totals: dict[str, Any], rows: Sequence[Mapping[str, Any]]) -> None:
    """Add one span's window row (``n``, ``oldest``, ``newest``) to ``totals``."""
    row = rows[0] if rows else {}
    totals["n"] += int(row.get("n") or 0)
    for key, pick in (("oldest", min), ("newest", max)):
        if row.get(key) is not None:
            t = _time(row[key])
            totals[key] = t if totals[key] is None else pick(totals[key], t)


def sweep(
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    indicators: Sequence[Indicator],
    *,
    now: datetime,
    catalog: str,
    days: int = DEFAULT_LOOKBACK_DAYS,
    span_days: int = DEFAULT_SPAN_DAYS,
    max_rows: int = DEFAULT_MAX_ROWS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    namespace: str = "soc",
) -> SweepResult:
    """Read the lake for ``indicators`` over the look-back; ``run(sql, params)`` is the read path
    and ``lake`` declares the SQL dialect.  Statements are spent per table, span and chunk."""
    spans = plan_spans(now, days, span_days)
    if type(max_rows) is not int or max_rows < 1:
        raise RetroError("max_rows is a whole number, at least 1")
    if type(batch_size) is not int or not 1 <= batch_size <= 400:
        raise RetroError("batch_size is a whole number from 1 to 400")
    res = SweepResult(spans=spans, indicators=len(indicators))
    by_kind: dict[str, list[Indicator]] = {}
    for ind in indicators:
        by_kind.setdefault(ind.kind, []).append(ind)
    found_at = now.astimezone(UTC)
    merged: OrderedDict[tuple[str, str, str, str], dict[str, Any]] = OrderedDict()
    hunts = [h for h in HUNTS if h.kind in by_kind]
    for table in dict.fromkeys(h.table for h in hunts):
        totals = new_window()
        for since, until in spans:
            rows = run(
                window_sql(table, lake=lake, catalog=catalog, namespace=namespace),
                {"since": since, "until": until},
            )
            res.statements += 1
            fold_window(totals, rows)
        res.tables[table] = totals
    for hunt in hunts:
        pool = by_kind[hunt.kind]
        for since, until in spans:
            for k in range(0, len(pool), batch_size):
                chunk = pool[k : k + batch_size]
                # an http and an https URL share one key.  Only this chunk's indicators are
                # credited: the other scheme's own chunk reads the same rows again
                by_key: dict[str, list[Indicator]] = {}
                for i in chunk:
                    by_key.setdefault(match_key(hunt, i.value), []).append(i)
                sql = sweep_sql(
                    hunt, len(chunk), lake=lake, catalog=catalog, max_rows=max_rows,
                    namespace=namespace,
                )  # fmt: skip
                rows = run(sql, _params(hunt, chunk, since, until))
                res.statements += 1
                if len(rows) > max_rows:
                    raise TooManyRows(
                        f"{hunt.table}.{'.'.join(hunt.match)} {since:%Y-%m-%d}..{until:%Y-%m-%d}: "
                        f"more than {max_rows} rows; not searched whole (use a shorter list or span)"
                    )
                for r in rows:
                    value = str(r["value"]).rstrip(".") if hunt.fold else str(r["value"])
                    ent = str(r.get("entity") or "") or "(unknown)"
                    first, last = _time(r["first_event"]), _time(r["last_event"])
                    # never trust the engine to return only what was asked
                    for ind in by_key.get(value, ()):
                        key = (ind.indicator_id, hunt.table, ".".join(hunt.match), ent)
                        cur = merged.get(key)
                        if cur is None:
                            merged[key] = {
                                "ind": ind, "hunt": hunt, "entity": ent,
                                "events": int(r["events"]), "first": first, "last": last,
                            }  # fmt: skip
                        else:
                            cur["events"] += int(r["events"])
                            cur["first"] = min(cur["first"], first)
                            cur["last"] = max(cur["last"], last)
    for cur in merged.values():
        ind, hunt = cur["ind"], cur["hunt"]
        res.sightings.append(
            Sighting(
                indicator_id=ind.indicator_id, kind=ind.kind, value=ind.value,
                table=hunt.table, column=".".join(hunt.match), entity_kind=hunt.entity_kind,
                entity=cur["entity"], events=cur["events"], first_event=cur["first"],
                last_event=cur["last"], found_at=found_at,
            )
        )  # fmt: skip
    res.sightings.sort(key=lambda s: (s.value, s.table, s.entity))
    return res
