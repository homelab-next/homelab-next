# SPDX-License-Identifier: Apache-2.0
"""The lake reads of the brief: eight 24 hour windows of findings and of senders.

Every statement is filtered on the time column with both bounds, binds every value, names its
columns and has a row limit whose reaching is an error, never a short answer.  A read that fails
raises :class:`SourceError` with a short reason that holds no address and no credential.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.lake.ceiling import RedGrant, raw_query
from homelabnext.lake.dialect import dialect_of
from homelabnext.lake.errors import LakeError
from homelabnext.lake.sqlparams import quote_table
from homelabnext.risk.intake import finding_columns

from .settings import FiredConfig

__all__ = [
    "DAYS",
    "FiredRow",
    "FiredWindow",
    "SourceError",
    "read_fired",
    "read_senders",
    "windows",
]

#: today's window and the seven before it
DAYS = 8

_GRANT = RedGrant(
    "daily-brief",
    "counts, names, times and finding titles; read to write the daily brief, never sent",
)


class SourceError(Exception):
    """A source could not be read; the message is safe to show."""


@dataclass(frozen=True)
class FiredRow:
    """One (host, rule) in one window."""

    host: str
    product: str
    uid: str
    n: int
    sev: int
    first: datetime
    last: datetime
    techniques: tuple[str, ...]
    title: str


@dataclass(frozen=True)
class FiredWindow:
    rows: tuple[FiredRow, ...]
    left_out: int  # findings below the bar: counted, not shown
    newest: datetime | None  # the newest finding of the window, at any severity


def windows(end: datetime, days: int = DAYS) -> list[tuple[datetime, datetime]]:
    """``days`` windows of 24 hours, newest first; the first ends at ``end``."""
    day = timedelta(hours=24)
    return [(end - (i + 1) * day, end - i * day) for i in range(days)]


def _time(value: Any) -> datetime | None:
    """The engine's time (or the in-memory lake's ISO text) as UTC; None stays None."""
    if value is None:
        return None
    try:
        when = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise SourceError("the lake returned a time that cannot be read") from None
    return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)


def _techniques(value: Any) -> tuple[str, ...]:
    """A list from the query engine; ``'[..],[..]'`` text from the in-memory lake."""
    if isinstance(value, str):
        value = json.loads(f"[{value}]")
    found: set[str] = set()
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if v:
                found.add(v)
        elif isinstance(v, Iterable):
            stack.extend(v)
    return tuple(sorted(found))


def _query(lake: Any, sql: str, params: dict[str, Any], what: str) -> list[dict[str, Any]]:
    try:
        return raw_query(lake, _GRANT, sql, params)
    except LakeError as exc:
        # the engine's text can name hosts and addresses: only its kind is kept
        raise SourceError(f"the {what} read failed ({type(exc).__name__})") from None


def _table(catalog: str, name: str) -> str:
    try:
        return quote_table(f"{catalog}.soc.{name}")
    except LakeError:
        raise SourceError("the catalog name is not a plain identifier") from None


def fired_sql(dialect: str, catalog: str, max_rows: int) -> tuple[str, str]:
    """(the grouped read, the count of what it leaves out); values ``:since``, ``:until``,
    ``:bar``."""
    table = _table(catalog, "detection_finding")
    host, product, uid, time, title, _hour = finding_columns(dialect)
    if dialect == "json-text":
        techs = 'group_concat("attack_techniques")'
    else:
        techs = (
            'array_distinct(flatten(array_agg("attack_techniques") '
            'FILTER (WHERE "attack_techniques" IS NOT NULL)))'
        )
    window = f"{time} >= :since AND {time} < :until"
    read = (
        f"SELECT {host} AS host, {product} AS product, {uid} AS uid, count(*) AS n, "
        f'max("severity_id") AS sev, min({time}) AS first_t, max({time}) AS last_t, '
        f"{techs} AS techs, min({title}) AS title "
        f'FROM {table} WHERE {window} AND "severity_id" >= :bar '
        f"GROUP BY {host}, {product}, {uid} LIMIT {int(max_rows) + 1}"
    )
    left = (
        f"SELECT count(*) AS n, max({time}) AS newest FROM {table} "
        f'WHERE {window} AND NOT coalesce("severity_id" >= :bar, false)'
    )
    return read, left


def read_fired(
    lake: Any, catalog: str, window: tuple[datetime, datetime], cfg: FiredConfig
) -> FiredWindow:
    read, left = fired_sql(dialect_of(lake), catalog, cfg.max_rows)
    params = {"since": window[0], "until": window[1], "bar": cfg.bar}
    rows = _query(lake, read, params, "findings")
    if len(rows) > cfg.max_rows:
        raise SourceError(f"more than {cfg.max_rows} groups of findings: refusing a partial read")
    out = tuple(
        FiredRow(
            host=str(r.get("host") or ""),
            product=str(r.get("product") or ""),
            uid=str(r.get("uid") or ""),
            n=int(r.get("n") or 0),
            sev=int(r.get("sev") or 0),
            first=_time(r.get("first_t")),
            last=_time(r.get("last_t")),
            techniques=_techniques(r.get("techs")),
            title=str(r.get("title") or ""),
        )
        for r in rows
    )
    below = _query(lake, left, params, "findings")
    left_out = int(below[0].get("n") or 0) if below else 0
    newest = _time(below[0].get("newest")) if below else None
    times = [r.last for r in out] + ([newest] if newest else [])
    return FiredWindow(out, left_out, max(times) if times else None)


def senders_sql(catalog: str, limit: int) -> str:
    return (
        f'SELECT "agent_name" AS agent_name, count(*) AS n, max("time") AS newest '
        f"FROM {_table(catalog, 'raw_archive')} "
        f'WHERE "time" >= :since AND "time" < :until '
        f'GROUP BY "agent_name" LIMIT {int(limit) + 1}'
    )


def read_senders(
    lake: Any, catalog: str, window: tuple[datetime, datetime], max_names: int
) -> tuple[dict[str, datetime], int]:
    """(sender name -> newest event, events with no sender name)."""
    dialect_of(lake)
    params = {"since": window[0], "until": window[1]}
    rows = _query(lake, senders_sql(catalog, max_names), params, "raw archive")
    if len(rows) > max_names:
        raise SourceError(f"more than {max_names} sender names: refusing a partial read")
    seen: dict[str, datetime] = {}
    unnamed = 0
    for r in rows:
        name, newest = r.get("agent_name"), _time(r.get("newest"))
        if not isinstance(name, str) or not name.strip():
            unnamed += int(r.get("n") or 0)
        elif newest is not None:
            seen[name] = newest
    return seen, unnamed
