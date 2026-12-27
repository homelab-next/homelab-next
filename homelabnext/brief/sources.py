# SPDX-License-Identifier: Apache-2.0
"""The lake reads of the brief: eight 24 hour windows of findings and of senders.

Every statement is filtered on the time column with both bounds, binds every value, names its
columns and has a row limit whose reaching is an error, never a short answer.  A read that fails
raises :class:`SourceError` with a short reason that holds no address and no credential.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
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
    "PER_RULE",
    "Alert",
    "FiredRow",
    "FiredWindow",
    "SourceError",
    "read_alerts",
    "read_fired",
    "read_senders",
    "windows",
]

#: today's window and the seven before it
DAYS = 8
#: the newest alerts of one rule that are read for its opened card
PER_RULE = 20
#: a title is read one longer than it is shown, never whole: it is text from an event
_TITLE_READ = 501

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
class Alert:
    host: str
    time: datetime
    title: str  # "" for a private host: the engine never gives its title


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


def _table(space: str, name: str) -> str:
    try:
        return quote_table(f"{space}.{name}")
    except LakeError:
        raise SourceError("the catalog or namespace name is not a plain identifier") from None


def fired_sql(dialect: str, space: str, max_rows: int) -> tuple[str, str]:
    """(the grouped read, the count of what it leaves out); values ``:since``, ``:until``,
    ``:bar``."""
    table = _table(space, "detection_finding")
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
    lake: Any, space: str, window: tuple[datetime, datetime], cfg: FiredConfig
) -> FiredWindow:
    read, left = fired_sql(dialect_of(lake), space, cfg.max_rows)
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


def alerts_sql(dialect: str, space: str, rules: int, private: int) -> str:
    """The newest :data:`PER_RULE` alerts of each of ``rules`` rules, each with the count of the
    rule's different titles; values ``:since``, ``:until``, ``:bar``, ``:p0``/``:u0``... for the
    rules and ``:h0``... for the lower-case names of the private hosts."""
    table = _table(space, "detection_finding")
    host, product, uid, time, title, _hour = finding_columns(dialect)
    host, product, uid, title = (f"coalesce({x}, '')" for x in (host, product, uid, title))
    if private:
        names = ", ".join(f":h{i}" for i in range(private))
        title = f"CASE WHEN lower({host}) IN ({names}) THEN '' ELSE {title} END"
    wanted = " OR ".join(f"({product} = :p{i} AND {uid} = :u{i})" for i in range(rules))
    by = "PARTITION BY product, uid"
    return (
        f"SELECT product, uid, host, t, substr(title, 1, {_TITLE_READ}) AS title, titles FROM ("
        f"SELECT product, uid, host, t, title, rn, max(dr) OVER ({by}) - "
        f"CASE WHEN min(title) OVER ({by}) = '' THEN 1 ELSE 0 END AS titles FROM ("
        f"SELECT product, uid, host, t, title, "
        f"row_number() OVER ({by} ORDER BY t DESC, host, title) AS rn, "
        f"dense_rank() OVER ({by} ORDER BY title) AS dr FROM ("
        f"SELECT {host} AS host, {product} AS product, {uid} AS uid, {time} AS t, "
        f"{title} AS title FROM {table} "
        f'WHERE {time} >= :since AND {time} < :until AND "severity_id" >= :bar AND ({wanted})'
        f") AS a) AS b) AS c WHERE rn <= {PER_RULE} "
        f"ORDER BY product, uid, rn LIMIT {int(rules) * PER_RULE + 1}"
    )


def read_alerts(
    lake: Any,
    space: str,
    window: tuple[datetime, datetime],
    cfg: FiredConfig,
    rules: Sequence[tuple[str, str]],
) -> dict[tuple[str, str], tuple[tuple[Alert, ...], int]]:
    """``(product, uid)`` -> (its newest alerts, newest first; how many different titles it has),
    for the rules named.  One statement, none without a rule."""
    if not rules:
        return {}
    private = sorted({h.lower() for h in cfg.private_hosts})
    params: dict[str, Any] = {"since": window[0], "until": window[1], "bar": cfg.bar}
    params |= {f"h{i}": name for i, name in enumerate(private)}
    for i, (product, uid) in enumerate(rules):
        params |= {f"p{i}": product, f"u{i}": uid}
    sql = alerts_sql(dialect_of(lake), space, len(rules), len(private))
    rows = _query(lake, sql, params, "alerts")
    if len(rows) > len(rules) * PER_RULE:
        raise SourceError("more alerts than asked for: refusing a partial read")
    found: dict[tuple[str, str], list[Alert]] = {}
    titles: dict[tuple[str, str], int] = {}
    for r in rows:
        key = (str(r.get("product") or ""), str(r.get("uid") or ""))
        when = _time(r.get("t"))
        if when is None:
            raise SourceError("the lake returned an alert with no time")
        alert = Alert(str(r.get("host") or ""), when, str(r.get("title") or ""))
        found.setdefault(key, []).append(alert)
        titles[key] = int(r.get("titles") or 0)
    return {key: (tuple(alerts), titles[key]) for key, alerts in found.items()}


def senders_sql(space: str, limit: int) -> str:
    return (
        f'SELECT "agent_name" AS agent_name, count(*) AS n, max("time") AS newest '
        f"FROM {_table(space, 'raw_archive')} "
        f'WHERE "time" >= :since AND "time" < :until '
        f'GROUP BY "agent_name" LIMIT {int(limit) + 1}'
    )


def read_senders(
    lake: Any, space: str, window: tuple[datetime, datetime], max_names: int
) -> tuple[dict[str, datetime], int]:
    """(sender name -> newest event, events with no sender name)."""
    dialect_of(lake)
    params = {"since": window[0], "until": window[1]}
    rows = _query(lake, senders_sql(space, max_names), params, "raw archive")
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
