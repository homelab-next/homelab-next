# SPDX-License-Identifier: Apache-2.0
"""Two derived feeds from the lake's history, written to the job's own namespace.

* **Inbound pairs**: connections from outside the site's networks to a host inside them, per
  (host address, port, protocol), with first seen, last seen and days seen.  A pair not seen in
  the ``history_days`` before a day is *new* on that day, once the lake holds ``learning_days`` of
  network history before it (until then the run is *learning* and lists nothing).
* **Rare domains**: registrable domains asked for by at most ``max_hosts`` sources on a day and by
  none in the ``history_days`` before, joined to the newly-registered list (``cti.nrd``).

Rows are things to look at: nothing here alerts, pages or opens a case.  ``inside`` is the site's
own zone list; a source in none of those networks is outside.  Only whole UTC days that have ended
are read.  Every statement is bounded by a time range and a row limit; a read over ``max_rows`` is
refused, never cut short, and the rare-domain list keeps at most ``max_rows_per_day`` and records
how many there were.

:func:`measure_sql` gives the same two definitions as statements that return counts per day only,
for deciding the bounds before the job is switched on.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from homelabnext.lake.dialect import STRUCT, day_expr, dialect_of, field_expr
from homelabnext.lake.readonly import select_only
from homelabnext.lake.sqlparams import quote_table

from .model import RetroError, TooManyRows
from .tables import Store

__all__ = [
    "BaselineSettings",
    "baseline_settings",
    "ingress_sql",
    "measure_sql",
    "rare_sql",
    "run_day",
]

_DEFAULTS = {
    "learning_days": 14,
    "history_days": 30,
    "max_hosts": 2,
    "max_rows_per_day": 500,
    "max_rows": 50_000,
    "keep_days": 365,
    "catch_up_days": 3,
}
_CEILINGS = {
    "learning_days": 90,
    "history_days": 365,
    "max_hosts": 20,
    "max_rows_per_day": 5000,
    "max_rows": 100_000,
    "keep_days": 3650,
    "catch_up_days": 31,
}
_KEYS = frozenset(_DEFAULTS) | {"inside"}
_DOMAIN = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
#: the last two labels, or three under a two-part public suffix (``example.co.uk``)
REGISTRABLE = r"([^.]+\.(ac|co|com|edu|gov|net|org)\.[a-z]{2}|[^.]+\.[^.]+)$"
#: sources that are no peer at all (unspecified, loopback, link-local)
_NOT_A_PEER = ("0.%", "127.%", "169.254.%")
_FOREVER = (datetime(1970, 1, 1, tzinfo=UTC), datetime(2200, 1, 1, tzinfo=UTC))


@dataclass(frozen=True)
class BaselineSettings:
    #: LIKE prefixes of the inside networks
    inside: tuple[str, ...]
    ignore_domains: tuple[str, ...]
    learning_days: int
    history_days: int
    max_hosts: int
    max_rows_per_day: int
    max_rows: int
    keep_days: int
    catch_up_days: int


def _prefix(net: Any) -> str:
    try:
        n = ipaddress.ip_network(str(net))
    except ValueError:
        raise RetroError(f"settings: baseline.inside: not a network: {net!r}") from None
    if n.version != 4 or n.prefixlen not in (8, 16, 24):
        raise RetroError(f"settings: baseline.inside: an IPv4 /8, /16 or /24, not {net}")
    return ".".join(str(n.network_address).split(".")[: n.prefixlen // 8]) + ".%"


def baseline_settings(section: Any, ignore_domains: Sequence[str] = ()) -> BaselineSettings:
    """The ``baseline`` section, checked; ``inside`` has no default."""
    if not isinstance(section, Mapping):
        raise RetroError("settings: baseline is required (a mapping)")
    bad = sorted(map(str, set(section) - _KEYS))
    if bad:
        raise RetroError(f"settings: unknown key(s) in baseline: {', '.join(bad)}")
    nets = section.get("inside")
    if not isinstance(nets, list) or not nets:
        raise RetroError("settings: baseline.inside is a list of the site's own networks")
    nums = {}
    for key, default in _DEFAULTS.items():
        v = section.get(key, default)
        if type(v) is not int or not 1 <= v <= _CEILINGS[key]:
            raise RetroError(f"settings: baseline.{key} is a whole number, 1 to {_CEILINGS[key]}")
        nums[key] = v
    if nums["learning_days"] > nums["history_days"]:
        raise RetroError("settings: baseline.learning_days is at most baseline.history_days")
    ignore = tuple(str(d).strip().strip(".").lower() for d in ignore_domains)
    odd = [d for d in ignore if not _DOMAIN.fullmatch(d)]
    if odd:
        raise RetroError(f"settings: retro.ignore_domains: not a domain: {odd[0]!r}")
    return BaselineSettings(tuple(_prefix(n) for n in nets), ignore, **nums)


def _table(catalog: str, schema: str, name: str) -> str:
    return quote_table(f"{catalog}.{schema}.{name}")


def _like(expr: str, patterns: Sequence[str]) -> str:
    return "(" + " OR ".join(f"{expr} LIKE '{p}'" for p in patterns) + ")"


def _inbound(d: str) -> tuple[str, str, str, str]:
    """The (source, host, port, protocol) expressions of a connection."""
    src = f"coalesce({field_expr(d, ['src_endpoint', 'ip'])}, '')"
    dst = f"coalesce({field_expr(d, ['dst_endpoint', 'ip'])}, '')"
    proto = f"lower(coalesce({field_expr(d, ['protocol_name'])}, ''))"
    port = (
        f"CASE WHEN {proto} IN ('tcp', 'udp', 'sctp', '') "
        f"THEN coalesce({field_expr(d, ['dst_endpoint', 'port'])}, 0) ELSE 0 END"
    )
    return src, dst, port, proto


def _inbound_where(d: str, s: BaselineSettings) -> str:
    src, dst, _, _ = _inbound(d)
    # status 2 is a connection that was refused or never answered (a probe, not a use)
    return (
        f"{_like(dst, s.inside)} AND {src} <> '' AND {src} NOT LIKE '%:%' "
        f"AND NOT {_like(src, s.inside + _NOT_A_PEER)} "
        f"AND coalesce({field_expr(d, ['status_id'])}, 0) <> 2"
    )


def ingress_sql(
    s: BaselineSettings, *, lake: Any, catalog: str, since: str = ":since", until: str = ":until"
) -> str:
    """Inbound connections per UTC day, host, port and protocol."""
    d = dialect_of(lake)
    t = field_expr(d, ["time"])
    src, dst, port, proto = _inbound(d)
    day = day_expr(d, t)
    return select_only(
        f"SELECT {day} AS day, {dst} AS dst_ip, {port} AS port, {proto} AS protocol, "
        f"count(*) AS connections, count(DISTINCT {src}) AS sources, "
        f"min({t}) AS first_seen, max({t}) AS last_seen "
        f"FROM {_table(catalog, 'soc', 'network_activity')} "
        f"WHERE {t} >= {since} AND {t} < {until} AND {_inbound_where(d, s)} "
        f"GROUP BY {day}, {dst}, {port}, {proto} LIMIT {s.max_rows + 1}"
    )


def _names(s: BaselineSettings, t: str, q: str, catalog: str, since: str, until: str) -> str:
    """A sub-select of (when, registrable domain, source) for the lookups in a range."""
    name = f"regexp_replace(lower({q}), '\\.$', '')"
    keep = [
        "coalesce(regexp_extract(n, '\\.[a-z][a-z0-9-]*$'), '') <> ''",  # a name, not an address
        "n NOT LIKE '%.arpa'",
        "n NOT LIKE '%.local'",
    ]
    # no match is NULL on one engine and '' on another: neither is a domain
    keep.append(f"coalesce(regexp_extract(n, '{REGISTRABLE}'), '') <> ''")
    for dom in s.ignore_domains:
        keep.append(f"n <> '{dom}' AND n NOT LIKE '%.{dom}'")
    return (
        f"(SELECT t, regexp_extract(n, '{REGISTRABLE}') AS domain, src FROM "
        f"(SELECT {t} AS t, {name} AS n, {{src}} AS src "
        f"FROM {_table(catalog, 'soc', 'dns_activity')} "
        f"WHERE {t} >= {since} AND {t} < {until}) x WHERE {' AND '.join(keep)}) y"
    )


def _dns(s: BaselineSettings, lake: Any, catalog: str, since: str, until: str) -> str:
    d = dialect_of(lake)
    src = field_expr(d, ["src_endpoint", "ip"])
    sub = _names(
        s, field_expr(d, ["time"]), field_expr(d, ["query_hostname"]), catalog, since, until
    )
    return sub.replace("{src}", src)


def rare_sql(
    s: BaselineSettings, *, lake: Any, catalog: str,
    since: str = ":since", day: str = ":day", until: str = ":until",
) -> str:  # fmt: skip
    """The rare domains of one day ``[day, until)`` not asked in ``[since, day)``; the newly
    registered first, then the fewest sources.  ``total`` is the count before the limit."""
    today = _dns(s, lake, catalog, day, until)
    before = _dns(s, lake, catalog, since, day)
    return select_only(
        f"WITH today AS (SELECT domain, count(DISTINCT src) AS hosts, count(*) AS queries, "
        f"min(t) AS first_query, min(src) AS example_src FROM {today} "
        f"GROUP BY domain HAVING count(DISTINCT src) <= {s.max_hosts}), "
        f"seen AS (SELECT DISTINCT domain FROM {before}), "
        f"nrd AS (SELECT lower(domain) AS domain, min(first_listed) AS first_listed, "
        f"min(band) AS band, bool_or(is_dga) AS is_dga FROM {_table(catalog, 'cti', 'nrd')} "
        f"WHERE lower(domain) IN (SELECT domain FROM today) GROUP BY lower(domain)) "
        f"SELECT today.domain, today.hosts, today.queries, today.first_query, today.example_src, "
        f"CAST(nrd.first_listed AS VARCHAR) AS first_listed, nrd.band, nrd.is_dga, "
        f"count(*) OVER () AS total "
        f"FROM today LEFT JOIN seen ON seen.domain = today.domain "
        f"LEFT JOIN nrd ON nrd.domain = today.domain WHERE seen.domain IS NULL "
        f"ORDER BY CASE WHEN nrd.domain IS NULL THEN 1 ELSE 0 END, today.hosts, "
        f"today.queries DESC, today.domain LIMIT {s.max_rows_per_day}"
    )


def _midnight(d: date) -> datetime:
    return datetime.combine(d, time.min, UTC)


def _literal(d: date) -> str:
    return f"TIMESTAMP '{d.isoformat()} 00:00:00'"


def _days_between(dialect: str, earlier: str, later: str) -> str:
    """Whole days from one UTC date expression to another, on a native date type."""
    if dialect != STRUCT:
        raise RetroError("the measuring statements need an engine with a date type")
    return f"date_diff('day', {earlier}, {later})"


def measure_sql(
    s: BaselineSettings, *, lake: Any, catalog: str, until: date, days: int = 14
) -> dict[str, str]:
    """Counts per day, no names and no addresses, for the ``days`` before ``until``: each read
    also covers ``history_days`` before them.  "New" is what the job calls new: not seen in the
    ``history_days`` before the day.  ``history`` is the calendar days since the first day read
    that holds data: below ``learning_days`` the job is learning and the count means nothing.
    """
    start = until - timedelta(days=days)
    since, end = _literal(start - timedelta(days=s.history_days)), _literal(until)
    d = dialect_of(lake)
    t = field_expr(d, ["time"])
    net = _table(catalog, "soc", "network_activity")
    day = day_expr(d, t)
    _src, dst, port, proto = _inbound(d)
    first_day = day_expr(d, _literal(start))
    gap = s.history_days
    ago = _days_between(d, "lag(day) OVER (PARTITION BY {keys} ORDER BY day)", "day")
    history = _days_between(d, "min(day) OVER ()", "day")
    ingress = select_only(
        f"WITH cover AS (SELECT {day} AS day, count(*) AS events FROM {net} "
        f"WHERE {t} >= {since} AND {t} < {end} GROUP BY {day}), "
        f"seen AS (SELECT {day} AS day, {dst} AS h, {port} AS p, {proto} AS pr FROM {net} "
        f"WHERE {t} >= {since} AND {t} < {end} AND {_inbound_where(d, s)} "
        f"GROUP BY {day}, {dst}, {port}, {proto}), "
        f"gaps AS (SELECT day, {ago.format(keys='h, p, pr')} AS ago FROM seen), "
        f"news AS (SELECT day, count(*) AS n FROM gaps "
        f"WHERE ago IS NULL OR ago > {gap} GROUP BY day), "
        f"pairs AS (SELECT day, count(*) AS n FROM seen GROUP BY day), "
        f"numbered AS (SELECT day, events, {history} AS history "
        f"FROM cover) "
        f"SELECT numbered.day, numbered.history, numbered.events, "
        f"coalesce(pairs.n, 0) AS inbound_pairs, coalesce(news.n, 0) AS new_pairs "
        f"FROM numbered LEFT JOIN pairs ON pairs.day = numbered.day "
        f"LEFT JOIN news ON news.day = numbered.day "
        f"WHERE numbered.day >= {first_day} ORDER BY numbered.day LIMIT {days}"
    )
    names = _dns(s, lake, catalog, since, end)
    rare = select_only(
        f"WITH seen AS (SELECT {day_expr(d, 't')} AS day, domain, count(DISTINCT src) AS hosts "
        f"FROM {names} GROUP BY {day_expr(d, 't')}, domain), "
        f"firsts AS (SELECT domain, day, hosts, {ago.format(keys='domain')} AS ago FROM seen), "
        f"days AS (SELECT day, count(*) AS domains FROM seen GROUP BY day), "
        f"cover AS (SELECT day, domains, {history} AS history FROM days), "
        f"nrd AS (SELECT DISTINCT lower(domain) AS domain FROM {_table(catalog, 'cti', 'nrd')} "
        f"WHERE lower(domain) IN (SELECT domain FROM seen)), "
        f"rare AS (SELECT firsts.day, count(*) AS n, count(nrd.domain) AS listed FROM firsts "
        f"LEFT JOIN nrd ON nrd.domain = firsts.domain "
        f"WHERE firsts.hosts <= {s.max_hosts} AND (firsts.ago IS NULL OR firsts.ago > {gap}) "
        f"GROUP BY firsts.day) "
        f"SELECT cover.day, cover.history, cover.domains, coalesce(rare.n, 0) AS rare_new, "
        f"coalesce(rare.listed, 0) AS rare_new_in_nrd "
        f"FROM cover LEFT JOIN rare ON rare.day = cover.day "
        f"WHERE cover.day >= {first_day} ORDER BY cover.day LIMIT {days}"
    )
    return {"ingress": ingress, "rare_domain": rare}


def _day(value: Any) -> date:
    return value if isinstance(value, date) else date.fromisoformat(str(value)[:10])


def _when(value: Any) -> datetime:
    if not isinstance(value, datetime):
        value = datetime.fromisoformat(str(value).removesuffix(" UTC"))
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _ingress(
    run: Callable[..., list[dict]], lake: Any, store: Store, s: BaselineSettings,
    day: date, now: datetime,
) -> dict[str, Any]:  # fmt: skip
    since, until = _midnight(day - timedelta(days=s.history_days)), _midnight(day + timedelta(1))
    d = dialect_of(lake)
    t = field_expr(d, ["time"])
    cover = run(
        select_only(
            f"SELECT min({t}) AS oldest, count(*) AS n "
            f"FROM {_table(store.read, 'soc', 'network_activity')} "
            f"WHERE {t} >= :since AND {t} < :until"
        ),
        {"since": since, "until": until},
    )[0]
    today = run(
        select_only(
            f"SELECT count(*) AS n FROM {_table(store.read, 'soc', 'network_activity')} "
            f"WHERE {t} >= :day AND {t} < :until"
        ),
        {"day": _midnight(day), "until": until},
    )[0]["n"]
    history = (day - _when(cover["oldest"]).date()).days if cover["oldest"] else 0
    rows = run(ingress_sql(s, lake=lake, catalog=store.read), {"since": since, "until": until})
    if len(rows) > s.max_rows:
        raise TooManyRows(f"more than {s.max_rows} inbound rows in the window; nothing written")
    pairs: dict[tuple, list[dict]] = {}
    for r in rows:
        pairs.setdefault((r["dst_ip"], int(r["port"]), r["protocol"]), []).append(r)
    table, new = [], []
    learning = history < s.learning_days
    for (dst, port, proto), seen in sorted(pairs.items()):
        first = min(_when(r["first_seen"]) for r in seen)
        key = {"dst_ip": dst, "port": port, "protocol": proto}
        table.append(
            {
                **key,
                "first_seen": first,
                "last_seen": max(_when(r["last_seen"]) for r in seen),
                "days_seen": len({_day(r["day"]) for r in seen}),
                "connections": sum(int(r["connections"]) for r in seen),
                "max_sources_day": max(int(r["sources"]) for r in seen),
                "as_of": until,
                "tlp": "red",
            }
        )
        if not learning and min(_day(r["day"]) for r in seen) == day:
            new.append(
                {
                    **key,
                    "day": _midnight(day),
                    "first_seen": first,
                    "connections": table[-1]["connections"],
                    "sources": table[-1]["max_sources_day"],
                    "found_at": now,
                    "tlp": "red",
                }
            )
    # A day with no network events proves nothing: the baseline is left as it was.
    if today:
        held = run(select_only(f'SELECT max("as_of") AS a FROM {store.table("ingress_pair")}'), {})
        if not held[0]["a"] or _when(held[0]["a"]) <= until:
            store.replace("ingress_pair", table, lo=_FOREVER[0], hi=_FOREVER[1])
        store.replace("ingress_new", new, lo=_midnight(day), hi=until)
    status = "no data" if not today else ("learning" if learning else "ok")
    return {"status": status, "history_days": history, "pairs": len(table), "new": len(new)}


def _rare(
    run: Callable[..., list[dict]], lake: Any, store: Store, s: BaselineSettings,
    day: date, now: datetime,
) -> dict[str, Any]:  # fmt: skip
    since, start = _midnight(day - timedelta(days=s.history_days)), _midnight(day)
    until = _midnight(day + timedelta(1))
    t = field_expr(dialect_of(lake), ["time"])
    dns = _table(store.read, "soc", "dns_activity")
    cover = run(
        select_only(f"SELECT min({t}) AS oldest FROM {dns} WHERE {t} >= :since AND {t} < :until"),
        {"since": since, "until": until},
    )[0]
    oldest = cover["oldest"]
    today = run(
        select_only(f"SELECT count(*) AS n FROM {dns} WHERE {t} >= :day AND {t} < :until"),
        {"day": start, "until": until},
    )[0]["n"]
    history = (day - _when(oldest).date()).days if oldest else 0
    if not today:
        return {"status": "no data", "history_days": history, "found": 0, "kept": 0}
    learning = history < s.learning_days
    rows = [] if learning else run(
        rare_sql(s, lake=lake, catalog=store.read), {"since": since, "day": start, "until": until}
    )  # fmt: skip
    out = [
        {
            "day": start,
            "domain": r["domain"],
            "hosts": int(r["hosts"]),
            "queries": int(r["queries"]),
            "first_query": _when(r["first_query"]),
            "example_src": r["example_src"],
            "first_listed": r["first_listed"],
            "band": r["band"],
            "is_dga": r["is_dga"],
            "found_at": now,
            "tlp": "red",
        }
        for r in rows
    ]
    store.replace("rare_domain", out, lo=start, hi=until)
    store.replace("rare_domain", [], lo=_FOREVER[0], hi=_midnight(day - timedelta(s.keep_days)))
    return {
        "status": "learning" if learning else "ok",
        "history_days": history,
        "found": int(rows[0]["total"]) if rows else 0,
        "kept": len(out),
    }


def run_day(
    engine: Any, store: Store, s: BaselineSettings, *, day: date, now: datetime
) -> dict[str, Any]:
    """Both feeds for one whole UTC day that has ended; running it again replaces the same rows."""
    if day >= now.astimezone(UTC).date():
        raise RetroError("only a day that has ended is read")
    return {
        "day": day.isoformat(),
        "ingress": _ingress(engine.query, engine, store, s, day, now),
        "rare_domain": _rare(engine.query, engine, store, s, day, now),
    }
