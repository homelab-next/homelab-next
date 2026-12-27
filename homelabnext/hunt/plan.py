# SPDX-License-Identifier: Apache-2.0
"""A checked card's plan as statements: single ``SELECT``s, every value a bound parameter, the time
range on the partition column, each passed through the lake reader's ``select_only``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from homelabnext.lake.dialect import JSON_TEXT, day_expr, field_expr
from homelabnext.lake.readonly import select_only
from homelabnext.lake.sqlparams import quote_table

__all__ = [
    "ENRICHMENT_TABLE", "FINDINGS_TABLE", "Statement", "observable_sql", "own_lookups_sql",
    "technique_sql", "window_sql",
]  # fmt: skip

FINDINGS_TABLE = "detection_finding"
#: what our own enrichment was asked about, and when: (namespace, table)
ENRICHMENT_TABLE = ("cti", "enrichment")
LIST_COLUMNS = frozenset({"answers", "attack_techniques"})


@dataclass(frozen=True)
class Statement:
    sql: str
    params: dict[str, Any] = field(default_factory=dict)


def _member(dialect: str, column: str, mark: str) -> str:
    if dialect == JSON_TEXT:
        return f"EXISTS (SELECT 1 FROM json_each({column}) WHERE value = :{mark})"
    return f"contains({column}, :{mark})"


def _predicate(
    dialect: str, column: str, how: str, value: str, mark: str = ""
) -> tuple[str, dict[str, str]]:
    """One column against the value; the names ``v``/``p`` are shared by a read's columns, and
    ``mark`` keeps the names of one read apart from another's in one statement."""
    col = field_expr(dialect, column.split("."))
    low = value.lower()
    like = low.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    v, vd, p, pd = f"v{mark}", f"vd{mark}", f"p{mark}", f"pd{mark}"
    if how == "equals":
        return f"{col} = :{v}", {v: value}
    if how == "equals_ci":
        return f"lower({col}) = :{v}", {v: low}
    if how == "contains":
        return f"lower({col}) LIKE :{p} ESCAPE '\\'", {p: f"%{like}%"}
    if how == "suffix":  # a name may be stored with its root dot
        return (
            f"(lower({col}) = :{v} OR lower({col}) = :{vd} OR lower({col}) LIKE :{p} ESCAPE '\\' "
            f"OR lower({col}) LIKE :{pd} ESCAPE '\\')",
            {v: low, vd: f"{low}.", p: f"%.{like}", pd: f"%.{like}."},
        )
    if how == "member":
        return _member(dialect, col, v), {v: value}
    raise ValueError(f"not a way to match: {how!r}")


def _statement(sql: str, params: dict[str, Any]) -> Statement:
    return Statement(select_only(sql), params)


def _from(catalog: str, namespace: str, table: str) -> str:
    return quote_table(f"{catalog}.{namespace}.{table}")


def _has_value(dialect: str, column: str) -> str:
    """True of a row whose ``column`` holds something: not null, not empty, not a list of nothing."""
    col = field_expr(dialect, column.split("."))
    if column not in LIST_COLUMNS:
        return f"{col} IS NOT NULL AND trim({col}) <> ''"
    if dialect == JSON_TEXT:
        return f"EXISTS (SELECT 1 FROM json_each({col}) WHERE value <> '')"
    return f"cardinality(filter({col}, x -> x <> '')) > 0"  # a null element is not a value


def window_sql(
    table: str,
    columns: Sequence[str],
    *,
    dialect: str,
    catalog: str,
    namespace: str,
    since: datetime,
    until: datetime,
    today: datetime,
) -> Statement:
    """What the table holds in the window, as a whole (``n``, ``oldest``, ``newest``, ``days``) and
    for each column the rows where it has a value (``o0``, ``w0``, ``d0`` for the first of
    ``columns``: oldest, newest, days).  ``days`` counts the days before ``today`` only."""
    t = field_expr(dialect, ["time"])
    day = day_expr(dialect, t)
    out = [
        "count(*) AS n",
        f"min({t}) AS oldest",
        f"max({t}) AS newest",
        f"count(DISTINCT CASE WHEN {t} < :today THEN {day} END) AS days",
    ]
    for i, column in enumerate(columns):
        has = _has_value(dialect, column)
        out += [
            f"min(CASE WHEN {has} THEN {t} END) AS o{i}",
            f"max(CASE WHEN {has} THEN {t} END) AS w{i}",
            f"count(DISTINCT CASE WHEN {t} < :today AND {has} THEN {day} END) AS d{i}",
        ]
    return _statement(
        f"SELECT {', '.join(out)} "
        f"FROM {_from(catalog, namespace, table)} WHERE {t} >= :since AND {t} < :until",
        {"since": since, "until": until, "today": today},
    )


def _tagged(
    dialect: str, technique_ids: Sequence[str], with_subs: Sequence[str]
) -> tuple[str, dict[str, str]]:
    """True of a finding tagged with one of the ids or with a sub-technique of one of
    ``with_subs``, and the values it binds."""
    tags = field_expr(dialect, ["attack_techniques"])
    terms = [_member(dialect, tags, f"t{i}") for i in range(len(technique_ids))]
    for i in range(len(with_subs)):
        if dialect == JSON_TEXT:
            terms.append(f"EXISTS (SELECT 1 FROM json_each({tags}) WHERE value LIKE :s{i})")
        else:
            terms.append(f"any_match({tags}, x -> x LIKE :s{i})")
    bound = {f"t{i}": v for i, v in enumerate(technique_ids)}
    bound.update({f"s{i}": f"{v}.%" for i, v in enumerate(with_subs)})
    return " OR ".join(terms), bound


def technique_counts_sql(
    technique_ids: Sequence[str],
    *,
    dialect: str,
    catalog: str,
    namespace: str,
    before: datetime,
    since: datetime,
    until: datetime,
    with_subs: Sequence[str] = (),
) -> Statement:
    """How many tagged findings the window holds (``n_window``) and the time from ``before`` to the
    window (``n_before``), for all the techniques together; and whether any findings carry tags
    through that earlier time (``oldest``, ``newest``, ``days``)."""
    t = field_expr(dialect, ["time"])
    any_of, bound = _tagged(dialect, technique_ids, with_subs)
    has = _has_value(dialect, "attack_techniques")
    earlier = f"{t} < :since AND {has}"
    return _statement(
        f"SELECT count(CASE WHEN {t} >= :since AND ({any_of}) THEN 1 END) AS n_window, "
        f"count(CASE WHEN {t} < :since AND ({any_of}) THEN 1 END) AS n_before, "
        f"min(CASE WHEN {earlier} THEN {t} END) AS oldest, "
        f"max(CASE WHEN {earlier} THEN {t} END) AS newest, "
        f"count(DISTINCT CASE WHEN {earlier} THEN {day_expr(dialect, t)} END) AS days "
        f"FROM {_from(catalog, namespace, FINDINGS_TABLE)} "
        f"WHERE {t} >= :before AND {t} < :until",
        {"before": before, "since": since, "until": until, **bound},
    )


def technique_sql(
    technique_ids: Sequence[str],
    *,
    dialect: str,
    catalog: str,
    namespace: str,
    since: datetime,
    until: datetime,
    max_rows: int,
    with_subs: Sequence[str] = (),
) -> Statement:
    """Findings tagged with any of the ids, or with a sub-technique of one of ``with_subs``, per host
    and rule; one row more than the limit, so that a cut answer is seen."""
    t = field_expr(dialect, ["time"])
    host, rule = field_expr(dialect, ["host_name"]), field_expr(dialect, ["detection_id"])
    any_of, bound = _tagged(dialect, technique_ids, with_subs)
    return _statement(
        f"SELECT coalesce({host}, '') AS host, coalesce({rule}, '') AS rule, count(*) AS n, "
        f"min({t}) AS first_seen, max({t}) AS last_seen "
        f"FROM {_from(catalog, namespace, FINDINGS_TABLE)} "
        f"WHERE {t} >= :since AND {t} < :until AND ({any_of}) "
        f"GROUP BY coalesce({host}, ''), coalesce({rule}, '') LIMIT {int(max_rows) + 1}",
        {"since": since, "until": until, **bound},
    )


def observable_sql(
    read: dict[str, Any],
    *,
    dialect: str,
    catalog: str,
    namespace: str,
    since: datetime,
    until: datetime,
) -> Statement:
    """One count of the rows of one table that carry one observable."""
    t = field_expr(dialect, ["time"])
    parts, params = [], {"since": since, "until": until}
    for column in read["columns"]:
        text, bound = _predicate(dialect, column, read["how"], read["value"])
        parts.append(text)
        params.update(bound)
    return _statement(
        f"SELECT count(*) AS hits, min({t}) AS first_seen, max({t}) AS last_seen "
        f"FROM {_from(catalog, namespace, read['table'])} "
        f"WHERE {t} >= :since AND {t} < :until AND ({' OR '.join(parts)})",
        params,
    )


def own_lookups_sql(
    reads: Sequence[dict[str, Any]],
    *,
    sources: Sequence[str],
    before: timedelta,
    within: timedelta,
    dialect: str,
    catalog: str,
    namespace: str,
    since: datetime,
    until: datetime,
    max_rows: int,
) -> Statement:
    """What tells our own lookups from another's, for the domain ``reads`` of one table, in one
    statement so that the counts agree with each other.  Per read (``i``, its index): the matching
    rows that one of ``sources`` asked, per minute (``own_minute``) and ``name``, and all others
    together (``own_minute`` null; ``unsourced`` of them have no source address).  Then (``i`` -1)
    each enrichment of one of the domains or a name below it: ``name`` and its time.  One row more
    than the limit, so that a cut answer is seen."""
    t = field_expr(dialect, ["time"])
    src = field_expr(dialect, ["src_endpoint", "ip"])
    key = f"lower({field_expr(dialect, ['ioc_key'])})"
    for spelled in ("[.]", "(.)", "{.}", "[dot]"):  # the ways a report defangs a dot
        key = f"replace({key}, '{spelled}', '.')"
    at = field_expr(dialect, ["enriched_at"])
    ours = {f"s{i}": v for i, v in enumerate(sources)}
    marks = ", ".join(f":{k}" for k in ours)
    params: dict[str, Any] = {
        "since": since, "until": until, **ours,
        "e_since": since - within, "e_until": until + before,
    }  # fmt: skip
    parts, names = [], []
    for i, read in enumerate(reads):
        terms = []
        for column in read["columns"]:
            text, bound = _predicate(dialect, column, read["how"], read["value"], str(i))
            terms.append(text)
            params.update(bound)
        mine = f"CASE WHEN {src} IN ({marks}) THEN"
        host = field_expr(dialect, read["columns"][0].split("."))
        parts.append(
            f"SELECT {i} AS i, own_minute, name, count(*) AS n, min(t) AS first_seen, "
            f"max(t) AS last_seen, count(CASE WHEN src IS NULL THEN 1 END) AS unsourced FROM "
            f"(SELECT {mine} substr(CAST({t} AS VARCHAR), 1, 16) END AS own_minute, "
            f"{mine} lower({host}) END AS name, {t} AS t, {src} AS src "
            f"FROM {_from(catalog, namespace, read['table'])} "
            f"WHERE {t} >= :since AND {t} < :until AND ({' OR '.join(terms)})) x "
            "GROUP BY own_minute, name"
        )
        key_of, bound = _predicate(dialect, "name", "suffix", f"domain:{read['value']}", f"e{i}")
        # a key starts with its kind, so a name below the domain stands behind "domain:" too
        low = bound[f"pe{i}"].removeprefix("%.domain:")
        bound[f"pe{i}"], bound[f"pde{i}"] = f"domain:%.{low}", f"domain:%.{low}."
        names.append(key_of)
        params.update(bound)
    parts.append(
        "SELECT -1 AS i, '' AS own_minute, name, 0 AS n, seen AS first_seen, seen AS last_seen, "
        "0 AS unsourced FROM "
        f"(SELECT {key} AS name, {at} AS seen FROM {_from(catalog, *ENRICHMENT_TABLE)} "
        f"WHERE {at} >= :e_since AND {at} < :e_until) e "
        f"WHERE {' OR '.join(names)} GROUP BY name, seen"
    )
    return _statement(f"{' UNION ALL '.join(parts)} LIMIT {int(max_rows) + 1}", params)
