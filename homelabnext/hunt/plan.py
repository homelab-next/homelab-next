# SPDX-License-Identifier: Apache-2.0
"""A checked card's plan as statements: single ``SELECT``s, every value a bound parameter, the time
range on the partition column, each passed through the lake reader's ``select_only``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from homelabnext.lake.dialect import JSON_TEXT, field_expr
from homelabnext.lake.readonly import select_only
from homelabnext.lake.sqlparams import quote_table

__all__ = ["FINDINGS_TABLE", "Statement", "observable_sql", "technique_sql", "window_sql"]

FINDINGS_TABLE = "detection_finding"


@dataclass(frozen=True)
class Statement:
    sql: str
    params: dict[str, Any] = field(default_factory=dict)


def _member(dialect: str, column: str, mark: str) -> str:
    if dialect == JSON_TEXT:
        return f"EXISTS (SELECT 1 FROM json_each({column}) WHERE value = :{mark})"
    return f"contains({column}, :{mark})"


def _predicate(dialect: str, column: str, how: str, value: str) -> tuple[str, dict[str, str]]:
    """One column against the value; the names ``v``/``p`` are shared by a read's columns."""
    col = field_expr(dialect, column.split("."))
    low = value.lower()
    like = low.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    if how == "equals":
        return f"{col} = :v", {"v": value}
    if how == "equals_ci":
        return f"lower({col}) = :v", {"v": low}
    if how == "contains":
        return f"lower({col}) LIKE :p ESCAPE '\\'", {"p": f"%{like}%"}
    if how == "suffix":
        return f"(lower({col}) = :v OR lower({col}) LIKE :p ESCAPE '\\')", {
            "v": low,
            "p": f"%.{like}",
        }
    if how == "member":
        return _member(dialect, col, "v"), {"v": value}
    raise ValueError(f"not a way to match: {how!r}")


def _statement(sql: str, params: dict[str, Any]) -> Statement:
    return Statement(select_only(sql), params)


def _from(catalog: str, namespace: str, table: str) -> str:
    return quote_table(f"{catalog}.{namespace}.{table}")


def window_sql(
    table: str,
    columns: Sequence[str],
    *,
    dialect: str,
    catalog: str,
    namespace: str,
    since: datetime,
    until: datetime,
) -> Statement:
    """What the table really holds in the window, and in how many rows each column has a value
    (``c0``, ``c1`` ... in the order of ``columns``)."""
    t = field_expr(dialect, ["time"])
    filled = "".join(
        f", count({field_expr(dialect, c.split('.'))}) AS c{i}" for i, c in enumerate(columns)
    )
    return _statement(
        f"SELECT count(*) AS n, min({t}) AS oldest, max({t}) AS newest{filled} "
        f"FROM {_from(catalog, namespace, table)} WHERE {t} >= :since AND {t} < :until",
        {"since": since, "until": until},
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
) -> Statement:
    """Findings tagged with any of the ids, per host and rule; one row more than the limit, so that
    a cut answer is seen."""
    t = field_expr(dialect, ["time"])
    host, rule = field_expr(dialect, ["host_name"]), field_expr(dialect, ["detection_id"])
    tags = field_expr(dialect, ["attack_techniques"])
    any_of = " OR ".join(_member(dialect, tags, f"t{i}") for i in range(len(technique_ids)))
    return _statement(
        f"SELECT coalesce({host}, '') AS host, coalesce({rule}, '') AS rule, count(*) AS n, "
        f"min({t}) AS first_seen, max({t}) AS last_seen "
        f"FROM {_from(catalog, namespace, FINDINGS_TABLE)} "
        f"WHERE {t} >= :since AND {t} < :until AND ({any_of}) "
        f"GROUP BY coalesce({host}, ''), coalesce({rule}, '') LIMIT {int(max_rows) + 1}",
        {"since": since, "until": until, **{f"t{i}": v for i, v in enumerate(technique_ids)}},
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
