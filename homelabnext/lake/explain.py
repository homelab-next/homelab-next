# SPDX-License-Identifier: Apache-2.0
"""Reading the engine's ``EXPLAIN (TYPE IO, FORMAT JSON)`` answer: pure functions, no I/O.

The server's ``explain`` tool (:meth:`.mcp_tools.LakeReader.explain`) never passes the engine's
answer on. It takes from it, per table scan (never the estimate at the top of the plan, which is
what is left after every filter): the table, the estimated rows and bytes, and the
value ranges the scan is limited to, and only for names the caller already sees. A value the
engine did not give is :data:`UNKNOWN`, never 0.
"""

from __future__ import annotations

import json
import math
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from .errors import LakeError

__all__ = ["HINT", "HINT_UNSIZED", "UNKNOWN", "Scan", "filters", "limited", "read_plan"]

UNKNOWN = "unknown"
HINT = "this reads the whole table; add a condition on time"
#: the same, where the size is not known or not told
HINT_UNSIZED = "no condition on time: every file of this table is read; if it is large, add one"
#: the most value ranges said for one column
MAX_RANGES = 20


@dataclass(frozen=True)
class Scan:
    """One table scan of the plan. ``constraint`` maps a column to its domain; None when the
    answer did not say; ``nothing`` is True when the engine says no row can match."""

    catalog: str
    schema: str
    table: str
    rows: int | str
    bytes: int | str
    constraint: Mapping[str, Mapping[str, Any]] | None
    nothing: bool = False


def _number(value: Any) -> int | str:
    """An estimate as a whole number; ``UNKNOWN`` for ``"NaN"``, infinity, a negative or nothing."""
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        return UNKNOWN
    return math.ceil(value)


def _scan(entry: Mapping[str, Any]) -> Scan:
    name = entry["table"]
    inner = name["schemaTable"]
    # current engines nest the columns under ``constraint``; the documented example does not
    holder = entry.get("constraint", entry)
    columns = holder.get("columnConstraints")
    constraint = None
    if columns is not None:
        constraint = {str(c["columnName"]): c["domain"] for c in columns}
    estimate = entry.get("estimate") or {}
    return Scan(
        str(name["catalog"]),
        str(inner["schema"]),
        str(inner["table"]),
        _number(estimate.get("outputRowCount")),
        _number(estimate.get("outputSizeInBytes")),
        constraint,
        holder.get("none") is True,
    )


def read_plan(rows: list[Mapping[str, Any]]) -> list[Scan]:
    """The table scans of the engine's one-row, one-column answer; :class:`~.errors.LakeError`
    (which holds none of the answer) when it is not in the expected form."""
    try:
        (text,) = rows[0].values()
        return [_scan(e) for e in json.loads(text)["inputTableColumnInfos"]]
    except (LookupError, TypeError, ValueError, AttributeError, RecursionError):
        raise LakeError("the engine's explain answer was not in the expected form") from None


def _range(low: Mapping[str, Any], high: Mapping[str, Any]) -> str:
    start, end = low.get("value"), high.get("value")
    if start is not None and start == end:
        return f"= {start}"
    parts = []
    if start is not None:
        parts.append(f"{'>=' if low.get('bound') == 'EXACTLY' else '>'} {start}")
    if end is not None:
        parts.append(f"{'<=' if high.get('bound') == 'EXACTLY' else '<'} {end}")
    return " and ".join(parts) or "any value"


def filters(scan: Scan, columns: Collection[str]) -> list[dict[str, Any]] | str:
    """The limits the scan puts on ``columns`` (the caller's own view of the table; a limit on
    any other name is dropped), or ``UNKNOWN``."""
    if scan.constraint is None:
        return UNKNOWN
    out = []
    try:
        for name in sorted(set(scan.constraint) & set(columns)):
            domain = scan.constraint[name]
            ranges = sorted(_range(r["low"], r["high"]) for r in domain["ranges"])
            entry: dict[str, Any] = {"column": name, "values": ranges[:MAX_RANGES]}
            if len(ranges) > MAX_RANGES:
                entry["more_values"] = len(ranges) - MAX_RANGES
            if domain.get("nullsAllowed"):
                entry["or_null"] = True
            out.append(entry)
    except (LookupError, TypeError, AttributeError):
        return UNKNOWN
    return out


def limited(scan: Scan, column: str) -> bool:
    """True when ``column`` is bounded on one side: every range has a start, or every range has
    an end (``!=`` and ``IS NOT NULL`` do neither, so they are no limit)."""
    domain = (scan.constraint or {}).get(column)
    if domain is None:
        return False
    try:
        ranges = domain["ranges"]
        return any(
            all(r[side].get("value") is not None for r in ranges) for side in ("low", "high")
        )
    except (LookupError, TypeError, AttributeError):
        return False
