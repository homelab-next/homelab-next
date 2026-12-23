# SPDX-License-Identifier: Apache-2.0
"""Run one checked card against the lake and give one verdict.  Reads only; stores nothing.

A statement that fails is ``failed``, never zero.  A grouped read past its row limit is failed,
never cut.  A plan that needs more statements than the budget is ``inconclusive``."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.lake.blue_planner import clean
from homelabnext.lake.dialect import dialect_of
from homelabnext.lake.errors import LakeError
from homelabnext.retro.sweep import plan_spans

from . import model, plan

__all__ = ["DEFAULT_MAX_ROWS", "DEFAULT_MAX_STATEMENTS", "VERDICTS", "run_card"]

#: the doctrine's five; ``rejected-hypothesis`` is a person's, never a run's
VERDICTS = (
    "positive-finding", "negative-good-visibility", "negative-weak-visibility", "inconclusive",
    "rejected-hypothesis",
)  # fmt: skip
#: the largest plan: 7 windows, 1 technique read, 20 observables in 3 tables each
DEFAULT_MAX_STATEMENTS = 80
DEFAULT_MAX_ROWS = 500
#: a table whose newest row is older than this has stopped: its zero says nothing about today
STALE_AFTER = timedelta(hours=24)


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: Any) -> str | None:
    t = _time(value)
    return None if t is None else t.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_card(
    card: Mapping[str, Any],
    lake: Any,
    *,
    now: datetime,
    catalog: str,
    namespace: str = "soc",
    max_statements: int = DEFAULT_MAX_STATEMENTS,
    max_rows: int = DEFAULT_MAX_ROWS,
) -> dict[str, Any]:
    """``lake`` answers ``query(sql, params)`` and declares ``sql_dialect``; a live one holds the
    statement deadline itself."""
    model.check_card(card)
    p = card["plan"]
    [(since, until)] = plan_spans(now, p["look_back_days"], p["look_back_days"])
    where = {
        "dialect": dialect_of(lake), "catalog": catalog, "namespace": namespace,
        "since": since, "until": until,
    }  # fmt: skip
    spent = 0
    failed: list[str] = []

    def read(what: str, make: Callable[[], plan.Statement]) -> list[dict[str, Any]] | None:
        nonlocal spent
        if spent >= max_statements:
            failed.append(f"{what}: past the budget of {max_statements} statements")
            return None
        spent += 1
        try:
            statement = make()
            return lake.query(statement.sql, statement.params)
        except (LakeError, ValueError) as exc:  # ValueError: an answer that would not decode
            failed.append(f"{what}: {type(exc).__name__}: {clean(exc, 160)}")
            return None

    tables: dict[str, dict[str, Any]] = {}
    columns: dict[str, dict[str, None]] = {plan.FINDINGS_TABLE: {"attack_techniques": None}}
    for r in p["observable_reads"]:
        columns.setdefault(r["table"], {}).update(dict.fromkeys(r["columns"]))
    for table, cols in columns.items():
        what = f"window of {table}"
        rows = read(what, lambda t=table, c=list(cols): plan.window_sql(t, c, **where))
        if rows is None:
            continue
        if not rows or rows[0].get("n") is None:
            failed.append(f"{what}: no answer")
            continue
        row = rows[0]
        tables[table] = {
            "rows": int(row["n"]),
            "oldest": _iso(row.get("oldest")),
            "newest": _iso(row.get("newest")),
            "filled": {c: int(row.get(f"c{i}") or 0) for i, c in enumerate(cols)},
        }

    findings: list[dict[str, Any]] = []
    rows = read(
        "technique findings",
        lambda: plan.technique_sql(p["technique_ids"], max_rows=max_rows, **where),
    )
    if rows is not None and len(rows) > max_rows:
        failed.append(f"technique findings: more than {max_rows} rows, not read as a short list")
    for r in (rows or [])[:max_rows]:
        findings.append(
            {
                "host": clean(r.get("host"), 100), "rule": clean(r.get("rule"), 100),
                "count": int(r["n"]), "first_seen": _iso(r.get("first_seen")),
                "last_seen": _iso(r.get("last_seen")),
            }
        )  # fmt: skip

    hits: list[dict[str, Any]] = []
    for r in p["observable_reads"]:
        what = f"{r['kind']} in {r['table']}"
        got = read(what, lambda r=r: plan.observable_sql(r, **where))
        if got is None:
            continue
        if not got or got[0].get("hits") is None:
            failed.append(f"{what}: no answer")
            continue
        row = got[0]
        if int(row["hits"]):
            hits.append(
                {
                    "kind": r["kind"], "value": r["value"], "table": r["table"],
                    "count": int(row["hits"]), "first_seen": _iso(row.get("first_seen")),
                    "last_seen": _iso(row.get("last_seen")),
                }
            )  # fmt: skip

    weak: list[str] = []
    for name, w in tables.items():
        if not w["rows"]:
            weak.append(f"{name}: no row in the window")
        elif _time(w["oldest"]) >= since + timedelta(days=1):
            weak.append(f"{name}: holds less than the window (oldest {w['oldest']})")
        elif _time(w["newest"]) < now - STALE_AFTER:
            weak.append(f"{name}: nothing new since {w['newest']}")
    needed = [(plan.FINDINGS_TABLE, ["attack_techniques"])]
    needed += [(r["table"], r["columns"]) for r in p["observable_reads"]]
    for name, cols in needed:
        w = tables.get(name)
        if w and w["rows"] and not any(w["filled"][c] for c in cols):
            line = f"{name}: no row has a value in {' or '.join(cols)}"
            if line not in weak:
                weak.append(line)
    weak += [f"not hunted: {line}" for line in card["not_hunted"]]
    weak += [f"{t}: coverage {s}" for t, s in card["coverage"].items() if s != "covered"]

    if findings or hits:
        verdict, reasons = "positive-finding", ["a hit means look at this, never compromised"]
        reasons += failed + weak
    elif failed:
        verdict, reasons = "inconclusive", failed + weak
    elif weak:
        verdict, reasons = "negative-weak-visibility", weak
    else:
        verdict, reasons = "negative-good-visibility", []
    return {
        "hypothesis_id": card["hypothesis_id"],
        "plan_digest": p["digest"],
        "verdict": verdict,
        "reasons": reasons,
        "window": {"since": _iso(since), "until": _iso(until)},
        "statements": spent,
        "technique_findings": findings,
        "observable_hits": hits,
        "tables": tables,
        "tlp": "red",
    }
