# SPDX-License-Identifier: Apache-2.0
"""Run one checked card against the lake and give one verdict.  Reads only; stores nothing.

A statement that fails is ``failed``, never zero.  A grouped read past its row limit is failed,
never cut.  A plan that needs more statements than the budget is ``inconclusive``."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext import tlp
from homelabnext.lake import load_schemas
from homelabnext.lake.blue_planner import clean
from homelabnext.lake.ceiling import CeilingError, RedGrant, raw_query, reader_for
from homelabnext.lake.dialect import dialect_of
from homelabnext.lake.errors import LakeError
from homelabnext.retro.sweep import plan_spans

from . import model, plan

__all__ = [
    "DEFAULT_MAX_ROWS", "DEFAULT_MAX_STATEMENTS", "READER", "VERDICTS", "red_grant", "run_card",
]  # fmt: skip

#: who the hunt reads as: its entry in the site's ``tlp_readers``, and the account it signs in as
READER = "analyzer:hunt"

#: the doctrine's five; ``rejected-hypothesis`` is a person's, never a run's
VERDICTS = (
    "positive-finding", "negative-good-visibility", "negative-weak-visibility", "inconclusive",
    "rejected-hypothesis",
)  # fmt: skip
#: the largest plan: 7 windows, 1 technique read, 20 observables in 3 tables each
DEFAULT_MAX_STATEMENTS = 80
DEFAULT_MAX_ROWS = 500
#: how late data may begin in the window, and how old its newest row may be
EDGE = timedelta(hours=1)


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: Any) -> str | None:
    t = _time(value)
    return None if t is None else t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _short(
    oldest: Any, newest: Any, days: int, *, since: datetime, now: datetime, past: int
) -> str:
    """Why these rows do not cover the window, or ``""``."""
    if oldest is None:
        return "no row in the window"
    if _time(oldest) >= since + EDGE:
        return f"holds less than the window (oldest {_iso(oldest)})"
    if _time(newest) < now - EDGE:
        return f"nothing new since {_iso(newest)}"
    if days < past:
        return f"nothing on {past - days} of the {past} days before today"
    return ""


def red_grant(readers: Iterable[Mapping[str, Any]]) -> RedGrant:
    """The hunt's leave to read, from its declaration in ``readers`` (the site's ``tlp_readers``).

    Anything below ``red`` is refused: the hunt cannot count the rows such a ceiling hides, so a
    "not found" from it would say nothing about them."""
    entries = list(readers)
    reader = reader_for(None, READER, entries, load_schemas())  # refuses a missing or odd entry
    if reader.ceiling is not tlp.Label.RED:
        raise CeilingError(
            f"{READER}: ceiling {reader.ceiling} would hide rows that cannot be counted;"
            " a hunt needs red"
        )
    [entry] = [e for e in entries if isinstance(e, Mapping) and e.get("reader") == READER]
    if "write" in entry or "writes" in entry:
        raise CeilingError(f"{READER}: the hunt only reads; its entry has no write or writes")
    return RedGrant(READER, entry["why"])


def run_card(
    card: Mapping[str, Any],
    lake: Any,
    *,
    readers: Iterable[Mapping[str, Any]],
    now: datetime,
    catalog: str,
    namespace: str = "soc",
    max_statements: int = DEFAULT_MAX_STATEMENTS,
    max_rows: int = DEFAULT_MAX_ROWS,
) -> dict[str, Any]:
    """``lake`` answers ``query(sql, params)`` and declares ``sql_dialect``; a live one holds the
    statement deadline itself.  It reads under the red declaration in ``readers``.  The caller
    gives a ``lake`` signed in as :data:`READER` (``hnx hunt run`` refuses another account): an
    account with a row filter would hide rows without a word.  The result is marked red."""
    model.check_card(card)
    grant = red_grant(readers)
    p = card["plan"]
    [(since, until)] = plan_spans(now, p["look_back_days"], p["look_back_days"])
    where = {
        "dialect": dialect_of(lake), "catalog": catalog, "namespace": namespace,
        "since": since, "until": until,
    }  # fmt: skip
    today = until - timedelta(days=1)
    past = (today - since).days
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
            return raw_query(lake, grant, statement.sql, statement.params)
        except (LakeError, ValueError) as exc:  # ValueError: an answer that would not decode
            failed.append(f"{what}: {type(exc).__name__}: {clean(exc, 160)}")
            return None

    tables: dict[str, dict[str, Any]] = {}
    short: list[str] = []
    columns: dict[str, dict[str, None]] = {plan.FINDINGS_TABLE: {"attack_techniques": None}}
    for r in p["observable_reads"]:
        columns.setdefault(r["table"], {}).update(dict.fromkeys(r["columns"]))
    for table, cols in columns.items():
        what = f"window of {table}"
        rows = read(what, lambda t=table, c=list(cols): plan.window_sql(t, c, today=today, **where))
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
        }
        why = _short(
            row.get("oldest"), row.get("newest"), int(row.get("days") or 0),
            since=since, now=now, past=past,
        )  # fmt: skip
        if why:
            short.append(f"{table}: {why}")
            continue
        for i, col in enumerate(cols):
            why = _short(
                row.get(f"o{i}"), row.get(f"w{i}"), int(row.get(f"d{i}") or 0),
                since=since, now=now, past=past,
            )  # fmt: skip
            if why:
                short.append(f"{table}.{col} (values): {why}")

    findings: list[dict[str, Any]] = []
    rows = read(
        "technique findings",
        lambda: plan.technique_sql(
            p["technique_ids"],
            with_subs=[t for t in card["techniques"] if "." not in t],
            max_rows=max_rows,
            **where,
        ),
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

    counts = None
    if findings:
        earlier = since - (now - since)  # as long as the window has run so far
        got = read(
            "technique counts",
            lambda: plan.technique_counts_sql(
                p["technique_ids"],
                with_subs=[t for t in card["techniques"] if "." not in t],
                before=earlier,
                **where,
            ),
        )
        row = got[0] if got else {}
        reached = bool(row) and not _short(
            row.get("oldest"),
            row.get("newest"),
            int(row.get("days") or 0),
            since=earlier,
            now=since,
            past=(since.date() - earlier.date()).days,
        )
        counts = {
            "window": int(row["n_window"]) if row else None,
            "before": int(row["n_before"]) if reached else None,
            "before_since": _iso(earlier),
        }

    weak = short
    if not p["observable_reads"]:
        weak.append("only technique tags searched: the card has no observable to read")
    weak += [f"not hunted: {line}" for line in card["not_hunted"]]
    weak += [f"{t}: coverage {s}" for t, s in card["coverage"].items() if s != "covered"]

    # a technique tag says the technique was seen, a CVE id that the software is here: neither
    # ties anything that happened to this lead
    indicators = [h for h in hits if h["kind"] != "cve"]
    seen: list[str] = []
    if counts:
        inside = "not measurable" if counts["window"] is None else f"{counts['window']} finding(s)"
        before = (
            "before: not measurable (the data does not reach back)"
            if counts["before"] is None
            else f"{counts['before']} in the same length of time before"
        )
        seen.append(f"technique seen: {inside} in the window, {before}")
    if any(h["kind"] == "cve" for h in hits):
        seen.append("a CVE id of the lead was found: exposure, not a sign of activity")

    if indicators:
        verdict, reasons = "positive-finding", ["a hit means look at this, never compromised"]
        reasons += seen + failed + weak
    elif findings or hits:
        verdict = "inconclusive"
        seen[0] += "; nothing ties it to this lead"
        reasons = seen + failed + weak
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
        "technique_counts": counts,
        "observable_hits": hits,
        "tables": tables,
        "tlp": "red",
    }
