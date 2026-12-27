# SPDX-License-Identifier: Apache-2.0
"""Run one checked card against the lake and give one verdict.  Reads only; stores nothing.

A statement that fails is ``failed``, never zero.  A grouped read past its row limit is failed,
never cut.  A plan that needs more statements than the budget is ``inconclusive``."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable, Mapping, Sequence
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
    "DEFAULT_MAX_ROWS", "DEFAULT_MAX_STATEMENTS", "READER", "VERDICTS", "own_lookups_setting",
    "red_grant", "run_card",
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
#: a lookup this long before its enrichment's time is still the enrichment's: clocks differ
OWN_BEFORE = timedelta(minutes=1)
DEFAULT_OWN_MINUTES = 30
MAX_OWN_MINUTES = 1440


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


def own_lookups_setting(value: Any) -> tuple[list[str], timedelta] | None:
    """``hunt.own_lookups`` as ``(sources, window)``; ``None`` when it is not set.  Anything that
    is not the whole, plain setting is refused (:class:`ValueError`)."""
    if value is None:
        return None
    if not isinstance(value, Mapping) or set(value) - {"sources", "within_minutes"}:
        raise ValueError("own_lookups is a mapping of sources and within_minutes")
    sources = value.get("sources")
    if not isinstance(sources, list) or not sources or not all(isinstance(s, str) for s in sources):
        raise ValueError("own_lookups.sources is a list of addresses")
    for source in sources:
        try:
            ipaddress.ip_address(source)
        except ValueError:
            raise ValueError("own_lookups.sources holds single addresses only") from None
    minutes = value.get("within_minutes", DEFAULT_OWN_MINUTES)
    if type(minutes) is not int or not 1 <= minutes <= MAX_OWN_MINUTES:
        raise ValueError(f"own_lookups.within_minutes is 1 to {MAX_OWN_MINUTES}")
    return list(sources), timedelta(minutes=minutes)


def _asked_by(name: str, enriched: str) -> bool:
    """Whether an enrichment of ``enriched`` looks ``name`` up: the name itself, or with service
    labels in front (``_dmarc``, ``default._bimi``).  Any other name below it is someone else's."""
    if name == enriched:
        return True
    front = name.removesuffix(f".{enriched}")
    return front != name and any(label.startswith("_") for label in front.split("."))


def _sort_own(
    hits: Sequence[dict[str, Any]], rows: Sequence[Mapping[str, Any]], within: timedelta
) -> tuple[list[dict[str, Any]], list[str]]:
    """``hits`` of one table's domains with ``count`` of the rows that are not ours and ``own`` of
    those that are, and the reasons.  A row is ours when one of our sources asked it, by an
    enrichment of the domain or a name below it, and its name is one that enrichment asks."""
    asked = [(_time(r["first_seen"]), str(r["name"])) for r in rows if int(r["i"]) == -1]
    out: list[dict[str, Any]] = []
    reasons: list[str] = []
    for i, hit in enumerate(hits):
        low = hit["value"].lower()
        enriched = [
            (at, name)
            for at, key in asked
            if at is not None
            and ((name := key.removeprefix("domain:").rstrip(".")) == low
                 or name.endswith(f".{low}"))
        ]  # fmt: skip
        mine = [r for r in rows if int(r["i"]) == i]
        total = sum(int(r["n"]) for r in mine)
        if total < hit["count"]:  # it does not account for every row counted before
            reasons.append(
                f"own lookups of {hit['kind']}: the answers disagree, counted as not ours"
            )
            out.append({**hit, "own": 0})
            continue
        own = 0
        dates: dict[str, None] = {}
        other: list[datetime] = []
        for r in mine:
            first, last = _time(r["first_seen"]), _time(r["last_seen"])
            name = str(r["name"] or "").rstrip(".")
            # a group that reaches past a window is counted as not ours as a whole
            if r["own_minute"] is not None and any(
                at - OWN_BEFORE <= first and last <= at + within and _asked_by(name, e)
                for at, e in enriched
            ):
                own += int(r["n"])
                dates[first.date().isoformat()] = None
            else:
                other += [t for t in (first, last) if t is not None]
        unsourced = sum(int(r["unsourced"]) for r in mine)
        if unsourced:
            reasons.append(f"{unsourced} rows of {hit['kind']} have no source address: not ours")
        if own:
            reasons.append(
                f"{own} rows are our own enrichment's lookups of {hit['kind']}, "
                f"on {', '.join(sorted(dates))}"
            )
        if total > own:
            out.append(
                {
                    **hit, "count": total - own, "own": own,
                    "first_seen": _iso(min(other, default=None)),
                    "last_seen": _iso(max(other, default=None)),
                }
            )  # fmt: skip
    return out, reasons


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
    own_lookups: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """``lake`` answers ``query(sql, params)`` and declares ``sql_dialect``; a live one holds the
    statement deadline itself.  It reads under the red declaration in ``readers``.  The caller
    gives a ``lake`` signed in as :data:`READER` (``hnx hunt run`` refuses another account): an
    account with a row filter would hide rows without a word.  The result is marked red.
    ``own_lookups`` is the site's word on who looks things up for it (:func:`own_lookups_setting`);
    without it no row is taken for our own."""
    model.check_card(card)
    ours = own_lookups_setting(own_lookups)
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

    own_reasons: list[str] = []
    if ours:
        # only a DNS lookup of a domain is a "lookup": a request or a connection always counts
        domains = [h for h in hits if h["kind"] == "domain" and h["table"] == "dns_activity"]
        if domains:
            table = domains[0]["table"]
            reads = [
                next(
                    r for r in p["observable_reads"]
                    if (r["kind"], r["value"], r["table"]) == ("domain", h["value"], table)
                )
                for h in domains
            ]  # fmt: skip
            got = read(
                f"own lookups in {table}",
                lambda: plan.own_lookups_sql(
                    reads, sources=ours[0], before=OWN_BEFORE, within=ours[1],
                    max_rows=max_rows, **where,
                ),
            )  # fmt: skip
            if got is None or len(got) > max_rows:
                why = "" if got is None else f" (more than {max_rows} rows)"
                own_reasons.append(
                    f"own lookups in {table} not sorted out{why}: its rows count as not ours"
                )
                hits = [{**h, "own": 0} if h in domains else h for h in hits]
            else:
                sorted_out, own_reasons = _sort_own(domains, got, ours[1])
                kept = {h["value"]: h for h in sorted_out}
                hits = [
                    kept[h["value"]] if h in domains else h
                    for h in hits
                    if h not in domains or h["value"] in kept
                ]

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
        reasons += seen + own_reasons + failed + weak
    elif findings or hits:
        verdict = "inconclusive"
        seen[0] += "; nothing ties it to this lead"
        reasons = seen + own_reasons + failed + weak
    elif failed:
        verdict, reasons = "inconclusive", own_reasons + failed + weak
    elif weak:
        verdict, reasons = "negative-weak-visibility", own_reasons + weak
    else:
        verdict, reasons = "negative-good-visibility", own_reasons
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
