# SPDX-License-Identifier: Apache-2.0
"""One run: queue what arrived, sweep what the caps allow, store sightings, record the run.

``enqueue`` writes new indicators as ``queued`` (an indicator the store already holds is never
queued twice) and values that must not be searched as ``skipped`` with their reason.  ``run_once``
takes the oldest queued indicators that fit the day's cap and the run's statement and time caps,
sweeps them in groups (one batch join per table and span), and stores a row per indicator and
entity.  What does not fit stays ``queued`` and is counted ``waiting``.  Nothing is updated or
deleted: a state change is a newer row.  Sightings are labelled ``found_how = retro`` by
:class:`~homelabnext.retro.model.Sighting`; a sighting is a thing to look at, never a finding.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from .budget import Budget, Gate, OutOfBudget, statement_cost
from .model import FOUND_HOW, Indicator, RetroError, Sighting, Skipped, TooManyRows, digest
from .store import RetroStore
from .sweep import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_MAX_ROWS,
    DEFAULT_SPAN_DAYS,
    plan_spans,
    sweep,
)

__all__ = ["enqueue", "run_once"]

TOO_MANY = "too many rows for one statement; not searched whole"


def _skip_id(s: Skipped) -> str:
    return digest(s.kind or "unknown", s.value)


def enqueue(
    store: RetroStore,
    indicators: Sequence[Indicator],
    skipped: Sequence[Skipped],
    *,
    now: datetime,
    run_id: str = "",
) -> tuple[int, int]:
    """Store a batch: (indicators newly queued, values newly recorded as skipped)."""
    batch_id = digest("batch", now.isoformat(), str(len(indicators)), str(len(skipped)))
    uniq = list({i.indicator_id: i for i in indicators}.values())
    uniq_skips = list({_skip_id(s): s for s in skipped}.values())
    known = store.known_indicator_ids(
        [i.indicator_id for i in uniq] + [_skip_id(s) for s in uniq_skips]
    )
    rows = []
    new_q = new_s = 0
    for i in uniq:
        if i.indicator_id in known:
            continue
        new_q += 1
        rows.append(
            {
                "indicator_id": i.indicator_id, "kind": i.kind, "value": i.value,
                "intel_type": i.source,
                "intel_attribute_id": i.intel_attribute_id, "intel_event_id": i.intel_event_id,
                "learned_at": now, "batch_id": batch_id,
                "state": "queued", "recorded_at": now, "run_id": run_id,
            }
        )  # fmt: skip
    for s in uniq_skips:
        if _skip_id(s) in known:
            continue
        new_s += 1
        rows.append(
            {
                "indicator_id": _skip_id(s), "kind": s.kind or "unknown", "value": s.value,
                "learned_at": now, "batch_id": batch_id, "state": "skipped",
                "skip_reason": s.reason, "recorded_at": now, "run_id": run_id,
            }
        )  # fmt: skip
    store.insert("indicator", rows)
    return new_q, new_s


def _sweep_group(sweep_fn, group: list[Indicator]):
    """Sweep ``group``; a statement over ``max_rows`` splits the group until the one indicator that
    causes it stands alone, and that one is refused (never searched part way)."""
    try:
        return [sweep_fn(group)], {}
    except TooManyRows:
        if len(group) == 1:
            return [], {group[0].indicator_id: TOO_MANY}
        mid = len(group) // 2
        left, lrefused = _sweep_group(sweep_fn, group[:mid])
        right, rrefused = _sweep_group(sweep_fn, group[mid:])
        return left + right, {**lrefused, **rrefused}


def _sighting_row(s: Sighting, learned_at: datetime, run_id: str) -> dict[str, Any]:
    lag = int((learned_at - s.first_event).total_seconds())
    return {
        "sighting_id": s.sighting_id, "indicator_id": s.indicator_id, "kind": s.kind,
        "value": s.value, "found_how": s.found_how, "caught_at_the_time": s.caught_at_the_time,
        "table": s.table, "column": s.column, "entity_kind": s.entity_kind, "entity": s.entity,
        "first_event": s.first_event, "last_event": s.last_event, "events": s.events,
        "learned_at": learned_at, "found_at": s.found_at, "lag_s": lag, "noisy": False,
        "run_id": run_id,
    }  # fmt: skip


def _noisy_row(group: list[Sighting], learned_at: datetime, run_id: str) -> dict[str, Any]:
    """One summary row for an indicator seen on more entities than a person can read."""
    first = group[0]
    entities = {(s.entity_kind, s.entity) for s in group}
    lo = min(s.first_event for s in group)
    return {
        "sighting_id": digest(first.indicator_id, "noisy"), "indicator_id": first.indicator_id,
        "kind": first.kind, "value": first.value, "found_how": FOUND_HOW,
        "caught_at_the_time": False, "table": ",".join(sorted({s.table for s in group})),
        "column": ",".join(sorted({s.column for s in group})), "entity_kind": "summary",
        "entity": f"{len(entities)} entities", "first_event": lo,
        "last_event": max(s.last_event for s in group), "events": sum(s.events for s in group),
        "learned_at": learned_at, "found_at": first.found_at,
        "lag_s": int((learned_at - lo).total_seconds()), "noisy": True, "run_id": run_id,
    }  # fmt: skip


def run_once(
    store: RetroStore,
    lake: Any,
    query: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    *,
    now: datetime,
    catalog: str,
    budget: Budget,
    days: int,
    span_days: int = DEFAULT_SPAN_DAYS,
    max_rows: int = DEFAULT_MAX_ROWS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    new: tuple[int, int] = (0, 0),
    monotonic: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Sweep the queue within the caps and record the run; returns the run's numbers.

    ``query`` is the lake's read path (with its per-statement deadline); it is wrapped in a
    :class:`~homelabnext.retro.budget.Gate` that enforces the statement and time caps.  A lake
    error is recorded as a failed run and raised again."""
    now = now.astimezone(UTC)
    run_id = digest("run", now.isoformat())
    spans = plan_spans(now, days, span_days)
    window = (spans[0][0], spans[-1][1])
    gate = Gate(query, budget, **({"monotonic": monotonic} if monotonic else {}))
    day_start = datetime.combine(now.date(), datetime.min.time(), UTC)
    day_left = max(0, budget.max_indicators_per_day - store.swept_since(day_start))
    waiting_before = store.count_state("queued")
    swept = new_sightings = 0
    notes: list[str] = []
    status = "ok"
    error: Exception | None = None
    refused_count = 0
    try:
        while day_left > 0:
            queued = store.queued(min(budget.group_size, day_left))
            if not queued:
                break
            by_id = {r["indicator_id"]: r for r in queued}
            pool = [Indicator(r["kind"], r["value"], r.get("intel_type") or "") for r in queued]
            fit = (
                bisect.bisect_right(
                    range(len(pool) + 1),
                    gate.left(),
                    key=lambda n: statement_cost(pool[:n], spans=len(spans), batch_size=batch_size),
                )
                - 1
            )
            if fit < 1:
                if gate.statements == 0:
                    raise RetroError(
                        "retro.max_statements is too small for even one indicator over this window"
                    )
                notes.append("statement cap reached")
                break
            group = pool[:fit]
            try:
                results, refused = _sweep_group(
                    lambda g: sweep(
                        gate,
                        lake,
                        g,
                        now=now,
                        catalog=catalog,
                        days=days,
                        span_days=span_days,
                        max_rows=max_rows,
                        batch_size=batch_size,
                    ),
                    group,
                )
            except OutOfBudget as exc:
                notes.append(str(exc))
                break
            found: dict[str, list[Sighting]] = defaultdict(list)
            short: dict[str, list[str]] = {}
            for res in results:
                short_here = res.short(window[0])
                for s in res.sightings:
                    found[s.indicator_id].append(s)
                for ind in {s.indicator_id for s in res.sightings}:
                    short[ind] = short_here
                for ind in group:
                    short.setdefault(ind.indicator_id, short_here)
            rows = []
            for iid, hits in found.items():
                learned = by_id[iid]["learned_at"]
                if len({(s.entity_kind, s.entity) for s in hits}) > budget.noisy_entities:
                    rows.append(_noisy_row(hits, learned, run_id))
                else:
                    rows += [_sighting_row(s, learned, run_id) for s in hits]
            have = store.existing_sighting_ids([r["sighting_id"] for r in rows])
            fresh = [r for r in rows if r["sighting_id"] not in have]
            store.insert("sighting", fresh)
            new_sightings += len(fresh)
            states = []
            for ind in group:
                r = by_id[ind.indicator_id]
                at = max(now, r["recorded_at"] + timedelta(microseconds=1))
                base = {
                    "indicator_id": r["indicator_id"], "kind": r["kind"], "value": r["value"],
                    "intel_attribute_id": r.get("intel_attribute_id"),
                    "intel_type": r.get("intel_type"), "intel_event_id": r.get("intel_event_id"),
                    "learned_at": r["learned_at"], "batch_id": r["batch_id"],
                    "recorded_at": at, "run_id": run_id,
                }  # fmt: skip
                if ind.indicator_id in refused:
                    refused_count += 1
                    states.append(
                        {**base, "state": "skipped", "skip_reason": refused[ind.indicator_id]}
                    )
                else:
                    swept += 1
                    states.append(
                        {
                            **base, "state": "swept", "swept_at": now, "lookback_from": window[0],
                            "lookback_to": window[1], "tables_short": short.get(ind.indicator_id, []),
                        }
                    )  # fmt: skip
            store.insert("indicator", states)
            day_left -= len(group)
    except Exception as exc:  # recorded, then raised again
        status, error = "failed", exc
        notes.append(f"{type(exc).__name__}: {str(exc)[:300]}")
    waiting = store.count_state("queued") if error is None else waiting_before
    if day_left <= 0 and waiting:
        notes.append("the day's indicator cap is spent")
    if status == "ok" and waiting:
        status = "partial"
    reasons = store.skip_reasons() if error is None else {}
    doc = {
        "run_id": run_id, "started_at": now, "status": status, "indicators_new": new[0],
        "indicators_swept": swept, "waiting": waiting, "skipped": sum(reasons.values()),
        "skipped_budget": waiting, "skipped_reasons": [f"{k}: {v}" for k, v in sorted(reasons.items())],
        "statements": gate.statements, "statements_failed": gate.failed,
        "seconds": int(gate.seconds), "sightings_new": new_sightings,
        "watermark": [], "notes": notes, "refused": refused_count,
    }  # fmt: skip
    row = {k: v for k, v in doc.items() if k != "refused"}
    row["finished_at"] = now + timedelta(seconds=int(gate.seconds))
    try:
        store.insert("run", [row])
    except Exception:
        if error is None:
            raise
    if error is not None:
        raise error
    return {**doc, "finished_at": row["finished_at"], "window": window}
