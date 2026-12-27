# SPDX-License-Identifier: Apache-2.0
"""One pass of the collector. The finished runs come off the bus through the telemetry drain
(:func:`homelabnext.orchestration.bus.drain`: its ack, term and nack), the calls out of the
gateway's log and the broker's audit for the last ``lookback_s``. A row is keyed by its trace
and span id in the table, so a window read twice writes nothing twice; no state is kept."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from homelabnext.events.consumer import Delivery, decode_event
from homelabnext.events.envelope import EventError
from homelabnext.orchestration.bus import drain
from homelabnext.orchestration.model import CONTROLLER_SOURCES, FINISHED_EVENT

from . import spans
from .sources import NotMeasured

__all__ = ["DURABLE", "TABLE", "collect"]

DURABLE = "hnx-agent-ops"
TABLE = "spans"


class _Runs:
    """The drain's store: each finished run's span, written to the lake before the ack."""

    def __init__(self, lake: Any, tlp: str) -> None:
        self.lake, self.tlp, self.written = lake, tlp, 0

    def check_writable(self) -> None:
        self.lake.describe(TABLE)

    def consume(self, body: bytes) -> Delivery:
        event = decode_event(body, types=[FINISHED_EVENT])
        if event["source"] not in CONTROLLER_SOURCES:
            raise EventError("not the controller's job record", ["source"])
        try:
            row = spans.run_span(event, self.tlp)
        except spans.Refused as exc:
            raise EventError(str(exc), [str(exc)]) from None
        if row is None:
            return Delivery(event["id"], "untraced")
        self.written += _write(self.lake, [row])
        return Delivery(event["id"], "processed")


def _write(lake: Any, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    keys = "\n".join(sorted(f"{r['trace_id']}/{r['span_id']}" for r in rows))
    batch = f"agent-ops-{hashlib.sha256(keys.encode()).hexdigest()}"
    return lake.write_batch(TABLE, rows, idempotency_key=batch).rows_written


def collect(
    bus: Any, sources: Any, lake: Any, tlp: str, lookback_s: int, now: datetime
) -> tuple[Counter, dict[str, Exception]]:
    """Counts (``runs`` and ``calls`` written, ``refused`` records, ``held`` calls and the drain's
    outcomes) and what failed, by name. A call whose trace no listed job has is held: not written,
    and read again by the next pass. One held until it leaves the look-back window is lost to the
    table, so a pass that holds one older than half the window fails. Each source is read and
    written by itself, so that one that fails keeps no other's records out of the table. Only the
    job list holds the calls back: a row is never changed once written, and without the list it
    would name no run for good."""
    unread: dict[str, Exception] = {}

    def part(name: str, step: Callable[[], Any], failed: Any) -> Any:
        try:
            return step()
        except Exception as exc:  # named to the caller, which fails the pass
            unread[name] = exc
            return failed

    store = _Runs(lake, tlp)
    counts = part("the run events", lambda: drain(bus, store, durable=DURABLE), Counter())
    since = now - timedelta(seconds=lookback_s)
    # the calls first, the runs after: a call's run exists before the call is made
    usage = part("the gateway's usage records", lambda: sources.usage(since, now), [])
    audit = part("the broker's audit", lambda: sources.audit(since), [])
    jobs = part("the controller's jobs", lambda: sources.jobs(since), None)
    if jobs is None:  # the next pass reads the same window again
        usage, audit, jobs = [], [], []
    runs: Mapping[str, Mapping[str, str]] = {r["trace_id"]: r for r in jobs if r.get("trace_id")}

    old = 0

    def held(record: Mapping[str, Any]) -> bool:
        """A call a run made, by what it says, that no listed job accounts for."""
        nonlocal old
        trace = record.get("trace_id")
        who = record.get("owner", record.get("caller"))
        if not trace or trace in runs or not spans.agent_principal(who):
            return False
        counts["held"] += 1
        at = spans.when(record.get("ts", record.get("at")))
        old += at is not None and (now - at).total_seconds() > lookback_s / 2
        return True

    def rows(make: Callable[..., Any], records: Any) -> list[dict[str, Any]]:
        out = []
        for record in records:
            if held(record):
                continue
            try:
                row = make(record, runs, tlp)
            except spans.Refused:
                counts["refused"] += 1
            else:
                if row is not None:
                    out.append(row)
        return out

    counts["calls"] = 0
    for name, make, records in (
        ("the model-call spans' write", spans.model_span, usage),
        ("the broker spans' write", spans.broker_span, spans.broker_judged(audit)),
    ):
        counts["calls"] += part(name, lambda m=make, r=records: _write(lake, rows(m, r)), 0)
    counts["runs"] = store.written
    if old:
        unread["the held calls"] = NotMeasured(
            f"{old} calls older than half the look-back window: no listed job has their trace"
        )
    return counts, unread
