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


def collect(bus: Any, sources: Any, lake: Any, tlp: str, lookback_s: int, now: datetime) -> Counter:
    """Counts: ``runs`` and ``calls`` written, ``refused`` records, and the drain's outcomes."""
    store = _Runs(lake, tlp)
    counts = drain(bus, store, durable=DURABLE)
    since = now - timedelta(seconds=lookback_s)
    # the calls first, the runs after: a call's run exists before the call is made
    usage = sources.usage(since, now)
    audit = sources.audit(since)
    runs: Mapping[str, Mapping[str, str]] = {
        r["trace_id"]: r for r in sources.jobs(since) if r.get("trace_id")
    }
    rows: list[dict[str, Any]] = []

    def take(make: Callable[..., Any], record: Mapping[str, Any]) -> None:
        try:
            row = make(record, runs, tlp)
        except spans.Refused:
            counts["refused"] += 1
        else:
            if row is not None:
                rows.append(row)

    for record in usage:
        take(spans.model_span, record)
    for record in spans.broker_judged(audit):
        take(spans.broker_span, record)
    counts["calls"] = _write(lake, rows)
    counts["runs"] = store.written
    return counts
