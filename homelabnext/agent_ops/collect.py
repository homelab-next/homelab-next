# SPDX-License-Identifier: Apache-2.0
"""One pass of the collector. The finished runs come off the bus through the telemetry drain
(:func:`homelabnext.orchestration.bus.drain`: its ack, term and nack), the calls out of the
gateway's log and the broker's audit for the last ``lookback_s``. A row is keyed by its trace
and span id in the table, so a window read twice writes nothing twice; no state is kept."""

from __future__ import annotations

import hashlib
from collections import Counter, deque
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from homelabnext.events.consumer import Delivery, decode_event
from homelabnext.events.envelope import EventError
from homelabnext.orchestration.bus import drain
from homelabnext.orchestration.model import CONTROLLER_SOURCES, FINISHED_EVENT

from . import spans
from .sources import LONGEST_RUN, NotMeasured

__all__ = ["DURABLE", "TABLE", "collect"]

DURABLE = "hnx-agent-ops"
TABLE = "spans"
#: the tool calls of one pass: the runs written (twice as many are read at most), the rows of one
#: write (and at most one run's more), and the reads failing one after another before the pass
#: turns to the newest runs, and then ends
TOOL_RUNS = 500
TOOL_BATCH = 2000
TOOL_FAILURES = 50
#: the most entries the controller keeps of a run (its runner.MaxToolEntries)
TOOL_ENTRIES = 200


class _Runs:
    """The drain's store: each finished run's span, written to the lake before the ack."""

    def __init__(self, lake: Any, tlp: str) -> None:
        self.lake, self.tlp, self.written = lake, tlp, 0

    def check_writable(self) -> None:
        # the engine-only writer has no catalog to describe the table from: it reads the columns
        getattr(self.lake, "check_columns", self.lake.describe)(TABLE)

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
    bus: Any,
    sources: Any,
    lake: Any,
    tlp: str,
    lookback_s: int,
    now: datetime,
    notes: list[str] | None = None,
) -> tuple[Counter, dict[str, Exception]]:
    """Counts (``runs``, ``calls`` and ``tools`` written, ``refused`` records, ``held`` calls and
    the drain's
    outcomes) and what failed, by name; ``notes`` gets what is worth saying and is no failure. A call whose trace no listed job has is held: not written,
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

    def finished() -> list[tuple[datetime, Mapping[str, Any]]]:
        """The runs that finished inside the look-back window, the oldest first."""
        out = [(spans.when(r.get("finished_at")), r) for r in runs.values()]
        return sorted((p for p in out if p[0] is not None and p[0] >= since), key=lambda p: p[0])

    def tool_pass() -> None:
        """Write the tool-call spans of the finished runs whose rows are not all in the table,
        at most :data:`TOOL_RUNS` runs and twice as many reads a pass, :data:`TOOL_BATCH` rows a
        write. A write may be stored in part (the lake splits a long one), so a run is done when
        the table holds as many rows as it has entries, and one that has fewer is read again,
        after those that have none. The oldest first; when :data:`TOOL_FAILURES` reads in a row
        fail, or :data:`TOOL_RUNS` give no row, the pass goes on from the newest, once, so that
        neither keeps the newer runs out. One run's failing read keeps no other's out."""

        def kept(run: Mapping[str, Any]) -> int:
            refused = run.get("tool_calls_refused") or 0
            return min((run.get("tool_calls") or 0) - refused, TOOL_ENTRIES)

        waiting = [r for _, r in finished() if kept(r) > 0]
        if not waiting:
            return
        have = sources.tooled(lake, since - LONGEST_RUN)
        queue = deque(r for r in waiting if r["trace_id"] not in have)
        short = [r for r in waiting if 0 < have.get(r["trace_id"], 0) < kept(r)]
        pending: list[dict[str, Any]] = []
        unnamed: set[str] = set()
        taken = looked = failed = barren = 0
        newest = False
        while queue or short:
            if not queue:
                queue, short = deque(short), []
            if taken == TOOL_RUNS or looked == 2 * TOOL_RUNS:
                break
            if failed >= TOOL_FAILURES or (not newest and barren >= TOOL_RUNS):
                if newest:
                    break
                newest, failed = True, 0
            run = queue.pop() if newest else queue.popleft()
            looked += 1
            try:
                entries = sources.tool_calls(run["run_id"])
            except Exception as exc:
                unread["the tool calls"] = exc
                failed += 1
                barren += 1
                continue
            failed = 0
            rows_ = []
            for entry in entries:
                try:
                    rows_.append(spans.tool_span(entry, run, tlp))
                except spans.Refused:
                    refused_here[0] += 1
            # server ids are names the row's schema has checked
            unnamed.update(
                r["component"].removeprefix("svc:")
                for r in rows_
                if r["name"] == spans.UNKNOWN_TOOL
            )
            taken += bool(rows_)
            barren += not rows_
            pending += rows_
            if len(pending) >= TOOL_BATCH:
                counts["tools"] += _write(lake, pending)
                pending = []
        counts["tools"] += _write(lake, pending)
        if unnamed:
            say(
                f"tool calls read `unknown`: no listed name for server {', '.join(sorted(unnamed))}"
            )
        if queue or short:
            say(f"the tool calls of {len(queue) + len(short)} runs wait for the next pass")

    def say(text: str) -> None:
        if notes is not None:
            notes.append(text)

    counts["tools"], refused_here = 0, [0]
    part("the tool-call spans' write", tool_pass, None)
    refused = refused_here[0] + sum(r.get("tool_calls_refused") or 0 for _, r in finished())
    if refused:
        say(f"{refused} tool-call entries of finished runs refused (no finding)")
    # the runs made inside the window: the records read hold all their model calls
    whole = [r for _, r in finished() if (spans.when(r.get("created_at")) or now) >= since]
    traces = {r["trace_id"] for r in whole}
    verified = sum(
        u["tool_calls"]
        for u in usage
        if u.get("trace_id") in traces and type(u.get("tool_calls")) is int
    )
    reported = sum(r.get("tool_calls") or 0 for r in whole)
    if verified or reported:
        say(
            f"tool calls of {len(whole)} finished runs: {verified} in the gateway's model calls, "
            f"{reported} reported by their runtimes (a built-in tool is no MCP call, which is all "
            "a runtime reports)"
        )
    if old:
        unread["the held calls"] = NotMeasured(
            f"{old} calls older than half the look-back window: no listed job has their trace"
        )
    return counts, unread
