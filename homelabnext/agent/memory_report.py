# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.agent.memory.consolidated``: what one memory pass did (ADR-0050 decision 7).

Names and numbers only: no key, value or text of an entry is put into the event.  ``hnx agent run
report`` builds it, after a pass's report was applied or refused, from the store's own record
(:meth:`~homelabnext.agent.memory.MemoryStore.pass_counts`) and the pass's pack result.  It writes
the newest one of each profile where the status hub reads it, and sends it to the events forwarder
(:class:`~homelabnext.events.publisher.Publisher`).  The pass is over by then: nothing here
changes, fails or repeats it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext.events.envelope import build_event, canonical_body
from homelabnext.state import atomic_write_text

EVENT_TYPE = "homelabnext.agent.memory.consolidated"
SOURCE = "svc:agent-memory"
#: how long a transcript's records are held (ADR-0013's default for the detail tier)
RETENTION = timedelta(days=14)
REASONS = (
    "corrected", "confirmed", "merged", "duplicate", "promoted", "demoted", "contradicted",
    "live-state",
)  # fmt: skip
REFUSALS = (
    "expect-rev", "per-key", "retire-cap", "record-cap", "byte-cap", "deny", "source", "label",
    "schema", "budget", "pending-full", "clock",
)  # fmt: skip
#: refusals of a hand-in that the event has no class of its own for: not a report it could take
_AS_SCHEMA = ("unreadable", "ambiguous", "secret", "mismatch")


def size_ratio(
    rows: Iterable[tuple[int, Iterable[str]]],
    sources: Mapping[str, tuple[int, datetime | None]],
    now: datetime,
) -> dict[str, Any]:
    """The event's ``size_ratio``.  ``rows``: each approved index value as ``(bytes, closure)``.
    ``sources``: each cited identifier whose size is known as ``(bytes, held until)``, None for
    one that does not age out.  A cited identifier counts once (an item cited under two names is
    two); one of no known size, or no
    longer held at ``now``, is counted in ``unmeasured`` and makes the ratio ``partial``."""
    index, cited = 0, set()
    for size, closure in rows:
        index += size
        cited.update(closure)
    total = unmeasured = 0
    for name in cited:
        found = sources.get(name)
        if found is None or (found[1] is not None and found[1] <= now):
            unmeasured += 1
        else:
            total += found[0]
    return {
        "index_bytes": index,
        "source_bytes": total,
        "partial": unmeasured > 0,
        "unmeasured": unmeasured,
    }


def ratio(size: Mapping[str, Any]) -> float | None:
    """Index bytes over source bytes, or None where no source was measured."""
    return size["index_bytes"] / size["source_bytes"] if size["source_bytes"] else None


def refusal_class(kind: str | None) -> str | None:
    """The event's class for a refused report's, or None when no event tells of it: a second
    batch of one pack (``duplicate``) and a profile that can no longer be read."""
    if kind in _AS_SCHEMA:
        return "schema"
    return kind if kind in REFUSALS else None


def build(
    *,
    profile_id: str,
    run_id: str,
    trace_id: str | None,
    counts: Mapping[str, Any],
    left_out: Iterable[Mapping[str, Any]],
    refusal: str | None,
    time: str,
    source: str = SOURCE,
) -> dict[str, Any]:
    """The validated event.  ``counts``: the store's ``pass_counts``; ``left_out``: the pack
    result's; ``refusal``: a class of :data:`REFUSALS`, or None for an applied report."""
    dropped = foreign = 0
    for row in left_out:
        if row.get("section") == "runs" and row.get("class") == "denied":
            dropped += row.get("count", 0)
        elif row.get("section") == "records" and row.get("class") == "foreign":
            foreign += row.get("count", 0)
    data: dict[str, Any] = {
        "profile": profile_id,
        "run_id": run_id,
        "reasons": {r: counts["reasons"].get(r, 0) for r in REASONS},
        "suggested": counts["suggested"],
        "pending": counts["pending"],
        "expired": counts["expired"],
        "dropped_transcripts": dropped,
        "refusals": {c: int(c == refusal) for c in REFUSALS},
        "foreign_rows": foreign,
        "headroom": dict(counts["headroom"]),
        "size_ratio": dict(counts["size_ratio"]),
    }
    if trace_id:
        data["trace_id"] = trace_id
    return build_event(
        EVENT_TYPE, source, data, dedupe_key=run_id, subject=profile_id, label="red", time=time
    )


def keep(event: Mapping[str, Any], directory: str | Path) -> None:
    """Store ``event`` as its profile's last pass, where the status hub reads it."""
    name = event["data"]["profile"].removeprefix("profile:")
    atomic_write_text(Path(directory) / f"{name}.json", canonical_body(event).decode(), mode=0o640)
