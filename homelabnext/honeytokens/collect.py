# SPDX-License-Identifier: Apache-2.0
"""Turn the gateway's and the broker's trip records into ``agent.honeytoken.seen`` events and pages.

Neither opens a new network path: a trip is a field of the record it already writes (ADR-0047
decision 10).  The gateway's usage records are read over ``GET /v1/usage`` with the telemetry
reader's key, the broker's audit records from its audit trail, on its host.  An event's
id comes from the record, so reading a window twice publishes nothing twice.  A token pages once,
until a placements file says it is retired.

A read moves on only past what the forwarder took.  An event is rejected **for good** when the
forwarder refuses that event itself (the publisher's ``rejected``, its ``PermanentError``) or the
record cannot make a valid event: it is reported and passed, so that one bad record does not hold
the file.  Everything else (unreachable, misconfigured) holds the read at that record.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from homelabnext.conform.adapters.gateway_usage import parse_ts
from homelabnext.events.envelope import EventError, build_event
from homelabnext.notify import Message, Notifier
from homelabnext.notify.core_pairs import HONEYTOKEN_MOVED

SOURCE = "svc:llm-gateway"
BROKER_SOURCE = "svc:broker"
LAKE_SOURCE = "svc:lake-query"
#: what an event takes as an action (the event's schema)
_ACTION = re.compile(r"[a-z0-9._-]{1,64}")
EVENT = "homelabnext.agent.honeytoken.seen"
PROBLEM, RECOVERY = HONEYTOKEN_MOVED
#: each read starts this long before the last one ended: a record is written after its reply, and
#: a refusal is held a second to be counted
OVERLAP_S = 600


def events_of(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The events of one record, the gateway's usage record, the broker's audit record or the
    lake query's find: none
    unless it carries ``trip``."""
    if "audit_id" in record:
        record = _as_usage(record)
    source = record.get("source", SOURCE)
    reason, turn = record.get("trip"), record.get("turn_id")
    if reason not in ("honeytoken", "lab-credential") or not isinstance(turn, str):
        return []
    out = []
    for token in record.get("trip_tokens") or []:
        data: dict[str, Any] = {"reason": reason, "kind": token.get("kind"), "component": source}
        if reason == "honeytoken":
            data["decoy_id"] = token.get("id")
        if record.get("trace_id"):
            data["trace_id"] = record["trace_id"]
        owner = str(record.get("owner") or "")
        if owner.startswith("profile:"):
            data["profile"] = owner.removeprefix("profile:")
        if record.get("model_role"):
            data["role"] = record["model_role"]
        else:
            data["action"] = str(record.get("call_type") or "authenticate")
        out.append(
            build_event(
                EVENT,
                source,
                data,
                dedupe_key=f"{turn}:{token.get('id') or token.get('kind')}",
                time=record.get("ts"),
                severity="critical",
            )
        )
    return out


def _as_usage(audit: Mapping[str, Any]) -> dict[str, Any]:
    """The broker's record of a trip under the usage record's names.  One request is one trip,
    however many records it left."""
    action = str(audit.get("action") or "")
    return {
        "source": BROKER_SOURCE,
        "turn_id": audit.get("request_id") or audit["audit_id"],
        "ts": audit.get("at"),
        "trip": audit.get("trip"),
        "trip_tokens": audit.get("trip_tokens"),
        "trace_id": audit.get("trace_id"),
        "owner": audit.get("caller"),
        "call_type": action if _ACTION.fullmatch(action) else str(audit.get("operation")),
    }


def page_key(event: Mapping[str, Any]) -> str:
    """What pages once: a token, for the lake query's finds a token in each table (the first may
    be a harmless copy, a later one not); a lab credential once a day for each caller and kind."""
    d = event["data"]
    if d["reason"] == "honeytoken":
        place = f":{d['action']}" if d["component"] == LAKE_SOURCE else ""
        return f"honeytoken:{d['decoy_id']}{place}"
    who = d.get("profile") or d.get("role") or "unknown"
    return f"lab-credential:{who}:{d['kind']}:{event['time'][:10]}"


def page(notifier: Notifier, event: Mapping[str, Any]) -> bool:
    d = event["data"]
    what = d.get("decoy_id") or d["kind"]
    body = ", ".join(f"{k} {v}" for k, v in sorted(d.items()))
    return notifier.report(
        page_key(event),
        "moved",
        Message(key=page_key(event), title=PROBLEM, body=f"{what}: {body}", level="crit"),
    )


def retire(notifier: Notifier, records: Iterable[Mapping[str, Any]]) -> None:
    """Forget what was paged about a retired token, so nothing stands red for it."""
    for r in records:
        if r.get("state") == "retired":
            notifier.clear(f"honeytoken:{r['id']}")


def collect(
    records: Iterable[Mapping[str, Any]],
    publish: Callable[[dict[str, Any]], Any],
    notifier: Notifier | None = None,
    placements: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Publish the events of ``records`` and page each token not yet paged; a retired one never
    pages, though its records are still published.

    ``publish`` answers as :meth:`~homelabnext.events.publisher.Publisher.publish` does.  After
    the first event it could not deliver nothing more is sent: ``held`` is then the earliest
    start of a record still owed (else None), ``pending`` how many events are owed, ``rejected``
    what will never be taken."""
    if notifier is not None:
        notifier.register_pair(PROBLEM, RECOVERY)
        retire(notifier, placements)
    retired = {r.get("id") for r in placements if r.get("state") == "retired"}
    events = accepted = pending = paged = 0
    rejected: list[str] = []
    held: float | None = None
    down = False
    for record in records:
        try:
            built = events_of(record)
        except EventError:
            rejected.append(f"record {record.get('turn_id')}")
            continue
        for event in built:
            events += 1
            status = "pending"
            if not down:
                try:
                    status = publish(event).status
                except EventError:
                    status = "rejected"
            if status in ("sent", "duplicate"):
                accepted += 1
            elif status == "rejected":
                rejected.append(event["id"])
            else:
                down = True
                pending += 1
                at = parse_ts(record.get("ts"))
                at = 0.0 if at is None else at
                held = at if held is None else min(held, at)
            # a page does not wait for the bus
            if (
                notifier is not None
                and event["data"].get("decoy_id") not in retired - {None}
                and page(notifier, event)
            ):
                paged += 1
    return {
        "events": events,
        "accepted": accepted,
        "pending": pending,
        "rejected": rejected,
        "held": held,
        "paged": paged,
    }
