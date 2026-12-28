# SPDX-License-Identifier: Apache-2.0
"""Records to rows of ``table:agent_ops.spans`` (schema ``agent_span`` 1.0). Names and numbers
only: every row is held to the schema, and a record that carries text is refused whole, never cut.

A tool call's row is the runtime's own claim, as the controller checked it: never ``verified``.
Its ``component`` is the server (``svc:<catalog id>``), its ``name`` the tool."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from functools import cache
from typing import Any

from homelabnext.agent_watch.audit import when
from homelabnext.schema_registry import validator

__all__ = [
    "Refused",
    "agent_principal",
    "broker_span",
    "model_span",
    "run_span",
    "tool_span",
    "when",
]

GATEWAY = "svc:llm-gateway"
BROKER = "svc:broker"
#: the controller's word for a tool or server it could not name
UNKNOWN_TOOL = "unknown"
#: the keys a usage record never has: one of them means something else put words in it
TEXT_KEYS = frozenset(
    {
        "prompt",
        "messages",
        "content",
        "input",
        "output",
        "arguments",
        "args",
        "result",
        "text",
        "task",
    }
)
BROKER_OPERATIONS = ("call", "submit", "run")


class Refused(ValueError):
    """A record that is no span; the message holds none of its content."""


def _stamp(value: Any) -> str:
    at = when(value)
    if at is None:
        raise Refused("no readable time")
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _derived(*parts: str) -> str:
    """A span id for a record that has none, the same on every read."""
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()[:16]


@cache
def _schema() -> Any:
    return validator("telemetry", "agent_span.schema.json")


def _row(tlp: str, **fields: Any) -> dict[str, Any]:
    row = {
        "parent_trace_id": None,
        "parent_span_id": None,
        "name": None,
        "code": None,
        "duration_ms": None,
        "input_tokens": None,
        "output_tokens": None,
        "cost_usd": None,
        "tool_calls": None,
        "tlp": tlp,
        **fields,
    }
    errors = sorted({str(next(iter(e.absolute_path), "row")) for e in _schema().iter_errors(row)})
    if errors:  # the field names only: the value may be the text
        raise Refused(f"not a span: {', '.join(errors)}")
    return row


def agent_principal(value: Any) -> str:
    """``value`` when it names a profile, else ''."""
    return value if isinstance(value, str) and value.startswith("profile:") else ""


def run_span(event: Mapping[str, Any], tlp: str) -> dict[str, Any] | None:
    """The run span of one validated ``agent.job.finished``; None for a run that carries no trace."""
    data = event["data"]
    trace = data.get("trace_id")
    if not trace:
        return None
    usage = data.get("usage") or {}
    status = {"completed": "ok", "cancelled": "cancelled"}.get(data["outcome"], "error")
    tools = data.get("tools")
    wall = data.get("wall_s")
    return _row(
        tlp,
        trace_id=trace,
        parent_trace_id=data.get("parent_trace_id"),
        span_id=_derived("run", trace),
        kind="run",
        # a run of an incident recall says so on its root span (ADR-0047 decision 12)
        name=f"recall:{data['recall']}" if data.get("recall") else None,
        component=event["source"],
        profile=data["profile"],
        run_id=data["run_id"],
        started_at=_stamp(data.get("started_at") or data.get("queued_at")),
        duration_ms=None if wall is None else round(wall * 1000),
        status=status,
        code=data.get("failure_class"),
        input_tokens=usage.get("input_tokens"),
        output_tokens=usage.get("output_tokens"),
        cost_usd=usage.get("cost_usd"),
        tool_calls=None if tools is None else sum(t["calls"] for t in tools),
        verified=True,
    )


def model_span(
    rec: Mapping[str, Any], runs: Mapping[str, Mapping[str, str]], tlp: str
) -> dict[str, Any] | None:
    """The model-call span of one gateway usage record. ``runs``: trace id to ``run_id`` and
    ``profile``. None for a record that is no agent's traced call."""
    trace = rec.get("trace_id")
    run = runs.get(trace) if isinstance(trace, str) else None
    profile = agent_principal(rec.get("owner")) or (run or {}).get("profile")
    if not trace or not profile:
        return None
    if TEXT_KEYS & set(rec):
        raise Refused("the record carries a text field")
    status = rec.get("status")
    if type(status) is not int:
        raise Refused("no status")
    return _row(
        tlp,
        trace_id=trace,
        span_id=rec.get("span_id") or _derived("turn", str(rec.get("turn_id"))),
        parent_span_id=rec.get("parent_span_id"),
        kind="model-call",
        component=GATEWAY,
        profile=profile,
        run_id=(run or {}).get("run_id"),
        name=rec.get("model_role") or None,
        started_at=_stamp(rec.get("ts")),
        duration_ms=rec.get("duration_ms"),
        status="ok" if 200 <= status < 300 else "refused" if status < 500 else "error",
        code=rec.get("error_code") or None,
        input_tokens=rec.get("input_tokens"),
        output_tokens=rec.get("output_tokens"),
        cost_usd=rec.get("cost_usd"),
        tool_calls=rec.get("tool_calls"),
        verified=rec.get("trace_verified") is True,
    )


def tool_span(entry: Any, run: Mapping[str, Any], tlp: str) -> dict[str, Any]:
    """The tool-call span of one entry of ``run`` (a row of the controller's job list). Its parent
    is the run's span: no entry says which model call asked for it, and there are no attempt
    spans."""
    if not isinstance(entry, Mapping):
        raise Refused("not an entry")
    trace, own = run["trace_id"], entry.get("span_id")
    server, status = entry.get("server"), entry.get("outcome")
    if not isinstance(own, str) or not isinstance(server, str) or not isinstance(trace, str):
        raise Refused("no span id, server or trace")
    return _row(
        tlp,
        trace_id=trace,
        # derived: an id the agent chose never meets a run's or a model call's
        span_id=_derived("tool-call", trace, own),
        parent_span_id=_derived("run", trace),
        kind="tool-call",
        component=f"svc:{server}",
        profile=run.get("profile"),
        run_id=run.get("run_id"),
        name=entry.get("tool"),
        started_at=_stamp(entry.get("start")),
        duration_ms=entry.get("duration_ms"),
        status=status,
        verified=False,
    )


def broker_judged(records: Iterable[Mapping[str, Any]]) -> Iterable[Mapping[str, Any]]:
    """The audit records that are an agent's request: a call, submit or run, with its outcome."""
    for rec in records:
        if (
            agent_principal(rec.get("caller"))
            and rec.get("operation") in BROKER_OPERATIONS
            and rec.get("outcome") != "started"
        ):
            yield rec


def broker_span(
    rec: Mapping[str, Any], runs: Mapping[str, Mapping[str, str]], tlp: str
) -> dict[str, Any] | None:
    """The broker-request span of one judged audit record; None before the record names a trace
    (audit 1.8 adds ``trace_id``, ``span_id``, ``trace_verified``)."""
    trace = rec.get("trace_id")
    if not trace:
        return None
    key = (str(rec.get("request_id")), str(rec.get("operation")), str(rec.get("at")))
    return _row(
        tlp,
        trace_id=trace,
        span_id=rec.get("span_id") or _derived("broker", *key),
        kind="broker-request",
        component=BROKER,
        profile=rec.get("caller"),
        run_id=(runs.get(trace) or {}).get("run_id"),
        name=rec.get("action") or None,
        started_at=_stamp(rec.get("at")),
        status={"ok": "ok", "shadow": "ok", "error": "error"}.get(rec.get("outcome"), "refused"),
        code=rec.get("reason") or None,
        verified=rec.get("trace_verified") is True,
    )
