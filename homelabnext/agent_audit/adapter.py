# SPDX-License-Identifier: Apache-2.0
"""An agent hook's own (adapter) payload as a canonical agent event.

The senders that post to the audit trail (an agent client's hook, an agent runtime's webhook
relay) do not build the canonical event: they post a flat adapter payload (``source_app``,
``event_type``, ``tool`` ...) and the collector normalizes it. :func:`from_adapter` is that step;
a document that is not an adapter payload is returned as it is.

Adapted from Agentmetry (``apps/orchestrator/core/audit/external.py``), Apache-2.0, see ``NOTICE``.
Two differences: an application this code does not know keeps its own name, and a host the sender
did not name stays absent (the collector's own name would be a false origin).
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

__all__ = ["from_adapter", "is_adapter_payload"]

#: event type -> (action type, outcome when the sender gives none)
_ACTIONS = {
    "session_start": ("session_start", "success"),
    "session_end": ("session_end", "success"),
    "tool_called": ("tool_called", "success"),
    "tool_denied": ("tool_called", "denied"),
    "tool_failed": ("tool_called", "error"),
    "approval_request": ("approval_request", "pending"),
    "approval_response": ("approval_response", "success"),
}
#: verdicts and references that pass through as the sender made them
_KEPT = ("gated_action", "dlp", "tool_policy")


def is_adapter_payload(doc: Mapping[str, Any]) -> bool:
    """A flat payload names its ``source_app`` and ``event_type``; a canonical event has
    ``source`` and ``action`` objects instead."""
    return (
        isinstance(doc.get("source_app"), str)
        and isinstance(doc.get("event_type"), str)
        and not isinstance(doc.get("source"), Mapping)
        and not isinstance(doc.get("action"), Mapping)
    )


def _str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _initiator(doc: Mapping[str, Any]) -> dict[str, str]:
    given = _map(doc.get("initiator"))
    trigger = _str(given.get("trigger")) or _str(doc.get("triggered_by")) or "manual"
    human = trigger == "manual" or trigger.startswith("channel:")
    return {
        "actor_type": _str(given.get("actor_type")) or ("human" if human else "autonomous"),
        "trigger": "channel" if trigger.startswith("channel:") else trigger,
        "operator_id": _str(given.get("operator_id")) or "local",
    }


def _tool(doc: Mapping[str, Any], app: str) -> dict[str, Any] | None:
    block = _map(doc.get("tool"))
    qualified = _str(block.get("qualified")) or _str(doc.get("tool_qualified"))
    if not qualified:
        return None
    driver, dot, name = qualified.partition(".")
    tool: dict[str, Any] = {
        "name": (name if dot else qualified) or qualified,
        "qualified": qualified,
        "server": _str(block.get("server")) or (driver if dot else "") or app,
        "input_hash": _str(block.get("input_hash")) or _str(doc.get("input_hash")),
        "secrets_masked": block.get("secrets_masked") is True,
    }
    if _str(block.get("command")):
        tool["command"] = _str(block.get("command"))
    if isinstance(block.get("arguments"), Mapping):
        tool["arguments"] = block["arguments"]
    if isinstance(block.get("mitre"), Mapping):
        tool["mitre"] = block["mitre"]
    return tool


def from_adapter(doc: Mapping[str, Any]) -> Mapping[str, Any]:
    """``doc`` as a canonical event when it is an adapter payload, else ``doc`` itself.

    The payload has no id of its own, and two equal ones are two events (a hook sends no time), so
    the event gets a new ``event_id`` unless the sender gave one.
    """
    if not is_adapter_payload(doc):
        return doc
    app = _str(doc.get("source_app")).lower() or "unknown"
    kind = _str(doc.get("event_type"))
    action, outcome = _ACTIONS.get(kind, (kind or "unknown", "success"))
    initiator = _initiator(doc)
    event: dict[str, Any] = {
        "schema_version": "1.1.0",
        # as given: row_from_event names the row for a malformed one, so it is not changed here
        "event_id": str(uuid.uuid4()) if doc.get("event_id") in (None, "") else doc["event_id"],
        "session_id": _str(doc.get("session_id")),
        "correlation_id": _str(doc.get("correlation_id")),
        "source_topic": f"external/{app}/{kind}",
        "source": {
            "tier": "external",
            "app": app,
            "adapter": _str(doc.get("adapter")) or f"{app}_hook",
        },
        "initiator": initiator,
        "actor": {
            "type": "user" if initiator["actor_type"] == "human" else "agent",
            "id": initiator["operator_id"],
            "role": "operator",
        },
        "action": {
            "type": action,
            "outcome": _str(doc.get("outcome")) or outcome,
            "reason": _str(doc.get("reason")),
        },
        "agent": {
            "name": _str(doc.get("agent_name")) or app,
            "skill_id": _str(doc.get("skill_id")),
        },
        "model": {"id": _str(doc.get("model_id")) or app, "provider": app},
    }
    for key in ("timestamp_utc", "host_id"):
        if _str(doc.get(key)):
            event[key] = _str(doc.get(key))
    tool = _tool(doc, app)
    if tool is not None:
        event["tool"] = tool
        event["mcp"] = {"server_id": tool["server"]}
    for key in _KEPT:
        if _map(doc.get(key)):
            event[key] = doc[key]
    return event
