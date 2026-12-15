# SPDX-License-Identifier: Apache-2.0
"""One agent audit event as one flat row of the lake's ``soc.agent_audit`` table.

The event is a canonical agent event (``schema_version`` 1: ``event_id``, ``session_id``,
``timestamp_utc``, ``source``, ``actor``, ``action``, ``tool``, ``model``, ``mcp``,
``tool_policy`` ...). The row keeps the fields a query filters and groups on, the ATT&CK tag
(:func:`homelabnext.agent_audit.attack.tag`) and the event as received. Every field that is
absent or not of the expected kind is simply absent from the row; the audit trail never refuses
an event for its shape (the receiver refuses what is not a JSON object).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from homelabnext import tlp as _tlp

from .attack import tag

__all__ = ["RAW_MAX", "canonical_json", "row_from_event"]

#: the table's ``raw_data`` limit in characters (schema ``agent_audit.v1.json``); a longer event
#: is cut to it, the flat columns above still hold what was asked of it
RAW_MAX = 262144

#: column -> (path in the event, limit in characters)
_TEXT: dict[str, tuple[tuple[str, ...], int]] = {
    "session_id": (("session_id",), 256),
    "correlation_id": (("correlation_id",), 256),
    "source_app": (("source", "app"), 64),
    "host_id": (("host_id",), 253),
    "actor_type": (("actor", "type"), 64),
    "actor_id": (("actor", "id"), 256),
    "action_type": (("action", "type"), 128),
    "action_outcome": (("action", "outcome"), 64),
    "tool_name": (("tool", "name"), 256),
    "tool_qualified": (("tool", "qualified"), 512),
    "mcp_server": (("mcp", "server_id"), 256),
    "model_id": (("model", "id"), 256),
    "policy_rule_id": (("tool_policy", "rule_id"), 256),
    "policy_action": (("tool_policy", "action"), 64),
}


def canonical_json(event: Mapping[str, Any]) -> str:
    """The event's canonical JSON: sorted keys, no spaces (the text its fallback uid hashes)."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _dig(event: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    node: Any = event
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return node


def _text(value: Any, limit: int) -> str | None:
    if isinstance(value, str) and value.strip():
        return value[:limit]
    return None


def _time(value: Any, now: datetime | None) -> str:
    """RFC 3339 UTC of ``timestamp_utc``; the receive time when it is missing or unreadable."""
    if isinstance(value, str):
        try:
            when = datetime.fromisoformat(value.strip())
        except ValueError:
            when = None
        if when is not None:
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
            return when.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return (
        (now or datetime.now(UTC))
        .astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _uid(event: Mapping[str, Any], canonical: str) -> str:
    given = event.get("event_id")
    if isinstance(given, str) and 0 < len(given.strip()) <= 128:
        return given.strip()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def row_from_event(
    event: Mapping[str, Any], tlp: str, *, now: datetime | None = None
) -> dict[str, Any]:
    """The row of ``event`` for a table whose rows carry the label ``tlp`` (a canonical TLP 2.0
    label; anything else raises ``ValueError``). ``now`` is the receive time, used only when the
    event has no readable ``timestamp_utc``.

    The row has ``uid`` (the ``event_id``, else the SHA-256 of the canonical JSON, so a resent
    event without an id is the same row), ``time``, ``tlp``, the flat columns, the ATT&CK columns
    when the tool is tagged, and ``raw_data``.
    """
    if not isinstance(event, Mapping):
        raise TypeError("an agent event is a JSON object")
    label = str(_tlp.parse_stored(tlp))
    canonical = canonical_json(event)
    row: dict[str, Any] = {
        "uid": _uid(event, canonical),
        "time": _time(event.get("timestamp_utc"), now),
        "tlp": label,
    }
    for column, (path, limit) in _TEXT.items():
        value = _text(_dig(event, path), limit)
        if value is not None:
            row[column] = value
    blocked = _dig(event, ("tool_policy", "blocked"))
    if isinstance(blocked, bool):
        row["policy_blocked"] = blocked
    found = tag(event)
    if found:
        row["attack_tactic_id"] = found["tactic_id"]
        row["attack_tactic"] = found["tactic"]
        row["attack_technique_id"] = found["technique_id"]
        row["attack_technique"] = found["technique"]
    row["raw_data"] = canonical[:RAW_MAX]
    return row
