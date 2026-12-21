# SPDX-License-Identifier: Apache-2.0
"""The requests waiting for an approver, as one read-only PARLEY tool (``list_approvals_waiting``).

The broker's ``approvals-waiting`` (manifest 1.12: a caller with ``approvals_view``) answers the
action, the asking agent, the target, when it was made and whether it is approved, never the
params, the digest or a note; this client asks it over PARLEY's own broker socket and nothing else
(it cannot approve or deny). It is a :class:`~homelabnext.parley.mcp_client.McpClient`, so the
dispatcher grants, reduces, records and bounds it like any MCP server's tool.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection, Mapping
from datetime import UTC, datetime
from typing import Any

from homelabnext.parley.mcp_client import McpError, RemoteTool, ToolAnswer

__all__ = ["SERVER", "TOOL", "BrokerApprovals"]

SERVER = "approvals"
TOOL = "list_approvals_waiting"
_DESCRIPTION = (
    "The requests waiting for the operator's approval in the broker: for each, the action, the "
    "agent that asked, its target, how long it has waited and whether it is approved. Read-only."
)
_SCHEMA: Mapping[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
_FIELDS = ("action", "actor", "target", "approved", "approval_state")


def _age_s(created: Any, now: float) -> int | None:
    if not isinstance(created, str):
        return None
    try:
        at = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return max(0, int(now - at.timestamp()))


class BrokerApprovals:
    """``list_approvals_waiting`` over the broker socket (``make_broker(socket, timeout_s)`` is a
    :class:`homelabnext.broker.client.BrokerClient` by default). A request whose action is one of
    ``proposal_actions`` is a proposal of ``list_proposals_waiting`` filed again for its verdict: it
    is counted in ``proposals_on_page`` and not listed, so nothing is counted twice."""

    def __init__(
        self,
        socket_path: str,
        *,
        proposal_actions: Collection[str] = (),
        make_broker: Callable[..., Any] | None = None,
        wall: Callable[[], float] = time.time,
    ) -> None:
        if make_broker is None:
            from homelabnext.broker.client import BrokerClient

            make_broker = BrokerClient
        self._socket, self._make, self._wall = socket_path, make_broker, wall
        self._proposals = frozenset(proposal_actions)

    def list_tools(self) -> list[RemoteTool]:
        return [RemoteTool(TOOL, _DESCRIPTION, _SCHEMA, read_only=True)]

    def call_tool(self, name: str, arguments: Mapping[str, Any], timeout_s: float) -> ToolAnswer:
        if name != TOOL or arguments:
            raise McpError("no such tool")
        try:
            rows = self._make(self._socket, timeout_s=timeout_s).approvals_waiting()
        except Exception:  # refused, unreachable, timed out: never the broker's own words
            raise McpError("the broker's approvals could not be read") from None
        if not isinstance(rows, list):
            raise McpError("the broker's approvals could not be read")
        now = self._wall()
        out, proposals = [], 0
        for r in rows:
            if not isinstance(r, Mapping):
                continue
            if r.get("action") in self._proposals:
                proposals += 1
                continue
            row = {k: r.get(k) for k in _FIELDS}
            row["age_s"] = _age_s(r.get("created"), now)
            out.append(row)
        doc: dict[str, Any] = {"approvals": out, "total": len(out)}
        if self._proposals:
            doc["proposals_on_page"] = proposals
        text = json.dumps(doc, separators=(",", ":"))
        return ToolAnswer(text, False, len(text.encode()))
