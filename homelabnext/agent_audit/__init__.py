# SPDX-License-Identifier: Apache-2.0
"""The agent audit trail: AI-agent tool-call events tagged with MITRE ATT&CK and flattened to the
rows of the lake's ``soc.agent_audit`` table (module ``agent-audit``).

* :func:`homelabnext.agent_audit.attack.tag` gives an event its ATT&CK tactic and technique.
* :func:`homelabnext.agent_audit.rows.row_from_event` flattens one event to one table row.
"""

from __future__ import annotations

from .attack import tag
from .rows import row_from_event

__all__ = ["row_from_event", "tag"]
