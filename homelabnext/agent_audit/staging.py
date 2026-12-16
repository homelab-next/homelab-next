# SPDX-License-Identifier: Apache-2.0
"""The staged form of ``soc.agent_audit`` rows, shared by the receiver (module ``audit-trail``) and
the backfill tool (``tools/migrate/agent_audit_backfill.py``).  The layout, the staged line and the
spool are :mod:`homelabnext.lake_staging`'s; this module names the table."""

from __future__ import annotations

from homelabnext.lake_staging import LABEL_KEY, LABELS, staged_line, staging_key

TABLE = "agent_audit"

__all__ = ["LABELS", "LABEL_KEY", "TABLE", "staged_line", "staging_key"]
