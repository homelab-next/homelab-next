# SPDX-License-Identifier: Apache-2.0
"""The staged form of ``soc.agent_audit`` rows, shared by the receiver (module ``agent-audit``) and
the backfill tool (``tools/migrate/agent_audit_backfill.py``).

* :func:`staging_key` is the lake writer's ``STAGING_LAYOUT``
  (``<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz``), ``when`` in UTC.  The lake writer's own
  copy lives in its role's script, which is not importable here; a test runs both and compares them.
* :func:`staged_line` is one line of a staged object: the row without its own ``tlp`` plus
  ``labels.hnx_tlp`` (the lake writer takes the row's label from the label alone).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

TABLE = "agent_audit"
LABELS = "labels"
LABEL_KEY = "hnx_tlp"


def staging_key(prefix: str, table: str, when: datetime, name: str, gz: bool = True) -> str:
    """The key of a staged object in the lake writer's ``STAGING_LAYOUT``."""
    stamp = when.strftime("dt=%Y-%m-%d/hour=%H")
    return f"{prefix}{table}/{stamp}/{name}.ndjson" + (".gz" if gz else "")


def staged_line(row: Mapping[str, Any], tlp: str) -> str:
    """One staged line: the row without ``tlp``, plus ``labels.hnx_tlp``."""
    line = {k: v for k, v in row.items() if k != "tlp"}
    line[LABELS] = {LABEL_KEY: tlp}
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
