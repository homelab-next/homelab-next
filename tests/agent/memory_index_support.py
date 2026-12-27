# SPDX-License-Identifier: Apache-2.0
"""A memory of approved index entries written straight into a backend, for the index tests."""

from datetime import UTC, datetime

from agent_support import library, spec, uid, verified

from homelabnext.agent import compile_profile
from homelabnext.agent.consolidation import digest
from homelabnext.agent.memory import InMemoryBackend, fold

T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
AT = "2026-01-10T00:00:00.000000Z"
ROLES = {"main-reasoner": {"bindings": [{"backend": "svc:local"}]}}


def profile(*, reads_untrusted=True, index=None, tlp_ceiling=None, extra=None):
    """``profile:reader`` with consolidation and ``index`` as its ``memory_index`` (``{}`` for
    the defaults, False for none)."""
    s = spec()
    s["memory_consolidation"] = {"model_role": "mdl:main-reasoner", "budgets": dict(s["budgets"])}
    s["reads_untrusted"] = reads_untrusted
    if index is not False:
        s["memory_index"] = dict(index or {})
    if tlp_ceiling:
        s.update(tlp_ceiling=tlp_ceiling, data_tier="cloud-allowed", mcp=[], capabilities=[])
    s.update(extra or {})
    return verified(compile_profile(s, library(), roles=ROLES))


def record(key, value, rev, **fields):
    """One log record of ``analyst/key``; by default an approved index fact."""
    rec = {
        "at": AT, "scope": "analyst", "key": key, "op": "add", "rev": rev, "value": value,
        "value_digest": digest(value), "pack_id": None, "sources": [uid(1)], "checked": True,
        "tlp": "green", "closure": [uid(1)], "rung": "index", "kind": "fact",
    }  # fmt: skip
    rec.update(fields)
    return {k: v for k, v in rec.items() if v is not None or k in ("pack_id", "value")}


def backend(prof, records, into=None):
    b = into or InMemoryBackend()
    stored = {"entries": fold(records), "log": list(records), "exposure": {}}
    b.transact(prof["id"], lambda _old, _deny: stored)
    return b
