# SPDX-License-Identifier: Apache-2.0
"""The core's own notify pairs: every problem title the core registers with
:meth:`homelabnext.notify.core.Notifier.register_pair`, and its recovery title.

This is the one place they are written.  The components that page (agent memory, the broker,
the status hub, the power monitor, the model-call budget, the serving-config check) take their
titles from here, so the list is what they register, not a copy of it;
``tests/notify/test_core_pairs.py`` runs each registration and fails on a title missing here.  The module loader reads it
(:class:`homelabnext.modules.loader.CoreNames`) so that no module declares one of these titles:
the notifier keys its pairs by problem title, so a module that took one would change the
recovery the core's own alert clears with.
"""

from __future__ import annotations

from types import MappingProxyType

AGENT_MEMORY_CAP = ("Agent memory scope at its record cap", "Agent memory scope accepts writes")
AGENT_MEMORY_CLOCK = ("Agent memory clock behind its log", "Agent memory clock caught up")
AGENT_MEMORY_CONSOLIDATION_STUCK = (
    "Agent memory consolidation stuck",
    "Agent memory consolidation passes apply again",
)
AGENT_MEMORY_DENY = (
    "Agent memory deny file untrusted",
    "Agent memory deny file trusted again",
)
AGENT_MEMORY_DROPPED = (
    "Agent memory platform updates dropped",
    "Agent memory platform updates applied again",
)
AGENT_MEMORY_REVIEW_QUEUE_FULL = (
    "Agent memory review queue full",
    "Agent memory review queue accepts passes",
)
AGENT_UNMEASURED = ("Agent could not measure", "Agent measures again")
AGENT_VERDICT_PAGE = ("Agent verdict: PAGE", "Agent verdict: NO PAGE again")
AGENT_PACK_QUARANTINED = (
    "Agent pack quarantined a required section",
    "Agent packs render every required section",
)
BROKER_APPROVAL = ("Broker approval needed", "Broker approval settled")
BROKER_FINDING = (
    "Broker: an agent escalates a finding",
    "Broker: the escalated finding is dealt with",
)
BROKER_LANE_QUOTA = ("Broker lane quota reached", "Broker lane quota cleared")
BROKER_RISK_NOTICE = ("Broker ran a notify-risk action", "Broker risk notice cleared")
HONEYTOKEN_MOVED = ("Honeytoken moved", "Honeytoken retired")
MODEL_CALL_BUDGET = ("Model call budget exceeded", "Model call budget back within limits")
SERVING_MISMATCH = ("Model serving config mismatch", "Model serving config matches")
SERVING_UNREACHABLE = ("Model backend unreachable", "Model backend reachable")
SERVING_ERROR = ("Model probe failed", "Model probe recovered")
STATUS_ITEM = ("Status item needs attention", "Status item recovered")
UPS_ON_BATTERY = ("UPS on battery", "UPS back on line power")

#: problem title -> recovery title, for every pair above
CORE_PAIRS = MappingProxyType(
    dict(
        (
            AGENT_MEMORY_CAP,
            AGENT_MEMORY_CLOCK,
            AGENT_MEMORY_CONSOLIDATION_STUCK,
            AGENT_MEMORY_DENY,
            AGENT_MEMORY_DROPPED,
            AGENT_MEMORY_REVIEW_QUEUE_FULL,
            AGENT_PACK_QUARANTINED,
            AGENT_UNMEASURED,
            AGENT_VERDICT_PAGE,
            BROKER_APPROVAL,
            BROKER_FINDING,
            BROKER_LANE_QUOTA,
            BROKER_RISK_NOTICE,
            HONEYTOKEN_MOVED,
            MODEL_CALL_BUDGET,
            SERVING_MISMATCH,
            SERVING_UNREACHABLE,
            SERVING_ERROR,
            STATUS_ITEM,
            UPS_ON_BATTERY,
        )
    )
)

__all__ = [
    "AGENT_MEMORY_CAP",
    "AGENT_MEMORY_CLOCK",
    "AGENT_MEMORY_DENY",
    "AGENT_MEMORY_DROPPED",
    "AGENT_MEMORY_REVIEW_QUEUE_FULL",
    "AGENT_PACK_QUARANTINED",
    "AGENT_UNMEASURED",
    "AGENT_VERDICT_PAGE",
    "BROKER_APPROVAL",
    "BROKER_FINDING",
    "BROKER_LANE_QUOTA",
    "BROKER_RISK_NOTICE",
    "CORE_PAIRS",
    "HONEYTOKEN_MOVED",
    "MODEL_CALL_BUDGET",
    "SERVING_ERROR",
    "SERVING_MISMATCH",
    "SERVING_UNREACHABLE",
    "STATUS_ITEM",
    "UPS_ON_BATTERY",
]
