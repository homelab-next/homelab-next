# SPDX-License-Identifier: Apache-2.0
"""Auto-decide validated vault proposals: the pure evaluator, its policy and the backtest.

``hnx vault auto-decide eval`` judges one proposal; ``hnx vault auto-decide backtest`` replays the
evaluator over a vault's old verdicts and scores it against what the operator decided; ``shadow``
and ``report`` are the trial run.  Only ``act`` (:mod:`.act`) calls the broker, and only to
approve a detection rule; nothing here writes to a vault."""

from . import floor
from .evaluate import POLICY_ID, Decision, evaluate, proposal_sha256
from .policy import PolicyError, load_policy, parse_policy

__all__ = [
    "POLICY_ID",
    "Decision",
    "PolicyError",
    "evaluate",
    "floor",
    "load_policy",
    "parse_policy",
    "proposal_sha256",
]
