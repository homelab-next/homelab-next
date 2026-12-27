# SPDX-License-Identifier: Apache-2.0
"""The broker suite's features ``trace-context`` and ``run-budgets`` (ADR-0047 decisions 5, 6
and 7; broker contract 1.1), named as in the gateway's suite.

A module of its own, as ``fleet-stop``'s is: the protocol module of the broker is shared with
suites that have no runs.  The tokens are the ones of
``conformance/fixtures/run_token_vectors.json``, for the audience ``svc:broker``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

__all__ = ["RunBudgets", "TraceContext"]


@runtime_checkable
class TraceContext(Protocol):
    """Feature ``trace-context``: a broker that binds a request to a run only by a run token
    that verifies for the caller and the request's trace.  The token never names the caller."""

    def run_key(self) -> tuple[str, bytes]:
        """``(kid, key)``: a run token key the broker verifies with."""

    def run_clock(self) -> float:
        """The time the broker judges a token's ``iat`` and ``exp`` by, in epoch seconds."""

    def require_run_tokens(self, required: bool) -> None:
        """Whether today is on or after the day from which a request needs a token."""

    def run_call(
        self,
        caller: str,
        command: str,
        args: Mapping[str, Any],
        *,
        trace: str | None = None,
        run_token: str | None = None,
    ) -> Any:
        """``call`` carrying the request's traceparent and run token.  Denied with reason
        ``run-token-invalid`` (present and not verifying), ``run-token-mismatch`` (another
        profile's or another trace's) or ``run-token-required`` (absent when required), before
        any handler runs."""

    def run_records(self) -> Sequence[Mapping[str, Any]]:
        """The audit records, oldest first: ``caller``, ``outcome``, ``reason`` and, for a
        request that named a trace, ``trace_id`` and ``trace_verified``."""


@runtime_checkable
class RunBudgets(TraceContext, Protocol):
    """Feature ``run-budgets``: a verified run is held to its token's ``max_tool_calls``, its
    wrap-up tools to ``wrap_up_calls`` alone; past either it is Denied
    ``run-budget-exhausted``.  The counts outlive a restart."""
