# SPDX-License-Identifier: Apache-2.0
"""The caps of a run and a day, and the gate that enforces them on every statement.

What does not fit is never dropped: it stays ``queued`` for the next run and is counted ``waiting``
(``skipped_budget`` says how many were held back by a cap this run), so a too-small cap never looks
like "nothing found".  The numbers are defaults to set from the first measured run, not promises.
"""

from __future__ import annotations

import math
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .model import Indicator, RetroError
from .sweep import HUNTS

__all__ = ["Budget", "Gate", "OutOfBudget", "statement_cost"]


class OutOfBudget(RetroError):
    """The run's statement or wall-clock cap was reached; the work in hand stays queued."""


@dataclass(frozen=True)
class Budget:
    max_statements: int = 60
    max_seconds: float = 1200.0
    max_indicators_per_day: int = 20_000
    noisy_entities: int = 25
    group_size: int = 1000

    def __post_init__(self) -> None:
        for name in ("max_statements", "max_indicators_per_day", "noisy_entities", "group_size"):
            v = getattr(self, name)
            if type(v) is not int or v < 1:
                raise RetroError(f"retro.{name} is a whole number, at least 1")
        if not self.max_seconds > 0:
            raise RetroError("retro.max_seconds is a positive number")


def statement_cost(indicators: Sequence[Indicator], *, spans: int, batch_size: int) -> int:
    """How many statements :func:`homelabnext.retro.sweep.sweep` sends for these indicators: one
    window read per table and span, one grouped read per hunt, span and chunk."""
    kinds = Counter(i.kind for i in indicators)
    hunts = [h for h in HUNTS if kinds[h.kind]]
    tables = {h.table for h in hunts}
    reads = sum(math.ceil(kinds[h.kind] / batch_size) for h in hunts)
    return (len(tables) + reads) * spans


class Gate:
    """Wraps the lake's ``query``: counts every statement and refuses the next one once the run's
    statement cap or wall-clock cap is spent.  Nothing is sent after the refusal."""

    def __init__(
        self,
        query: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
        budget: Budget,
        *,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self._query, self._budget, self._monotonic = query, budget, monotonic
        self._start = monotonic()
        self.statements = 0
        self.failed = 0

    @property
    def seconds(self) -> float:
        return self._monotonic() - self._start

    def left(self) -> int:
        return self._budget.max_statements - self.statements

    def __call__(self, sql: str, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        if self.statements >= self._budget.max_statements:
            raise OutOfBudget(f"the run's {self._budget.max_statements} statements are spent")
        if self.seconds >= self._budget.max_seconds:
            raise OutOfBudget("the run's time budget is spent")
        self.statements += 1
        try:
            return self._query(sql, params or {})
        except Exception:
            self.failed += 1
            raise
