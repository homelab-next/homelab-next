# SPDX-License-Identifier: Apache-2.0
"""Retention of the fleet ledger (ADR-0035, decision 8): classes set by code, warm and cold
tiers, caps, and removal by class, then by age. No clock, no model, no I/O.

:class:`Plan` holds the ledger as it will be: the stored entries and the changes on top of them.
:meth:`Plan.step` takes one removal at a time, so that a batch stops at a whole step. Every removal
is counted (:attr:`Plan.removed`). Nothing here touches the key of an open item, and a value that
fails its schema is left where it is.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from . import ledger_values as values
from .digest import canonical_json, digest_of

__all__ = ["COLD_CAP", "HOT_CAP", "NOMINATION_CAP", "WARM_CAP", "Caps", "Plan", "retention"]

#: open items above this are reported; none is ever removed for it
HOT_CAP = 1000
#: live ``warm-*`` keys
WARM_CAP = 500
#: live ``exc-*`` and ``rollup-*`` keys together
COLD_CAP = 500
#: the model's nominations honoured in one fold
NOMINATION_CAP = 5
#: the statuses of an item that completed routinely
ROUTINE = frozenset({"completed", "done", "closed"})


@dataclass(frozen=True)
class Caps:
    hot: int = HOT_CAP
    warm: int = WARM_CAP
    cold: int = COLD_CAP
    nominations: int = NOMINATION_CAP


def retention(status: str, reopened: int) -> str:
    """``count`` for an item that completed routinely and never reopened; else ``keep``."""
    return "count" if status in ROUTINE and reopened == 0 else "keep"


def source_of(key: str) -> str:
    """The source an ``exc-`` or ``warm-`` key's item came from."""
    return "projects" if key.split("-", 1)[1].startswith("task-") else "jobs"


def cite_of(key: str, value: Mapping[str, Any]) -> str:
    """The source identifier of a closed item's value: a record's uid, or the digest of a run's
    end."""
    if key.split("-", 1)[1].startswith("task-"):
        return value["id"]
    end = {"run_id": value["id"], "outcome": value["status"], "finished_at": value["updated_at"]}
    return digest_of(end)


class Plan:
    def __init__(self, stored: Mapping[str, str]) -> None:
        self.stored = stored
        #: key -> its new value, or None for a key that is retired
        self.changed: dict[str, str | None] = {}
        self.cites: dict[str, str] = {}
        self.removed: Counter[str] = Counter()
        self._loaded: dict[tuple[str, str], dict[str, Any] | None] = {}

    def fork(self) -> Plan:
        """A copy to try changes on."""
        other = Plan(self.stored)
        other.changed, other.cites = dict(self.changed), dict(self.cites)
        other._loaded = self._loaded
        return other

    def get(self, key: str) -> str | None:
        return self.changed[key] if key in self.changed else self.stored.get(key)

    def load(self, key: str) -> dict[str, Any] | None:
        """The value under ``key`` when it is live and passes."""
        text = self.get(key)
        if text is None:
            return None
        if (key, text) not in self._loaded:
            self._loaded[key, text] = values.load(key, text)
        return self._loaded[key, text]

    def keys(self, *prefixes: str) -> list[str]:
        live = {*self.stored, *self.changed}
        return sorted(k for k in live if k.startswith(prefixes) and self.get(k) is not None)

    def cost(self, key: str, new: str | None) -> int:
        """How many updates it takes to bring ``key`` from its stored value to ``new``."""
        old = self.stored.get(key)
        if old == new:
            return 0
        # a warm or exception key is never replaced while live: retire it, then add it
        twice = old is not None and new is not None and key.startswith(("warm-", "exc-"))
        return 2 if twice else 1

    def size(self, changes: Mapping[str, str | None] | None = None) -> int:
        """The updates the plan takes, with ``changes`` on top."""
        merged = {**self.changed, **(changes or {})}
        return sum(self.cost(k, v) for k, v in merged.items())

    def commit(self, changes: Mapping[str, str | None]) -> None:
        self.changed.update(changes)

    def step(self, caps: Caps, safe: Callable[[str], bool], room: int) -> bool:
        """One removal toward the caps, or False when none can be made. ``safe`` says of a key
        whether it may leave: not an item of this fold's records, which the next fold may read
        again and would count twice, and not one of a source that was not read."""
        found = None
        if len(self.keys("exc-", "rollup-")) > caps.cold:
            found = self._merge() or self._fold_exception(safe)
        if found is None and len(self.keys("warm-")) > caps.warm:
            found = self._evict(safe)
        if found is None:
            return False
        changes, kind, n, cites = found
        if self.size(changes) > room:
            return False
        self.commit(changes)
        self.cites.update(cites)
        self.removed[kind] += n
        return True

    # ---------------------------------------------------------------- the steps
    def _rollup(
        self, profile: str | None, period: str, counts: Mapping[str, int], exceptions: int
    ) -> tuple[str, str] | None:
        """The rollup key and value that hold what it held and this too; None when the stored one
        fails its schema, or the finest rollup that covers ``period`` does."""
        covering = [period, period[:4], "all"]
        key = next(
            (k for p in covering if self.get(k := values.rollup_key(profile, p)) is not None),
            values.rollup_key(profile, period),
        )
        old = self.load(key)
        if self.get(key) is not None and old is None:
            return None
        if old is None:
            old = {"counts": {}, "exceptions": 0, "period": period}
        total = Counter(old["counts"])
        total.update(counts)
        value = {
            "counts": dict(total),
            "exceptions": old["exceptions"] + exceptions,
            "period": old["period"],
            "profile": profile,
            "tlp": "red",
        }
        return key, canonical_json(value)

    def _merge(self) -> tuple | None:
        """Merge the oldest group of rollups into a coarser period: months into their year, and
        when no year has two keys, a profile's years and months into ``all``."""
        rolls = [(k, v) for k in self.keys("rollup-") if (v := self.load(k)) is not None]
        for coarse in (lambda p: p[:4], lambda p: "all"):
            groups: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = {}
            for key, value in rolls:
                if coarse(value["period"]) == "all" or value["period"] != "all":
                    name = values.rollup_key(value["profile"], coarse(value["period"]))
                    groups.setdefault((name, coarse(value["period"])), []).append((key, value))
            many = [(min(v["period"] for _, v in g), name, p, g)
                    for (name, p), g in groups.items() if len(g) > 1]  # fmt: skip
            if not many:
                continue
            _, target, period, group = min(many, key=lambda m: m[:2])
            if self.get(target) is not None and self.load(target) is None:
                continue
            counts: Counter[str] = Counter()
            for _, value in group:
                counts.update(value["counts"])
            merged = {
                "counts": dict(counts),
                "exceptions": sum(v["exceptions"] for _, v in group),
                "period": period,
                "profile": group[0][1]["profile"],
                "tlp": "red",
            }
            changes: dict[str, str | None] = {k: None for k, _ in group}
            changes[target] = canonical_json(merged)
            return changes, "rollups-merged", len(group), {}
        return None

    def _oldest(self, prefix: str, safe: Callable[[str], bool]) -> list[tuple[str, dict[str, Any]]]:
        found = [(k, v) for k in self.keys(prefix) if safe(k) and (v := self.load(k))]
        return sorted(found, key=lambda f: (f[1].get("class") == "keep", f[1]["closed_at"], f[0]))

    def _fold_exception(self, safe: Callable[[str], bool]) -> tuple | None:
        for key, value in self._oldest("exc-", safe):
            roll = self._rollup(value["profile"], value["closed_at"][:7], {}, 1)
            if roll is None:
                continue
            changes = {key: None, roll[0]: roll[1]}
            return changes, "exceptions-folded", 1, {key: cite_of(key, value)}
        return None

    def _evict(self, safe: Callable[[str], bool]) -> tuple | None:
        """The warm entry that goes first: ``count`` before ``keep``, then the oldest."""
        for key, value in self._oldest("warm-", safe):
            cites = {key: cite_of(key, value)}
            if value["class"] == "count":
                period = value["closed_at"][:7]
                roll = self._rollup(value["profile"], period, {value["status"]: 1}, 0)
                if roll is None:
                    continue
                return {key: None, roll[0]: roll[1]}, "warm-count", 1, cites
            kept = f"exc-{key.removeprefix('warm-')}"
            if self.get(kept) is not None and self.load(kept) is None:
                continue
            line = {
                f: value[f]
                for f in ("closed_at", "id", "profile", "report_digest", "status", "tlp")
            }
            line["updated_at"] = value["updated_at"]
            if "report_at" in value:
                line["report_at"] = value["report_at"]
            cites[kept] = cites[key]
            return {key: None, kept: canonical_json(line)}, "warm-keep", 1, cites
        return None
