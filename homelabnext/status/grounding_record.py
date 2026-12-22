# SPDX-License-Identifier: Apache-2.0
"""The Approvals page's record of the grounding check (ADR-0061, watching only).

``approvals`` measures each proposal-validator response on a waiting card; this module counts the
outcomes and keeps them: one JSON line per card and measurement in ``grounding.jsonl`` beside the
access log, so the score outlives the card.  A line holds the request id, its digest and counts and
kinds only, never a cited value or any text.  Nothing here changes a verdict or a decision.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import threading
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

__all__ = ["OUTCOMES", "Ledger", "tally"]

#: the four outcomes of ``grounding.check``; ``error`` is shown as "not measured"
OUTCOMES = ("grounded", "review", "no-claims", "error")
#: what makes two measurements of one card the same
_SAME = ("digest", "outcome", "cited", "grounded", "absent", "unknown_technique")


def tally(entries: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Answers by outcome, and the indicators they cite and ground.  The indicator sums are over
    ``grounded`` and ``review`` answers only: the others measured nothing."""
    out = {"answers": 0, "cited": 0, "grounded_indicators": 0, **dict.fromkeys(OUTCOMES, 0)}
    for e in entries:
        outcome = e.get("outcome") if e.get("outcome") in OUTCOMES else "error"
        out["answers"] += 1
        out[outcome] += 1
        if outcome in ("grounded", "review"):
            out["cited"] += int(e.get("cited") or 0)
            out["grounded_indicators"] += int(e.get("grounded") or 0)
    return out


class Ledger:
    """Append-only JSON lines, mode 0600.  The latest line of a request id is its measurement."""

    def __init__(self, path: str | Path, *, clock: Callable[[], float]):
        self.path, self.clock = Path(path), clock
        self._lock = threading.Lock()
        self._latest: dict[str, dict[str, Any]] | None = None

    def _load(self) -> dict[str, dict[str, Any]]:
        """Raises ``OSError`` when the file is there and cannot be read: an unread record is never
        an empty one.  A line that is not a record (a half write) is skipped."""
        if self._latest is None:
            latest: dict[str, dict[str, Any]] = {}
            try:
                raw = self.path.read_bytes()
            except FileNotFoundError:
                raw = b""
            for line in raw.split(b"\n"):
                try:
                    e = json.loads(line)
                    latest[str(e["request_id"])] = e
                except (ValueError, KeyError, TypeError):
                    continue
            self._latest = latest
        return self._latest

    def add(self, entries: Iterable[Mapping[str, Any]]) -> None:
        """Write the measurements that differ from the last one of their request."""
        with self._lock:
            latest = self._load()
            new = [
                dict(e)
                for e in entries
                if any(latest.get(e["request_id"], {}).get(k) != e.get(k) for k in _SAME)
            ]
            if not new:
                return
            at = dt.datetime.fromtimestamp(self.clock(), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            for e in new:
                e["at"] = at
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                size = os.fstat(fd).st_size
                # a half-written last line must not swallow the first new one
                torn = size and os.pread(fd, 1, size - 1) != b"\n"
                data = "".join(json.dumps(e, sort_keys=True) + "\n" for e in new)
                buf = (("\n" if torn else "") + data).encode("utf-8")
                while buf:
                    buf = buf[os.write(fd, buf) :]
                os.fsync(fd)
            finally:
                os.close(fd)
            latest.update({e["request_id"]: e for e in new})

    def totals(self) -> dict[str, Any]:
        """:func:`tally` over every card ever recorded, and when the first one was."""
        with self._lock:
            entries = list(self._load().values())
        since = min((str(e.get("at", "")) for e in entries if e.get("at")), default="")
        return {**tally(entries), "since": since}
