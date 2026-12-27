# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the provider's API the ``threat-intel`` adapter uses.

Made by hand from the product's public API documentation (the attribute search and the version
call), with synthetic values; nothing was recorded from an instance.  The search keeps both time
bounds (inclusive), the order by time then id, pages of ``limit`` rows, ``deleted`` (soft-deleted
rows only when asked for) and ``value`` with ``%`` as a wildcard over either half of a composite.
``requests`` records each request, ``bodies`` each search, so a test can see that nothing else was
called.  :class:`RecordedIntel` is the adapter on it with the suite's seeding hooks.
"""

from __future__ import annotations

import itertools
import re
import time
import uuid
from collections.abc import Sequence
from typing import Any

from homelabnext.conform.adapters.threat_intel import PlatformIntel

from ._loopback import LoopbackAPI

__all__ = ["KEY", "RecordedIntel", "StandInPlatform"]

KEY = "stand-in" * 5


class StandInPlatform(LoopbackAPI):
    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[int, dict[str, Any]] = {}
        self.bodies: list[dict[str, Any]] = []
        self._ids = itertools.count(1)

    # -- what happens at the platform -------------------------------------------------------
    def put(
        self,
        type_: str,
        value: str,
        *,
        at: int,
        tags: Sequence[str] = (),
        sighted: bool = False,
        to_ids: bool = True,
    ) -> str:
        ident = next(self._ids)
        row = {
            "id": str(ident),
            "uuid": str(uuid.UUID(int=ident)),
            "type": type_,
            "value": value,
            "timestamp": str(at),
            "to_ids": to_ids,
            "deleted": False,
        }
        if tags:
            row["Tag"] = [{"name": t} for t in tags]
        if sighted:
            row["Sighting"] = [{"type": "0"}]
        self.rows[ident] = row
        return row["uuid"]

    def _find(self, ident: str) -> dict[str, Any]:
        return self.rows[uuid.UUID(ident).int]

    def change(self, ident: str, *, at: int, **fields: Any) -> None:
        self._find(ident).update(fields, timestamp=str(at))

    def remove(self, ident: str) -> None:
        del self.rows[uuid.UUID(ident).int]

    # -- the API ----------------------------------------------------------------------------
    def answer(self, path: str, query: dict[str, str], headers: Any) -> tuple[int, Any]:
        if headers.get("Authorization") != KEY:
            return 403, {"message": "Authentication failed."}
        if path == "/servers/getVersion":
            return 200, {"version": "2.5.54"}
        return 404, {"message": "Not found."}

    def answer_post(
        self, path: str, query: dict[str, str], headers: Any, body: Any
    ) -> tuple[int, Any]:
        if headers.get("Authorization") != KEY:
            return 403, {"message": "Authentication failed."}
        if path != "/attributes/restSearch":
            return 404, {"message": "Not found."}
        self.bodies.append(body)
        return 200, {"response": {"Attribute": self.search(body)}}

    def search(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        rows = [self.rows[i] for i in sorted(self.rows)]
        kinds = body.get("type")
        deleted = body.get("deleted", 0)
        allowed = {bool(d) for d in deleted} if isinstance(deleted, list) else {bool(deleted)}
        rows = [r for r in rows if r["type"] in kinds and r["deleted"] in allowed]
        if "timestamp" in body:
            lo, hi = body["timestamp"]
            rows = [r for r in rows if lo <= int(r["timestamp"]) <= hi]
        if "value" in body:
            like = re.compile(".*".join(map(re.escape, body["value"].split("%"))), re.I)
            rows = [r for r in rows if any(like.fullmatch(p) for p in r["value"].split("|"))]
        if body.get("order"):
            rows.sort(key=lambda r: (int(r["timestamp"]), int(r["id"])))
        start = (body["page"] - 1) * body["limit"]
        return rows[start : start + body["limit"]]


class RecordedIntel(PlatformIntel):
    """The adapter on a stand-in of its own, with the seeding hooks of the in-memory fake."""

    def __init__(self, **settings: Any) -> None:
        self.api = StandInPlatform().start()
        super().__init__(self.api.url, token=lambda: KEY, **settings)
        self._base_time = int(time.time()) - 5

    def close(self) -> None:
        self.api.stop()

    def now(self) -> int:
        return self._base_time

    def add(
        self,
        type_: str,
        value: str,
        *,
        at: int | None = None,
        labels: Sequence[str] = (),
        sighted: bool = False,
    ) -> str:
        kind = "ip-dst" if type_ == "ip" else type_
        at = self.now() if at is None else at
        return self.api.put(kind, value, at=at, tags=labels, sighted=sighted) + ":0"

    def edit(self, ident: str, value: str, *, at: int | None = None) -> None:
        self.api.change(ident[:-2], at=self.now() if at is None else at, value=value)

    def delete(self, ident: str, *, at: int | None = None) -> None:
        self.api.change(ident[:-2], at=self.now() if at is None else at, deleted=True)

    def future_mark(self) -> str:
        return f"m1.{self.now() + 1_000_000}.0.0.0"
