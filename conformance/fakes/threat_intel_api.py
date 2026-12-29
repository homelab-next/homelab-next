# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the provider's API the ``threat-intel`` adapter uses.

Written from the product's public API documentation (the attribute search and the version call)
and made to behave as a MISP 2.5.54 did (2026-12-29), with synthetic values.  Without
``perm_sync`` the version reply says so and the search leaves soft-deleted rows out; a tag that is
not exportable is left out unless ``includeAllTags``; a value is matched without regard to case;
mail addresses are stored in lower case; an empty page has ``X-Result-Count`` 1.  The search keeps both time
bounds (inclusive), the ``order`` asked for (none asked: newest first), pages of ``limit`` rows,
``deleted`` (soft-deleted rows only when asked for), ``value`` with ``%`` as a wildcard over either
half of a composite, sightings and event tags only when asked for, and the ``X-Result-Count``
header: the rows of the page (1 for none), one more when it is full.  ``role_limit`` cuts a page below what was
asked, ``nested_event_tags`` gives the event's tags under ``Event``, and ``before_search`` is
called before every search, so a test can change the platform between two requests.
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
        self.role_limit: int | None = None
        self.nested_event_tags = False
        self.perm_sync = True  # the account's role has the sync permission
        self.before_search: Any = None
        self._count: int | None = None
        api, base = self, self.server.RequestHandlerClass

        class Counting(base):
            def end_headers(self):
                if api._count is not None:
                    self.send_header("X-Result-Count", str(api._count))
                    api._count = None
                base.end_headers(self)

        self.server.RequestHandlerClass = Counting

    # -- what happens at the platform -------------------------------------------------------
    def put(
        self,
        type_: str,
        value: str,
        *,
        at: int,
        tags: Sequence[str] = (),
        event_tags: Sequence[str] = (),
        sighted: bool = False,
        to_ids: bool = True,
        hidden_tags: Sequence[str] = (),
    ) -> str:
        ident = next(self._ids)
        if type_.startswith("email"):
            value = value.lower()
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
        if event_tags:
            row["event_tags"] = [{"name": t} for t in event_tags]
        if hidden_tags:
            row["hidden_tags"] = [{"name": t} for t in hidden_tags]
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
            return 200, {"version": "2.5.54", "perm_sync": self.perm_sync}
        return 404, {"message": "Not found."}

    def answer_post(
        self, path: str, query: dict[str, str], headers: Any, body: Any
    ) -> tuple[int, Any]:
        if headers.get("Authorization") != KEY:
            return 403, {"message": "Authentication failed."}
        if path != "/attributes/restSearch":
            return 404, {"message": "Not found."}
        if self.before_search:
            self.before_search()
        self.bodies.append(body)
        rows = self.search(body)
        self._count = max(len(rows), 1) + (1 if len(rows) >= self._page_size(body) else 0)
        return 200, {"response": {"Attribute": [self._shown(r, body) for r in rows]}}

    def _page_size(self, body: dict[str, Any]) -> int:
        return min(body["limit"], self.role_limit or body["limit"])

    def _shown(self, row: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        out = {k: v for k, v in row.items() if k not in ("event_tags", "hidden_tags")}
        if body.get("includeAllTags") and row.get("hidden_tags"):
            out["Tag"] = [*row.get("Tag", []), *row["hidden_tags"]]
        if not body.get("includeSightings"):
            out.pop("Sighting", None)
        if body.get("includeEventTags") and row.get("event_tags"):
            if self.nested_event_tags:
                out["Event"] = {"Tag": row["event_tags"]}
            else:
                out["Tag"] = [*out.get("Tag", []), *row["event_tags"]]
        return out

    def search(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        rows = [self.rows[i] for i in sorted(self.rows)]
        kinds = body.get("type")
        deleted = body.get("deleted", 0)
        allowed = {bool(d) for d in deleted} if isinstance(deleted, list) else {bool(deleted)}
        if not self.perm_sync:
            allowed = {False}
        rows = [r for r in rows if r["type"] in kinds and r["deleted"] in allowed]
        if "timestamp" in body:
            lo, hi = body["timestamp"]
            rows = [r for r in rows if lo <= int(r["timestamp"]) <= hi]
        if "value" in body:
            like = re.compile(".*".join(map(re.escape, body["value"].split("%"))), re.I)
            rows = [r for r in rows if any(like.fullmatch(p) for p in r["value"].split("|"))]
        rows.sort(key=lambda r: int(r["id"]), reverse=True)
        for term in reversed([t for t in body.get("order", "").split(",") if t]):
            column, _, way = term.strip().partition(" ")
            name = column.removeprefix("Attribute.")
            rows.sort(key=lambda r, n=name: int(r[n]), reverse=way == "desc")
        size = self._page_size(body)
        start = (body["page"] - 1) * size
        return rows[start : start + size]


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
