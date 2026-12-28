# SPDX-License-Identifier: Apache-2.0
"""An in-memory forensics server, and the defective twins the suite must catch.

A suite needs a server to set up, so the fake also has **seeding hooks**, no part of the contract:
``client`` enrols one, ``rows`` puts what endpoints reported for a hunt's artifact, ``finish``
stops a hunt, ``forget`` makes the server lose one, ``allow`` sets the hunts a day, ``widen`` makes the server define an artifact as needing more, ``down`` makes it
unreadable, and ``reached`` and ``hunts_started`` say what got to it.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from conformance.protocols.endpoint_forensics import (
    MAX_CLIENTS,
    MAX_OFFSET,
    MAX_PAGE_BYTES,
    Artifact,
    Client,
    EndpointForensicsError,
    Fleet,
    Hunt,
    HuntLost,
    HuntState,
    KeyConflict,
    NotAllowed,
    NotInHunt,
    Page,
    Row,
    TooMany,
    UnknownHunt,
    check_hunt_id,
    check_key,
    check_limit,
    check_page,
    check_source,
)

__all__ = [
    "AlwaysSettledEndpointForensics",
    "AnyArtifactEndpointForensics",
    "AnyBoundsEndpointForensics",
    "AnyKeyEndpointForensics",
    "DownReadsEmptyEndpointForensics",
    "EmptyNotRunEndpointForensics",
    "FakeEndpointForensics",
    "LateRefusalEndpointForensics",
    "MergedSourcesEndpointForensics",
    "NoCutEndpointForensics",
    "PersonalEndpointForensics",
    "RestartsLostEndpointForensics",
    "SharedCountHiddenEndpointForensics",
    "SilentDropEndpointForensics",
    "SilentLastOffsetEndpointForensics",
    "SourceBlindEndpointForensics",
    "TwiceEndpointForensics",
    "UnboundedPageEndpointForensics",
    "UnknownHuntEmptyEndpointForensics",
    "UnlimitedEndpointForensics",
    "WidenedEndpointForensics",
]

_CATALOGUE = (
    Artifact("Example.Sys.Accounts", "user"),
    Artifact("Example.Sys.Schedule", "cron", ("Tabs", "Timers")),
)


class FakeEndpointForensics:
    features = frozenset()

    def __init__(self) -> None:
        self._merged: set[str] = set()
        self._clients: dict[str, int | None] = {}
        self._hunts: dict[str, dict[str, Any]] = {}
        self._keys: dict[str, str] = {}
        self._widened: set[str] = set()
        self._down = False
        self._reached = self._started = 0
        self._per_day = 6

    # -- seeding hooks ---------------------------------------------------------------------
    def client(self, client_id: str, last_seen: int | None) -> None:
        self._clients[client_id] = last_seen

    def rows(
        self, hunt_id: str, artifact: str, rows: Sequence[dict[str, Any]], source: str | None = None
    ) -> None:
        if source is None:
            sources = next(a for a in _CATALOGUE if a.name == artifact).sources
            source = sources[0] if sources else ""
        self._hunts[hunt_id]["rows"][artifact, source] = [
            Row(str(r.get("ClientId", "")), source, r) for r in rows
        ]

    def merge(self, artifact: str) -> None:
        """The server counts the artifact's sources together from now on."""
        self._merged.add(artifact)

    def finish(self, hunt_id: str) -> None:
        self._hunts[hunt_id]["state"] = "stopped"

    def forget(self, hunt_id: str) -> None:
        del self._hunts[hunt_id]

    def allow(self, per_day: int) -> None:
        self._per_day = per_day

    def widen(self, artifact: str) -> None:
        self._widened.add(artifact)

    def down(self) -> None:
        self._down = True

    def reached(self) -> int:
        return self._reached

    def hunts_started(self) -> int:
        return self._started

    def close(self) -> None:
        return None

    # -- the contract ----------------------------------------------------------------------
    def _server(self) -> None:
        self._reached += 1
        if self._down:
            raise EndpointForensicsError("the server could not be read")

    def _listed(self, names: Sequence[str]) -> tuple[str, ...]:
        if not names:
            raise ValueError("name at least one artifact")
        if set(names) - {a.name for a in _CATALOGUE}:
            raise NotAllowed("not on the allow-list")
        return tuple(a.name for a in _CATALOGUE if a.name in set(names))

    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        check_limit(limit, MAX_CLIENTS)
        self._server()
        found = tuple(Client(c, t) for c, t in sorted(self._clients.items()))
        return Fleet(found[:limit], len(found), len(found) > limit)

    def catalogue(self) -> tuple[Artifact, ...]:
        return _CATALOGUE

    def start_hunt(self, artifacts: Sequence[str], *, key: str) -> Hunt:
        names = self._listed(artifacts)
        check_key(key)
        had = self._earlier(key)
        if had:
            self._same_set(had, names)
        self._server()
        if not had:
            self._room()
        if had:
            self._still_there(had)
        if had and had in self._hunts:
            return Hunt(had, names, False)
        return self._start(names, key)

    def _earlier(self, key: str) -> str | None:
        return self._keys.get(key, (None,))[0]

    def _same_set(self, hunt_id: str, names: tuple[str, ...]) -> None:
        if (hunt_id, names) not in self._keys.values():
            raise KeyConflict("the key was used for other artifacts")

    def _room(self) -> None:
        if len(self._keys) >= self._per_day:
            raise TooMany("no more hunts today")

    def _still_there(self, hunt_id: str) -> None:
        if hunt_id not in self._hunts:
            raise HuntLost("the server no longer has the key's hunt")

    def _start(self, names: tuple[str, ...], key: str) -> Hunt:
        if set(names) & self._widened:
            raise NotAllowed("the server defines it as needing more")
        self._started += 1
        hunt_id = f"H.FAKE{self._started:04d}"
        self._hunts[hunt_id] = {"artifacts": names, "state": "running", "rows": {}}
        self._keys[key] = (hunt_id, names)
        return Hunt(hunt_id, names, True)

    def _hunt(self, hunt_id: str) -> dict[str, Any]:
        check_hunt_id(hunt_id)
        self._server()
        if hunt_id not in self._hunts:
            raise UnknownHunt("no such hunt")
        return self._hunts[hunt_id]

    def hunt_state(self, hunt_id: str) -> HuntState:
        h = self._hunt(hunt_id)
        answered = len({r.client_id for rows in h["rows"].values() for r in rows})
        return HuntState(hunt_id, h["state"], h["artifacts"], len(self._clients), answered, 0)

    def results(
        self, hunt_id: str, artifact: str, *, source: str = "", offset: int = 0, limit: int = 100
    ) -> Page:
        self._listed([artifact])
        check_source(source)
        if source not in (next(a for a in _CATALOGUE if a.name == artifact).sources or ("",)):
            raise NotAllowed("not a source of that artifact")
        check_page(offset, limit)
        hunt = self._hunt(hunt_id)
        found = self._found(hunt, artifact, source)
        rows, size, taken, large = [], 0, 0, 0
        for r in found[offset : offset + limit]:
            n = self._size(r)
            if n > MAX_PAGE_BYTES:
                large += 1
            elif size + n > MAX_PAGE_BYTES:
                break
            else:
                rows.append(r)
                size += n
            taken += 1
        end = offset + taken
        nxt, cut = self._next(end, end < len(found))
        ended = nxt is None and not cut and bool(found)
        counted = self._counted(artifact) if ended else None
        return Page(tuple(rows), offset, nxt, self._settled(hunt), cut, large, counted)

    def _counted(self, artifact: str) -> str:
        return "some" if artifact in self._merged else "source"

    def _found(self, hunt: dict[str, Any], artifact: str, source: str) -> list[Row]:
        if artifact not in hunt["artifacts"]:
            raise NotInHunt("the hunt did not run it")
        return hunt["rows"].get((artifact, source), [])

    def _next(self, end: int, more: bool) -> tuple[int | None, bool]:
        past = more and end > MAX_OFFSET
        return (end if more and not past else None), past

    def _settled(self, hunt: dict[str, Any]) -> bool:
        return hunt["state"] in ("stopped", "archived")

    def _size(self, row: Row) -> int:
        return len(json.dumps([row.client_id, row.source, row.data]))


class PersonalEndpointForensics(FakeEndpointForensics):
    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        out = super().clients(limit=limit)
        named = tuple(Client(f"{c.client_id} host-a", c.last_seen) for c in out.clients)
        return Fleet(named, out.total, out.cut)


class NoCutEndpointForensics(FakeEndpointForensics):
    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        out = super().clients(limit=limit)
        return Fleet(out.clients, len(out.clients), False)


class AnyArtifactEndpointForensics(FakeEndpointForensics):
    def _listed(self, names: Sequence[str]) -> tuple[str, ...]:
        return tuple(names)


class LateRefusalEndpointForensics(FakeEndpointForensics):
    def _listed(self, names: Sequence[str]) -> tuple[str, ...]:
        self._server()  # asks first, refuses after
        return super()._listed(names)


class TwiceEndpointForensics(FakeEndpointForensics):
    def _earlier(self, key: str) -> str | None:
        return None


class AnyKeyEndpointForensics(FakeEndpointForensics):
    def _same_set(self, hunt_id: str, names: tuple[str, ...]) -> None:
        return None


class RestartsLostEndpointForensics(FakeEndpointForensics):
    def _still_there(self, hunt_id: str) -> None:
        return None


class UnlimitedEndpointForensics(FakeEndpointForensics):
    def _room(self) -> None:
        return None


class SourceBlindEndpointForensics(FakeEndpointForensics):
    """As asking the server with ``source=``: no row and no error."""

    def _found(self, hunt: dict[str, Any], artifact: str, source: str) -> list[Row]:
        found = super()._found(hunt, artifact, source)
        return [] if source else found


class SharedCountHiddenEndpointForensics(FakeEndpointForensics):
    def _counted(self, artifact: str) -> str:
        return "source"


class MergedSourcesEndpointForensics(FakeEndpointForensics):
    def _found(self, hunt: dict[str, Any], artifact: str, source: str) -> list[Row]:
        super()._found(hunt, artifact, source)
        return [r for (a, _), rows in sorted(hunt["rows"].items()) if a == artifact for r in rows]


class AlwaysSettledEndpointForensics(FakeEndpointForensics):
    def _settled(self, hunt: dict[str, Any]) -> bool:
        return True


class EmptyNotRunEndpointForensics(FakeEndpointForensics):
    def _found(self, hunt: dict[str, Any], artifact: str, source: str) -> list[Row]:
        return hunt["rows"].get((artifact, source), [])


class SilentLastOffsetEndpointForensics(FakeEndpointForensics):
    def _next(self, end: int, more: bool) -> tuple[int | None, bool]:
        return (end if more and end <= MAX_OFFSET else None), False


class WidenedEndpointForensics(FakeEndpointForensics):
    def widen(self, artifact: str) -> None:
        return None


class UnknownHuntEmptyEndpointForensics(FakeEndpointForensics):
    def results(self, hunt_id: str, artifact: str, *, offset: int = 0, **kw: Any) -> Page:
        try:
            return super().results(hunt_id, artifact, offset=offset, **kw)
        except UnknownHunt:
            return Page((), offset, None, True, False)


class SilentDropEndpointForensics(FakeEndpointForensics):
    def _next(self, end: int, more: bool) -> tuple[int | None, bool]:
        return None, False


class UnboundedPageEndpointForensics(FakeEndpointForensics):
    def _size(self, row: Row) -> int:
        return 0


class AnyBoundsEndpointForensics(FakeEndpointForensics):
    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        return super().clients(limit=max(1, min(limit, MAX_CLIENTS)))


class DownReadsEmptyEndpointForensics(FakeEndpointForensics):
    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        try:
            return super().clients(limit=limit)
        except EndpointForensicsError:
            return Fleet((), 0, False)
