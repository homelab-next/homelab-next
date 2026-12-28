# SPDX-License-Identifier: Apache-2.0
"""Contract for ``endpoint-forensics``: the fleet as the forensics server sees it, and hunts from
a fixed catalogue of artifacts.

Five operations (ADR-0049 decision 4): list the clients, list the catalogue, start one hunt, say a
hunt's state, and read a hunt's results a page at a time.

**The fleet** is each client's id and when the server last saw it (epoch seconds, or None for
never), and nothing else.  A list cut at ``limit`` says so (``cut``) and says how many there are
(``total``).

**The catalogue** is the allow-list of artifacts.  An artifact outside it is :class:`NotAllowed`
in every call that names one, and nothing about that call reaches the server.

**A hunt** starts one or more artifacts of the catalogue on the fleet, under the caller's ``key``.
The same key with the same artifacts, in any order, answers with the same hunt (``started`` is
False) and starts nothing; with other artifacts it is :class:`KeyConflict`.  A key whose hunt the
server no longer has is :class:`HuntLost`: no second hunt starts.  A try whose reply was lost
is retried with the same key: the hunt it started is answered, else it is a new try.  An artifact that the running
server defines as needing more than collecting is :class:`NotAllowed`, and no hunt starts.  The
site sets how many new hunts 24 hours allow (none at all, if it says so); one more is
:class:`TooMany`, and no hunt starts.  Every try counts, answered or not.

**A hunt's state and results** are answered only for hunts this provider started (its own cycle's
and this contract's).  Any other is :class:`UnknownHunt`, as is a hunt the server does not have.

**Results** are one source of one artifact of one hunt.  The caller names both: the catalogue
lists an artifact's sources, and one without sources takes none.  A source the catalogue does not
list is :class:`NotAllowed`; an artifact or source the hunt did not run is :class:`NotInHunt`,
never an empty page.  A page holds at most ``limit`` rows and :data:`MAX_PAGE_BYTES`; offsets
count within the source, ``next_offset`` is where the next page starts, None when there is none.
A page may hold fewer rows than asked and still have a next one.  A row too large for any page is
left out and counted in ``too_large``.  No call may start past :data:`MAX_OFFSET`: where rows go
on beyond it, ``next_offset`` is None and ``cut`` is True.

**Pages read while** ``settled`` **hold still enough to walk.**  ``settled`` is True when the hunt
no longer runs (stopped or archived): no new client gets it.  A client that already has it may
still finish and add rows, so whoever needs the last of them reads again later.  While a hunt
runs, rows may arrive or move under the offsets and pages can miss or repeat them: read again
from the start once it is settled.

**What the rows were held against.**  The page that ends a source says so in ``counted``:
``source``, the server's own count for this source was held against the rows (fewer is an error);
``some``, the server only says that there are some, so a cut would not be seen here.  It is None on
every other page, and where the server counts nothing for the source.  In a hunt with clients that
failed the server counts fewer rows than it holds, so there a cut can hide behind either answer.

**Errors.**  A server that cannot be read is :class:`EndpointForensicsError`, never an empty
answer.  A call outside the bounds is a ``ValueError`` and nothing is sent.

**Not in this contract.**  Running a command, quarantining an endpoint, writing or defining an
artifact and administering accounts.  Each is a ``remote-admin`` action behind the broker
(ADR-0049 decision 4), never a method here.

What comes back is untrusted data: the rows are what endpoints reported about themselves.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "HUNT_STATES",
    "MAX_CLIENTS",
    "MAX_OFFSET",
    "MAX_PAGE_BYTES",
    "MAX_ROWS",
    "Artifact",
    "Client",
    "EndpointForensics",
    "EndpointForensicsError",
    "Fleet",
    "Hunt",
    "HuntLost",
    "HuntState",
    "KeyConflict",
    "NotAllowed",
    "NotInHunt",
    "Page",
    "Row",
    "TooMany",
    "UnknownHunt",
    "check_hunt_id",
    "check_key",
    "check_limit",
    "check_page",
    "check_source",
]

MAX_CLIENTS = 1000
MAX_ROWS = 500
MAX_OFFSET = 100_000
#: the most the rows of one page hold, as JSON
MAX_PAGE_BYTES = 1024 * 1024
HUNT_STATES = ("paused", "running", "stopped", "archived", "unknown")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_HUNT_ID = re.compile(r"H\.[A-Za-z0-9]{4,32}")
_SOURCE = re.compile(r"([A-Za-z][A-Za-z0-9_]{0,63})?")


class EndpointForensicsError(Exception):
    """The call got no answer."""


class NotAllowed(EndpointForensicsError):
    """An artifact outside the catalogue, or one that would need more than collecting."""


class UnknownHunt(EndpointForensicsError):
    """The server has no such hunt of this provider."""


class NotInHunt(EndpointForensicsError):
    """The hunt did not run that artifact or source."""


class HuntLost(EndpointForensicsError):
    """The key's hunt is gone from the server; nothing was started in its place."""


class TooMany(EndpointForensicsError):
    """No more hunts may be started for now."""


class KeyConflict(EndpointForensicsError):
    """The idempotency key was used for other artifacts."""


@dataclass(frozen=True)
class Client:
    client_id: str
    last_seen: int | None


@dataclass(frozen=True)
class Fleet:
    clients: tuple[Client, ...]
    total: int
    cut: bool


@dataclass(frozen=True)
class Artifact:
    name: str
    category: str
    sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class Hunt:
    hunt_id: str
    artifacts: tuple[str, ...]
    started: bool  # False: the key's earlier hunt


@dataclass(frozen=True)
class HuntState:
    hunt_id: str
    state: str  # one of HUNT_STATES
    artifacts: tuple[str, ...]
    scheduled: int | None
    with_results: int | None
    with_errors: int | None


@dataclass(frozen=True)
class Row:
    client_id: str
    source: str
    data: Any  # the artifact's own columns: untrusted JSON


@dataclass(frozen=True)
class Page:
    rows: tuple[Row, ...]
    offset: int
    next_offset: int | None
    settled: bool  # True: no new client gets the hunt (a late one may still add rows)
    cut: bool  # True: rows go on past MAX_OFFSET and cannot be read
    too_large: int = 0
    counted: str | None = None  # "source" or "some", on the page that ends a source


def check_limit(limit: object, most: int) -> None:
    if type(limit) is not int or not 1 <= limit <= most:
        raise ValueError(f"limit is 1 to {most}")


def check_key(key: object) -> None:
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise ValueError("a key is 1 to 128 letters, digits and . _ : -")


def check_hunt_id(hunt_id: object) -> None:
    if not isinstance(hunt_id, str) or not _HUNT_ID.fullmatch(hunt_id):
        raise ValueError("not a hunt id")


def check_source(source: object) -> None:
    if not isinstance(source, str) or not _SOURCE.fullmatch(source):
        raise ValueError("not a source name")


def check_page(offset: object, limit: object) -> None:
    check_limit(limit, MAX_ROWS)
    if type(offset) is not int or not 0 <= offset <= MAX_OFFSET:
        raise ValueError(f"offset is 0 to {MAX_OFFSET}")


@runtime_checkable
class EndpointForensics(Protocol):
    def clients(self, *, limit: int = MAX_CLIENTS) -> Fleet:
        """Raises :class:`EndpointForensicsError`, ``ValueError``."""

    def catalogue(self) -> tuple[Artifact, ...]:
        """Raises :class:`EndpointForensicsError`."""

    def start_hunt(self, artifacts: Sequence[str], *, key: str) -> Hunt:
        """Raises :class:`NotAllowed`, :class:`KeyConflict`, :class:`HuntLost`,
        :class:`TooMany`, :class:`EndpointForensicsError`, ``ValueError``."""

    def hunt_state(self, hunt_id: str) -> HuntState:
        """Raises :class:`UnknownHunt`, :class:`EndpointForensicsError`, ``ValueError``."""

    def results(
        self, hunt_id: str, artifact: str, *, source: str = "", offset: int = 0, limit: int = 100
    ) -> Page:
        """Raises :class:`NotAllowed`, :class:`UnknownHunt`, :class:`NotInHunt`,
        :class:`EndpointForensicsError`, ``ValueError``."""
