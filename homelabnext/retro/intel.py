# SPDX-License-Identifier: Apache-2.0
"""The one reader of the threat-intel platform, and the only file of the package that may open a
network connection.

It reads attributes and nothing else: one search path, no method that adds, edits or reports a
sighting back.  The request is the lean body the ingest uses (every join and extra fetch off, only
type, value, id and time wanted), one type per call.

**Every search is bounded by time** (``timestamp: [from, to]``, both ends included, whole seconds)
and ordered by time, then id.  Measured on MISP 2.5 with tens of millions of attributes: a search
ordered by id without a time bound makes the database read and sort the whole table, and had not
answered after a minute; the bounded one is served in order from the index on the time, in about
0.3 s a page, for a day as for a week.  Without an order the platform promises none, and a page
number then means nothing.  The reply is checked against what was asked (type, bound, order).

A client that gives up does not stop the search: it goes on in the platform's database.
:class:`IntelTimeout` is therefore an error of its own, and the caller starts no further search.

The key comes from an owner-only file and never appears in an error text; the platform is reached
over verified https, no redirect followed, no proxy.

**Warning lists.**  The search asks the platform to say which of its switched-on warning lists
match (``includeWarninglistHits``), and does not ask it to enforce them: an enforced value is taken
out of the reply without a trace.  A matched attribute carries ``warnings``; one that no list matches
has no such key.  The shape was read from the platform's own program (MISP 2.5.44,
``app/Model/Warninglist.php``, ``attachWarninglistToAttributes``).  A list has one of two categories.
``false_positive`` says the value is not a usable indicator: :class:`Attribute` names that list, and
the job does not search the value.  ``known`` (the platform's words: "Known identifier") says only
that the value is recognised, not that it is wrong, so it is searched.  The platform's own
enforcement does not make this difference.  No list is matched when none is switched on there.
"""

from __future__ import annotations

import email.utils
import http.client
import itertools
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from homelabnext._http import ResponseTooLarge, credential_opener
from homelabnext.lake.errors import LakeError

__all__ = ["PAGE_SIZE", "Attribute", "IntelError", "IntelReader", "IntelTimeout", "Page"]

PAGE_SIZE = 1000
_DO_NOT_SEARCH, _CATEGORIES = "false_positive", ("false_positive", "known")
#: one field alone would leave rows of the same second in no fixed order
ORDER = "Attribute.timestamp asc,Attribute.id asc"
#: seconds one search may take; an honest one takes under a second
SEARCH_TIMEOUT_S = 60
_CHUNK = 1024 * 1024
SEARCH_PATH = "/attributes/restSearch"
_LEAN = {
    "includeContext": 0,
    "includeEventUuid": 0,
    "metadata": 0,
    "enforceWarninglist": 0,
    "includeWarninglistHits": 1,
    "includeCorrelations": 0,
    "includeSightingdb": 0,
    "includeFullModel": 0,
    "includeDecayScore": 0,
    "excludeDecayed": 0,
    "includeAnalystData": 0,
    "withAttachments": 0,
    "includeTag": 0,
}


class IntelError(LakeError):
    """The platform could not be read (exit 100); the text never holds the key."""


class IntelTimeout(IntelError):
    """The platform did not answer in time, and the search may still run in its database."""


class Attribute(NamedTuple):
    id: int
    type: str
    value: str
    warning: str | None  # the first false-positive warning list of the reply that matches it
    at: int  # the platform's time of the attribute's last change, unix seconds


class Page(NamedTuple):
    rows: list[Attribute]  # oldest first; rows of one second by id
    more: bool  # the search holds rows after this page
    clock: int | None = None  # the platform's own time when it answered, unix seconds


class IntelReader:
    def __init__(
        self,
        url: str,
        key: str,
        ca_file: str,
        *,
        opener: Callable[..., Any] | None = None,
        timeout_s: float = SEARCH_TIMEOUT_S,
        max_bytes: int = 64 * 1024 * 1024,
        clock: Callable[[], float] = time.monotonic,
    ):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise IntelError("the platform's address must be an https URL")
        if not key or not ca_file:
            raise IntelError("the platform needs a key and a CA file")
        self._url = url.rstrip("/") + SEARCH_PATH
        self._key, self._timeout, self._max = key, timeout_s, max_bytes
        self._open = opener or credential_opener(ca_file).open
        self._clock = clock
        self._allowed = 0  # rows a search that the account's role was seen to give

    def _search(self, body: dict[str, Any]) -> tuple[list[dict[str, Any]], int | None, int | None]:
        """The reply's attributes, and the platform's own count and clock when it sends them."""
        req = urllib.request.Request(
            self._url,
            data=json.dumps(body).encode(),
            method="POST",
            headers={
                "Authorization": self._key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        late = IntelTimeout(
            f"the platform did not answer in {self._timeout:g} s; the search may still run in its "
            "database, so this run starts no other"
        )
        until = self._clock() + self._timeout
        try:
            with self._open(req, timeout=self._timeout) as resp:
                doc = json.loads(self._read(resp, until))
                count = _whole(resp.headers.get("X-Result-Count"))
                clock = _unix(resp.headers.get("Date"))
        except urllib.error.HTTPError as exc:
            if exc.code == 504:  # a proxy before the platform gave up waiting for it
                raise late from None
            raise IntelError(f"the platform answered HTTP {exc.code}") from None
        except TimeoutError:
            raise late from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            if isinstance(getattr(exc, "reason", None), TimeoutError):
                raise late from None
            raise IntelError("the platform could not be reached") from None
        except (ResponseTooLarge, ValueError):
            raise IntelError("the platform's reply was too large or not JSON") from None
        # an error body must not read as "no attributes": that would end a walk that did not end
        body_ = doc.get("response") if isinstance(doc, dict) else None
        rows = body_.get("Attribute") if isinstance(body_, dict) else None
        if not isinstance(rows, list):
            raise IntelError("the platform's reply has no attribute list")
        return rows, count, clock

    def _read(self, resp: Any, until: float) -> bytes:
        """The body, whole.  The time limit is for the search, not for each piece of its reply:
        ``read1`` gives what has come, where ``read`` would wait until a piece is full."""
        parts, size = [], 0
        while part := resp.read1(_CHUNK):
            size += len(part)
            if size > self._max:
                raise ResponseTooLarge(f"response larger than {self._max} bytes")
            if self._clock() > until:
                raise TimeoutError
            parts.append(part)
        return b"".join(parts)

    def page(
        self, type_: str, *, since: int, until: int, page: int = 1, limit: int = PAGE_SIZE
    ) -> Page:
        """Page ``page`` of the type's attributes last changed from ``since`` to ``until`` (unix
        seconds, both included), oldest first, ``limit`` rows a page: the rows from
        ``(page - 1) * limit`` of that list as it is at this moment."""
        if not 0 < since <= until:  # the platform would swap the two, or drop a bound of 0
            raise IntelError(f"{type_}: a search needs a time bound, not {since} to {until}")
        body = {
            **_LEAN,
            "returnFormat": "json",
            "to_ids": 1,
            "type": type_,
            "timestamp": [since, until],
            "limit": limit,
            "page": page,
            "order": ORDER,
        }
        raw, count, clock = self._search(body)
        rows = []
        for r in raw:
            try:
                rows.append(
                    Attribute(
                        int(r["id"]),
                        str(r["type"]),
                        str(r["value"]),
                        _warning(r),
                        int(r["timestamp"]),
                    )
                )
            except (KeyError, TypeError, ValueError):
                raise IntelError(
                    "an attribute in the reply lacks an id, type, value or time"
                ) from None
        _as_asked(type_, since, until, page, rows)
        # The platform counts the rows its database gave, plus one when the page was full.  The list
        # can be shorter than that: values on its allow list are taken out afterwards.
        if count is None:
            return Page(rows, len(rows) >= limit, clock)
        if count > limit:
            self._allowed = max(self._allowed, limit)
        elif count > max(len(rows), 1, self._allowed):
            self._check_page_size(body, count)
        return Page(rows, count > limit, clock)

    def _check_page_size(self, body: dict[str, Any], count: int) -> None:
        """A count above the rows given, on a page that was not full: rows were taken out of it, or
        the account's role allows no more than ``count - 1`` rows and the page *was* full.  Taken
        for the end, the second would lose the rest without a word.  The same search with room for
        ``count`` rows tells them apart: its page is full (one is added) unless the role cuts it."""
        _, again, _ = self._search({**body, "page": 1, "limit": count})
        if again is None or again <= count:
            raise IntelError(
                f"the platform gives this account at most {count - 1} rows a search, and "
                f"{body['limit']} are needed; lift the result limit of the account's role"
            )
        self._allowed = count


def _warning(row: dict[str, Any]) -> str | None:
    """The name of the list that says not to search this attribute, if any.  Every entry is
    checked: a shape that is not the known one must not read as "not flagged"."""
    if "warnings" not in row:
        return None
    hits = row["warnings"]
    if not (
        isinstance(hits, list)
        and hits
        and all(
            isinstance(h, dict)
            and isinstance(h.get("warninglist_name"), str)
            and h["warninglist_name"].strip()
            and h.get("warninglist_category") in _CATEGORIES
            for h in hits
        )
    ):
        raise IntelError("an attribute in the reply has warnings of an unknown shape")
    return next(
        (h["warninglist_name"] for h in hits if h["warninglist_category"] == _DO_NOT_SEARCH), None
    )


def _whole(text: str | None) -> int | None:
    return int(text) if text and text.strip().isdigit() else None


def _unix(date: str | None) -> int | None:
    try:
        return int(email.utils.parsedate_to_datetime(date).timestamp()) if date else None
    except ValueError:
        return None


def _as_asked(type_: str, since: int, until: int, page: int, rows: list[Attribute]) -> None:
    """A platform that ignores a part of the request must not pass for one that obeyed it."""
    for a in rows:
        if a.type != type_:
            raise IntelError(f"{type_}: page {page} holds an attribute of another type")
        if not since <= a.at <= until:
            raise IntelError(
                f"{type_}: asked for the time {since} to {until}, but page {page} has {a.at}"
            )
    for before, after in itertools.pairwise(rows):
        if (before.at, before.id) >= (after.at, after.id):
            raise IntelError(
                f"{type_}: asked for {ORDER}, but page {page} has id {before.id} of {before.at} "
                f"followed by id {after.id} of {after.at}"
            )
