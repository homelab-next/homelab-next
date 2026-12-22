# SPDX-License-Identifier: Apache-2.0
"""The one reader of the threat-intel platform, and the only file of the package that may open a
network connection.

It reads attributes and nothing else: one search path, no method that adds, edits or reports a
sighting back.  The request is the lean body the ingest uses (every join and extra fetch off, only
type, value and id wanted), one type per call, newest id first (asked with ``order``; restSearch
ignores ``sort`` and ``direction``, so each page's order is checked).  The key comes from an owner-only
file and never appears in an error text; the platform is reached over verified https, no redirect
followed, no proxy.

The platform's warning lists are not read yet (the reply's shape for a flagged value is not
recorded anywhere in this repository), so :meth:`IntelReader.page` always returns
``warning=None``.
"""

from __future__ import annotations

import itertools
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from homelabnext._http import ResponseTooLarge, credential_opener, read_bounded
from homelabnext.lake.errors import LakeError

__all__ = ["PAGE_SIZE", "Attribute", "IntelError", "IntelReader"]

PAGE_SIZE = 1000
SEARCH_PATH = "/attributes/restSearch"
_LEAN = {
    "includeContext": 0,
    "includeEventUuid": 0,
    "metadata": 0,
    "enforceWarninglist": 0,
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


class Attribute(NamedTuple):
    id: int
    type: str
    value: str
    warning: str | None  # the warning list that flags it; always None until that is read


#: a search over a whole type takes 50 to 200 s on a large platform
SEARCH_TIMEOUT_S = 900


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
    ):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise IntelError("the platform's address must be an https URL")
        if not key or not ca_file:
            raise IntelError("the platform needs a key and a CA file")
        self._url = url.rstrip("/") + SEARCH_PATH
        self._key, self._timeout, self._max = key, timeout_s, max_bytes
        self._open = opener or credential_opener(ca_file).open

    def _search(self, type_: str, *, page: int, limit: int) -> list[dict[str, Any]]:
        body = {
            **_LEAN,
            "returnFormat": "json",
            "to_ids": 1,
            "type": type_,
            "limit": limit,
            "page": page,
            "order": "Attribute.id desc",
        }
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
        try:
            with self._open(req, timeout=self._timeout) as resp:
                doc = json.loads(read_bounded(resp, self._max))
        except urllib.error.HTTPError as exc:
            raise IntelError(f"the platform answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError):
            raise IntelError("the platform could not be reached") from None
        except (ResponseTooLarge, ValueError):
            raise IntelError("the platform's reply was too large or not JSON") from None
        # an error body must not read as "no attributes": that would end a walk that did not end
        body_ = doc.get("response") if isinstance(doc, dict) else None
        rows = body_.get("Attribute") if isinstance(body_, dict) else None
        if not isinstance(rows, list):
            raise IntelError("the platform's reply has no attribute list")
        return rows

    def highest_id(self, type_: str) -> int:
        """The highest attribute id of the type (0 when it has none): one call.  Two rows are asked
        for, so that a platform answering oldest first shows itself and is refused."""
        try:
            ids = [int(r["id"]) for r in self._search(type_, page=1, limit=2)]
        except (KeyError, TypeError, ValueError):
            raise IntelError("an attribute in the reply lacks an id") from None
        _newest_first(type_, 1, ids)
        return ids[0] if ids else 0

    def page(self, type_: str, page: int, limit: int = PAGE_SIZE) -> list[Attribute]:
        """Page ``page`` of the type, ``limit`` rows a page, newest id first: the rows from
        ``(page - 1) * limit`` of the list as it is at this moment."""
        out = []
        for r in self._search(type_, page=page, limit=limit):
            try:
                out.append(Attribute(int(r["id"]), str(r["type"]), str(r["value"]), None))
            except (KeyError, TypeError, ValueError):
                raise IntelError("an attribute in the reply lacks an id, type or value") from None
        _newest_first(type_, page, [a.id for a in out])
        return out


def _newest_first(type_: str, page: int, ids: list[int]) -> None:
    for before, after in itertools.pairwise(ids):
        if before <= after:
            raise IntelError(
                f"{type_}: asked for Attribute.id desc, but page {page} has id {before} "
                f"followed by id {after}"
            )
