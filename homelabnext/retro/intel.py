# SPDX-License-Identifier: Apache-2.0
"""The threat-intel reader: new detection-flagged attributes above a per-type id watermark.

Per type, newest first, one page at a time with lean parameters (no event context, tags,
correlations or sightings) and the platform's warning lists enforced.  Only attributes whose id
is above the type's watermark are returned.  The watermark moves only after the batch is stored
(:func:`ingest` stores, then commits); a failed store leaves the state as it was.  A first run
with no state for a type reads no history: the watermark starts at the type's current highest id.

TLS is verified against a CA file with the host name checked; there is no unverified path and no
fallback, and a missing CA file is refused before any connection.  A client error (4xx, and a
redirect) is never retried; a server error or a dropped connection is, a few times.  An attribute
of a type this reader did not ask for is ignored and counted.  The key is never written to a
message or to the state file.
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from homelabnext.state import atomic_write_text

from .indicators import Ignore, normalise
from .model import Indicator, RetroError, Skipped
from .run import enqueue
from .store import RetroStore

__all__ = [
    "INTEL_TYPES",
    "Batch",
    "IntelClient",
    "IntelError",
    "commit",
    "ingest",
    "load_state",
    "read_key",
    "read_new",
]

#: the intel types asked for; an attribute of any other type is ignored and counted
INTEL_TYPES = ("domain", "hostname", "ip-dst", "ip-src", "sha256", "url")
DEFAULT_PAGE_SIZE = 1000
#: pages read per type in one run; more than that is a gap, counted and reported, never silent
DEFAULT_MAX_PAGES = 5
MAX_BODY = 64 * 1024 * 1024
STATE_VERSION = 1

#: lean body: only (type, value, id) are needed; every switch is set so a changed default cannot
#: quietly make a page dearer.  The warning lists are enforced.
LEAN_PARAMS: dict[str, Any] = {
    "includeContext": 0,
    "includeEventUuid": 0,
    "metadata": 0,
    "enforceWarninglist": 1,
    "includeCorrelations": 0,
    "includeSightingdb": 0,
    "includeFullModel": 0,
    "includeDecayScore": 0,
    "excludeDecayed": 0,
    "includeAnalystData": 0,
    "withAttachments": 0,
    "includeTag": 0,
}


class IntelError(RetroError):
    """The threat-intel platform could not be read (or a setting was refused); the state is unchanged."""


def read_key(path: str | Path) -> str:
    """The key from a root-only file.  The value is never put in a message."""
    try:
        key = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise IntelError(f"cannot read the key file {path}: {type(exc).__name__}") from exc
    if not key:
        raise IntelError(f"the key file {path} is empty")
    return key


def _tls_context(ca_file: str | Path) -> ssl.SSLContext:
    if not str(ca_file).strip():
        raise IntelError("no CA file: refusing to connect without verifying the server")
    path = Path(ca_file)
    if not path.is_file():
        raise IntelError(f"CA file not found: {path}; refusing to connect without verifying")
    try:
        ctx = ssl.create_default_context(cafile=str(path))
    except (OSError, ssl.SSLError) as exc:
        raise IntelError(f"CA file unusable: {path}: {type(exc).__name__}") from exc
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class IntelClient:
    """Reads attribute pages over HTTPS with a verified certificate."""

    def __init__(
        self,
        url: str,
        authkey: str,
        ca_file: str | Path,
        *,
        timeout: float = 120.0,
        retries: int = 2,
        backoff_s: float = 2.0,
        page_size: int = DEFAULT_PAGE_SIZE,
        sleep: Callable[[float], None] = time.sleep,
    ):
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise IntelError("the threat-intel URL must be https")
        if not parts.hostname:
            raise IntelError("the threat-intel URL has no host")
        if not authkey:
            raise IntelError("no key for the threat-intel platform")
        if not 1 <= page_size <= 5000:
            raise IntelError("page_size must be between 1 and 5000")
        self._ctx = _tls_context(ca_file)
        self.base = url.rstrip("/")
        self._key = authkey
        self.timeout, self.retries, self.backoff_s = timeout, max(0, retries), backoff_s
        self.page_size = page_size
        self._sleep = sleep
        self.requests = 0
        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=self._ctx)
        )

    def __repr__(self) -> str:  # the key never shows
        return f"IntelClient({self.base!r})"

    def fetch_page(
        self, intel_type: str, page: int, limit: int | None = None
    ) -> list[dict[str, Any]]:
        """One page of one type, newest id first (the raw attribute dicts)."""
        body = dict(LEAN_PARAMS)
        body.update(
            {
                "returnFormat": "json",
                "to_ids": 1,
                "type": intel_type,
                "limit": limit or self.page_size,
                "page": page,
                "sort": "id",
                "direction": "desc",
            }
        )
        data = self._post("/attributes/restSearch", body)
        attrs = data.get("response", {}).get("Attribute", []) if isinstance(data, dict) else None
        if not isinstance(attrs, list) or not all(isinstance(a, dict) for a in attrs):
            raise IntelError("unexpected reply from the threat-intel platform")
        return attrs

    def _post(self, path: str, body: Mapping[str, Any]) -> Any:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode(),
            headers={
                "Authorization": self._key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        for attempt in range(self.retries + 1):
            self.requests += 1
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read(MAX_BODY + 1)
                if len(raw) > MAX_BODY:
                    raise IntelError("reply too large")
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code < 500:  # a client error is not retried
                    raise IntelError(f"threat-intel platform answered HTTP {exc.code}") from None
                last = f"HTTP {exc.code}"
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                if isinstance(exc, ssl.SSLError) or isinstance(
                    getattr(exc, "reason", None), ssl.SSLError
                ):
                    raise IntelError("TLS verification failed; not retried") from None
                last = type(exc).__name__
            except json.JSONDecodeError:
                raise IntelError(
                    "the threat-intel platform sent a reply that is not JSON"
                ) from None
            if attempt < self.retries:
                self._sleep(self.backoff_s * (3**attempt))
        raise IntelError(
            f"threat-intel platform unreachable after {self.retries + 1} tries ({last})"
        )


# ---------------------------------------------------------------------------
# the per-type watermark


def load_state(path: str | Path) -> dict[str, int]:
    """The saved watermarks, ``{}`` when no state file exists.  A damaged file is refused (never
    quietly started afresh, which would skip what arrived while it was damaged)."""
    p = Path(path)
    if not p.exists():
        return {}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        types = doc["types"]
        marks = {str(k): int(v) for k, v in types.items()}
        if doc.get("version") != STATE_VERSION or any(v < 0 for v in marks.values()):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise IntelError(f"state file {p} is damaged; move it aside to start from now") from None
    return marks


def _save_state(path: str | Path, marks: Mapping[str, int]) -> None:
    doc = {"version": STATE_VERSION, "types": dict(sorted(marks.items()))}
    atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")


@dataclass
class Batch:
    """What one read found.  ``marks`` is the state to save once the batch is stored."""

    indicators: list[Indicator] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    #: attributes of a type that was not asked for, by type
    unknown_types: dict[str, int] = field(default_factory=dict)
    #: types whose newest-first walk hit ``max_pages`` before reaching the watermark
    gaps: list[str] = field(default_factory=list)
    #: types that had no state: started at the current highest id, no history read
    first_run: list[str] = field(default_factory=list)
    pages: int = 0
    marks: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "indicators": len(self.indicators), "skipped": len(self.skipped),
            "unknown_types": dict(sorted(self.unknown_types.items())),
            "gaps": sorted(self.gaps), "first_run": sorted(self.first_run),
            "pages": self.pages, "watermarks": dict(sorted(self.marks.items())),
        }  # fmt: skip


def _attr_id(a: Mapping[str, Any]) -> int:
    try:
        return int(a["id"])
    except (KeyError, TypeError, ValueError):
        raise IntelError("an attribute without a usable id in the reply") from None


def read_new(
    client: IntelClient,
    state_path: str | Path,
    *,
    ignore: Ignore | None = None,
    types: tuple[str, ...] = INTEL_TYPES,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> Batch:
    """Read what is above each type's watermark.  Reads and returns; saves nothing."""
    state = load_state(state_path)
    batch = Batch(marks=dict(state))
    seen: set[int] = set()
    for t in types:
        if t not in state:  # first install: start at the current highest id, read no history
            top = client.fetch_page(t, 1, limit=1)
            batch.pages += 1
            batch.marks[t] = max((_attr_id(a) for a in top), default=0)
            batch.first_run.append(t)
            continue
        mark = state[t]
        newest, reached = mark, False
        for page in range(1, max_pages + 1):
            attrs = client.fetch_page(t, page)
            batch.pages += 1
            for a in attrs:
                aid = _attr_id(a)
                if aid <= mark:
                    reached = True
                    continue
                newest = max(newest, aid)
                if aid in seen:  # a page boundary moved while we read
                    continue
                seen.add(aid)
                _take(batch, a, aid, ignore)
            if reached or len(attrs) < client.page_size:
                reached = True
                break
        if not reached:
            batch.gaps.append(t)
        batch.marks[t] = newest
    return batch


def _take(batch: Batch, attr: Mapping[str, Any], aid: int, ignore: Ignore | None) -> None:
    typ = str(attr.get("type", ""))
    if typ not in INTEL_TYPES:
        batch.unknown_types[typ] = batch.unknown_types.get(typ, 0) + 1
        return
    r = normalise(str(attr.get("value", "")), ignore, source=typ)
    if isinstance(r, Skipped):
        batch.skipped.append(r)
        return
    batch.indicators.append(
        Indicator(
            r.kind,
            r.value,
            typ,
            intel_attribute_id=str(aid),
            intel_event_id=str(attr.get("event_id", "")),
        )
    )


def commit(state_path: str | Path, batch: Batch) -> None:
    """Move the watermarks.  Call it only after the batch is stored."""
    _save_state(state_path, batch.marks)


def ingest(
    client: IntelClient,
    store: RetroStore,
    state_path: str | Path,
    *,
    now: datetime,
    ignore: Ignore | None = None,
    run_id: str = "",
    max_pages: int = DEFAULT_MAX_PAGES,
) -> dict[str, Any]:
    """Read, store the batch as queued, then (and only then) move the watermarks."""
    batch = read_new(client, state_path, ignore=ignore, max_pages=max_pages)
    new_q, new_s = enqueue(store, batch.indicators, batch.skipped, now=now, run_id=run_id)
    commit(state_path, batch)
    return {**batch.as_dict(), "queued": new_q, "skipped_new": new_s}
