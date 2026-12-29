# SPDX-License-Identifier: Apache-2.0
"""The ``threat-intel`` contract on the product of modules/misp, stdlib HTTP, read-only.

``make(**config)`` returns a :class:`PlatformIntel`, a
:class:`conformance.protocols.threat_intel.ThreatIntelPlatform` over the product's attribute
search, the one path it posts to, plus a GET of the version call for the platform's clock.  It has
no method that adds, edits, tags or reports a sighting.  Built from the product's public API
documentation and run against a real MISP 2.5.54 (2026-12-29);
``conformance/fakes/threat_intel_api.py`` is its stand-in.

Mapping: an *indicator* is one part of an attribute (a composite type such as ``domain|ip`` gives
two).  ``changed`` is the attribute's ``timestamp``, ``actionable`` its ``to_ids`` and ``deleted``
its soft-delete flag (asked for with ``deleted: [0, 1]``).  Its labels are the ``tlp:`` tags of the
attribute and its event, those marked not exportable included (``includeAllTags``); any sighting
makes it ``red``.

**The account.**  The product returns soft-deleted attributes only to a role with the sync
permission (``perm_sync``); to any other it answers the same search without them.  So
``changed_since`` refuses an account whose version reply does not say ``perm_sync``.  A role with
"read only" and that permission writes nothing.  Under the product's default sighting policy an
account sees only the sightings on its own organisation's events (and its own), so give it an
account of the organisation that owns the events before a source is declared looser than ``red``.

The mark holds a time and an attribute id (the last record given), how many rows of that second
were passed and when the walk began.  A call takes one search, from the mark's second to the walk's
start, the first page only: no page number is carried between requests, so a row edited or removed
meanwhile cannot shift another past the reader.  It asks for the rows already passed of the second
and ``limit`` more, and twice as many while all of them lie behind the mark, up to ``max_second``
(10000): more rows of one second than that raise :class:`SecondTooLarge`, and none is skipped.
When a walk ends, the mark goes back to ``settle_s`` before its start at the latest, so a record
committed late or edited during the walk is read again.

Limits of the product, which no mark over ``timestamp`` can cover (the contract lets a provider
leave these to a walk from the start): a record that arrives with an old time (a feed or a
synchronisation keeps the source's), and a label or a sighting added without changing the
attribute.  A record removed for good is never seen.  The module's job walks from the start now and
then.

Settings: ``base_url`` (else ``HNX_ENDPOINT_THREAT_INTEL``, never a default), ``credential``
(``secret:<name>``, read from ``HNX_SECRET_<NAME>`` at every request; the health probe needs none),
``ca_file``, ``timeout``, ``declared_tlp`` (``red``), ``honour_item_labels`` (false),
``settle_s`` (300), ``max_second`` (10000).  Use an https address: the key goes with every read.
"""

from __future__ import annotations

import email.utils
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from conformance.protocols.threat_intel import (
    INDICATOR_TYPES,
    MAX_LIMIT,
    MAX_MATCHES,
    MIN_LIMIT,
    Changes,
    Indicator,
    InvalidMark,
    StixExport,
    ThreatIntelError,
    TooManyMatches,
    normalise,
)
from homelabnext import stix, tlp
from homelabnext._http import check_plaintext, credential_opener, read_bounded
from homelabnext.conform.adapters._env import optional_credential, resolve

__all__ = ["PlatformIntel", "SecondTooLarge", "make", "make_recorded"]

#: an attribute type -> the indicator type of each of its ``|`` parts (None: a part not carried)
TYPE_PARTS: Mapping[str, tuple[str | None, ...]] = {
    "domain": ("domain",),
    "hostname": ("hostname",),
    "ip-src": ("ip",),
    "ip-dst": ("ip",),
    "url": ("url",),
    "email": ("email",),
    "email-src": ("email",),
    "email-dst": ("email",),
    "md5": ("md5",),
    "sha1": ("sha1",),
    "sha256": ("sha256",),
    "domain|ip": ("domain", "ip"),
    "ip-src|port": ("ip", None),
    "ip-dst|port": ("ip", None),
    "hostname|port": ("hostname", None),
    "filename|md5": (None, "md5"),
    "filename|sha1": (None, "sha1"),
    "filename|sha256": (None, "sha256"),
}
SEARCH_PATH = "/attributes/restSearch"
CLOCK_PATH = "/servers/getVersion"
ORDER = "Attribute.timestamp asc,Attribute.id asc"
MAX_REPLY = 64 * 1024 * 1024
#: the default and the largest ``max_second``
MAX_SECOND, MAX_SECOND_LIMIT = 10_000, 50_000
_MAX_TAGS = 1000
_SECRET_REF = re.compile(r"secret:[a-z0-9][a-z0-9/_.-]{0,127}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_NUMBER = re.compile(r"[0-9]{1,18}")
_MARK = re.compile(r"m1\.([0-9]{1,12})\.([0-9]{1,18})\.([0-9]{1,9})\.([0-9]{1,12})")
_NO_ACCOUNT_KEY = "0" * 40  # the form the API wants; no account has it


def _number(value: Any) -> int:
    if type(value) is int and 0 <= value < 10**18:
        return value
    if isinstance(value, str) and _NUMBER.fullmatch(value):
        return int(value)
    raise ThreatIntelError("a record of the reply has a field that is not a number")


class SecondTooLarge(ThreatIntelError):
    """More records carry one time than ``max_second``: raise it to read them."""


class PlatformIntel:
    """A read-only ``ThreatIntelPlatform`` on one instance of the platform."""

    features = frozenset()

    def __init__(
        self,
        base_url: str,
        *,
        token: Callable[[], str] | None = None,
        ca_file: str | None = None,
        timeout: float = 60.0,
        declared_tlp: str = "red",
        honour_item_labels: bool = False,
        settle_s: int = 300,
        max_second: int = MAX_SECOND,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        if type(honour_item_labels) is not bool:
            raise ValueError("honour_item_labels is true or false")
        check_plaintext(base_url, credentials=token is not None, allow_plaintext=False)
        self._base = base_url.rstrip("/")
        self._token = token
        self._opener = credential_opener(ca_file)
        self._timeout = float(timeout)
        self._declared = tlp.parse(declared_tlp)
        self._honour = honour_item_labels
        self._settle = max(0, int(settle_s))
        if type(max_second) is not int or not MIN_LIMIT <= max_second <= MAX_SECOND_LIMIT:
            raise ValueError(f"max_second is {MIN_LIMIT} to {MAX_SECOND_LIMIT}")
        self._max_second = max_second

    def __repr__(self) -> str:
        return f"PlatformIntel({self._base!r})"

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None

    # -- the health probe (no credential) ----------------------------------------------------
    def _status(self, req: urllib.request.Request) -> int:
        try:
            with self._opener.open(req, timeout=self._timeout) as r:
                return int(r.status)
        except urllib.error.HTTPError as e:
            return int(e.code)

    def health(self) -> bool:
        return self._status(urllib.request.Request(self._base + "/users/login")) == 200

    def api_is_private(self) -> bool:
        """True when the version call is refused with no key and with a key no account has."""
        for key in (None, _NO_ACCOUNT_KEY):
            req = urllib.request.Request(self._base + CLOCK_PATH)
            req.add_header("Accept", "application/json")
            if key:
                req.add_header("Authorization", key)
            if self._status(req) not in (401, 403):
                return False
        return True

    # -- transport -----------------------------------------------------------------------------
    def _call(self, path: str, body: Any = None) -> tuple[Any, Any]:
        """``(document, headers)`` of a GET, or of a POST of ``body``."""
        if self._token is None:
            raise ThreatIntelError("reading the platform needs a credential (secret:<name>)")
        key = self._token().strip()
        if not key or not key.isascii() or not key.isprintable():
            raise ThreatIntelError("no credential that can be sent as a header")
        headers = {"Authorization": key, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self._base + path, data=data, headers=headers)
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                return json.loads(read_bounded(resp, MAX_REPLY)), resp.headers
        except urllib.error.HTTPError as exc:
            raise ThreatIntelError(f"the platform answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError):
            raise ThreatIntelError("the platform could not be reached") from None
        except (ValueError, RecursionError):
            raise ThreatIntelError("the platform's reply was too large or not JSON") from None

    def _clock(self) -> int:
        doc, headers = self._call(CLOCK_PATH)
        # without it the search leaves the withdrawn records out and says nothing of it
        if not isinstance(doc, dict) or doc.get("perm_sync") is not True:
            raise ThreatIntelError(
                "the platform shows this account no withdrawn record; give its role the sync "
                "permission (perm_sync), read only otherwise"
            )
        try:
            return int(email.utils.parsedate_to_datetime(headers["Date"]).timestamp())
        except (TypeError, ValueError, KeyError):
            raise ThreatIntelError("the platform's reply carries no time") from None

    def _search(self, body: Mapping[str, Any]) -> tuple[list[dict[str, Any]], int | None]:
        doc, headers = self._call(
            SEARCH_PATH,
            {
                "returnFormat": "json",
                "includeEventTags": 1,
                "includeAllTags": 1,  # else a tag marked not exportable is left out, a TLP too
                "includeSightings": 1,
                "includeCorrelations": 0,
                "withAttachments": 0,
                "enforceWarninglist": 0,
                **body,
            },
        )
        inner = doc.get("response") if isinstance(doc, dict) else None
        rows = inner.get("Attribute") if isinstance(inner, dict) else None
        # an error body must not read as "no records": that would end a walk that did not end
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise ThreatIntelError("the platform's reply has no attribute list")
        if len(rows) > body["limit"]:
            raise ThreatIntelError("the platform gave more rows than were asked for")
        count = headers.get("X-Result-Count")
        return rows, int(count) if count and _NUMBER.fullmatch(count.strip()) else None

    # -- records -------------------------------------------------------------------------------
    def _label(self, row: Mapping[str, Any]) -> str:
        # the event's tags come among the attribute's or under the event: both are read, and the
        # strictest of all of them is the record's
        event = row.get("Event")
        lists = [row.get("Tag", []), event.get("Tag", []) if isinstance(event, dict) else []]
        if not all(
            isinstance(found, list)
            and all(isinstance(t, dict) and isinstance(t.get("name"), str) for t in found)
            for found in lists
        ):
            raise ThreatIntelError("a record of the reply has tags of an unknown shape")
        tags = [t for found in lists for t in found]
        if row.get("Sighting"):
            return tlp.Label.RED.value
        if len(tags) > _MAX_TAGS:
            return tlp.Label.RED.value
        carried = [t for t in (tlp.tag_label(x["name"]) for x in tags) if t is not None]
        item = {"item": max(carried)} if carried else {}
        return tlp.item_label(self._declared, honour_item_labels=self._honour, **item).value

    def _records(self, row: Mapping[str, Any]) -> tuple[list[Indicator], int]:
        """The indicators of one attribute, and how many of its values were not of their type."""
        kind, value, uuid = row.get("type"), row.get("value"), row.get("uuid")
        if not isinstance(uuid, str) or not _UUID.fullmatch(uuid):
            raise ThreatIntelError("a record of the reply has no uuid")
        if not isinstance(kind, str) or kind not in TYPE_PARTS or not isinstance(value, str):
            raise ThreatIntelError("a record of the reply is not of a type that was asked for")
        changed = _number(row.get("timestamp"))
        label = self._label(row)
        flags = {
            "deleted": row.get("deleted") not in (False, 0, "0", None),
            "actionable": row.get("to_ids") in (True, 1, "1"),
        }
        wanted = TYPE_PARTS[kind]
        values = value.split("|", 1) if len(wanted) == 2 else [value]
        if len(values) != len(wanted):
            return [], 1
        out, skipped = [], 0
        for n, (type_, part) in enumerate(zip(wanted, values, strict=True)):
            if type_ is None:
                continue
            try:
                clean = normalise(type_, part)
            except ValueError:
                skipped += 1
                continue
            ident = f"{uuid.lower()}:{n}"
            out.append(Indicator(ident, type_, clean, changed, label, **flags))
        return out, skipped

    # -- the contract --------------------------------------------------------------------------
    def lookup(self, value: str, *, type: str) -> Sequence[Indicator]:
        wanted = normalise(type, value)
        kinds = [k for k, parts in TYPE_PARTS.items() if type in parts]
        rows, _ = self._read(
            {"value": wanted, "type": kinds, "deleted": 0, "limit": MAX_MATCHES + 1, "page": 1}
        )
        if len(rows) > MAX_MATCHES:
            # the platform reads % as a wildcard, so a short list cannot be told from a whole one
            raise TooManyMatches(f"more than {MAX_MATCHES} records match")
        # the product stores an address of mail in lower case and matches without it
        same = str.lower if type == "email" else str
        return tuple(
            r
            for row in rows
            for r in self._records(row)[0]
            if r.type == type and same(r.value) == same(wanted) and not r.deleted
        )

    def _read(self, body: Mapping[str, Any]) -> tuple[list[dict[str, Any]], bool]:
        """The first page of a search, and whether rows may follow it."""
        raw, count = self._search(body)
        limit = body["limit"]
        if count is None:
            return raw, len(raw) >= limit
        # the count is the database's, plus one for a full page; the list can be shorter (values
        # on the allow list are taken out).  A count above a page that is not full is either that,
        # or a role limit below ours, which would drop the rest without a word.
        if count <= limit and count > max(len(raw), 1):
            _, again = self._search({**body, "limit": count})
            if again is None or again <= count:
                raise ThreatIntelError(
                    "the platform gives this account fewer rows a search than were asked for; "
                    "lift the result limit of the account's role"
                )
        return raw, count > limit

    def _window(self, since: int, until: int, limit: int) -> tuple[list, bool]:
        """The first ``limit`` rows of ``since`` to ``until`` as ``((time, id), row)``, and
        whether rows follow them."""
        raw, full = self._read(
            {
                "type": list(TYPE_PARTS),
                "timestamp": [since, until],
                "deleted": [0, 1],
                "order": ORDER,
                "limit": limit,
                "page": 1,
            }
        )
        rows = [((_number(r.get("timestamp")), _number(r.get("id"))), r) for r in raw]
        keys = [k for k, _ in rows]
        if any(not since <= k[0] <= until for k in keys) or keys != sorted(set(keys)):
            raise ThreatIntelError("the platform did not keep the time bound or the order asked")
        return rows, full

    def changed_since(self, mark: str | None = None, *, limit: int = 500) -> Changes:
        if type(limit) is not int or not MIN_LIMIT <= limit <= MAX_LIMIT:
            raise ValueError(f"limit is {MIN_LIMIT} to {MAX_LIMIT}")
        since, last, passed, began = 0, 0, 0, 0
        if mark is not None:
            found = _MARK.fullmatch(mark) if isinstance(mark, str) else None
            if not found:
                raise InvalidMark("not a mark of this platform")
            since, last, passed, began = map(int, found.groups())
        now = self._clock()
        if since > now + self._settle:
            raise InvalidMark("the mark is ahead of the platform's clock")
        began = began or now
        lower, cursor = max(since, 1), (since, last)
        if began < lower:
            return Changes((), f"m1.{since}.{last}.{passed}.0", False)
        most = self._max_second + 1
        ask = min(passed + limit + 1, most)
        while True:
            rows, full = self._window(lower, began, ask)
            new = [(k, r) for k, r in rows if k > cursor]
            shared = sum(1 for k, _ in rows if k[0] == rows[0][0][0])
            if shared <= self._max_second and (new or not full):
                break
            if shared > self._max_second or ask >= most:
                raise SecondTooLarge(
                    f"more than {self._max_second} records share one time: raise max_second"
                )
            ask = min(ask * 2, most)
        indicators: list[Indicator] = []
        skipped = taken = 0
        for _key, row in new:
            records, bad = self._records(row)
            if len(indicators) + len(records) > limit:  # an attribute's parts stay together
                break
            indicators += records
            skipped, taken = skipped + bad, taken + 1
        more = full or taken < len(new)
        if taken:
            end = new[taken - 1][0]
            same = sum(1 for k, _ in new[:taken] if k[0] == end[0])
            passed = passed + same if end[0] == since else same
            since, last = end
        if not more:
            floor = max(0, began - self._settle)
            if since > floor:
                since, last, passed = floor, 0, 0
            began = 0
        return Changes(tuple(indicators), f"m1.{since}.{last}.{passed}.{began}", more, skipped)

    def export_stix(self, mark: str | None = None, *, limit: int = 500) -> StixExport:
        page = self.changed_since(mark, limit=limit)
        return StixExport(stix.indicator_bundle(page.indicators), page.mark, page.more)


assert set(INDICATOR_TYPES) == {t for parts in TYPE_PARTS.values() for t in parts if t}


def make(
    config: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    domain: str | None = None,
    **settings: Any,
) -> PlatformIntel:
    """A :class:`PlatformIntel` from the settings in the module doc (``recorded_fake: true``: on a
    fresh loopback stand-in, for the target file and the tests)."""
    cfg = {**(config or {}), **settings}
    if cfg.pop("recorded_fake", False):
        return make_recorded(**cfg)
    known = {"base_url", "credential", "ca_file", "timeout", "declared_tlp", "honour_item_labels",
             "settle_s", "max_second"}  # fmt: skip
    unknown = sorted(set(cfg) - known)
    if unknown:
        raise ValueError(f"threat-intel adapter: unknown setting(s) {', '.join(unknown)}")
    base = cfg.pop("base_url", None)
    if not base:
        base = resolve(
            "threat-intel",
            resolver=resolver,
            domain=domain,
            env_only=resolver is None and domain is None,
            schemes=("http", "https"),
        ).url
    token = optional_credential(cfg.pop("credential", None), _SECRET_REF)
    return PlatformIntel(base, token=token, **cfg)


def make_recorded(**settings: Any) -> PlatformIntel:
    """The adapter on a fresh loopback instance of the stand-in API (``conformance.fakes.threat_intel_api``),
    with that stand-in's seeding hooks, stopped when the harness closes the subject."""
    try:
        from conformance.fakes.threat_intel_api import RecordedIntel
    except ImportError as exc:  # checkout-only: conformance/fakes is not in the wheel
        raise ValueError(
            "the recorded threat-intel fake needs a source checkout (conformance/fakes)"
        ) from exc
    return RecordedIntel(**settings)
