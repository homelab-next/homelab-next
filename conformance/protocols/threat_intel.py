# SPDX-License-Identifier: Apache-2.0
"""Contract for ``threat-intel``: a threat-intelligence platform is read, never written.

Three operations (ADR-0049 decision 6): look up one indicator, list the indicators changed since a
mark, and export them as STIX 2.1.  There is no operation that adds, edits, tags or reports a
sighting.

**Records.**  An :class:`Indicator` is one typed value.  Its ``tlp`` is the platform source's
declared label (``red`` unless the site declares otherwise); a label the record carries counts only
when it is stricter, or looser where the declaration honours item labels, and a record the lab has
sighted is ``red`` (ADR-0033 decisions 3 and 4).  A withdrawn record stays listed with
``deleted`` true.

**Marks.**  A mark is an opaque string the platform gave.  ``changed_since(None)`` starts at the
beginning.  Each call returns the next records, the mark for the next call, and ``more`` while the
walk has not ended.  A record may be returned more than once, so a caller keys on what the record
says, not on having seen it.  A mark the platform did not give, or one ahead of it, raises
:class:`InvalidMark`: never an empty page.

**What a walk from a mark must return.**  Every record that is added, edited or withdrawn after
the mark was given and carries the platform's time of that change: a time later than everything
the walk returned, or of the same second on a record newer than those returned.  Records of one
second and page boundaries lose nothing, also while other records are edited or removed.

**What a provider may leave to a walk from the start** (``None``), and states among its limits: a
record that arrives carrying an older time (a feed or a synchronisation that keeps the source's),
and a label or a sighting that changes while the record's time does not.  A record removed for
good, as opposed to withdrawn, may never be reported at all.  A caller that needs these walks from
the start now and then.

**Page size.**  ``limit`` is :data:`MIN_LIMIT` to :data:`MAX_LIMIT`.  One record of a platform can
hold two indicators, and they are never split over two pages, so a page of one cannot exist.  A
provider may bound how many records of one time it reads; past it ``changed_since`` raises
:class:`ThreatIntelError` and does not skip any.

What comes back is untrusted text.  A provider checks each value against its type, bounds its size
and the number of records, and puts no value, key or reply text in an error.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "INDICATOR_TYPES",
    "MAX_LIMIT",
    "MAX_MATCHES",
    "MAX_VALUE",
    "MIN_LIMIT",
    "Changes",
    "Indicator",
    "InvalidMark",
    "StixExport",
    "ThreatIntelError",
    "ThreatIntelPlatform",
    "TooManyMatches",
    "normalise",
]

INDICATOR_TYPES = ("domain", "hostname", "ip", "url", "email", "md5", "sha1", "sha256")
#: the smallest and the largest page
MIN_LIMIT = 2
MAX_LIMIT = 1000
#: the most records one lookup returns; more is an error, never a short answer
MAX_MATCHES = 200
#: the longest value, in characters
MAX_VALUE = 2048

_HEX = {"md5": 32, "sha1": 40, "sha256": 64}
_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


class ThreatIntelError(Exception):
    """The platform could not be read; the text holds no key, value or reply text."""


class InvalidMark(ThreatIntelError):
    """A mark this platform did not give, or one ahead of it: start again from ``None``."""


class TooManyMatches(ThreatIntelError):
    """A lookup matched more records than :data:`MAX_MATCHES`."""


@dataclass(frozen=True)
class Indicator:
    id: str  # stable for one record of the platform
    type: str  # one of INDICATOR_TYPES
    value: str  # normalised (:func:`normalise`)
    changed: int  # the platform's time of the record's last change, unix seconds
    tlp: str  # a canonical TLP label
    deleted: bool = False
    actionable: bool = True  # the platform marks it usable for detection


@dataclass(frozen=True)
class Changes:
    indicators: tuple[Indicator, ...]  # oldest change first
    mark: str
    more: bool
    skipped: int = 0  # records of this page whose value was not one of its type


@dataclass(frozen=True)
class StixExport:
    bundle: dict[str, Any]  # a STIX 2.1 bundle: indicator objects and their TLP markings
    mark: str
    more: bool


def normalise(type_: str, value: object) -> str:
    """``value`` in the one form of its type; ``ValueError`` (which does not quote it) otherwise."""
    if type_ not in INDICATOR_TYPES:
        raise ValueError(f"not an indicator type (one of {', '.join(INDICATOR_TYPES)})")
    bad = ValueError(f"not a {type_} value")
    if not isinstance(value, str) or not 0 < len(value) <= MAX_VALUE or not value.isprintable():
        raise bad
    text = value.strip()
    if not text or text.startswith("!"):
        raise bad
    if type_ in _HEX:
        text = text.lower()
        if len(text) != _HEX[type_] or text.strip("0123456789abcdef"):
            raise bad
    elif type_ == "ip":
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise bad from None
        text = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
    elif type_ in ("domain", "hostname"):
        text = text.lower().removesuffix(".")
        # the codec is IDNA 2003: it turns these into other names than a resolver of today does
        if any(c in text for c in "\u00df\u03c2\u200c\u200d"):
            raise bad
        if not text.isascii():
            try:
                text = text.encode("idna").decode("ascii")
            except UnicodeError:
                raise bad from None
        if not _NAME.fullmatch(text):
            raise bad
    elif type_ == "email":
        local, at, domain = text.rpartition("@")
        if not at or not local or " " in text or not _NAME.fullmatch(domain.lower()):
            raise bad
        text = f"{local}@{domain.lower()}"
    elif " " in text:  # url
        raise bad
    return text


@runtime_checkable
class ThreatIntelPlatform(Protocol):
    def lookup(self, value: str, *, type: str) -> Sequence[Indicator]:
        """The records, not withdrawn, whose value is exactly ``value`` in the form of ``type``.
        ``ValueError`` for a value that is not one of its type; :class:`TooManyMatches` over
        :data:`MAX_MATCHES`."""

    def changed_since(self, mark: str | None = None, *, limit: int = 500) -> Changes:
        """The next records after ``mark`` (from the start when None), at most ``limit``
        (:data:`MIN_LIMIT` to :data:`MAX_LIMIT`, else ``ValueError``).  Raises
        :class:`InvalidMark`."""

    def export_stix(self, mark: str | None = None, *, limit: int = 500) -> StixExport:
        """:meth:`changed_since` as a STIX 2.1 bundle, each indicator marked with its TLP label
        and a withdrawn one ``revoked``."""
