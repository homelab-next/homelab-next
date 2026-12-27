# SPDX-License-Identifier: Apache-2.0
"""Contract for ``cti-graph``: a threat-intelligence graph is queried, never written.

Two operations (ADR-0049 decision 6): run a bounded query, and export what a query returns as
STIX 2.1.

**A query** is text in the platform's own query language.  A provider asks the platform to run it
read-only on every call, and does not send it (:class:`ReadOnlyUnconfirmed`) unless the platform
has, in the same call, shown that it enforces that.  A query that would write, or that the
platform cannot read, raises :class:`QueryRefused`: never an empty answer.

**Bounds.**  ``rows`` is 1 to :data:`MAX_ROWS`, ``seconds`` 1 to :data:`MAX_SECONDS`, the text at
most :data:`MAX_QUERY` characters; anything else is a ``ValueError`` and nothing is sent.  An
answer is also bounded in bytes by the provider (:data:`MAX_BYTES` at most).  ``seconds`` bounds
the whole call, whatever it takes to show read-only included.  An answer that a bound ended early
says which in ``cut``.  A node is in an answer once; one whose value is longer than
:data:`MAX_VALUE` is not in it and is counted in ``left_out``.  With ``cut`` None and ``left_out``
0 it is the whole answer.  A reply that fails or stops before its end, whatever it had already
given, raises :class:`CtiGraphError`.

**Labels** are those the platform says at the time of the call.  A node's ``tlp`` is the source's
declared label (``red`` unless the site declares otherwise); a label the node carries counts only
when it is stricter, or looser where the declaration honours item labels, and a sighted node is
``red`` (ADR-0033 decisions 3 and 4).

**The export** holds the nodes of the answer that are indicators, each marked with its label, and
counts the others in ``skipped``; it carries the answer's ``cut`` and ``left_out``.

What comes back is untrusted text, bounded in size and count, and no query, value or reply text is
put in an error.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from homelabnext import stix

__all__ = [
    "CUTS",
    "MAX_BYTES",
    "MAX_QUERY",
    "MAX_ROWS",
    "MAX_SECONDS",
    "MAX_VALUE",
    "Answer",
    "CtiGraph",
    "CtiGraphError",
    "GraphExport",
    "Node",
    "QueryRefused",
    "ReadOnlyUnconfirmed",
    "check_bounds",
    "export_of",
]

MAX_ROWS = 1000
MAX_SECONDS = 60
MAX_QUERY = 4096
MAX_BYTES = 8 * 1024 * 1024
MAX_VALUE = 2048
#: what ``cut`` may say
CUTS = ("rows", "bytes", "time")


class CtiGraphError(Exception):
    """The graph could not be read; the text holds no query, value or reply text."""


class QueryRefused(CtiGraphError):
    """The platform would not run the query: it writes, or it cannot be read."""


class ReadOnlyUnconfirmed(CtiGraphError):
    """The platform did not show that it enforces read-only, so the query was not sent."""


@dataclass(frozen=True)
class Node:
    id: str  # stable for one node of the platform
    form: str  # the platform's own kind of node
    value: str
    type: str | None  # the indicator type (as in threat-intel), None for any other node
    changed: int  # when the platform made the node, unix seconds (0: not said)
    tlp: str  # a canonical TLP label
    deleted: bool = False


@dataclass(frozen=True)
class Answer:
    nodes: tuple[Node, ...]
    cut: str | None = None  # one of CUTS; None: no bound ended it
    left_out: int = 0  # nodes too long to hold


@dataclass(frozen=True)
class GraphExport:
    bundle: dict[str, Any]  # a STIX 2.1 bundle: indicator objects and their TLP markings
    cut: str | None = None
    skipped: int = 0  # nodes of the answer that are not indicators
    left_out: int = 0  # as in the answer


def check_bounds(text: object, rows: object, seconds: object) -> None:
    """``ValueError`` (which does not quote ``text``) for a call outside the contract's bounds."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_QUERY:
        raise ValueError(f"a query is 1 to {MAX_QUERY} characters of text")
    if type(rows) is not int or not 1 <= rows <= MAX_ROWS:
        raise ValueError(f"rows is 1 to {MAX_ROWS}")
    if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
        raise ValueError(f"seconds is 1 to {MAX_SECONDS}")


def export_of(answer: Answer) -> GraphExport:
    """The export of one answer: its indicator nodes, the others counted."""
    records = [n for n in answer.nodes if n.type]
    skipped = len(answer.nodes) - len(records)
    return GraphExport(stix.indicator_bundle(records), answer.cut, skipped, answer.left_out)


@runtime_checkable
class CtiGraph(Protocol):
    def query(self, text: str, *, rows: int = 100, seconds: int = 30) -> Answer:
        """The nodes ``text`` yields, at most ``rows``.  Raises :class:`QueryRefused`,
        :class:`ReadOnlyUnconfirmed`, :class:`CtiGraphError`, ``ValueError``."""

    def export_stix(self, text: str, *, rows: int = 100, seconds: int = 30) -> GraphExport:
        """:meth:`query` as a STIX 2.1 bundle of its indicator nodes."""
