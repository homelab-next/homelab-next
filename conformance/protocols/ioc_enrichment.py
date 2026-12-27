# SPDX-License-Identifier: Apache-2.0
"""Contract for ``ioc-enrichment``: one observable is analysed at a TLP label, or not sent.

Two operations (ADR-0049 decision 6): analyse one observable, and export past results as JSON
lines.

**The observable** goes as the platform will read it (:func:`sent_form`): spaces at the ends off,
and lower case for a ``hash`` or a ``domain``.  One holding ``[``, ``]`` or a backslash, which the
platform would remove, is a ``ValueError`` and nothing is sent.

**The job's label** is the strictest of the caller's ``tlp`` (an unreadable one is ``red``), any
TLP marker inside the observable, as given and as sent, and the submitting component's own ceiling
(ADR-0033 decision 13; ``red`` unless the site declares otherwise).  The caller says ``red`` for an
observable the lab has sighted (decision 4).  The platform is told a label no looser than that one.

**Analyzers.**  Each declares on the platform the highest label it may receive, read at every
call.  Only those whose maximum admits the job are asked for; one with no maximum is asked
nothing.  The others are named in ``withheld``; one the platform would not run is named in
``not_run``.  When none admits the job the call raises :class:`AboveMaximum` and no request for
analysis leaves.  No connector is asked for.  A platform may start follow-up jobs of its own
(pivots): those it tells of are named in ``pivots``, and no rule here covers what they send.

**A result** is what a finished job holds.  A request the platform refuses raises
:class:`JobRefused`.  A job that does not finish within ``seconds`` raises
:class:`JobNotFinished`; one that failed, that is not the job asked for, or in which an analyzer
ran that was not asked for, raises :class:`EnrichmentError`.  Neither is ever an empty result.  A
report that failed says so in its ``status``, and an analyzer that ran and left no report has a
failed one.

**Labels.**  A job's label in a result is the strictest of what the platform says it is, the
TLP markers in its observable and the submitter's ceiling, and for :meth:`IocEnrichment.analyse`
the label of the call: never looser than any.  A report's ``tlp`` is the strictest of its
analyzer's declared label (``red`` unless the site declares otherwise), the job's label and every
TLP marker and every ``tlp`` field in its data (a field that cannot be read, and data too large or
deep to scan, is ``red``); the result's is the strictest of its reports'.

**The export** is one JSON object per line, a finished job each, labelled the same way from what
the platform says now.  :func:`read_jsonl` reads it back.  It is whole or it raises: more jobs
than ``limit`` is :class:`TooMany`, and a list that came in part, or kept changing while it was
read, is :class:`EnrichmentError`.  ``withheld`` and ``not_run`` are not kept by the platform and
are empty there.

What comes back is untrusted data, bounded in size, and no observable or reply text is put in an
error.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any, Protocol, runtime_checkable

from homelabnext import tlp, tlp_egress

__all__ = [
    "KINDS",
    "MAX_EXPORT",
    "MAX_OBSERVABLE",
    "MAX_SCAN",
    "MAX_SECONDS",
    "AboveMaximum",
    "EnrichmentError",
    "Export",
    "IocEnrichment",
    "JobNotFinished",
    "JobRefused",
    "Report",
    "Result",
    "TooMany",
    "check_bounds",
    "job_tlp",
    "read_jsonl",
    "report_tlp",
    "sent_form",
    "write_jsonl",
]

KINDS = ("ip", "url", "domain", "hash", "generic")
MAX_OBSERVABLE = 2048
MAX_SECONDS = 600
MAX_EXPORT = 1000
#: a report whose data is longer than this, as JSON, is not scanned and is ``red``
MAX_SCAN = 1024 * 1024
#: what the platform removes from an observable wherever it stands (a newline is not printable)
_REMOVED = frozenset("[]\\")


class EnrichmentError(Exception):
    """The lookup gave no result; the text holds no observable or reply text."""


class AboveMaximum(EnrichmentError):
    """No analyzer's maximum admits the job's label; nothing was asked for."""


class JobRefused(EnrichmentError):
    """The platform refused the request for analysis (it takes no private address, say)."""


class JobNotFinished(EnrichmentError):
    """The job did not finish in the time given; ``job`` is its id on the platform."""

    def __init__(self, job: int) -> None:
        super().__init__(f"job {job} did not finish in the time given")
        self.job = job


class TooMany(EnrichmentError):
    """More jobs than the export may hold."""


@dataclass(frozen=True)
class Report:
    analyzer: str
    status: str  # "ok" or "failed"
    tlp: str
    data: Any  # what the analyzer said: untrusted JSON
    errors: int = 0  # how many errors it reported (their text is not kept)


@dataclass(frozen=True)
class Result:
    job: int
    observable: str
    kind: str
    job_tlp: str
    tlp: str
    reports: tuple[Report, ...]
    withheld: tuple[str, ...] = ()
    not_run: tuple[str, ...] = ()
    pivots: tuple[str, ...] = ()  # follow-up jobs the platform says it starts from this one


@dataclass(frozen=True)
class Export:
    text: str
    records: int


def job_tlp(claimed: object, observable: object, ceiling: tlp.Label) -> tlp.Label:
    """The label of a lookup of ``observable`` (text, or its spellings) that is said to be
    ``claimed``."""
    label = tlp_egress.egress_label(claimed, recorded=tlp_egress.NO_RECORD, body=observable)
    return tlp_egress.job_label([label], ceiling)


def _fields(data: object) -> list[tlp.Label]:
    """What the fields named ``tlp`` in ``data`` say (``{"tlp": "red"}`` is no marker in text)."""
    if isinstance(data, dict):
        said = [
            tlp.read(v if isinstance(v, str) else None)
            for k, held in data.items()
            if k.strip().lower() == "tlp"
            for v in (held if isinstance(held, list) else [held])
            if not isinstance(v, (dict, list))
        ]
        return said + [label for v in data.values() for label in _fields(v)]
    return [label for v in data for label in _fields(v)] if isinstance(data, list) else []


def report_tlp(declared: tlp.Label, job: tlp.Label, data: object) -> tlp.Label:
    """The label of one report: ``declared``, ``job``, every TLP marker in ``data`` and every
    field of it named ``tlp`` (one that cannot be read is ``red``)."""
    try:
        if len(json.dumps(data)) > MAX_SCAN:
            return tlp.Label.RED
        return max([declared, job, *tlp.markers(data), *_fields(data)])
    except (TypeError, ValueError, RecursionError):
        return tlp.Label.RED


def sent_form(observable: str, kind: str) -> str:
    """``observable`` as the platform will keep it."""
    text = observable.strip()
    return text.lower() if kind in ("hash", "domain") else text


def check_bounds(observable: object, kind: object, seconds: object) -> None:
    """``ValueError`` (which does not quote the observable) for a call outside the bounds."""
    if (
        not isinstance(observable, str)
        or not observable.strip()
        or len(observable) > MAX_OBSERVABLE
        or not observable.isprintable()
        or _REMOVED & set(observable)
    ):
        raise ValueError(
            f"an observable is 1 to {MAX_OBSERVABLE} printable characters, without [ ] or \\"
        )
    if kind not in KINDS:
        raise ValueError(f"kind is one of {', '.join(KINDS)}")
    if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
        raise ValueError(f"seconds is 1 to {MAX_SECONDS}")


def write_jsonl(results: Sequence[Result]) -> Export:
    lines = [json.dumps(asdict(r), sort_keys=True) + "\n" for r in results]
    return Export("".join(lines), len(lines))


def read_jsonl(text: str) -> list[Result]:
    """The results of an export; ``ValueError`` for a line that is not one."""
    out = []
    for line in text.split("\n"):
        if not line:
            continue
        try:
            row = json.loads(line)
            row["reports"] = tuple(Report(**r) for r in row["reports"])
            for key in ("withheld", "not_run", "pivots"):
                row[key] = tuple(row[key])
            out.append(Result(**row))
        except (TypeError, KeyError, ValueError):
            raise ValueError("not an ioc-enrichment export line") from None
    return out


@runtime_checkable
class IocEnrichment(Protocol):
    def analyse(self, observable: str, kind: str, *, tlp: object, seconds: int = 120) -> Result:
        """Raises :class:`AboveMaximum`, :class:`JobRefused`, :class:`JobNotFinished`,
        :class:`EnrichmentError`, ``ValueError``."""

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        """The finished jobs, one JSON line each.  Raises :class:`TooMany`,
        :class:`EnrichmentError`, ``ValueError``."""
