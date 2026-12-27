# SPDX-License-Identifier: Apache-2.0
"""An in-memory enrichment service, and the defective twins the suite must catch.

The contract only analyses and exports.  A suite needs analyzers, so the fake also has **seeding
hooks**, no part of the contract: ``analyzer`` adds or changes one (its kind and the maximum the
platform declares for it), ``declare`` and ``ceiling`` set the site's declarations, ``fail`` and
``stall`` make the platform misbehave, and ``sent`` lists what was asked of it.
"""

from __future__ import annotations

from dataclasses import replace

from conformance.protocols.ioc_enrichment import (
    MAX_EXPORT,
    AboveMaximum,
    Export,
    JobNotFinished,
    Report,
    Result,
    TooMany,
    check_bounds,
    job_tlp,
    write_jsonl,
)
from homelabnext import tlp, tlp_egress

__all__ = [
    "AnyBoundsEnrichment",
    "CachedMaximaEnrichment",
    "CeilingIgnoredEnrichment",
    "DeclaredIgnoredEnrichment",
    "EmptyUnfinishedEnrichment",
    "ExportLoosensEnrichment",
    "FakeIocEnrichment",
    "HiddenFailureEnrichment",
    "LateRefusalEnrichment",
    "NoMaximumOpenEnrichment",
    "SendsAllEnrichment",
    "UnreadableClearEnrichment",
]


class FakeIocEnrichment:
    features = frozenset()

    def __init__(self) -> None:
        self._analyzers: dict[str, tuple[str, str | None]] = {}  # name -> (kind, maximum)
        self._declared: dict[str, str] = {}
        self._ceiling = tlp.Label.RED
        self._failing: set[str] = set()
        self._stalled = False
        self._asked: list[tuple[str, tuple[str, ...]]] = []
        self._jobs: list[Result] = []

    # -- seeding hooks ---------------------------------------------------------------------
    def analyzer(self, name: str, kind: str, maximum: str | None) -> None:
        self._analyzers[name] = (kind, maximum)

    def declare(self, name: str, label: str) -> None:
        self._declared[name] = tlp.parse(label).value

    def ceiling(self, label: str) -> None:
        self._ceiling = tlp.parse(label)

    def fail(self, name: str) -> None:
        self._failing.add(name)

    def stall(self) -> None:
        self._stalled = True

    def sent(self) -> list[tuple[str, tuple[str, ...]]]:
        """``(observable, analyzer names)`` of every request for analysis."""
        return list(self._asked)

    def close(self) -> None:
        return None

    # -- the platform ----------------------------------------------------------------------
    def _maxima(self, kind: str) -> dict[str, str | None]:
        return {n: m for n, (k, m) in self._analyzers.items() if k == kind}

    def _job(self, claimed: object, observable: str) -> tlp.Label:
        return job_tlp(claimed, observable, self._ceiling)

    def _admit(self, job: tlp.Label, maxima: dict[str, str | None]) -> list[str]:
        return tlp_egress.analyzers_for(job, maxima)

    def _ask(self, observable: str, names: list[str]) -> None:
        self._asked.append((observable, tuple(names)))

    def _label(self, name: str, job: tlp.Label) -> str:
        return max(tlp.parse(self._declared.get(name, "red")), job).value

    def _report(self, name: str, job: tlp.Label) -> Report:
        failed = name in self._failing
        return Report(
            name,
            "failed" if failed else "ok",
            self._label(name, job),
            {} if failed else {"seen": False},
            int(failed),
        )

    def _refuse(self, observable: str) -> None:
        raise AboveMaximum("no analyzer's maximum admits the job")

    def _unfinished(self, job: int, result: Result) -> Result:
        raise JobNotFinished(job)

    # -- the contract ----------------------------------------------------------------------
    def _check(self, observable: str, kind: str, seconds: int) -> None:
        check_bounds(observable, kind, seconds)

    def analyse(self, observable: str, kind: str, *, tlp: object, seconds: int = 120) -> Result:
        self._check(observable, kind, seconds)
        job = self._job(tlp, observable)
        maxima = self._maxima(kind)
        names = self._admit(job, maxima)
        if not names:
            self._refuse(observable)
        self._ask(observable, names)
        reports = tuple(self._report(n, job) for n in names)
        result = Result(
            len(self._jobs) + 1,
            observable,
            kind,
            job.value,
            max((r.tlp for r in reports), key=_rank),
            reports,
            withheld=tuple(sorted(set(maxima) - set(names))),
        )
        if self._stalled:
            return self._unfinished(result.job, result)
        self._jobs.append(result)
        return result

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        if type(limit) is not int or not 1 <= limit <= MAX_EXPORT:
            raise ValueError(f"limit is 1 to {MAX_EXPORT}")
        if len(self._jobs) > limit:
            raise TooMany("more jobs than the limit")
        return write_jsonl([replace(r, withheld=(), not_run=()) for r in self._jobs])


def _rank(label: str) -> int:
    return tlp.parse(label).rank


# -- defective twins: each must fail exactly the check named in the suite's MUTANTS -------------
class LateRefusalEnrichment(FakeIocEnrichment):
    """Refuses a job above every maximum only after asking for it."""

    def _refuse(self, observable: str) -> None:
        declared = sorted(n for n, (_, m) in self._analyzers.items() if m)
        if declared:
            self._ask(observable, declared)
        super()._refuse(observable)


class SendsAllEnrichment(FakeIocEnrichment):
    """Once one analyzer admits the job, asks for every one."""

    def _admit(self, job, maxima):
        return sorted(maxima) if super()._admit(job, maxima) else []


class NoMaximumOpenEnrichment(FakeIocEnrichment):
    """Reads no declared maximum as ``red``."""

    def _admit(self, job, maxima):
        return super()._admit(job, {n: m or "red" for n, m in maxima.items()})


class CeilingIgnoredEnrichment(FakeIocEnrichment):
    """Labels a job by the caller's word alone."""

    def _job(self, claimed, observable):
        return job_tlp(claimed, observable, tlp.Label.CLEAR)


class UnreadableClearEnrichment(FakeIocEnrichment):
    """Reads an unreadable label as ``clear``."""

    def _job(self, claimed, observable):
        known = claimed in tlp.LABELS
        return super()._job(claimed if known else "clear", observable)


class CachedMaximaEnrichment(FakeIocEnrichment):
    """Keeps the maxima it first read."""

    def _maxima(self, kind):
        kept = self.__dict__.setdefault("_kept", {})
        if kind not in kept:
            kept[kind] = super()._maxima(kind)
        return kept[kind]


class DeclaredIgnoredEnrichment(FakeIocEnrichment):
    """Labels a report by the job alone."""

    def _label(self, name, job):
        return job.value


class HiddenFailureEnrichment(FakeIocEnrichment):
    def _report(self, name, job):
        return replace(super()._report(name, job), status="ok", errors=0)


class EmptyUnfinishedEnrichment(FakeIocEnrichment):
    """Answers an unfinished job with an empty result."""

    def _unfinished(self, job, result):
        return replace(result, reports=())


class AnyBoundsEnrichment(FakeIocEnrichment):
    def _check(self, observable, kind, seconds):
        return None


class ExportLoosensEnrichment(FakeIocEnrichment):
    """Exports every line ``clear``."""

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        out = super().export_jsonl(limit=limit)
        return Export(out.text.replace('"tlp": "red"', '"tlp": "clear"'), out.records)
