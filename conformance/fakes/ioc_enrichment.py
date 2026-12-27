# SPDX-License-Identifier: Apache-2.0
"""An in-memory enrichment service, and the defective twins the suite must catch.

The contract only analyses and exports.  A suite needs a platform to set up, so the fake also has
**seeding hooks**, no part of the contract: ``analyzer`` adds or changes one (its kind and the
maximum the platform declares for it), ``connector`` and ``pivot`` configure what else the
platform could run, ``declare`` and ``ceiling`` set the site's declarations, ``foreign`` adds
another client's job, the others (``fail``, ``silent``, ``reports``, ``stall``, ``refuses``,
``runs_also``, ``answers_another``, ``platform_says``, ``page_short``) set what the platform does,
and ``sent``, ``told`` and ``connectors_run`` say what reached it.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from conformance.protocols.ioc_enrichment import (
    MAX_EXPORT,
    AboveMaximum,
    EnrichmentError,
    Export,
    JobNotFinished,
    JobRefused,
    Report,
    Result,
    TooMany,
    check_bounds,
    job_tlp,
    report_tlp,
    sent_form,
    write_jsonl,
)
from homelabnext import tlp, tlp_egress

__all__ = [
    "AnotherJobEnrichment",
    "AnyBoundsEnrichment",
    "AsGivenEnrichment",
    "CachedMaximaEnrichment",
    "CeilingIgnoredEnrichment",
    "ConnectorsEnrichment",
    "DeclaredIgnoredEnrichment",
    "DropsMissingEnrichment",
    "EmptyUnfinishedEnrichment",
    "ExportLoosensEnrichment",
    "ExtraAnalyzerEnrichment",
    "FakeIocEnrichment",
    "ForeignTrustedEnrichment",
    "HiddenFailureEnrichment",
    "LateRefusalEnrichment",
    "MarkersIgnoredEnrichment",
    "NoMaximumOpenEnrichment",
    "PartExportEnrichment",
    "PivotsHiddenEnrichment",
    "PlatformLabelIgnoredEnrichment",
    "RefusalReadsOutageEnrichment",
    "SendsAllEnrichment",
    "TellsClearEnrichment",
    "UnreadableClearEnrichment",
]


class FakeIocEnrichment:
    features = frozenset()

    def __init__(self) -> None:
        self._analyzers: dict[str, tuple[str, str | None]] = {}  # name -> (kind, maximum)
        self._declared: dict[str, str] = {}
        self._ceiling = tlp.Label.RED
        self._failing: set[str] = set()
        self._silent: set[str] = set()
        self._data: dict[str, Any] = {}
        self._connectors: list[str] = []
        self._pivots: list[str] = []
        self._extra: list[str] = []
        self._stalled = self._refusing = self._another = self._short = False
        self._says: tlp.Label | None = None
        self._asked: list[tuple[str, tuple[str, ...]]] = []
        self._told: list[str] = []
        self._ran_connectors: list[str] = []
        self._jobs: list[dict[str, Any]] = []  # what the platform keeps

    # -- seeding hooks ---------------------------------------------------------------------
    def analyzer(self, name: str, kind: str, maximum: str | None) -> None:
        self._analyzers[name] = (kind, maximum)

    def connector(self, name: str) -> None:
        self._connectors.append(name)

    def pivot(self, name: str) -> None:
        self._pivots.append(name)

    def declare(self, name: str, label: str) -> None:
        self._declared[name] = tlp.parse(label).value

    def ceiling(self, label: str) -> None:
        self._ceiling = tlp.parse(label)

    def fail(self, name: str) -> None:
        self._failing.add(name)

    def silent(self, name: str) -> None:
        self._silent.add(name)

    def reports(self, name: str, data: Any) -> None:
        self._data[name] = data

    def stall(self) -> None:
        self._stalled = True

    def refuses(self) -> None:
        self._refusing = True

    def runs_also(self, name: str) -> None:
        self._extra.append(name)

    def answers_another(self) -> None:
        self._another = True

    def platform_says(self, label: str) -> None:
        self._says = tlp.parse(label)

    def page_short(self) -> None:
        self._short = True

    def foreign(self, observable: str, kind: str, label: str) -> None:
        self._keep(observable, kind, tlp.parse(label), ["Foreign_One"])

    def sent(self) -> list[tuple[str, tuple[str, ...]]]:
        """``(observable, analyzer names)`` of every request for analysis."""
        return list(self._asked)

    def told(self) -> list[str]:
        return list(self._told)

    def connectors_run(self) -> list[str]:
        return list(self._ran_connectors)

    def close(self) -> None:
        return None

    # -- the platform ----------------------------------------------------------------------
    def _keep(self, observable: str, kind: str, label: tlp.Label, ran: list[str]) -> dict[str, Any]:
        raw = {
            n: ("failed" if n in self._failing else "ok", self._data.get(n, {"seen": False}))
            for n in [*ran, *self._extra]
            if n not in self._silent
        }
        job = {
            "id": len(self._jobs) + 1,
            "observable": observable,
            "kind": kind,
            "tlp": (self._says or label).value,
            "ran": list(ran),
            "reports": raw,
            "pivots": tuple(self._pivots),
        }
        self._jobs.append(job)
        return job

    def _maxima(self, kind: str) -> dict[str, str | None]:
        return {n: m for n, (k, m) in self._analyzers.items() if k == kind}

    def _job(self, claimed: object, observable: str, sent: str) -> tlp.Label:
        return job_tlp(claimed, (observable, sent), self._ceiling)

    def _admit(self, job: tlp.Label, maxima: dict[str, str | None]) -> list[str]:
        return tlp_egress.analyzers_for(job, maxima)

    def _tell(self, job: tlp.Label) -> tlp.Label:
        """The label the platform is told: it knows no ``amber+strict``."""
        return tlp.Label.RED if job is tlp.Label.AMBER_STRICT else job

    def _connectors_for(self) -> list[str]:
        return []

    def _ask(self, observable: str, names: list[str]) -> None:
        self._asked.append((observable, tuple(names)))

    def _refused(self) -> None:
        raise JobRefused("the platform refused the job")

    def _refuse(self, observable: str) -> None:
        raise AboveMaximum("no analyzer's maximum admits the job")

    def _unfinished(self, record: dict[str, Any], job: tlp.Label) -> Result:
        raise JobNotFinished(record["id"])

    def _check_job(self, record: dict[str, Any], sent: str) -> None:
        if record["observable"] != sent:
            raise EnrichmentError("the platform answered with another job")

    def _check_ran(self, record: dict[str, Any], names: list[str]) -> None:
        if not set(record["reports"]) <= set(names):
            raise EnrichmentError("the platform ran an analyzer it was not asked for")

    # -- what a record reads as ------------------------------------------------------------
    def _stated(self, record: dict[str, Any]) -> tlp.Label:
        return job_tlp(record["tlp"], record["observable"], self._ceiling)

    def _label(self, name: str, job: tlp.Label, data: Any) -> str:
        return report_tlp(tlp.parse(self._declared.get(name, "red")), job, data).value

    def _report(self, name: str, job: tlp.Label, record: dict[str, Any]) -> Report:
        status, data = record["reports"].get(name, ("failed", None))
        errors = int(name in record["reports"] and status == "failed")
        return Report(name, status, self._label(name, job, data), data, errors)

    def _result(self, record: dict[str, Any], job: tlp.Label, **more: Any) -> Result:
        names = sorted(set(record["ran"]) | set(record["reports"]))
        reports = tuple(self._report(n, job, record) for n in names)
        return Result(
            record["id"],
            record["observable"],
            record["kind"],
            job.value,
            max((r.tlp for r in reports), key=_rank),
            reports,
            pivots=record["pivots"],
            **more,
        )

    # -- the contract ----------------------------------------------------------------------
    def _check(self, observable: str, kind: str, seconds: int) -> None:
        check_bounds(observable, kind, seconds)

    def _form(self, observable: str, kind: str) -> str:
        return sent_form(observable, kind)

    def analyse(self, observable: str, kind: str, *, tlp: object, seconds: int = 120) -> Result:
        self._check(observable, kind, seconds)
        sent = self._form(observable, kind)
        job = self._job(tlp, observable, sent)
        maxima = self._maxima(kind)
        names = self._admit(job, maxima)
        if not names:
            self._refuse(sent)
        self._ask(sent, names)
        if self._refusing:
            self._refused()
        self._told.append(self._tell(job).value)
        self._ran_connectors += self._connectors_for()
        record = self._keep(sent, kind, self._tell(job), names)
        if self._another:
            record = {**record, "observable": "another.example.com"}
        if self._stalled:
            return self._unfinished(record, job)
        self._check_job(record, sent)
        self._check_ran(record, names)
        return self._result(
            record, self._floor(record, job), withheld=tuple(sorted(set(maxima) - set(names)))
        )

    def _floor(self, record: dict[str, Any], job: tlp.Label) -> tlp.Label:
        return max(job, self._stated(record))

    def _listed(self) -> list[dict[str, Any]]:
        if self._short and self._jobs:
            raise EnrichmentError("the platform answered with a part of its jobs")
        return self._jobs

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        if type(limit) is not int or not 1 <= limit <= MAX_EXPORT:
            raise ValueError(f"limit is 1 to {MAX_EXPORT}")
        jobs = self._listed()
        if len(jobs) > limit:
            raise TooMany("more jobs than the limit")
        return write_jsonl([self._result(j, self._stated(j)) for j in jobs])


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
    """Labels a call by the caller's word alone."""

    def _job(self, claimed, observable, sent):
        return job_tlp(claimed, (observable, sent), tlp.Label.CLEAR)


class UnreadableClearEnrichment(FakeIocEnrichment):
    """Reads an unreadable label as ``clear``."""

    def _job(self, claimed, observable, sent):
        known = claimed in tlp.LABELS
        return super()._job(claimed if known else "clear", observable, sent)


class CachedMaximaEnrichment(FakeIocEnrichment):
    """Keeps the maxima it first read."""

    def _maxima(self, kind):
        kept = self.__dict__.setdefault("_kept", {})
        if kind not in kept:
            kept[kind] = super()._maxima(kind)
        return kept[kind]


class DeclaredIgnoredEnrichment(FakeIocEnrichment):
    """Labels a report without its analyzer's declaration."""

    def _label(self, name, job, data):
        return report_tlp(tlp.Label.CLEAR, job, data).value


class MarkersIgnoredEnrichment(FakeIocEnrichment):
    """Labels a report without reading it."""

    def _label(self, name, job, data):
        return super()._label(name, job, None)


class PlatformLabelIgnoredEnrichment(FakeIocEnrichment):
    """Answers with the call's label whatever the platform says of the job."""

    def _floor(self, record, job):
        return job


class ForeignTrustedEnrichment(FakeIocEnrichment):
    """Exports a job under the label the platform holds, as it stands."""

    def _stated(self, record):
        return tlp.parse(record["tlp"])


class TellsClearEnrichment(FakeIocEnrichment):
    """Tells the platform every job is ``clear``."""

    def _tell(self, job):
        return tlp.Label.CLEAR


class ConnectorsEnrichment(FakeIocEnrichment):
    def _connectors_for(self):
        return list(self._connectors)


class AsGivenEnrichment(FakeIocEnrichment):
    """Sends an observable as given, not as the platform will keep it."""

    def _form(self, observable, kind):
        return observable


class AnotherJobEnrichment(FakeIocEnrichment):
    def _check_job(self, record, sent):
        return None


class ExtraAnalyzerEnrichment(FakeIocEnrichment):
    def _check_ran(self, record, names):
        return None


class RefusalReadsOutageEnrichment(FakeIocEnrichment):
    def _refused(self):
        raise EnrichmentError("the platform could not be read")


class HiddenFailureEnrichment(FakeIocEnrichment):
    def _report(self, name, job, record):
        out = super()._report(name, job, record)
        return replace(out, status="ok", errors=0) if name in record["reports"] else out


class DropsMissingEnrichment(FakeIocEnrichment):
    """Leaves out an analyzer that ran and left no report."""

    def _result(self, record, job, **more):
        return super()._result({**record, "ran": []}, job, **more)


class PivotsHiddenEnrichment(FakeIocEnrichment):
    def _result(self, record, job, **more):
        return super()._result({**record, "pivots": ()}, job, **more)


class EmptyUnfinishedEnrichment(FakeIocEnrichment):
    """Answers an unfinished job with an empty result."""

    def _unfinished(self, record, job):
        return replace(self._result(record, job), reports=())


class AnyBoundsEnrichment(FakeIocEnrichment):
    def _check(self, observable, kind, seconds):
        return None


class ExportLoosensEnrichment(FakeIocEnrichment):
    """Exports every line ``clear``."""

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        out = super().export_jsonl(limit=limit)
        return Export(out.text.replace('"tlp": "red"', '"tlp": "clear"'), out.records)


class PartExportEnrichment(FakeIocEnrichment):
    """Exports whatever part of the list it was given."""

    def _listed(self):
        return self._jobs[:-1] if self._short else self._jobs
