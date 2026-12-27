# SPDX-License-Identifier: Apache-2.0
"""The ``ioc-enrichment`` contract on the product of modules/intelowl, stdlib HTTP.

``make(**config)`` returns a :class:`PlatformEnrichment`, a
:class:`conformance.protocols.ioc_enrichment.IocEnrichment`.  Built from the product's public API
source (release 6.7.0); ``conformance/fakes/ioc_enrichment_api.py`` is the hand-made stand-in of
it.  Four paths are used: one analyzer's configuration, the request for analysis, one job, and
the list of jobs.

**What is asked for** is the ``analyzers`` setting's names for the observable's kind (the product
runs no list the adapter did not send).  Each one's ``maximum_tlp`` is read at every call; the
request names only those that admit the job, with no connector, and asks for a new job, never an
earlier one's answer.  The product knows four labels: a job labelled ``amber+strict`` goes as
``RED``.

A job still running when ``seconds`` is over is left to run.

Settings: ``base_url`` (else ``HNX_ENDPOINT_ENRICHMENT``, the module's one row; never a default),
``credential`` (``secret:<name>``, the API token, read at every request), ``ca_file``,
``server_name``, ``analyzers`` (kind to analyzer names), ``submitter_ceiling`` (``red``),
``declared_tlp`` (``red``), ``analyzer_labels`` (analyzer to declared label), ``poll_seconds``.
"""

from __future__ import annotations

import http.client
import json
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from conformance.protocols.ioc_enrichment import (
    KINDS,
    MAX_EXPORT,
    AboveMaximum,
    EnrichmentError,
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
from homelabnext.conform.adapters._env import optional_credential, resolve
from homelabnext.conform.adapters._pinned import connector

__all__ = ["PlatformEnrichment", "make", "make_recorded"]

#: the product's spelling of a maximum or a job's label -> the lab's
FROM_PLATFORM = {"CLEAR": "clear", "GREEN": "green", "AMBER": "amber", "RED": "red"}
FINISHED = ("reported_without_fails", "reported_with_fails")
BROKEN = ("killed", "failed")
FORCE_NEW_ANALYSIS = 1
MAX_REPLY = 8 * 1024 * 1024
EXPORT_SECONDS = 300
_NAME = re.compile(r"[A-Za-z0-9_]{1,128}")
_SECRET_REF = re.compile(r"secret:[a-z0-9][a-z0-9/_.-]{0,127}")


def _platform_tlp(label: tlp.Label) -> str:
    return "RED" if label is tlp.Label.AMBER_STRICT else label.value.upper()


class PlatformEnrichment:
    """``IocEnrichment`` on one instance of the platform."""

    features = frozenset()

    def __init__(
        self,
        base_url: str,
        *,
        token: Callable[[], str] | None = None,
        ca_file: str | None = None,
        server_name: str | None = None,
        analyzers: Mapping[str, Any] | None = None,
        submitter_ceiling: str = "red",
        declared_tlp: str = "red",
        analyzer_labels: Mapping[str, str] | None = None,
        poll_seconds: float = 2.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._connection, self._prefix, self._shown = connector(
            base_url, credentials=token is not None, ca_file=ca_file, server_name=server_name
        )
        self._token = token
        self._analyzers = _analyzer_lists(analyzers or {})
        self._ceiling = tlp.parse(submitter_ceiling)
        self._declared = tlp.parse(declared_tlp)
        self._labels = {n: tlp.parse(v) for n, v in (analyzer_labels or {}).items()}
        if not 0 < poll_seconds <= 30:
            raise ValueError("poll_seconds is above 0, at most 30")
        self._poll, self._clock, self._sleep = float(poll_seconds), clock, sleep

    def __repr__(self) -> str:
        return f"PlatformEnrichment({self._shown})"

    def close(self) -> None:  # the harness's teardown; nothing is held
        return None

    # -- transport -----------------------------------------------------------------------------
    def _call(
        self, method: str, path: str, deadline: float, body: Any = None, *, missing: bool = False
    ) -> Any:
        """One JSON reply; None for a 404 where ``missing`` allows one."""
        if self._token is None:
            raise EnrichmentError("the platform needs an API token (secret:<name>)")
        word = self._token()
        if not word:
            raise EnrichmentError("no API token")
        left = deadline - self._clock()
        if left <= 0:
            raise TimeoutError
        conn = self._connection(left)
        try:
            headers = {"Authorization": f"Token {word}", "Content-Type": "application/json"}
            data = None if body is None else json.dumps(body).encode()
            conn.request(method, self._prefix + path, body=data, headers=headers)
            reply = conn.getresponse()
            if missing and reply.status == 404:
                return None
            if reply.status != 200:
                raise EnrichmentError(f"the platform answered HTTP {int(reply.status)}")
            raw = bytearray()
            while chunk := reply.read1(65536):
                raw += chunk
                if len(raw) > MAX_REPLY:
                    raise EnrichmentError("a reply of the platform is too large")
                if self._clock() >= deadline:
                    raise TimeoutError
            return json.loads(raw)
        except TimeoutError:
            raise
        except (OSError, http.client.HTTPException):
            raise EnrichmentError("the platform could not be read") from None
        except (ValueError, RecursionError):
            raise EnrichmentError("a reply of the platform is not JSON") from None
        finally:
            conn.close()

    # -- the platform's records ----------------------------------------------------------------
    def _maxima(self, kind: str, deadline: float) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for name in self._analyzers.get(kind, ()):
            doc = self._call("GET", f"/api/analyzer/{name}", deadline, missing=True)
            if doc is None:
                raise EnrichmentError(f"the platform has no analyzer {name}")
            if not isinstance(doc, dict) or doc.get("name") != name:
                raise EnrichmentError("an analyzer's configuration is of an unknown shape")
            maximum = doc.get("maximum_tlp")
            out[name] = FROM_PLATFORM.get(maximum) if isinstance(maximum, str) else None
        return out

    def _reports(self, doc: dict[str, Any], job: tlp.Label) -> tuple[Report, ...]:
        rows = doc.get("analyzer_reports")
        if not isinstance(rows, list) or not rows:
            raise EnrichmentError("a finished job holds no report")
        out = []
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                raise EnrichmentError("a report is of an unknown shape")
            errors = row.get("errors")
            ok = row.get("status") == "SUCCESS"
            label = max(self._labels.get(name, self._declared), job)
            count = len(errors) if isinstance(errors, list) else 0
            out.append(
                Report(name, "ok" if ok else "failed", label.value, row.get("report"), count)
            )
        return tuple(sorted(out, key=lambda r: r.analyzer))

    def _result(self, doc: Any, job_label: tlp.Label | None = None, **more: Any) -> Result:
        """A finished job's record; its label is the platform's, raised to ``job_label``."""
        if not isinstance(doc, dict):
            raise EnrichmentError("a job is of an unknown shape")
        said = doc.get("tlp")
        stated = tlp.read(FROM_PLATFORM.get(said) if isinstance(said, str) else None)
        label = stated if job_label is None else job_label
        ident, observable, kind = (
            doc.get("id"),
            doc.get("observable_name"),
            doc.get("observable_classification"),
        )
        if type(ident) is not int or not isinstance(observable, str) or kind not in KINDS:
            raise EnrichmentError("a job is of an unknown shape")
        reports = self._reports(doc, label)
        worst = max(tlp.parse(r.tlp) for r in reports)
        return Result(ident, observable, kind, label.value, worst.value, reports, **more)

    # -- the contract --------------------------------------------------------------------------
    def analyse(self, observable: str, kind: str, *, tlp: object, seconds: int = 120) -> Result:
        check_bounds(observable, kind, seconds)
        job = job_tlp(tlp, observable, self._ceiling)
        deadline = self._clock() + seconds
        try:
            maxima = self._maxima(kind, deadline)
            names = tlp_egress.analyzers_for(job, maxima)
            if not names:
                raise AboveMaximum(f"no analyzer's maximum admits a job labelled {job}")
            ident, running = self._submit(observable, kind, job, names, deadline)
        except TimeoutError:
            raise EnrichmentError("the platform did not answer in the time given") from None
        try:
            doc = self._wait(ident, deadline)
        except TimeoutError:
            raise JobNotFinished(ident) from None
        result = self._result(
            doc,
            job,
            withheld=tuple(sorted(set(maxima) - set(names))),
            not_run=tuple(sorted(set(names) - running)),
        )
        if result.job != ident or result.observable != observable:
            raise EnrichmentError("the platform answered with another job")
        if not {r.analyzer for r in result.reports} <= set(names):
            raise EnrichmentError("the platform ran an analyzer it was not asked for")
        return result

    def _submit(
        self, observable: str, kind: str, job: tlp.Label, names: list[str], deadline: float
    ) -> tuple[int, set[str]]:
        body = {
            "observable_name": observable,
            "observable_classification": kind,
            "tlp": _platform_tlp(job),
            "analyzers_requested": names,
            "connectors_requested": [],
            "scan_mode": FORCE_NEW_ANALYSIS,
        }
        doc = self._call("POST", "/api/analyze_observable", deadline, body)
        ident = doc.get("job_id") if isinstance(doc, dict) else None
        running = doc.get("analyzers_running") if isinstance(doc, dict) else None
        if type(ident) is not int or not isinstance(running, list):
            raise EnrichmentError("the platform did not say which job it made")
        if not running or not all(isinstance(n, str) and n in names for n in running):
            raise EnrichmentError("the platform runs other analyzers than those asked for")
        return ident, set(running)

    def _wait(self, ident: int, deadline: float) -> dict[str, Any]:
        while True:
            doc = self._call("GET", f"/api/jobs/{ident}", deadline)
            status = doc.get("status") if isinstance(doc, dict) else None
            if status in FINISHED:
                return doc
            if status in BROKEN or not isinstance(status, str):
                raise EnrichmentError(f"job {ident} did not produce a result")
            if self._clock() + self._poll >= deadline:
                raise TimeoutError
            self._sleep(self._poll)

    def export_jsonl(self, *, limit: int = MAX_EXPORT) -> Export:
        """The finished observable jobs the token's account can see (file jobs are left out)."""
        if type(limit) is not int or not 1 <= limit <= MAX_EXPORT:
            raise ValueError(f"limit is 1 to {MAX_EXPORT}")
        deadline = self._clock() + EXPORT_SECONDS
        try:
            doc = self._call("GET", f"/api/jobs?page=1&page_size={limit + 1}", deadline)
            rows = doc.get("results") if isinstance(doc, dict) else doc
            total = doc.get("count") if isinstance(doc, dict) else None
            if not isinstance(rows, list):
                raise EnrichmentError("the list of jobs is of an unknown shape")
            if len(rows) > limit or (type(total) is int and total > limit):
                raise TooMany(f"more than {limit} jobs")
            if type(total) is int and len(rows) < total:
                raise EnrichmentError("the platform answered with a part of its jobs")
            results = []
            for row in rows:
                ident = row.get("id") if isinstance(row, dict) else None
                if type(ident) is not int:
                    raise EnrichmentError("the list of jobs is of an unknown shape")
                if row.get("status") not in FINISHED or row.get("is_sample"):
                    continue
                results.append(self._result(self._call("GET", f"/api/jobs/{ident}", deadline)))
        except TimeoutError:
            raise EnrichmentError("the export did not finish in its time") from None
        return write_jsonl(sorted(results, key=lambda r: r.job))


def _analyzer_lists(given: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    out = {}
    for kind, names in given.items():
        if (
            kind not in KINDS
            or not isinstance(names, (list, tuple))
            or not all(isinstance(n, str) and _NAME.fullmatch(n) for n in names)
        ):
            raise ValueError(f"analyzers maps {', '.join(KINDS)} to lists of analyzer names")
        out[kind] = tuple(dict.fromkeys(names))
    return out


def make(
    config: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    domain: str | None = None,
    **settings: Any,
) -> PlatformEnrichment:
    """A :class:`PlatformEnrichment` from the settings in the module doc (``recorded_fake: true``:
    on a fresh loopback stand-in, for the target file and the tests)."""
    cfg = {**(config or {}), **settings}
    if cfg.pop("recorded_fake", False):
        return make_recorded(**cfg)
    known = {"base_url", "credential", "ca_file", "server_name", "analyzers",
             "submitter_ceiling", "declared_tlp", "analyzer_labels", "poll_seconds"}  # fmt: skip
    unknown = sorted(set(cfg) - known)
    if unknown:
        raise ValueError(f"ioc-enrichment adapter: unknown setting(s) {', '.join(unknown)}")
    base = cfg.pop("base_url", None)
    if not base:
        base = resolve(
            "enrichment",
            resolver=resolver,
            domain=domain,
            env_only=resolver is None and domain is None,
            schemes=("http", "https"),
        ).url
    token = optional_credential(cfg.pop("credential", None), _SECRET_REF)
    return PlatformEnrichment(base, token=token, **cfg)


def make_recorded(**settings: Any) -> PlatformEnrichment:
    """The adapter on a fresh loopback instance of the hand-made API
    (``conformance.fakes.ioc_enrichment_api``), with that stand-in's seeding hooks, stopped when
    the harness closes the subject."""
    try:
        from conformance.fakes.ioc_enrichment_api import RecordedEnrichment
    except ImportError as exc:  # checkout-only: conformance/fakes is not in the wheel
        raise ValueError("the recorded ioc-enrichment fake needs a source checkout") from exc
    return RecordedEnrichment(**settings)
