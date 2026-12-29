# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the provider's API the ``ioc-enrichment`` adapter uses.

Written from the product's public API source (release 6.7.0: the analyzer configuration, the
request for analysis, one job and the list of jobs) and made to behave as an IntelOwl v6.7.0 did
(2026-12-29), with synthetic values: a job whose analyzers all failed is ``failed``, one with some
is ``reported_with_fails``; the kind a job is kept under is read from the observable, not taken
from the request (a domain that is not a plain ASCII name is ``generic``).  It does not copy one
thing: the product answers HTTP 500 to kind ``ip`` with a value that is no address.

It obeys every field of a request: the token, ``observable_name``, ``observable_classification``,
``tlp`` (``CLEAR`` when absent, as the product has it), ``analyzers_requested``,
``connectors_requested`` (those named, and no other, are run), ``scan_mode`` (the default answers
with an earlier job of the same observable), ``page`` and ``page_size``.  As the product does, it
trims the observable, removes ``[``, ``]``, backslashes and newlines, lower-cases a name or a hash,
refuses an address that is not public, drops an analyzer whose maximum is below the job's label or
that does not take the observable's kind, refuses a request left with none, gives the list of jobs
newest first at no more than 100 to a page, and answers 404 past the last page.
:class:`RecordedEnrichment` is the adapter on it with the suite's seeding hooks.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from homelabnext import tlp
from homelabnext.conform.adapters.ioc_enrichment import PlatformEnrichment

from ._loopback import LoopbackAPI

__all__ = ["TOKEN", "RecordedEnrichment", "StandInEnrichment"]

TOKEN = "cd" * 20  # 40 characters, built from a short piece
_TLP = ("CLEAR", "GREEN", "AMBER", "RED")
_PAGE_CAP = 100
_DOMAIN = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")


class StandInEnrichment(LoopbackAPI):
    def __init__(self) -> None:
        super().__init__()
        self.analyzers: dict[str, dict[str, Any]] = {}
        self.connectors: list[str] = []
        self.pivots: list[str] = []
        self.jobs: list[dict[str, Any]] = []
        self.bodies: list[dict[str, Any]] = []
        self.failing: set[str] = set()
        self.silent: set[str] = set()
        self.data: dict[str, Any] = {}
        self.extra: list[str] = []
        self.stalled = self.refusing = self.another = self.short = False
        self.says: str | None = None
        self.page_cap = _PAGE_CAP
        self.on_page = None  # called with the page number before each page of the list

    def _page(self, query: dict[str, str]) -> tuple[int, Any]:
        number = int(query.get("page", 1))
        if self.on_page:
            self.on_page(number)
        size = min(int(query.get("page_size", 10)), self.page_cap)
        rows = [{k: j[k] for k in ("id", "status", "is_sample")} for j in reversed(self.jobs)]
        pages = max(1, -(-len(rows) // size))
        if not 1 <= number <= pages:
            return 404, {"detail": "Invalid page."}
        found = rows[(number - 1) * size : number * size]
        if self.short:
            found = found[:-1]
        return 200, {"count": len(rows), "total_pages": pages, "results": found}

    def answer(self, path: str, query: dict[str, str], headers: Any) -> tuple[int, Any]:
        if headers.get("Authorization") != f"Token {TOKEN}":
            return 401, {"detail": "Invalid token."}
        if path.startswith("/api/analyzer/"):
            name = path.rsplit("/", 1)[-1]
            found = self.analyzers.get(name)
            if found is None:
                return 404, {"detail": "Not found."}
            # the product writes disabled as true for a healthy analyzer: nothing reads it
            return 200, {"name": name, "disabled": True, "maximum_tlp": found["maximum_tlp"]}
        if path == "/api/jobs":
            return self._page(query)
        ident = path.removeprefix("/api/jobs/")
        for job in self.jobs:
            if ident == str(job["id"]):
                if self.another:
                    return 200, {**job, "observable_name": "another.example.com"}
                return 200, job
        return 404, {"detail": "Not found."}

    def answer_post(
        self, path: str, query: dict[str, str], headers: Any, body: Any
    ) -> tuple[int, Any]:
        if headers.get("Authorization") != f"Token {TOKEN}":
            return 401, {"detail": "Invalid token."}
        if path != "/api/analyze_observable":
            return 404, {"detail": "Not found."}
        self.bodies.append(body)
        name = str(body.get("observable_name", "")).strip()
        for gone in ("\\", "[", "]", "\n"):
            name = name.replace(gone, "")
        kind = body.get("observable_classification") or "generic"
        if kind in ("hash", "domain"):
            name = name.lower()
        label = body.get("tlp", "CLEAR")
        requested = body.get("analyzers_requested", [])
        if (
            self.refusing
            or not name
            or label not in _TLP
            or any(a not in self.analyzers for a in requested)
            or (kind == "ip" and _not_public(name))
        ):
            return 400, {"errors": {"detail": f"refused {name}"}}
        running = [
            a
            for a in requested
            if kind in self.analyzers[a]["observable_supported"]
            and self.analyzers[a]["maximum_tlp"] is not None
            and _TLP.index(label) <= _TLP.index(self.analyzers[a]["maximum_tlp"])
        ]
        if not running:
            return 400, {"errors": "No Analyzers and Connectors can be run after filtering"}
        if body.get("scan_mode", 2) == 2:
            for job in reversed(self.jobs):
                if job["observable_name"] == name:
                    return 200, self._accepted(job["id"], running)
        asked = body.get("connectors_requested", [])
        job = self.keep(name, kind, label, running, [c for c in self.connectors if c in asked])
        return 200, self._accepted(job["id"], running)

    def keep(
        self, name: str, kind: str, label: str, running: list[str], connectors: list[str]
    ) -> dict[str, Any]:
        ident = len(self.jobs) + 1
        reported = [a for a in [*running, *self.extra] if a not in self.silent]
        if kind == "domain" and not _DOMAIN.fullmatch(name):
            kind = "generic"
        failed = self.failing & set(running)
        status = "reported_with_fails" if failed else "reported_without_fails"
        if failed and failed == set(running):
            status = "failed"
        job = {
            "id": ident,
            "observable_name": name,
            "observable_classification": kind,
            "tlp": self.says or label,
            "is_sample": False,
            "status": "running" if self.stalled else status,
            "analyzers_to_execute": list(running),
            "connectors_to_execute": connectors,
            "pivots_to_execute": list(self.pivots),
            "pivot_reports": [],
            "analyzer_reports": [] if self.stalled else [self._report(a) for a in reported],
        }
        self.jobs.append(job)
        return job

    @staticmethod
    def _accepted(ident: int, running: list[str]) -> dict[str, Any]:
        return {"job_id": ident, "status": "accepted", "analyzers_running": running}

    def _report(self, name: str) -> dict[str, Any]:
        failed = name in self.failing
        return {
            "name": name,
            "status": "FAILED" if failed else "SUCCESS",
            "report": {} if failed else self.data.get(name, {"seen": False}),
            "errors": ["upstream said no"] if failed else [],
        }


def _not_public(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved


class RecordedEnrichment(PlatformEnrichment):
    """The adapter on a stand-in of its own, with the seeding hooks of the in-memory fake."""

    def __init__(self, **settings: Any) -> None:
        self.api = StandInEnrichment().start()
        settings.setdefault("poll_seconds", 0.05)
        super().__init__(self.api.url, token=lambda: TOKEN, **settings)

    def close(self) -> None:
        self.api.stop()

    def analyzer(self, name: str, kind: str, maximum: str | None) -> None:
        self.api.analyzers[name] = {
            "maximum_tlp": None if maximum is None else maximum.upper(),
            "observable_supported": [kind],
        }
        names = [n for n in self._analyzers.get(kind, ()) if n != name]
        self._analyzers[kind] = (*names, name)

    def declare(self, name: str, label: str) -> None:
        self._labels[name] = tlp.parse(label)

    def ceiling(self, label: str) -> None:
        self._ceiling = tlp.parse(label)

    def fail(self, name: str) -> None:
        self.api.failing.add(name)

    def stall(self) -> None:
        self.api.stalled = True

    def connector(self, name: str) -> None:
        self.api.connectors.append(name)

    def pivot(self, name: str) -> None:
        self.api.pivots.append(name)

    def silent(self, name: str) -> None:
        self.api.silent.add(name)

    def reports(self, name: str, data: Any) -> None:
        self.api.data[name] = data

    def refuses(self) -> None:
        self.api.refusing = True

    def runs_also(self, name: str) -> None:
        self.api.extra.append(name)

    def answers_another(self) -> None:
        self.api.another = True

    def platform_says(self, label: str) -> None:
        self.api.says = label.upper()

    def page_short(self) -> None:
        self.api.short = True

    def foreign(self, observable: str, kind: str, label: str) -> None:
        self.api.keep(observable, kind, label.upper(), ["Foreign_One"], [])

    def told(self) -> list[str]:
        return [b["tlp"].lower() for b in self.api.bodies]

    def connectors_run(self) -> list[str]:
        return [c for j in self.api.jobs for c in j["connectors_to_execute"]]

    def sent(self) -> list[tuple[str, tuple[str, ...]]]:
        return [(b["observable_name"], tuple(b["analyzers_requested"])) for b in self.api.bodies]
