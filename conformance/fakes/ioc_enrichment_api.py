# SPDX-License-Identifier: Apache-2.0
"""A loopback stand-in for the part of the provider's API the ``ioc-enrichment`` adapter uses.

Made by hand from the product's public API source (release 6.7.0: the analyzer configuration, the
request for analysis, one job and the list of jobs), with synthetic values; nothing was recorded
from an instance.

It obeys every field of a request: the token, ``observable_name``, ``observable_classification``,
``tlp`` (``CLEAR`` when absent, as the product has it), ``analyzers_requested``,
``connectors_requested``, ``scan_mode`` (the default answers with an earlier job of the same
observable), ``page`` and ``page_size``.  As the product does, it drops an analyzer whose maximum
is below the job's label or that does not take the observable's kind, and refuses a request left
with none.  :class:`RecordedEnrichment` is the adapter on it with the suite's seeding hooks.
"""

from __future__ import annotations

from typing import Any

from homelabnext import tlp
from homelabnext.conform.adapters.ioc_enrichment import PlatformEnrichment

from ._loopback import LoopbackAPI

__all__ = ["TOKEN", "RecordedEnrichment", "StandInEnrichment"]

TOKEN = "cd" * 20  # 40 characters, built from a short piece
_TLP = ("CLEAR", "GREEN", "AMBER", "RED")


class StandInEnrichment(LoopbackAPI):
    def __init__(self) -> None:
        super().__init__()
        self.analyzers: dict[str, dict[str, Any]] = {}
        self.jobs: list[dict[str, Any]] = []
        self.bodies: list[dict[str, Any]] = []
        self.failing: set[str] = set()
        self.stalled = False
        self.page_cap = 10_000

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
            size = min(int(query.get("page_size", 10)), self.page_cap)
            start = (int(query.get("page", 1)) - 1) * size
            rows = [{k: j[k] for k in ("id", "status", "is_sample")} for j in reversed(self.jobs)]
            return 200, {"count": len(rows), "results": rows[start : start + size]}
        ident = path.removeprefix("/api/jobs/")
        for job in self.jobs:
            if ident == str(job["id"]):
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
        name = body.get("observable_name")
        kind = body.get("observable_classification") or "generic"
        label = body.get("tlp", "CLEAR")
        requested = body.get("analyzers_requested", [])
        if not name or label not in _TLP or any(a not in self.analyzers for a in requested):
            return 400, {"errors": "invalid"}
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
        ident = len(self.jobs) + 1
        self.jobs.append(
            {
                "id": ident,
                "observable_name": name,
                "observable_classification": kind,
                "tlp": label,
                "is_sample": False,
                "status": "running" if self.stalled else "reported_without_fails",
                "connectors_requested": body.get("connectors_requested", []),
                "analyzer_reports": [] if self.stalled else [self._report(a) for a in running],
            }
        )
        return 200, self._accepted(ident, running)

    @staticmethod
    def _accepted(ident: int, running: list[str]) -> dict[str, Any]:
        return {"job_id": ident, "status": "accepted", "analyzers_running": running}

    def _report(self, name: str) -> dict[str, Any]:
        failed = name in self.failing
        return {
            "name": name,
            "status": "FAILED" if failed else "SUCCESS",
            "report": {} if failed else {"seen": False},
            "errors": ["upstream said no"] if failed else [],
        }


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

    def sent(self) -> list[tuple[str, tuple[str, ...]]]:
        return [(b["observable_name"], tuple(b["analyzers_requested"])) for b in self.api.bodies]
