# SPDX-License-Identifier: Apache-2.0
"""The records, through the readers the repository already has: the gateway's usage log
(:class:`~homelabnext.conform.adapters.gateway_usage.UsageReader`), the broker's audit files
(:func:`~homelabnext.broker.gate.read_audit`), the controller's job API with a ``read`` token,
and the lake client. Nothing here holds an admin key or a database right."""

from __future__ import annotations

import hashlib
import os
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from typing import Any

from homelabnext._http import check_plaintext, credential_opener
from homelabnext._yaml import safe_load
from homelabnext.broker import gate
from homelabnext.conform.adapters._turn_source import fetch_json
from homelabnext.conform.adapters.gateway_usage import DEFAULT_KEY, UsageReader
from homelabnext.conform.adapters.lake import make_insert_lake, make_lake
from homelabnext.lake.ceiling import RedGrant, raw_query
from homelabnext.lake.tables import load_schemas
from homelabnext.registry.model import secret_env_name

from .judge import Snapshot
from .settings import Settings, SettingsError
from .spans import when

__all__ = ["NotMeasured", "Sources", "open_lake"]

_GRANT = RedGrant(
    "agent-ops", "ids, kinds, names, times and counts of its own table; a span holds no text"
)

NAMESPACE = "agent_ops"
JOB_PAGE = 500  # the controller's store.MaxListLimit
JOB_PAGES = 200
#: how long before the window a job may have been created and still be calling in it
LONGEST_RUN = timedelta(days=7)
MAX_REPLY = 16 << 20
_JOB = (
    "run_id", "trace_id", "state", "created_at", "finished_at", "api_calls",
    "cloud_fallback_used", "profile_file_revision", "agent_key", "tool_calls",
    "tool_calls_refused",
)  # fmt: skip


class NotMeasured(RuntimeError):
    """A source cannot be read; the message holds none of its content."""


def open_lake(cfg: Settings, *, ensure: bool = False) -> Any:
    """The lake of the settings. ``lake.engine_only`` is the writer through the query engine alone
    (no catalog, no warehouse, no batch ledger), on a table that exists; it makes none."""
    live = cfg.lake
    options = {
        "namespace": NAMESPACE,
        "engine_catalog": live["catalog"],
        "schemas": load_schemas(cfg.schema_dir),
        "domain": live["domain"],
        "user": live.get("user", "agent-ops"),
        "credential": live["password_secret"],
        "ca_file": live.get("ca_file"),
    }
    if live.get("engine_only"):
        if ensure:
            raise SettingsError(
                "ensure-tables is refused with lake.engine_only: an administrator of the query "
                f"engine makes {NAMESPACE}.spans once, from {cfg.schema_dir / 'spans.v1.json'}"
            )
        return make_insert_lake(**options)
    return make_lake(ensure=ensure, warehouse=live["warehouse"], **options)


class Sources:
    def __init__(self, cfg: Settings) -> None:
        self.cfg = cfg
        gateway = cfg.gateway
        self.reader = UsageReader(
            gateway["url"],
            gateway.get("key", DEFAULT_KEY),
            ca_file=gateway.get("ca_file"),
            allow_plaintext=gateway.get("allow_plaintext", False) is True,
        )

    def usage(
        self, since: datetime, until: datetime, skipped: list[int] | None = None
    ) -> list[dict[str, Any]]:
        """The records of the window. ``skipped`` gets each reply's ``lines_skipped``."""

        def note(doc: Any) -> None:
            if skipped is not None:
                if type(doc.get("lines_skipped")) is not int:
                    raise NotMeasured("the gateway's usage reply does not say its lines_skipped")
                skipped.append(doc["lines_skipped"])

        # an empty tag is every record
        return list(self.reader.records(since.timestamp(), until.timestamp(), "", note))

    def _get(self, url: str, what: str, ca_file: str | None, bearer: str = "") -> Any:
        req = urllib.request.Request(url, method="GET")
        if bearer:
            req.add_header("Authorization", f"Bearer {bearer}")
        return fetch_json(
            credential_opener(ca_file),
            req,
            timeout=15.0,
            max_bytes=MAX_REPLY,
            error=NotMeasured,
            log=what,
            page=f"an answer of {what}",
            refused=f"{what} refused the credential",
        )

    def health(self) -> dict[str, Any]:
        """What the gateway's ``/healthz`` says of its usage log: ``dropped``, ``dropped_at``
        and ``written_through`` (see docs/gateway.md, "Usage records")."""
        url = self.reader.url.removesuffix("/v1/usage") + "/healthz"
        doc = self._get(url, "the gateway's health", self.cfg.gateway.get("ca_file"))
        dropped = doc.get("usage_records_dropped") if isinstance(doc, dict) else None
        if type(dropped) is not int:
            raise NotMeasured("the gateway's health holds no usage_records_dropped")
        return {
            "dropped": dropped,
            "dropped_at": when(doc.get("usage_last_dropped")),
            "written_through": when(doc.get("usage_written_through")),
        }

    def _controller(self, path: str) -> Any:
        live = self.cfg.controller
        url = live["url"].rstrip("/")
        try:
            check_plaintext(
                url, credentials=True, allow_plaintext=live.get("allow_plaintext") is True
            )
        except ValueError as exc:
            raise NotMeasured(str(exc)) from None
        var = secret_env_name(live["token"])
        token = os.environ.get(var, "")
        if not token:
            raise NotMeasured(f"the controller token is not set: {var}")
        return self._get(url + path, "the controller", live.get("ca_file"), token)

    def jobs(self, since: datetime) -> list[dict[str, Any]]:
        """Every job created at or after ``since`` less :data:`LONGEST_RUN`, out of the list
        alone: one request for :data:`JOB_PAGE` jobs, and none for a single one."""
        first = since - LONGEST_RUN
        query: dict[str, Any] = {"limit": JOB_PAGE}
        out: list[dict[str, Any]] = []
        for _ in range(JOB_PAGES):
            doc = self._controller("/jobs?" + urllib.parse.urlencode(query))
            rows = doc.get("jobs") if isinstance(doc, dict) else None
            if not isinstance(rows, list):
                raise NotMeasured("the controller's /jobs is not a job list")
            old = False
            for row in rows:
                created = when(row.get("created_at"))
                if created is None:
                    raise NotMeasured("a job has no readable created_at")
                if created < first:
                    old = True
                    continue
                run = {k: row.get(k) for k in _JOB}
                run["profile"] = f"profile:{run.pop('agent_key')}"
                out.append(run)
            if old or not doc.get("next_before_seq"):
                # an older controller's list has no traces: every call would read as an orphan
                if out and not any(r["trace_id"] for r in out):
                    raise NotMeasured("the controller's job list carries no trace ids")
                return out
            query["before_seq"] = doc["next_before_seq"]
        raise NotMeasured("more jobs than can be read in one pass")

    def tool_calls(self, run_id: str) -> list[Any]:
        """The entries the controller kept of one run's tool calls; only a controller whose job
        list counts them has this route."""
        doc = self._controller(f"/jobs/{urllib.parse.quote(run_id, safe='')}/tool-calls")
        calls = doc.get("calls") if isinstance(doc, dict) else None
        if not isinstance(calls, list):
            raise NotMeasured("the controller's tool calls are not a list")
        return calls

    @staticmethod
    def tooled(lake: Any, since: datetime) -> dict[str, int]:
        """The traces that have a tool-call span from ``since`` on, each with how many."""
        rows = raw_query(
            lake,
            _GRANT,
            "SELECT trace_id, count(DISTINCT span_id) AS spans FROM spans "
            "WHERE kind = 'tool-call' AND started_at >= :since GROUP BY trace_id",
            {"since": since},
        )
        return {r["trace_id"]: r["spans"] for r in rows}

    @staticmethod
    def run_rows(lake: Any, since: datetime) -> list[dict[str, Any]]:
        """The run spans and their steps that start at or after ``since``, for the runs file."""
        return raw_query(
            lake,
            _GRANT,
            "SELECT trace_id, span_id, kind, component, profile, run_id, name, started_at, "
            "duration_ms, status, code, input_tokens, output_tokens FROM spans "
            "WHERE started_at >= :since "
            "AND kind IN ('run', 'model-call', 'tool-call', 'broker-request')",
            {"since": since},
        )

    def audit(self, since: datetime) -> list[dict[str, Any]]:
        unread: list[str] = []
        try:
            records = gate.read_audit(self.cfg.broker_audit, since, unread)
        except (OSError, ValueError) as exc:
            raise NotMeasured(f"the broker's audit cannot be read ({type(exc).__name__})") from None
        if unread:
            raise NotMeasured(f"{len(unread)} audit records cannot be read")
        return records

    def profiles(self) -> dict[str, dict[str, Any]]:
        """The controller's profile files, by profile id."""
        out = {}
        try:
            for path in sorted(self.cfg.profiles_dir.glob("*.y*ml")):
                data = path.read_bytes()
                doc = safe_load(data.decode("utf-8"))
                out[f"profile:{doc['agent_key']}"] = {
                    "budgets": doc.get("budgets"),
                    "gateway_key_alias": doc.get("gateway_key_alias"),
                    # the controller's profile.FileRevision
                    "revision": hashlib.sha256(data).hexdigest()[:12],
                }
        except Exception as exc:
            raise NotMeasured(f"a profile file cannot be read ({type(exc).__name__})") from None
        if not out:
            raise NotMeasured("no profile files")
        return out

    def snapshot(self, lake: Any, now: datetime) -> Snapshot:
        limits = self.cfg.limits
        since = now - timedelta(seconds=limits.window_s + limits.settle_s)
        runs = self.jobs(since)
        # a judged run's spend is its whole life's, not the window's
        first = min(
            [since]
            + [when(r["created_at"]) for r in runs if (when(r.get("finished_at")) or since) > since]
        )
        # the watermark before the read, the counters after it: a loss in between is counted
        before = self.health()
        skipped: list[int] = []
        usage = self.usage(first, now, skipped)
        after = self.health()
        spans = raw_query(
            lake,
            _GRANT,
            "SELECT trace_id, run_id, kind, started_at FROM spans WHERE started_at >= :since "
            "AND kind IN ('run', 'model-call')",
            {"since": first - LONGEST_RUN},
        )
        # of the tool calls the check asks only which runs have any: one row a run, not one a call
        spans += [
            {"trace_id": t, "kind": "tool-call"} for t in self.tooled(lake, first - LONGEST_RUN)
        ]
        return Snapshot(
            now=now,
            runs=runs,
            spans=spans,
            usage=usage,
            audit=self.audit(since),
            dropped=after["dropped"],
            dropped_at=after["dropped_at"],
            written_through=before["written_through"],
            # every page's range ends at ``now``: the first one's count holds the others'
            skipped=max(skipped, default=0),
            profiles=self.profiles(),
        )
