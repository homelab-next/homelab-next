# SPDX-License-Identifier: Apache-2.0
"""What one record of the fleet ledger's three checked sources says (ADR-0035, decisions 2 and 8).

* **starts**: ``homelabnext.agent.job.started`` events, the whole envelope (its ``data`` holds no
  time).
* **reports**: the orchestration controller's job record, as ``GET /jobs/{id}`` answers it. A
  run's report is its ``response_body`` when that is one ``report_result`` of the run's own
  profile; of it only ``pack_id`` and the digest of the whole report are taken.
* **audit**: the broker's audit records (schema ``broker/audit``). A ledger value holds no action,
  so only two things are taken of a record that names its verified run: the broker refused the run
  something, or the run's request needs or used an approval.

Each reader returns None for a record that does not fit its schema; what a reader cannot take at
all it may also raise on, and the fold counts that as a misfit too. No reader returns any text of a
record: ids of an exact form, digests, times and the two flags. Pure: no I/O, no clock.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from homelabnext.orchestration.fleet_record import IDS, time_of

from .digest import canonical_json, digest_of
from .schemas import schema_errors

__all__ = [
    "NOTHING",
    "Mark",
    "Start",
    "audit",
    "instant",
    "name_of",
    "report",
    "start",
    "start_cite",
    "when",
]

_KEY = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_SHA = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class Start:
    run: str
    profile: str
    at: str | None


@dataclass(frozen=True)
class Mark:
    """What a record adds to the value of an open or closed run."""

    run: str
    fields: tuple[tuple[str, Any], ...]
    #: the record's own time (:func:`instant`)
    at: str | None = None


#: a record that fits and has nothing a ledger value has a place for
NOTHING = "nothing"


def start_cite(run: str, at: str | None) -> str:
    """The source identifier of an open run's value."""
    return digest_of({"run_id": run, "started_at": at})


def when(value: Any) -> str | None:
    """A record time a ledger value can hold (:func:`~homelabnext.orchestration.fleet_record.
    time_of`, in the years the value's schema takes), or None."""
    at = time_of(value)
    return at if at and at[0] in "12" else None


def instant(value: Any) -> str | None:
    """A record time in UTC to the microsecond, as it sorts, or None."""
    if not isinstance(value, str):
        return None
    try:
        at = datetime.fromisoformat(value)
        if at.tzinfo is None:
            return None
        at = at.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return at.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if 1000 <= at.year < 3000 else None


def name_of(source: str, record: Any) -> str:
    """A record that was refused, named by its source and a digest of it: never by any text of
    it, an id included."""
    try:
        text = canonical_json(record).encode("utf-8", "surrogatepass")
    except Exception:  # whatever a record is, naming it must not stop the fold
        return f"{source}:unreadable"
    return f"{source}:sha256:{hashlib.sha256(text).hexdigest()[:12]}"


def start(record: Any, latest: str) -> Start | None:
    if not isinstance(record, Mapping) or schema_errors("events", "agent.job.started", record):
        return None
    data = record["data"]
    # the schema's patterns end in ``$``, which lets a trailing newline through
    if not (re.fullmatch(IDS["run"], data["run_id"]) and _KEY.fullmatch(data["agent_key"])):
        return None
    at = when(record.get("time"))
    return Start(
        data["run_id"], f"profile:{data['agent_key']}", at if at and at <= latest else None
    )


def report(record: Any) -> Mark | str | None:
    """:data:`NOTHING` for a job with no answer."""
    if not isinstance(record, Mapping):
        return None
    run, agent, body = record.get("run_id"), record.get("agent_key"), record.get("response_body")
    if not (isinstance(run, str) and re.fullmatch(IDS["run"], run)):
        return None
    if not (isinstance(agent, str) and _KEY.fullmatch(agent)):
        return None
    if body is None or body == "":
        return NOTHING
    try:
        doc = json.loads(body)
        if not isinstance(doc, Mapping) or schema_errors("agent", "report_result", doc):
            return None
        if doc["profile"] != f"profile:{agent}":
            return None
        digest = digest_of(doc)  # a lone surrogate cannot be encoded
    except (TypeError, ValueError, RecursionError):
        return None
    if not _SHA.fullmatch(doc["pack_id"]):
        return None
    fields = [("report_digest", digest), ("report_pack_id", doc["pack_id"])]
    at = instant(record.get("finished_at"))
    if at:
        fields.append(("report_at", f"{at[:19]}Z"))
    return Mark(run, tuple(fields), at)


def audit(record: Any) -> Mark | str | None:
    """:data:`NOTHING` for a record that names no run, or that refused and approved nothing."""
    if not isinstance(record, Mapping) or schema_errors("broker", "audit", record):
        return None
    fields = []
    if record.get("approval_id") or record.get("decision_reason") == "approval-required":
        fields.append(("approval", True))
    if record["outcome"] == "denied":
        fields.append(("denied", True))
    run = record.get("run_id")
    if not (run and fields):
        return NOTHING
    if not re.fullmatch(IDS["run"], run):
        return None
    return Mark(run, tuple(fields), instant(record["at"]))
