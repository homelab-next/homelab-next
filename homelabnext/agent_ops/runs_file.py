# SPDX-License-Identifier: Apache-2.0
"""The runs file: the last runs and their steps as one JSON file for the status hub. Names and
numbers only, made from the collector's own table. A reader takes :data:`SCHEMA` and no other."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import judge
from .spans import when

__all__ = ["MAX_DAYS", "MAX_RUNS", "MAX_STEPS", "SCHEMA", "build", "refresh", "write"]

SCHEMA = "homelabnext.agent_ops.runs/1"
MAX_DAYS = 14
#: the newest runs kept, and the oldest steps kept of each
MAX_RUNS = 3000
MAX_STEPS = 400
_STEPS = ("model-call", "tool-call", "broker-request")


def _at(value: Any) -> datetime | None:
    """A row's time: the engine gives a datetime, a record a text."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    return when(value)


def _stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"


def _measured(row: Mapping[str, Any], at: datetime) -> dict[str, Any]:
    """What a run and a step both say."""
    return {
        "started_at": _stamp(at),
        "duration_ms": row.get("duration_ms"),
        "status": row.get("status"),
        "code": row.get("code"),
        "input_tokens": row.get("input_tokens"),
        "output_tokens": row.get("output_tokens"),
    }


def _token_budget(
    profiles: Mapping[str, Mapping[str, Any]], job: Mapping[str, Any] | None
) -> int | None:
    """The input and output tokens one run may spend, the two limits the within-budget check
    compares with; None when the profile file is not known to be the one the run ran with."""
    if job is None or judge.stale(profiles, job):
        return None
    budgets = profiles[job["profile"]].get("budgets") or {}
    limits = [budgets.get(k) for k in ("max_input_tokens", "max_output_tokens")]
    return sum(limits) if all(type(x) is int and x > 0 for x in limits) else None


def build(
    rows: Iterable[Mapping[str, Any]],
    jobs: Iterable[Mapping[str, Any]],
    budgets: Mapping[str, Mapping[str, Any]],
    *,
    now: datetime,
    days: int,
) -> dict[str, Any]:
    """The document. ``rows``: span rows; ``jobs``: the controller's job list; ``budgets``: the
    profiles by id, as :meth:`~.sources.Sources.profiles` gives them. A run is one that has its
    run span (written when it finishes) and started inside the last ``days``; a step of no such
    run is left out."""
    since = now - timedelta(days=days)
    listed = {j.get("run_id"): j for j in jobs}
    seen: set[tuple[Any, Any]] = set()
    runs: dict[Any, tuple[datetime, Mapping[str, Any]]] = {}
    steps: dict[Any, list[tuple[datetime, str, Mapping[str, Any]]]] = {}
    for row in rows:
        key = (row.get("trace_id"), row.get("span_id"))
        at = _at(row.get("started_at"))
        if key in seen or at is None:
            continue
        seen.add(key)
        if row.get("kind") == "run":
            if at >= since:
                runs[key[0]] = (at, row)
        elif row.get("kind") in _STEPS:
            steps.setdefault(key[0], []).append((at, str(key[1]), row))
    newest = sorted(runs.items(), key=lambda r: (r[1][0], str(r[1][1].get("run_id"))), reverse=True)
    out = []
    for trace, (at, row) in newest[:MAX_RUNS]:
        job = listed.get(row.get("run_id"))
        cloud = (job or {}).get("cloud_fallback_used")
        mine = sorted(steps.get(trace, []), key=lambda s: s[:2])
        out.append(
            {
                "run_id": row.get("run_id"),
                "agent": str(row.get("profile")).removeprefix("profile:"),
                **_measured(row, at),
                "token_budget": _token_budget(budgets, job),
                "cloud_fallback": cloud if type(cloud) is bool else None,
                "steps_left_out": max(len(mine) - MAX_STEPS, 0),
                "steps": [
                    {
                        "kind": s["kind"],
                        "component": s.get("component"),
                        "name": s.get("name"),
                        **_measured(s, begun),
                    }
                    for begun, _, s in mine[:MAX_STEPS]
                ],
            }
        )
    return {
        "schema": SCHEMA,
        "written_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days": days,
        "left_out": max(len(newest) - MAX_RUNS, 0),
        "runs": out,
    }


def write(path: Path, doc: Mapping[str, Any]) -> None:
    """Replace ``path`` whole, readable by its group (the folder's): never a half file."""
    text = json.dumps(doc, separators=(",", ":"), allow_nan=False) + "\n"
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o640)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def refresh(
    sources: Any, lake: Any, path: Path, days: int, now: datetime, notes: list[str]
) -> None:
    """Read the table and write the file. The job list and the profiles only fill in what the
    table does not hold: without one of them its fields are null, and ``notes`` says so."""

    def known(what: str, step: Any, failed: Any) -> Any:
        try:
            return step()
        except Exception as exc:  # the file is still written
            notes.append(f"the runs file: {what} not read ({type(exc).__name__}), fields are null")
            return failed

    since = now - timedelta(days=days)
    rows = sources.run_rows(lake, since)
    jobs = known("the controller's jobs", lambda: sources.jobs(since), [])
    profiles = known("the profile files", sources.profiles, {})
    write(path, build(rows, jobs, profiles, now=now, days=days))
