# SPDX-License-Identifier: Apache-2.0
"""The hub's side of "Send an agent" (ADR-0065 decision 6): what the hub and the sender service
(:mod:`.sender`) must agree on, and nothing that starts work.

* :func:`occurrence_of` names the episode of an item that is not OK; the hub puts it in its form and
  the sender refuses a stale one.
* :func:`send` hands ``{item, occurrence, person, note}`` to the sender's socket; for several
  readings at once :func:`send_many` hands ``{items, person, note}``.  A second send for the same
  failure adds ``after``: the run id of the job that ended.
* :func:`job_end` reads how a sent job ended from the agent reports the hub already reads.  It never
  says "solved" on an agent's word: only the item's own reading does.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import socket
import stat
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .hub import effective_state, left_ok_at
from .hud_store import episode, item_id
from .model import SourceSpec, parse_iso
from .products import reads_alerts

__all__ = [
    "AFTER_KEY",
    "AGENT_KEY",
    "FUTURE_SKEW_S",
    "GROUP_KEYS",
    "MAX_ITEMS",
    "MAX_NOTE",
    "NEVER",
    "REQUEST_EARLY_S",
    "REQUEST_KEYS",
    "SENT_KEY",
    "UNREACHABLE",
    "UNSENT",
    "between",
    "chain_stale",
    "chain_until",
    "group_key",
    "group_occurrence",
    "in_window",
    "job_end",
    "lists_only",
    "occurrence_of",
    "request_of_run",
    "run_chain",
    "send",
    "send_many",
    "sent_key",
    "source_occurrence",
]

#: the closed request of the sender's socket
REQUEST_KEYS = ("item", "occurrence", "person", "note")
#: the request for several readings; ``items`` is ``[[item, occurrence], ...]``
GROUP_KEYS = ("items", "person", "note")
#: the optional keys either of them may have besides
AFTER_KEY = "after"
AGENT_KEY = "agent"
MAX_ITEMS = 300
MAX_NOTE = 500
#: rows dated further ahead than this are ignored by rolling windows after a backward clock step
FUTURE_SKEW_S = 60
#: a request filed slightly before the send's own wall timestamp still counts for it
REQUEST_EARLY_S = 5
#: the occurrence of a source that was never read
NEVER = "never"
#: the idempotency key of every job the sender asks for (:func:`sent_key`): it tells a run that a
#: person sent an agent on from the agent's other runs
SENT_KEY = re.compile(r"hub-[0-9a-f]{64}")
#: with no report of a job at all for this long, it reads as given up (the item comes back)
NO_REPORT_S = 6 * 3600
UNREACHABLE = {
    "ok": False,
    "code": "sender-down",
    "message": "The service that sends agents did not answer, so it is not known whether one was "
    "sent. Trying again will not send a second one.",
}
#: no connection to the sender at all: nothing left the hub
UNSENT = {
    "ok": False,
    "code": "sender-away",
    "message": "The service that sends agents did not answer, nothing was sent.",
}


def _key(said: str, after: str) -> str:
    said += f"\n{after}" if after else ""
    return "hub-" + hashlib.sha256(said.encode()).hexdigest()


def sent_key(item: str, occurrence: str, after: str = "") -> str:
    """One job per item and occurrence, and one more per run that a second send follows."""
    return _key(f"{item}\n{occurrence}", after)


def group_key(pairs: Iterable[tuple[str, str]], after: str = "") -> str:
    """One job per set of items and occurrences, in the form of :func:`sent_key`."""
    said = "\n".join(f"{item}\n{occurrence}" for item, occurrence in sorted(pairs))
    return _key(f"group\n{said}", after)


def group_occurrence(pairs: Iterable[tuple[str, str]]) -> str:
    """What a card of several readings was when its form was drawn."""
    return hashlib.sha256(json.dumps(sorted(pairs)).encode("ascii")).hexdigest()[:32]


def source_occurrence(spec: SourceSpec, record: Mapping[str, Any], now: float) -> str | None:
    """For a source the hub cannot read: the time of its last good read, or :data:`NEVER`.  None
    while it is read.  ``record``: the state file's ``status/src/<source>``, as
    :meth:`.hub.StatusHub.sources` judges it."""
    last = record.get("last_ok")
    if not last:
        return NEVER
    failing = record.get("error") and spec.on_error == "fail"
    return str(last) if failing or now - parse_iso(last) >= spec.stale_after_s else None


def lists_only(spec: SourceSpec) -> bool:
    """Whether the source lists only what is wrong now, so that an item it dropped has recovered."""
    return reads_alerts(spec.mapping)


def occurrence_of(
    record: Mapping[str, Any],
    interval_s: float,
    now: float,
    *,
    key: str = "",
    episodes: Mapping[str, tuple[str, int]] | None = None,
) -> str | None:
    """The occurrence of the state-file record ``{"latest", "history", "since"}``, or None while
    it reads OK.  With ``episodes`` (the item store of the hub) it is ``<item id>.<episode>``.
    Without, the time the item left OK: an OK spell shorter than :data:`.hub.OK_PASSES` intervals
    of its source does not end the episode, and a stale item whose last reading was OK is named by
    the time that reading expired."""
    latest = record["latest"]
    if effective_state(latest, now) == "ok":
        return None
    if episodes is not None:  # the hub's item store (``key``: the reading's) says which episode
        ident = item_id(key)
        return f"{ident}.{episode(episodes.get(ident))}"
    if latest["state"] == "ok":
        return str(latest["expires_at"])
    history = record.get("history") or [[latest["observed_at"], latest["state"]]]
    return str(record.get("since") or left_ok_at(history, interval_s))


def last_was(
    record: Mapping[str, Any],
    occurrence: str,
    sent_at: float,
    interval_s: float,
    *,
    key: str = "",
    episodes: Mapping[str, tuple[str, int]] | None = None,
) -> bool:
    """For an item that reads OK: whether its last failure is the one ``occurrence`` names, for
    which an agent was sent at ``sent_at``.  False when it failed anew since, and when the item
    store does not know the item."""
    if episodes is not None:
        ident = item_id(key)
        row = episodes.get(ident)
        return row is not None and occurrence == f"{ident}.{row[1]}"
    failed = list(record.get("history") or [])
    while failed and failed[-1][1] == "ok":
        failed.pop()
    began = record.get("since") or (left_ok_at(failed, interval_s) if failed else None)
    return began is None or parse_iso(str(began)) <= sent_at


def in_window(at: float, now: float, window_s: float) -> bool:
    """Whether ``at`` falls in the rolling ``window_s`` ending at ``now`` (with 1m future skew)."""
    return now - window_s < at <= now + FUTURE_SKEW_S


def between(created: Any, since: float, until: float | None) -> bool:
    """Whether ``created`` is at least ``int(since) - 5`` and not past ``until``."""
    try:
        at = parse_iso(str(created))
    except (ValueError, TypeError):
        return False
    if at < int(since) - REQUEST_EARLY_S:
        return False
    if until is None:
        return True
    return (int(at) <= until) if until == int(until) else (at <= until)


def send(
    socket_path: str | os.PathLike[str],
    item: str,
    occurrence: str,
    person: str,
    note: str = "",
    *,
    after: str = "",
    agent: str = "",
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """The sender's answer ``{ok, code, message, ...}``; :data:`UNSENT` when it cannot be
    connected to, :data:`UNREACHABLE` when a request left and no answer came.  ``after``: of a
    second send, the run it follows; ``agent``: who the confirm step showed."""
    body = {"item": item, "occurrence": occurrence, "person": person, "note": note}
    return _ask(socket_path, _optional(body, after=after, agent=agent), timeout_s)


def send_many(
    socket_path: str | os.PathLike[str],
    pairs: Sequence[tuple[str, str]],
    person: str,
    note: str = "",
    *,
    after: str = "",
    agent: str = "",
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """:func:`send` for ``[(item, occurrence), ...]``: one job for all of them.  One pair is sent
    in :func:`send`'s own shape, which a sender of an older release reads too."""
    if len(pairs) == 1:
        return send(
            socket_path, *pairs[0], person, note, after=after, agent=agent, timeout_s=timeout_s
        )
    body = {"items": [list(p) for p in pairs], "person": person, "note": note}
    return _ask(socket_path, _optional(body, after=after, agent=agent), timeout_s)


def _optional(body: dict[str, Any], *, after: str = "", agent: str = "") -> dict[str, Any]:
    """``body`` with optional keys present only when non-empty."""
    out = dict(body)
    if after:
        out[AFTER_KEY] = after
    if agent:
        out[AGENT_KEY] = agent
    return out


def listening(socket_path: str | os.PathLike[str]) -> bool:
    """Whether a service's socket is there: without it there is no button and no route."""
    try:
        return stat.S_ISSOCK(os.stat(socket_path).st_mode)
    except OSError:
        return False


def _ask(
    socket_path: str | os.PathLike[str], body: Mapping[str, Any], timeout_s: float
) -> dict[str, Any]:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s)
            try:
                sock.connect(os.fspath(socket_path))
            except OSError:
                return dict(UNSENT)
            try:
                sock.sendall(json.dumps(body, ensure_ascii=False).encode("utf-8") + b"\n")
                sock.shutdown(socket.SHUT_WR)
            except (BrokenPipeError, ConnectionResetError):
                pass  # refused before the request was read: the answer says why
            raw = b""
            while not raw.endswith(b"\n") and len(raw) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        answer = json.loads(raw)
    except (OSError, ValueError):
        return dict(UNREACHABLE)
    if not isinstance(answer, dict) or not isinstance(answer.get("ok"), bool):
        return dict(UNREACHABLE)
    return answer


def run_chain(
    run_id: str, jobs: Iterable[Mapping[str, Any]]
) -> tuple[set[str], str, Mapping[str, Any] | None]:
    """``(every run id in the retry chain, the last run id, its job report or None)``."""
    finished = [j for j in jobs if isinstance(j, Mapping)]
    chain = {run_id}
    queue = [run_id]
    run = run_id
    while queue:
        current = queue.pop(0)
        run = current
        for j in finished:
            rid = j.get("run_id")
            if (
                j.get("retry_of_run_id") == current
                and isinstance(rid, str)
                and rid
                and rid not in chain
            ):
                chain.add(rid)
                queue.append(rid)
    job = next((j for j in finished if j.get("run_id") == run), None)
    return chain, run, job


def chain_until(
    run: str,
    job: Mapping[str, Any] | None,
    sessions: Sequence[Mapping[str, Any]],
) -> float | None:
    """When the last run of a chain ended, or None while it or a scheduled retry still runs."""
    if job is not None and job.get("auto_retry_scheduled"):
        return None
    ends: list[float] = []
    if job is not None and job.get("finished_at"):
        with contextlib.suppress(ValueError, TypeError):
            ends.append(parse_iso(str(job["finished_at"])))
    for s in sessions:
        if (
            isinstance(s, Mapping)
            and s.get("session_id") == run
            and s.get("state") == "done"
            and s.get("last_seen")
        ):
            with contextlib.suppress(ValueError, TypeError):
                ends.append(parse_iso(str(s["last_seen"])))
    return max(ends, default=None)


def request_of_run(
    r: Mapping[str, Any],
    chain: set[str],
    agent: str,
    since: float,
    until: float | None,
) -> bool:
    """Whether request ``r`` belongs to ``chain``: by ``run_id`` when ``r`` names one, else by
    ``agent`` and ``created``."""
    named = r.get("run_id")
    if named is not None and named != "":
        return str(named) in chain
    return r.get("actor") == f"profile:{agent}" and between(r.get("created"), since, until)


def chain_stale(
    chain: set[str],
    since: float,
    now: float,
    jobs: Sequence[Mapping[str, Any]],
    sessions: Sequence[Mapping[str, Any]],
) -> bool:
    """Whether :data:`NO_REPORT_S` passed without any sign of life from the run, its retries or
    its session."""
    last = since
    for j in jobs:
        if isinstance(j, Mapping) and j.get("run_id") in chain:
            for field in ("finished_at", "updated_at", "started_at", "created_at"):
                if val := j.get(field):
                    with contextlib.suppress(ValueError, TypeError):
                        if (at := parse_iso(str(val))) <= now + FUTURE_SKEW_S:
                            last = max(last, at)
    for s in sessions:
        if isinstance(s, Mapping) and s.get("session_id") in chain:
            for field in ("last_seen", "updated_at", "started_at"):
                if val := s.get(field):
                    with contextlib.suppress(ValueError, TypeError):
                        if (at := parse_iso(str(val))) <= now + FUTURE_SKEW_S:
                            last = max(last, at)
    return now - last >= NO_REPORT_S


def job_end(
    run_id: str,
    *,
    agent: str,
    sent_at: str,
    reading_state: str,
    now: float,
    list_only: bool = False,
    jobs: Iterable[Mapping[str, Any]] = (),
    sessions: Iterable[Mapping[str, Any]] = (),
    requests: Iterable[Mapping[str, Any]] = (),
) -> str:
    """How the job ``run_id`` stands: ``solved``, ``working``, ``asks-approval``, ``needs-hands``
    or ``failed``.

    ``reading_state``: the item's effective state now, or ``gone`` when the state file holds no
    record of it any more.  ``list_only``: :func:`lists_only` of its source.  ``jobs``:
    ``agent.job.finished`` data (the orchestration status source).  ``sessions``: rows of
    :func:`.agents.model.derive_sessions` (a job's session id is its run id).  ``requests``: the
    broker's requests that wait for an approver (``actor``, ``created``, ``run_id``).

    ``solved`` comes from the reading alone: it reads OK, or a list-only source dropped it.
    ``needs-hands``: the job finished, nothing waits for approval and the reading is not OK."""
    if reading_state == "ok" or (reading_state == "gone" and list_only):
        return "solved"
    since = parse_iso(sent_at)
    job_rows = [j for j in jobs if isinstance(j, Mapping)]
    session_rows = [s for s in sessions if isinstance(s, Mapping)]
    chain, run, job = run_chain(run_id, job_rows)
    until = chain_until(run, job, session_rows)
    if any(
        isinstance(r, Mapping) and request_of_run(r, chain, agent, since, until) for r in requests
    ):
        return "asks-approval"
    stale = chain_stale(chain, since, now, job_rows, session_rows)
    if job is not None:
        if job.get("auto_retry_scheduled"):
            return "failed" if stale else "working"
        return "needs-hands" if job.get("outcome") == "completed" else "failed"
    session = next((s for s in session_rows if s.get("session_id") == run), None)
    if session is not None:
        state = {"done": "needs-hands", "errored": "failed"}.get(str(session.get("state")))
        if state is not None:
            return state
        return "failed" if stale else "working"
    return "failed" if stale else "working"
