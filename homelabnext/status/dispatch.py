# SPDX-License-Identifier: Apache-2.0
"""The hub's side of "Send an agent" (ADR-0065 decision 6): what the hub and the sender service
(:mod:`.sender`) must agree on, and nothing that starts work.

* :func:`occurrence_of` names the episode of an item that is not OK; the hub puts it in its form and
  the sender refuses a stale one.
* :func:`send` hands ``{item, occurrence, person, note}`` to the sender's socket.
* :func:`job_end` reads how a sent job ended from the agent reports the hub already reads.  It never
  says "solved" on an agent's word: only the item's own reading does.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
from collections.abc import Iterable, Mapping
from typing import Any

from .hub import effective_state, left_ok_at
from .hud_store import episode, item_id
from .model import SourceSpec, parse_iso
from .products import reads_alerts

__all__ = [
    "MAX_NOTE",
    "REQUEST_KEYS",
    "SENT_KEY",
    "UNREACHABLE",
    "UNSENT",
    "job_end",
    "lists_only",
    "occurrence_of",
    "send",
    "sent_key",
]

#: the closed request of the sender's socket
REQUEST_KEYS = ("item", "occurrence", "person", "note")
MAX_NOTE = 500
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


def sent_key(item: str, occurrence: str) -> str:
    """One job per item and occurrence."""
    return "hub-" + hashlib.sha256(f"{item}\n{occurrence}".encode()).hexdigest()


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


def send(
    socket_path: str | os.PathLike[str],
    item: str,
    occurrence: str,
    person: str,
    note: str = "",
    *,
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    """The sender's answer ``{ok, code, message, ...}``; :data:`UNSENT` when it cannot be
    connected to, :data:`UNREACHABLE` when a request left and no answer came."""
    body = {"item": item, "occurrence": occurrence, "person": person, "note": note}
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s)
            try:
                sock.connect(os.fspath(socket_path))
            except OSError:
                return dict(UNSENT)
            try:
                sock.sendall(json.dumps(body).encode("ascii") + b"\n")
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
    record of it any more.  ``list_only``: :func:`lists_only` of its source.  ``jobs``: ``agent.job.finished`` data (the
    orchestration status source).  ``sessions``: rows of
    :func:`.agents.model.derive_sessions` (a job's session id is its run id).  ``requests``: the
    broker's requests that wait for an approver (``actor``, ``created``).

    ``solved`` comes from the reading alone: it reads OK, or a list-only source dropped it.  ``needs-hands``: the job finished, nothing of this
    agent waits for approval and the reading is still not OK."""
    if reading_state == "ok" or (reading_state == "gone" and list_only):
        return "solved"
    since = parse_iso(sent_at)
    if any(
        r.get("actor") == f"profile:{agent}" and parse_iso(r["created"]) >= since for r in requests
    ):
        return "asks-approval"
    finished = list(jobs)
    run = run_id
    for _ in range(len(finished)):  # follow the controller's own retries of this run
        retry = next((j for j in finished if j.get("retry_of_run_id") == run), None)
        if retry is None:
            break
        run = retry["run_id"]
    job = next((j for j in finished if j.get("run_id") == run), None)
    if job is not None:
        if job.get("auto_retry_scheduled"):
            return "working"
        return "needs-hands" if job.get("outcome") == "completed" else "failed"
    session = next((s for s in sessions if s.get("session_id") == run), None)
    if session is not None:
        return {"done": "needs-hands", "errored": "failed"}.get(session["state"], "working")
    return "failed" if now - since >= NO_REPORT_S else "working"
