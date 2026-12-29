#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: st2-failed-runs
#   kind: job
#   purpose: Copy StackStorm's failed, timed out, abandoned and refused runs, with their screened reason, to the audit trail's receiver (lake table soc.agent_audit).
#   owner: platform
#   trigger: [timer:stackstorm/hnx-st2-failed-runs, role:stackstorm]
#   inputs: "--url, --key-secret secret:<name> (an API key that may list and view), --ingest-url, --ingest-key-secret, --state-file, [--days N] [--ignore-reason R] [--allow-plaintext]; the keys in the environment under the secrets' names; runs under the hnx runtime release python"
#   outputs: one POST per failed or refused run to the receiver; the state file (where the next pass starts, what was sent); one line of counts on stdout
#   installs_to: /usr/local/libexec/homelabnext/hnx-st2-failed-runs
#   exit:
#     "0": every failed or refused run was sent, there was none, or the receiver was away for no more than 3 passes
#     "1": StackStorm could not be read, the receiver refused an event or was away for more than 3 passes
#     "2": a missing argument
"""StackStorm's failed and refused runs, to the audit trail.

StackStorm keeps an execution for some weeks only, and why a run went wrong often stands nowhere
else.  Each pass reads the executions through StackStorm's API (an API key that may list and view,
nothing more), and sends one canonical agent event per *run* (a top-level execution with its
children) that failed, timed out, was abandoned, or had a step refused with a reason.  Successful
runs are not sent.  The audit trail's receiver (module ``audit-trail``) makes it a row of the
lake's ``soc.agent_audit``.

An event carries the run's id, the action or workflow, the rule or user that asked, start, end,
state, the step that failed and the reason: screened by the audit trail's own secret screen and
then shortened.  Parameters go as their names and one hash; no output goes, beyond the error text
a reason is made of.

``event_id`` is ``st2:<execution id>`` and the time is the run's start, so a resend is one row.
The state file says where the next pass starts: it moves only after a pass that sent everything.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext._http import check_plaintext, credential_opener, read_bounded
from homelabnext.agent_audit.attack import map_tool
from homelabnext.agent_audit.rows import screened
from homelabnext.registry.model import secret_env_name
from homelabnext.state.store import atomic_write_text
from homelabnext.workflows.st2_runtime import decode

__all__ = ["FeedError", "Unreachable", "events_of", "main", "run"]

#: the states of an execution that did not end well
BAD = ("failed", "timeout", "abandoned")
UID = "st2:"
SOURCE = "stackstorm"
KEY_HEADER = "St2-Api-Key"
#: the states of an execution that has not ended yet
UNFINISHED = frozenset(
    [
        "requested",
        "scheduled",
        "delayed",
        "running",
        "pausing",
        "paused",
        "resuming",
        "canceling",
        "pending",
    ]
)
#: what a rendered pack's step records when it was not done (a ``dropped`` step is declared)
REFUSALS = ("refused", "denied", "error")
STEP_ACTION = "homelabnext.step"
ADMIT_ACTION = "homelabnext.admit"

ATTRIBUTES = "id,action,status,start_timestamp,end_timestamp,parent,rule,context,parameters,result"
PAGE = 100  # StackStorm's largest page
MAX_PAGES = 3000
MAX_PAGE_BYTES = 64 * 1024 * 1024
REASON_MAX = 500
#: a pass starts this far before the last one began
OVERLAP = timedelta(hours=1)
#: a run that stays unfinished holds the start of the next pass back no further than this
HOLD = timedelta(days=7)
#: passes in a row that may fail to reach the receiver before the command fails
TOLERATED = 3


class FeedError(Exception):
    """StackStorm cannot be read, or the receiver will not take what is sent."""


class Unreachable(Exception):
    """The receiver is not there or cannot keep an event now."""


# ---------------------------------------------------------------- what a run says
def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _ref(ex: Mapping[str, Any]) -> str:
    return str(_map(ex.get("action")).get("ref") or "unknown")


def _task(ex: Mapping[str, Any]) -> str:
    return str(_map(_map(ex.get("context")).get("orquesta")).get("task_name") or "")


def _text(value: Any) -> str:
    if value in (None, "", [], {}):
        return ""
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)


def _error(ex: Mapping[str, Any]) -> tuple[str, bool]:
    """The error text of an execution, and whether its end says more than its start (a trace)."""
    result = _map(ex.get("result"))
    errors = result.get("errors")
    if isinstance(errors, list):
        said = [_text(_map(e).get("message") or e) for e in errors]
        if any(said):
            return "; ".join(s for s in said if s), False
    if said_so := _text(result.get("error")):
        return said_so, False
    for key in ("traceback", "stderr"):
        if said_so := _text(result.get(key)).strip():
            return said_so, True
    return "", False


def _refusal(ex: Mapping[str, Any]) -> tuple[str, str] | None:
    """``(outcome, reason)`` of a pack's step or admission that was refused, else None."""
    inner = _map(_map(ex.get("result")).get("result"))
    ref = _ref(ex)
    if ref == ADMIT_ACTION:
        if inner.get("admitted") is False and inner.get("reason") == "invalid-event":
            why = _text(inner.get("problems"))
            return "refused", f"invalid-event: {why}" if why else "invalid-event"
        return None
    if ref != STEP_ACTION or inner.get("result") not in REFUSALS:
        return None
    try:
        reason = str(decode(inner.get("state"))["calls"][-1]["reason"])
    except (ValueError, KeyError, IndexError, TypeError):
        reason = "no reason recorded"
    return str(inner["result"]), reason


def _finding(
    root: Mapping[str, Any], steps: list[Mapping[str, Any]], ignore: frozenset[str]
) -> dict[str, Any] | None:
    """What went wrong in one run, or None.  ``steps``: its descendants, oldest first."""
    status = str(root.get("status"))
    if status in BAD:
        failed = next((s for s in steps if s.get("status") in BAD), None)
        reason, tail = _error(failed) if failed else ("", False)
        if not reason:
            reason, tail = _error(root)
        errors = _map(root.get("result")).get("errors")
        task = _task(failed) or _ref(failed) if failed else ""
        if not task and isinstance(errors, list) and errors:
            task = str(_map(errors[0]).get("task_id") or "")
        return {
            "outcome": status,
            "step": task,
            "step_id": str(failed["id"]) if failed else "",
            "reason": reason,
            "tail": tail,
        }
    for ex in (root, *steps):
        found = _refusal(ex)
        if found and found[1] not in ignore:
            return {
                "outcome": found[0],
                "step": _task(ex) or _ref(ex),
                "step_id": str(ex["id"]),
                "reason": found[1],
                "tail": False,
            }
    return None


def _event(root: Mapping[str, Any], found: Mapping[str, Any], host: str) -> dict[str, Any]:
    rid, ref = str(root["id"]), _ref(root)
    rule = str(_map(root.get("rule")).get("ref") or "")
    user = str(_map(root.get("context")).get("user") or "")
    params = _map(root.get("parameters"))
    canonical = json.dumps(params, sort_keys=True, separators=(",", ":"), default=str)
    block = {
        "run": rid,
        "action": ref,
        "status": str(root.get("status")),
        "rule": rule,
        "user": user,
        "started": root.get("start_timestamp"),
        "ended": root.get("end_timestamp"),
        "failed_step": found["step"],
        "failed_step_run": found["step_id"],
        "reason": found["reason"],
        "parameter_names": sorted(str(k) for k in params),
        "parameters_hash": hashlib.sha256(canonical.encode()).hexdigest()[:16],
    }
    # the audit trail tags a tool by the last dotted part of its name (an action "x.run" would
    # read as a shell command): such a name is written without dots
    tool = {"name": ref, "qualified": UID + ref.replace(".", ":") if map_tool(ref) else ref}
    out = screened(
        {
            "schema_version": 1,
            "event_id": f"{UID}{rid}",
            "correlation_id": rid,
            "timestamp_utc": root.get("start_timestamp"),
            "source": {"app": SOURCE},
            "host_id": host,
            "actor": {"type": "rule" if rule else "user", "id": rule or user or "unknown"},
            "action": {"type": f"{SOURCE}.run", "outcome": found["outcome"]},
            "tool": tool,
            SOURCE: block,
        }
    )
    # screened whole and cut afterwards: a cut first could leave half a secret the screen no
    # longer knows
    reason = out[SOURCE]["reason"]
    out[SOURCE]["reason"] = reason[-REASON_MAX:] if found["tail"] else reason[:REASON_MAX]
    return out


def events_of(
    executions: Iterable[Mapping[str, Any]], *, host: str, ignore: Iterable[str] = ()
) -> list[dict[str, Any]]:
    """The events of the finished runs among ``executions`` that went wrong, oldest first.  A
    child whose top-level run is not listed belongs to a run an earlier pass has judged."""
    by_id = {str(ex["id"]): ex for ex in executions}
    steps: dict[str, list[Mapping[str, Any]]] = {}
    for ex in by_id.values():
        top, seen = ex, set()
        while top is not None and top.get("parent") and str(top["id"]) not in seen:
            seen.add(str(top["id"]))
            top = by_id.get(str(top["parent"]))
        if top is not None and top is not ex:
            steps.setdefault(str(top["id"]), []).append(ex)
    roots = sorted(
        (ex for ex in by_id.values() if not ex.get("parent")),
        key=lambda e: (str(e.get("start_timestamp")), str(e["id"])),
    )
    ignored, out = frozenset(ignore), []
    for root in roots:
        if root.get("status") in UNFINISHED:
            continue
        kids = sorted(steps.get(str(root["id"]), []), key=lambda e: str(e.get("start_timestamp")))
        if found := _finding(root, kids, ignored):
            out.append(_event(root, found, host))
    return out


def _slim(ex: Mapping[str, Any]) -> Mapping[str, Any]:
    """``ex`` without what no row is made from: a month of outputs does not fit in the unit's
    memory.  Parameters count for a run's top alone, a result only where something went wrong."""
    drop = {"parameters"} if ex.get("parent") else set()
    if ex.get("status") == "succeeded" and _refusal(ex) is None:
        drop.add("result")
    return {k: v for k, v in ex.items() if k not in drop}


# ---------------------------------------------------------------- the two ends
def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _key(ref: str, env: Mapping[str, str]) -> str:
    value = env.get(secret_env_name(ref), "")
    if not value:
        raise FeedError(f"the key is not set: {secret_env_name(ref)} ({ref})")
    return value


def read_executions(
    url: str, key: str, since: str, opener: Any, timeout: float = 60.0
) -> list[Mapping[str, Any]]:
    """Every execution that started after ``since``, newest first."""
    got: list[Mapping[str, Any]] = []
    for page in range(MAX_PAGES):
        query = urllib.parse.urlencode(
            {
                "limit": PAGE,
                "offset": page * PAGE,
                "sort_desc": "true",
                "timestamp_gt": since,
                "include_attributes": ATTRIBUTES,
            }
        )
        req = urllib.request.Request(f"{url.rstrip('/')}/api/v1/executions?{query}")
        req.add_header(KEY_HEADER, key)
        try:
            with opener.open(req, timeout=timeout) as resp:
                batch = json.loads(read_bounded(resp, MAX_PAGE_BYTES))
        except urllib.error.HTTPError as exc:
            exc.close()
            raise FeedError(f"StackStorm answered HTTP {exc.code}") from None
        except (OSError, ValueError) as exc:
            raise FeedError(f"StackStorm cannot be read: {type(exc).__name__}") from None
        if not isinstance(batch, list) or not all(
            isinstance(e, Mapping) and e.get("id") for e in batch
        ):
            raise FeedError("StackStorm's answer is not a list of executions")
        got.extend(_slim(e) for e in batch)
        if len(batch) < PAGE:
            return got
    raise FeedError(f"more than {MAX_PAGES * PAGE} executions since {since}")


def post(url: str, key: str, event: Mapping[str, Any], opener: Any) -> None:
    req = urllib.request.Request(url, data=json.dumps(event).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("X-API-Key", key)
    try:
        with opener.open(req, timeout=20) as resp:
            status = int(resp.status)
    except urllib.error.HTTPError as exc:
        exc.close()
        status = int(exc.code)
    except OSError as exc:
        raise Unreachable(type(exc).__name__) from None
    if status == 429 or status >= 500:
        raise Unreachable(f"HTTP {status}")
    if status != 202:
        raise FeedError(f"the receiver refused {event['event_id']}: HTTP {status}")


def run(
    *,
    url: str,
    key: str,
    ingest_url: str,
    ingest_key: str,
    state_file: Path,
    days: int = 30,
    ignore: Iterable[str] = (),
    host: str | None = None,
    allow_plaintext: bool = False,
    env: Mapping[str, str] | None = None,
    opener: Any = None,
    now: datetime | None = None,
    say: Callable[[str], None] = print,
) -> None:
    """One pass.  ``key`` and ``ingest_key`` are secret names, read from the environment.
    Raises :class:`FeedError` when StackStorm cannot be read, the receiver refuses an event, or
    has not been reached for more than :data:`TOLERATED` passes."""
    env = os.environ if env is None else env
    try:
        check_plaintext(url, credentials=True, allow_plaintext=allow_plaintext)
        check_plaintext(ingest_url, credentials=True, allow_plaintext=False)
    except ValueError as exc:
        raise FeedError(str(exc)) from None
    keys = _key(key, env), _key(ingest_key, env)
    opener = opener or credential_opener()
    started = now or datetime.now(UTC)
    try:
        state = json.loads(state_file.read_text())
    except FileNotFoundError:
        state = {}
    since = state.get("since") or _iso(started - timedelta(days=days))
    sent: dict[str, str] = dict(state.get("sent") or {})

    executions = read_executions(url, keys[0], since, opener)
    events = events_of(executions, host=host or socket.gethostname(), ignore=ignore)
    runs = sum(1 for ex in executions if not ex.get("parent"))
    say(f"read {runs} run(s) since {since}: {len(events)} failed or refused")
    new = 0
    try:
        for event in events:
            if event["event_id"] in sent:
                continue
            post(ingest_url, keys[1], event, opener)
            sent[event["event_id"]] = str(event["timestamp_utc"])
            new += 1
    except Unreachable as exc:
        failed = int(state.get("unreached", 0)) + 1
        kept = {"since": since, "sent": sent, "unreached": failed}
        atomic_write_text(state_file, json.dumps(kept))
        say(f"the receiver was not reached ({exc}), pass {failed} in a row; {new} sent")
        if failed > TOLERATED:
            raise FeedError(f"the receiver has not been reached for {failed} passes") from None
        return

    oldest = min(
        (
            datetime.fromisoformat(str(ex["start_timestamp"]))
            for ex in executions
            if ex.get("status") in UNFINISHED and ex.get("start_timestamp")
        ),
        default=started,
    )
    following = _iso(max(min(started, oldest), started - HOLD) - OVERLAP)
    sent = {uid: when for uid, when in sent.items() if when >= following[:19]}
    atomic_write_text(state_file, json.dumps({"since": following, "sent": sent}))
    say(f"sent {new}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx-st2-failed-runs", description=(__doc__ or "").split("\n")[0]
    )
    ap.add_argument("--url", required=True, help="StackStorm's base URL")
    ap.add_argument("--key-secret", required=True, help="secret:<name> of a read-only API key")
    ap.add_argument("--ingest-url", required=True, help="the audit trail receiver's ingest URL")
    ap.add_argument("--ingest-key-secret", required=True, help="secret:<name> of its ingest key")
    ap.add_argument("--state-file", required=True, type=Path, help="where the next pass starts")
    ap.add_argument("--days", type=int, default=30, help="how far back the first pass reads")
    ap.add_argument("--ignore-reason", action="append", default=[], help="a refusal by design")
    ap.add_argument(
        "--allow-plaintext",
        action="store_true",
        help="allow http to StackStorm on a host that is not loopback",
    )
    args = ap.parse_args(argv)
    try:
        run(
            url=args.url,
            key=args.key_secret,
            ingest_url=args.ingest_url,
            ingest_key=args.ingest_key_secret,
            state_file=args.state_file,
            days=args.days,
            ignore=args.ignore_reason,
            allow_plaintext=args.allow_plaintext,
        )
    except FeedError as exc:
        print(f"hnx-st2-failed-runs: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
