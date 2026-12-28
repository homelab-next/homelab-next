# SPDX-License-Identifier: Apache-2.0
"""Which memory passes are started, and the page for one that is stuck (ADR-0050 decision 2).

``hnx agent memory consolidate --due PROFILE.json...``, what the platform's timer runs, takes
each profile that has ``memory_consolidation`` and is in the sources file, reads its passes from
the controller's job API and submits one when the last is ``every`` or more ago and none is
queued or running.  Without ``--due`` the profiles named are submitted, due or not.  One line per
profile: ``submitted``, ``not due``, ``waiting`` or ``off``.

With ``--due`` it also counts each pass since its last look that failed before it had a pack
(the report helper counts those with one) and pages a profile whose window was not applied three times in a row, once, with one
recovery.  The page names the profile and nothing of its memory.

The settings are one YAML file (``--config``)::

    controller_url: https://controller.example.internal   # scheme://host[:port], no path
    token_file: /etc/hnx/consolidate/token                # a token of scope consolidate
    ca_file: /etc/hnx/consolidate/ca.pem                  # optional, for a private CA
    allow_plaintext: false                                # http to a non-loopback host
    notify_state: /var/lib/hnx/consolidate/notify.json    # --due alone: the notifier's state
    notify: {topic: ..., token_file: ..., ceiling: red, domain: ...}   # --due alone

Exit: 0 every profile has its line, 2 usage or settings, 100 a profile could not be handled (the
controller, its memory or a page): the others still are.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from homelabnext._http import read_bounded
from homelabnext._settingsdoc import read_settings_mapping
from homelabnext.notify import Message, Notifier
from homelabnext.notify.core_pairs import AGENT_MEMORY_CONSOLIDATION_STUCK
from homelabnext.orchestration.verdict import (
    SettingsError,
    _build_notifier,
    _origin,
    _secret_from_file,
    token_opener,
)

from . import consolidation as cons
from .compiler import VerifiedProfile, load_verified_profile
from .errors import AgentError
from .memory import FileBackend, MemoryStore
from .pack import PURPOSE_CONSOLIDATE
from .run_pack import Refused, sources_file

#: the newest jobs of an agent asked for, and the most bytes of an answer
LIST_LIMIT, MAX_BODY = 500, 16 * 1024 * 1024
#: the states of a job that is over
OVER = frozenset({"done", "failed", "cancelled", "budget_killed"})
STUCK, STUCK_CLEARED = AGENT_MEMORY_CONSOLIDATION_STUCK


class ControllerError(Exception):
    """The job API could not be read, or refused: ``reason`` is its own word for why."""

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class Settings:
    controller_url: str
    token_file: str
    ca_file: str | None
    allow_plaintext: bool
    notify_state: str | None
    notify: Mapping[str, Any]


def load_settings(path: str | Path) -> Settings:
    doc = read_settings_mapping(path, SettingsError)
    allowed = {"controller_url", "token_file", "ca_file", "allow_plaintext"}
    if unknown := sorted(set(doc) - allowed - {"notify_state", "notify"}):
        raise SettingsError(f"{path}: unknown setting(s) {unknown}")
    for need in ("controller_url", "token_file"):
        if not doc.get(need):
            raise SettingsError(f"{path}: {need} is required")
    allow = doc.get("allow_plaintext", False)
    notify = doc.get("notify") or {}
    if not isinstance(allow, bool) or not isinstance(notify, Mapping):
        raise SettingsError(f"{path}: allow_plaintext is true or false, notify a mapping")
    return Settings(
        controller_url=_origin(path, doc["controller_url"]),
        token_file=str(doc["token_file"]),
        ca_file=doc.get("ca_file"),
        allow_plaintext=allow,
        notify_state=doc.get("notify_state"),
        notify=dict(notify),
    )


class Jobs:
    """The calls made of the controller's job API: an agent's passes, one job, one submit."""

    def __init__(self, settings: Settings, opener: Any = None) -> None:
        self.s = settings
        self._open = token_opener(settings, opener)

    def _call(self, path: str, body: Mapping[str, Any] | None = None) -> tuple[int, Any]:
        try:
            headers = {
                "Authorization": f"Bearer {_secret_from_file(self.s.token_file, 'token_file')}",
                "Accept": "application/json",
            }
        except SettingsError as exc:
            raise ControllerError(str(exc)) from None
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.s.controller_url + path, data=data, headers=headers)
        try:
            with self._open(req, timeout=20.0) as resp:
                return getattr(resp, "status", 201), json.loads(read_bounded(resp, MAX_BODY))
        except urllib.error.HTTPError as exc:
            try:
                reason = str(json.loads(read_bounded(exc, 4096)).get("reason") or "")
            except (OSError, ValueError, AttributeError):
                reason = ""
            raise ControllerError(f"the controller answered {exc.code} {reason}", reason) from None
        except (OSError, ValueError, RecursionError) as exc:
            raise ControllerError(f"the controller could not be read: {exc}") from None

    def passes(self, agent_key: str) -> list[dict[str, Any]]:
        """The agent's memory passes among its newest jobs, newest first."""
        query = urllib.parse.urlencode({"agent": agent_key, "limit": LIST_LIMIT})
        _, doc = self._call(f"/jobs?{query}")
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, list):
            raise ControllerError("the job list is not a list")
        found = [j for j in jobs if isinstance(j, dict) and j.get("purpose") == PURPOSE_CONSOLIDATE]
        if not found and len(jobs) >= LIST_LIMIT:  # an older pass may be out of sight
            raise ControllerError(
                f"the newest {LIST_LIMIT} jobs of {agent_key} are listed and none of them a "
                "memory pass: give the token the scope consolidate, which lists passes alone"
            )
        return found

    def job(self, run_id: str) -> dict[str, Any]:
        _, doc = self._call(f"/jobs/{urllib.parse.quote(run_id, safe='')}")
        if not isinstance(doc, dict):
            raise ControllerError("the job record is not an object")
        return doc

    def submit(self, agent_key: str, after: str) -> tuple[str, bool]:
        """Submit the pass that follows the run ``after``; the key makes two callers one.  The
        run's id, and whether it is an earlier submit's run (the key was used)."""
        status, doc = self._call(
            "/jobs",
            {
                "agent_key": agent_key,
                "purpose": PURPOSE_CONSOLIDATE,
                "idempotency_key": f"{PURPOSE_CONSOLIDATE}:{agent_key}:{after}",
            },
        )
        if not isinstance(doc, dict) or not isinstance(doc.get("run_id"), str):
            raise ControllerError("the submit answered no run id")
        return doc["run_id"], status == 200


def _when(job: Mapping[str, Any], *names: str) -> datetime:
    for name in names:
        if isinstance(value := job.get(name), str):
            try:
                found = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                break
            if found.tzinfo:
                return found
            break
    raise ControllerError("a job of the list has no readable time")


def start(profile: VerifiedProfile, jobs: Jobs, *, due: bool, now: datetime) -> str:
    """The line of one profile that is in the sources file: submit its pass, or say why not."""
    key = profile["id"].removeprefix("profile:")
    every = cons.duration(profile["memory_consolidation"]["every"])
    passes = jobs.passes(key)
    for job in passes:
        if job.get("state") not in OVER:
            if job.get("state") == "queued":
                since = _when(job, "created_at")
                if now - since > every:
                    return f"waiting since {since:%Y-%m-%dT%H:%MZ}"
            return "waiting (a pass is queued or running)"
    last = passes[0] if passes else None
    if due and last is not None:
        following = _when(last, "finished_at", "created_at") + every
        if now < following:
            return f"not due (next after {following:%Y-%m-%dT%H:%MZ})"
    try:
        run_id, replayed = jobs.submit(key, str(last["run_id"]) if last else "first")
    except ControllerError as exc:
        if exc.reason == "pack_off":
            return "off (the controller builds no pack for it)"
        raise
    if not replayed:
        return f"submitted {run_id}"
    if jobs.job(run_id).get("state") in OVER:
        raise ControllerError(
            "the submit was answered with a run that is over (its key is used): nothing submitted"
        )
    return "waiting (a pass is queued or running)"


def count_unpacked(profile: VerifiedProfile, jobs: Jobs, store: MemoryStore) -> None:
    """Count, oldest first, the passes since the last look that failed before they had a pack;
    the report helper counts those with one.  A failure older than the last pass that applied
    counts nothing, nor does ``deferred``: there was no finished run to show, so an idle agent
    pages nobody.  Without a mark only the newest pass is looked at, so failures of long ago do
    not add up.  Every other class counts, each
    being a pass that cannot be built until something is changed: ``unit-failed``,
    ``timeout``, ``profile``, ``deny-file``, ``grants``, ``over-bound``, ``mismatch``, and a
    failure before any pack was asked for (no notice, as ``pack-off``)."""
    passes = jobs.passes(profile["id"].removeprefix("profile:"))
    seen, applied_at = store.pass_marks(profile)
    fresh = []
    for job in passes[:1] if seen is None else passes:
        if job.get("run_id") == seen:
            break
        fresh.append(job)
    moved = datetime.fromisoformat(applied_at.replace("Z", "+00:00")) if applied_at else None
    for job in reversed(fresh):
        if job.get("state") not in OVER:
            break
        run_id, applied = str(job.get("run_id")), None
        if job["state"] == "failed":
            detail = jobs.job(run_id)
            if not detail.get("pack_id") and detail.get("pack_notice") != "deferred":
                old = moved and _when(job, "finished_at", "created_at") < moved
                applied = None if old else False
        store.count_pass(profile, run_id, applied=applied, looked=True)


def watch(
    profile: VerifiedProfile,
    jobs: Jobs,
    store: MemoryStore,
    notifier: Notifier,
    *,
    topic: str | None,
) -> None:
    """Count the passes that had no pack, then report the counter."""
    count_unpacked(profile, jobs, store)
    notifier.register_pair(STUCK, STUCK_CLEARED)
    owner = profile["id"]
    key = f"agent-memory-consolidation/{owner}"
    stuck = store.pass_stuck(profile)
    if stuck.refusals >= cons.STUCK_AFTER:
        message = Message(
            key, STUCK,
            f"{owner}: the last {stuck.refusals} consolidation passes of one window were not "
            "applied, and no run is consolidated until one is",
            level="warn", tags=("warning",), topic=topic,
        )  # fmt: skip
        notifier.report(key, "stuck", message, scope=owner)
    else:
        message = Message(key, STUCK_CLEARED, f"{owner}: no window is stuck", topic=topic)
        notifier.report(key, "ok", message, scope=owner)


def run(
    profiles: Sequence[str],
    *,
    due: bool,
    config: str,
    sources: str,
    policy: str,
    lock: str,
    state: str | None,
    deny: str | None,
    now: Callable[[], datetime],
    opener: Any = None,
    notifier: Notifier | None = None,
) -> int:
    from .cli import _lock, _policy

    try:
        settings = load_settings(config)
        jobs = Jobs(settings, opener)
        named = sources_file(sources)
        compiled = [load_verified_profile(p, _policy(policy), _lock(lock)) for p in profiles]
        store = None
        if due:
            if not (state and deny and settings.notify_state):
                raise SettingsError("--due takes --state, --deny and the settings' notify_state")
            backend = FileBackend(state, deny_path=deny, quarantine=False)
            store = MemoryStore(backend, now=now)
            notifier = notifier or _build_notifier(
                SimpleNamespace(notify=settings.notify, state=settings.notify_state)
            )
    except (AgentError, OSError, ValueError, Refused, SettingsError) as exc:
        print(f"hnx agent memory consolidate: {exc}", file=sys.stderr)
        return 2
    code = 0
    for profile in compiled:
        owner = profile["id"]
        try:
            if not cons.enabled(profile):
                print(f"{owner}: off (no memory_consolidation)")
                continue
            if store is not None:
                assert notifier is not None
                try:  # a page that fails does not keep the pass from starting
                    watch(profile, jobs, store, notifier, topic=settings.notify.get("topic"))
                except Exception as exc:  # the type alone: it could quote what was read
                    print(
                        f"hnx agent memory consolidate: {owner}: its stuck counter or page: "
                        f"{type(exc).__name__}",
                        file=sys.stderr,
                    )
                    code = 100
            if owner not in named:
                print(f"{owner}: off (not in the sources file)")
                continue
            print(f"{owner}: {start(profile, jobs, due=due, now=now())}")
        except Exception as exc:  # one profile's fault ends no other's line
            # the type alone, unless the words are this command's own
            why = str(exc) if isinstance(exc, ControllerError) else type(exc).__name__
            print(f"hnx agent memory consolidate: {owner}: {why}", file=sys.stderr)
            code = 100
    return code
