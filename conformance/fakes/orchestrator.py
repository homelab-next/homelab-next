# SPDX-License-Identifier: Apache-2.0
"""In-memory orchestrator: a queue of runs, each started when waited on, on its own worker.

A run starts only when a caller waits on it (so a submit followed by a cancel never races a
scheduler) and a slot is free; it then executes on a worker thread holding one of ``slots``
slots, so a check can cancel, kill or restart around a run that is genuinely running.  Every
hold is tied to its worker: cancel, kill, deadline expiry and restart end the run and release
the slot at once, without waiting for the job body, and a result the stopped worker produces
later is discarded (``conformance/protocols/orchestration.py``, clauses a-e).

It also offers every optional feature (clauses f-k).  A free slot goes to the waited-on queued run
with the lowest ``priority`` (then the earliest), and a slot freed by a finished run is handed on
at once.  Each run is placed on one of :data:`BACKENDS` that satisfies its job's constraints and
exclusivity; a retry of a job that is not local-only escalates to a cloud backend that satisfies
them, as the controller re-runs a session on cloud.  Every attempt is recorded with its backend
and lane.
"""

from __future__ import annotations

import copy
import itertools
import json
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from conformance.fakes.portable_defects import (
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
)
from conformance.fakes.portable_tree import (
    ChangesIds,
    DoublesHeldRecords,
    DropsDetail,
    LosesARecord,
    TreePortable,
    canonical_json,
    json_lines,
)
from conformance.protocols.orchestration import (
    TERMINAL,
    Backend,
    BudgetSpent,
    Capacity,
    ConstraintsUnsatisfiable,
    OrchestrationError,
    Placement,
    RunStatus,
    RunTrace,
    ShadowRunPending,
    UnknownJob,
)
from homelabnext.modules.importcheck import ImportRefused

#: the fake's backends: two local ones and a cloud one (fictional names)
BACKENDS = (
    Backend("local-a", "local", frozenset({"gpu", "large"}), 131072),
    Backend("local-b", "local", frozenset({"gpu"}), 32768),
    Backend("cloud-a", "cloud", frozenset({"large"}), 200000),
)
CONSTRAINT_KEYS = frozenset({"require_tags", "min_context", "exclusive"})
DEFAULT_PRIORITY = 50


class FakeOrchestrator:
    features = frozenset(
        {
            "admission",
            "deadline",
            "fault-injection",
            "priority",
            "shadow",
            "constraints",
            "local-only",
            "list-runs",
            "fleet-stop",
            "budgets",
            "trace",
            "auth",
        }
    )
    cancel_grace_s = 0.01  # every release is synchronous here; this only bounds a leak's wait

    def __init__(self, slots: int = 2) -> None:
        if slots < 1:
            raise ValueError("slots must be >= 1")
        self.slots = slots
        self._cv = threading.Condition()
        self._jobs: dict[str, tuple[Callable[[Mapping[str, Any]], Any], int]] = {}
        self._opts: dict[str, dict[str, Any]] = {}  # job -> constraints, local_only
        self._runs: dict[str, dict[str, Any]] = {}
        self._keys: dict[tuple[str, str], str] = {}
        self._n = 0
        self._holds: dict[str, int] = {}  # run id -> the worker token holding its slot
        self._tokens = itertools.count(1)
        self._timers: list[threading.Timer] = []
        self._stopped = False  # kept through a restart
        self._traces = itertools.count(1)
        self._actors: dict[str, str | None] = {}  # run id -> whom it was submitted for

    # ---------------------------------------------------------------- contract
    def define(
        self,
        name,
        handler,
        *,
        retries=0,
        constraints=None,
        local_only=False,
        max_runtime_s=None,
    ):
        if retries < 0:
            raise ValueError("retries must be >= 0")
        c = _constraints(constraints)
        opts = {"constraints": c, "local_only": bool(local_only), "runtime": max_runtime_s}
        with self._cv:
            if self._reject_unsatisfiable() and not any(
                self._meets(b, opts) for b in self.backends()
            ):
                raise ConstraintsUnsatisfiable(f"no backend satisfies {name}'s constraints {c}")
            self._jobs[name] = (handler, retries)
            self._opts[name] = opts

    def submit(
        self, name, params, *, idempotency_key, deadline_s=None, priority=None, shadow=False
    ):
        with self._cv:
            if name not in self._jobs:
                raise UnknownJob(name)
            if not idempotency_key:
                raise ValueError("idempotency_key is required")
            if deadline_s is not None and deadline_s <= 0:
                raise ValueError("deadline_s must be > 0")
            if priority is not None and (
                isinstance(priority, bool) or not isinstance(priority, int) or priority < 1
            ):
                raise ValueError("priority must be an int >= 1")
            key = (name, idempotency_key)
            if key in self._keys and self._dedupe():
                return self._keys[key]
            if self._refuses_submits():
                raise OrchestrationError("the fleet is stopped")
            if shadow and self._unfinished_shadow(name):
                raise ShadowRunPending(f"{name} already has an unfinished shadow run")
            self._n += 1
            run_id = f"run-{self._n}"
            self._runs[run_id] = {
                "name": name,
                "params": copy.deepcopy(dict(params)),
                "state": "queued",
                "attempts": 0,
                "result": None,
                "error": None,
                "deadline": None if deadline_s is None else time.monotonic() + deadline_s,
                "priority": DEFAULT_PRIORITY if priority is None else priority,
                "seq": self._n,
                "shadow": bool(shadow),
                "wanted": False,  # a caller has waited on it: only such a run is admitted
                "backend": None,
                "placements": [],
                "trace": self._new_trace(),
                "parent_trace": None,
                "attempt_traces": [],
                "failure": None,
                "timed": False,
            }
            self._keys[key] = run_id
            if deadline_s is not None:
                timer = threading.Timer(deadline_s, self._expire, (run_id,))
                timer.daemon = True
                self._timers.append(timer)
                timer.start()
            return run_id

    def wait(self, run_id, timeout=5.0):
        end = time.monotonic() + timeout
        with self._cv:
            r = self._runs[run_id]
            r["wanted"] = True
            while True:
                if r["state"] == "queued":
                    self._admit()
                if r["state"] in TERMINAL:
                    break
                left = end - time.monotonic()
                if left <= 0:
                    break
                self._cv.wait(left)
            return self._status(run_id)

    def cancel(self, run_id):
        with self._cv:
            r = self._runs[run_id]
            if r["state"] == "queued":
                r["state"] = "cancelled"
            elif r["state"] == "running":
                self._stop(run_id, "cancelled", None, why="cancel")
            return self._status(run_id)

    # ---------------------------------------------------------------- auth
    def as_caller(self, token, *, actor=None):
        return _FakeCaller(self, token, actor)

    def _refuses_anonymous(self) -> bool:
        return True

    def _refuses_read_administration(self) -> bool:
        return True

    def _hides(self, run_id: str, actor: str | None) -> bool:
        return run_id not in self._actors or self._actors[run_id] != actor

    # ---------------------------------------------------------------- admission
    def capacity(self) -> Capacity:
        with self._cv:
            return Capacity(self.slots, len(self._holds), frozenset(self._holds))

    # ---------------------------------------------------------------- placements, list-runs
    def backends(self) -> tuple[Backend, ...]:
        return BACKENDS

    def placements(self, run_id: str) -> tuple[Placement, ...]:
        with self._cv:
            return tuple(self._runs[run_id]["placements"])

    def runs(self, state: str | None = None) -> list[RunStatus]:
        with self._cv:
            return [
                self._status(rid)
                for rid, r in self._runs.items()
                if state is None or r["state"] == state
            ]

    # ---------------------------------------------------------------- budgets, trace
    def failure(self, run_id: str) -> str | None:
        with self._cv:
            return self._runs[run_id]["failure"]

    def trace(self, run_id: str) -> RunTrace:
        with self._cv:
            r = self._runs[run_id]
            return RunTrace(r["trace"], r["parent_trace"])

    def attempt_traces(self, run_id: str) -> tuple[str, ...]:
        with self._cv:
            return tuple(self._runs[run_id]["attempt_traces"])

    def resubmit(self, run_id: str) -> str:
        with self._cv:
            old = self._runs[run_id]
            if old["state"] != "failed":
                raise OrchestrationError(
                    f"{run_id} is {old['state']}: only a failed run is resubmitted"
                )
            new = self.submit(old["name"], old["params"], idempotency_key=f"resubmit-{run_id}")
            self._link(self._runs[new], old)
            return new

    def _new_trace(self) -> str:
        return f"{next(self._traces):032x}"

    def _link(self, new: dict[str, Any], old: Mapping[str, Any]) -> None:
        new["parent_trace"] = old["trace"]

    def _attempt_trace(self, r: Mapping[str, Any]) -> str:
        return r["trace"]

    def _budget_spent(self, exc: Exception) -> bool:
        """Only the typed signal spends a budget, never what an error says."""
        return isinstance(exc, BudgetSpent)

    def _arm_deadline(self, run_id: str) -> None:
        """One timer for the whole run, started with its first attempt."""
        r = self._runs[run_id]
        seconds = self._opts[r["name"]]["runtime"]
        if seconds is None or r["timed"]:
            return
        r["timed"] = True
        timer = threading.Timer(seconds, self._expire, (run_id,))
        timer.daemon = True
        self._timers.append(timer)
        timer.start()

    # ---------------------------------------------------------------- fleet stop
    def stop(self) -> None:
        with self._cv:
            self._stopped = True
            self._stop_runs()

    def start(self) -> None:
        with self._cv:
            self._stopped = False
            self._admit()
            self._cv.notify_all()

    def _refuses_submits(self) -> bool:
        return self._stopped

    def _stop_runs(self) -> None:
        """Cancel every running run; queued ones stay."""
        for run_id, r in list(self._runs.items()):
            if r["state"] == "running":
                self._stop(run_id, "cancelled", None, why="cancel")

    # ---------------------------------------------------------------- fault injection
    def kill(self, run_id: str) -> None:
        """The worker of ``run_id`` dies: the run fails and its slot is released."""
        with self._cv:
            if self._runs[run_id]["state"] == "running":
                self._stop(run_id, "failed", "worker died", why="kill")

    def restart(self) -> None:
        """Restart in place: every worker is lost; runs and idempotency keys are kept."""
        with self._cv:
            self._reconcile()

    def close(self) -> None:
        for timer in self._timers:
            timer.cancel()

    # ---------------------------------------------------------------- internals
    def _dedupe(self) -> bool:
        return True

    def _status(self, run_id: str) -> RunStatus:
        r = self._runs[run_id]
        return RunStatus(run_id, r["state"], r["attempts"], r["result"], r["error"])

    def _order(self, run_id: str) -> tuple[int, int]:
        """Which queued run a free slot goes to first: the lowest priority, then the earliest."""
        r = self._runs[run_id]
        return (r["priority"], r["seq"])

    def _admit(self) -> None:
        """Start waited-on queued runs, best first, while a slot is free and a backend takes
        them."""
        while not self._stopped and len(self._holds) < self.slots:
            ready = [
                rid
                for rid, r in self._runs.items()
                if r["state"] == "queued" and r["wanted"] and self._place(rid) is not None
            ]
            if not ready:
                return
            self._start(min(ready, key=self._order))

    def _start(self, run_id: str) -> None:
        token = next(self._tokens)
        r = self._runs[run_id]
        r["backend"] = self._place(run_id)
        r["state"] = "running"
        self._arm_deadline(run_id)
        r["placements"].append(Placement(len(r["placements"]) + 1, r["backend"], self._lane(r)))
        self._holds[run_id] = token
        threading.Thread(target=self._work, args=(run_id, token), daemon=True).start()

    # ---------------------------------------------------------------- placement
    def _meets(self, b: Backend, opts: Mapping[str, Any]) -> bool:
        """``b`` satisfies the job's constraints and locality, whatever runs on it."""
        c = opts["constraints"]
        if opts["local_only"] and b.locality != "local":
            return False
        if not set(c.get("require_tags", ())) <= b.tags:
            return False
        need = c.get("min_context")
        return need is None or (b.max_context is not None and b.max_context >= need)

    def _occupants(self, backend: str, run_id: str) -> list[str]:
        return [
            rid
            for rid, r in self._runs.items()
            if rid != run_id and r["state"] == "running" and r["backend"] == backend
        ]

    def _free_for(self, b: Backend, run_id: str) -> bool:
        """Exclusivity: no exclusive run on ``b``, and an exclusive run only on an idle one."""
        others = self._occupants(b.name, run_id)
        if any(self._exclusive(rid) for rid in others):
            return False
        return not (self._exclusive(run_id) and others)

    def _exclusive(self, run_id: str) -> bool:
        return bool(self._opts[self._runs[run_id]["name"]]["constraints"].get("exclusive"))

    def _eligible(self, run_id: str) -> list[Backend]:
        opts = self._opts[self._runs[run_id]["name"]]
        return [b for b in self.backends() if self._meets(b, opts) and self._free_for(b, run_id)]

    def _place(self, run_id: str) -> str | None:
        """The backend a starting run goes to: an eligible local one first, else a cloud one."""
        ok = self._eligible(run_id)
        ok.sort(key=lambda b: b.locality != "local")
        return ok[0].name if ok else None

    def _retry_backend(self, run_id: str) -> str:
        """Where a retry runs: a job that is not local-only escalates to an eligible cloud
        backend (the controller's cloud re-run); otherwise the run stays where it is."""
        r = self._runs[run_id]
        if not self._opts[r["name"]]["local_only"]:
            for b in self._eligible(run_id):
                if b.locality == "cloud":
                    return b.name
        return r["backend"]

    def _lane(self, r: Mapping[str, Any]) -> str:
        return "shadow" if r["shadow"] else "real"

    def _retry_lane(self, r: Mapping[str, Any]) -> str:
        return self._lane(r)

    def _unfinished_shadow(self, name: str) -> bool:
        return any(
            r["name"] == name and r["shadow"] and r["state"] not in TERMINAL
            for r in self._runs.values()
        )

    def _reject_unsatisfiable(self) -> bool:
        return True

    def _live(self, run_id: str, token: int) -> bool:
        return self._holds.get(run_id) == token and self._runs[run_id]["state"] == "running"

    def _accepts(self, run_id: str, token: int) -> bool:
        """Whether the worker ``token`` may still record what its body returned."""
        return self._live(run_id, token)

    def _work(self, run_id: str, token: int) -> None:
        with self._cv:
            r = self._runs[run_id]
            handler, retries = self._jobs[r["name"]]
        for n in range(retries + 1):
            with self._cv:
                if not self._live(run_id, token):
                    return
                r["attempts"] += 1
                r["attempt_traces"].append(self._attempt_trace(r))
                if n:  # the first attempt was placed when the run started
                    r["backend"] = self._retry_backend(run_id)
                    r["placements"].append(Placement(n + 1, r["backend"], self._retry_lane(r)))
                params = copy.deepcopy(r["params"])
            spent = False
            try:
                result, error = handler(params), None
            except Exception as exc:
                result, error = None, f"{type(exc).__name__}: {exc}"
                spent = self._budget_spent(exc)
            with self._cv:
                if not self._accepts(run_id, token):
                    return  # stopped while the body ran: its result is discarded
                r["result"], r["error"] = result, error
                if error is None:
                    break
                if spent:
                    r["failure"] = "budget"
                    if self._ends_on_budget():
                        break
                self._attempt_failed(run_id)
        with self._cv:
            if self._accepts(run_id, token):
                r["state"] = "succeeded" if r["error"] is None else "failed"
                self._release(run_id, "done")
                self._admit()
            self._cv.notify_all()

    def _ends_on_budget(self) -> bool:
        return True

    def _attempt_failed(self, run_id: str) -> None:
        """An attempt failed and the run may retry: it stays live and keeps its hold."""

    def _stop(self, run_id: str, state: str, error: str | None, *, why: str) -> None:
        r = self._runs[run_id]
        r["state"], r["error"] = state, error
        self._release(run_id, why)
        self._admit()
        self._cv.notify_all()

    def _release(self, run_id: str, why: str) -> None:
        self._holds.pop(run_id, None)

    def _expire(self, run_id: str) -> None:
        with self._cv:
            r = self._runs.get(run_id)
            if r is None or r["state"] in TERMINAL:
                return
            r["failure"] = "deadline"
            if r["state"] == "queued":
                r["state"], r["error"] = "failed", "deadline exceeded before the run started"
                self._cv.notify_all()
            else:
                self._stop(run_id, "failed", "deadline exceeded", why="deadline")

    def _reconcile(self) -> None:
        for r in self._runs.values():
            if r["state"] == "running":
                r["state"], r["error"] = "failed", "orchestrator restarted: worker lost"
        self._holds.clear()  # rebuilt from live workers, and there are none
        self._cv.notify_all()


class _FakeCaller:
    """The fake as one caller (feature ``auth``)."""

    def __init__(self, o: FakeOrchestrator, token: str | None, actor: str | None) -> None:
        self._o, self._token, self._actor = o, token, actor

    def _authenticate(self) -> None:
        if self._token is None and self._o._refuses_anonymous():
            raise PermissionError("no token")

    def _write(self) -> None:
        self._authenticate()
        if self._token == "read":
            raise PermissionError("a read token changes nothing")

    def _own(self, run_id: str) -> None:
        self._write()
        if self._token is not None and self._o._hides(run_id, self._actor):
            raise UnknownJob(run_id)

    def submit(self, name, params, *, idempotency_key):
        self._write()
        key = f"{self._actor or ''}\x1f{idempotency_key}"
        run_id = self._o.submit(name, params, idempotency_key=key)
        self._o._actors[run_id] = self._actor
        return run_id

    def wait(self, run_id, timeout=5.0):
        self._own(run_id)
        return self._o.wait(run_id, timeout)

    def cancel(self, run_id):
        self._own(run_id)
        return self._o.cancel(run_id)

    def runs(self, state=None):
        self._authenticate()
        return [
            r
            for r in self._o.runs(state)
            if self._token != "jobs" or not self._o._hides(r.run_id, self._actor)
        ]

    def drain(self):
        self._administer()

    def reload(self):
        self._administer()

    def _administer(self) -> None:
        self._authenticate()
        if self._token is not None and (
            self._token != "read" or self._o._refuses_read_administration()
        ):
            raise PermissionError("needs the admin scope")


class AnonymousAcceptedOrchestrator(FakeOrchestrator):
    """Defect: a call without a token is served."""

    def _refuses_anonymous(self) -> bool:
        return False


class ReadAdministersOrchestrator(FakeOrchestrator):
    """Defect: a read token may drain a backend and reload the definitions."""

    def _refuses_read_administration(self) -> bool:
        return False


class JobsSeeEveryActorOrchestrator(FakeOrchestrator):
    """Defect: a jobs token reads and cancels any actor's run."""

    def _hides(self, run_id: str, actor: str | None) -> bool:
        return False


class NoDedupeOrchestrator(FakeOrchestrator):
    """Defect: the idempotency key is ignored, so a repeated submit runs the job again."""

    def _dedupe(self) -> bool:
        return False


class LeakOnCancelOrchestrator(FakeOrchestrator):
    """Defect: cancelling a running run marks it cancelled but never returns its slot."""

    def _release(self, run_id: str, why: str) -> None:
        if why != "cancel":
            super()._release(run_id, why)
        else:  # the hold stays, but no worker owns it any more
            self._holds[run_id] = -1


class LeakOnKillOrchestrator(FakeOrchestrator):
    """Defect: a worker that dies fails its run but its slot is never returned."""

    def _release(self, run_id: str, why: str) -> None:
        if why != "kill":
            super()._release(run_id, why)
        else:
            self._holds[run_id] = -1


class NoRestartReconcileOrchestrator(FakeOrchestrator):
    """Defect: a restart loses the workers but leaves their runs ``running`` and their slots
    held -- the ghost a TTL-only reaper leaves until the timer fires."""

    def _reconcile(self) -> None:
        for run_id in self._holds:
            self._holds[run_id] = -1  # the worker is gone; its hold and its run state are not
        self._cv.notify_all()


class TTLReleaseOrchestrator(FakeOrchestrator):
    """Defect: holds end by a timer, not by events -- each slot is dropped a fixed time after it
    was granted, whether the run is still executing or not, and cancel/kill/deadline/restart
    release nothing.  The TTL is shorter than the grace, so every release looks prompt.  A hold is
    over once its time is, also when a loaded machine runs the timer's thread late: a check that
    asks then must see the defect."""

    TTL_S = 0.005

    def __init__(self, slots: int = 2) -> None:
        super().__init__(slots)
        self._granted: dict[str, tuple[Any, float]] = {}

    def _release(self, run_id: str, why: str) -> None:
        if why == "done":
            super()._release(run_id, why)

    def _start(self, run_id: str) -> None:
        super()._start(run_id)
        self._granted[run_id] = (self._holds[run_id], time.monotonic())
        timer = threading.Timer(self.TTL_S, self._drop_expired)
        timer.daemon = True
        timer.start()

    def _drop_expired(self) -> None:
        with self._cv:
            for run_id, (token, at) in list(self._granted.items()):
                if time.monotonic() - at >= self.TTL_S:
                    del self._granted[run_id]
                    if self._holds.get(run_id) == token:
                        del self._holds[run_id]
                        self._cv.notify_all()

    def capacity(self) -> Capacity:
        self._drop_expired()
        return super().capacity()


class LyingCapacityOrchestrator(FakeOrchestrator):
    """Defect: a stopped run's slot leaks, so admission stays blocked, but ``capacity()`` lists
    only the holders whose run is still ``running``: the report looks clean, the effect is not."""

    def _release(self, run_id: str, why: str) -> None:
        if why == "done":
            super()._release(run_id, why)
        else:
            self._holds[run_id] = -1

    def capacity(self) -> Capacity:
        with self._cv:
            live = frozenset(r for r in self._holds if self._runs[r]["state"] == "running")
            return Capacity(self.slots, len(live), live)


class RestartRerunsLiveRunOrchestrator(FakeOrchestrator):
    """Defect: a restart requeues the runs that were executing and clears the slots but never
    stops their old workers, so a requeued run executes a second time beside its first worker,
    and either may report."""

    def _reconcile(self) -> None:
        for r in self._runs.values():
            if r["state"] == "running":
                r["state"] = "queued"
        self._holds.clear()
        self._cv.notify_all()

    def _live(self, run_id: str, token: int) -> bool:
        return self._runs[run_id]["state"] == "running"


class LateResultLandsOrchestrator(FakeOrchestrator):
    """Defect: holds are released on time, but a stopped worker's result is still recorded when
    its body returns (no compare-and-swap on the run's state)."""

    def _accepts(self, run_id: str, token: int) -> bool:
        return self._holds.get(run_id) in (token, None)


class LeakOnFailureOrchestrator(FakeOrchestrator):
    """Defect: only the success path releases; a run whose last attempt failed keeps its slot."""

    def _release(self, run_id: str, why: str) -> None:
        if why == "done" and self._runs[run_id]["state"] == "failed":
            self._holds[run_id] = -1
        else:
            super()._release(run_id, why)


class AttemptScopedHoldOrchestrator(FakeOrchestrator):
    """Defect: the hold belongs to an attempt, not to the run.  A failed attempt returns the slot
    and the retry runs holding nothing, as when liveness is judged by an attempt's process: the
    run is live between attempts, but admission no longer counts it."""

    def _attempt_failed(self, run_id: str) -> None:
        self._holds.pop(run_id, None)
        self._cv.notify_all()

    def _live(self, run_id: str, token: int) -> bool:
        return self._runs[run_id]["state"] == "running"


def _constraints(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or set(raw) - CONSTRAINT_KEYS:
        raise ValueError(f"constraints take only {sorted(CONSTRAINT_KEYS)}")
    out: dict[str, Any] = {}
    tags = raw.get("require_tags", ())
    if isinstance(tags, str) or not all(isinstance(t, str) and t for t in tags):
        raise ValueError("require_tags must be a list of tag names")
    if tags:
        out["require_tags"] = tuple(tags)
    ctx = raw.get("min_context")
    if ctx is not None:
        if isinstance(ctx, bool) or not isinstance(ctx, int) or ctx < 1:
            raise ValueError("min_context must be an int >= 1")
        out["min_context"] = ctx
    if raw.get("exclusive"):
        out["exclusive"] = True
    return out


# ---------------------------------------------------------------- optional-feature defects
class FirstComeFirstServedOrchestrator(FakeOrchestrator):
    """Defect: ``priority`` is accepted and ignored; queued runs start in submit order."""

    def _order(self, run_id: str) -> tuple[int, int]:
        return (0, self._runs[run_id]["seq"])


class ShadowRetryOnRealLaneOrchestrator(FakeOrchestrator):
    """Defect: the lane is chosen per attempt from the default, so a shadow run's retry
    executes on the real lane."""

    def _retry_lane(self, r: Mapping[str, Any]) -> str:
        return "real"


class ShadowLimitCountsRunningOrchestrator(FakeOrchestrator):
    """Defect: the one-shadow-run limit counts only running shadow runs, so a second one is
    accepted while the first is still queued."""

    def _unfinished_shadow(self, name: str) -> bool:
        return any(
            r["name"] == name and r["shadow"] and r["state"] == "running"
            for r in self._runs.values()
        )


class BestEffortPlacementOrchestrator(FakeOrchestrator):
    """Defect: a job no backend can satisfy is accepted and its runs are placed on the first
    backend anyway (best-effort placement)."""

    def _reject_unsatisfiable(self) -> bool:
        return False

    def _place(self, run_id: str) -> str | None:
        opts = self._opts[self._runs[run_id]["name"]]
        if not any(self._meets(b, opts) for b in self.backends()):
            return self.backends()[0].name
        return super()._place(run_id)


class RetryIgnoresConstraintsOrchestrator(FakeOrchestrator):
    """Defect: the first attempt is placed by the constraints, but a retry escalates to the
    first cloud backend without them (the cloud re-run path skips the affinity check)."""

    def _retry_backend(self, run_id: str) -> str:
        r = self._runs[run_id]
        if not self._opts[r["name"]]["local_only"]:
            for b in self.backends():
                if b.locality == "cloud":
                    return b.name
        return r["backend"]


class ExclusiveNotEnforcedOrchestrator(FakeOrchestrator):
    """Defect: ``exclusive`` is recorded but placement never looks at what else runs on a
    backend."""

    def _free_for(self, b: Backend, run_id: str) -> bool:
        return True


class LocalOnlyEscalatesOrchestrator(FakeOrchestrator):
    """Defect: a failed attempt of a local-only job is re-run on cloud anyway (the escalation
    path does not read ``local_only``)."""

    def _retry_backend(self, run_id: str) -> str:
        r = self._runs[run_id]
        opts = {**self._opts[r["name"]], "local_only": False}
        for b in self.backends():
            if b.locality == "cloud" and self._meets(b, opts) and self._free_for(b, run_id):
                return b.name
        return r["backend"]


class RowPerAttemptOrchestrator(FakeOrchestrator):
    """Defect: ``runs()`` reads a table with one row per attempt, so a retried run is listed
    once per attempt."""

    def runs(self, state: str | None = None) -> list[RunStatus]:
        with self._cv:
            return [
                self._status(rid)
                for rid, r in self._runs.items()
                if state is None or r["state"] == state
                for _ in range(max(1, r["attempts"]))
            ]


class StopAcceptsSubmitsOrchestrator(FakeOrchestrator):
    """Defect: a stopped fleet still accepts submits (they wait in the queue)."""

    def _refuses_submits(self) -> bool:
        return False


class StopLeavesRunningOrchestrator(FakeOrchestrator):
    """Defect: a stop refuses new work and leaves the running runs running."""

    def _stop_runs(self) -> None:
        pass


class StopCancelsQueuedOrchestrator(FakeOrchestrator):
    """Defect: a stop throws the queue away with the running runs."""

    def _stop_runs(self) -> None:
        for r in self._runs.values():
            if r["state"] == "queued":
                r["state"] = "cancelled"
        super()._stop_runs()


class RestartForgetsStopOrchestrator(FakeOrchestrator):
    """Defect: the stop is kept in memory, so a restart starts the fleet again."""

    def _reconcile(self) -> None:
        self._stopped = False
        super()._reconcile()


class BudgetRetriedOrchestrator(FakeOrchestrator):
    """Defect: a spent budget is retried like any other failure (and escalates as one)."""

    def _ends_on_budget(self) -> bool:
        return False


class BudgetFromTextOrchestrator(FakeOrchestrator):
    """Defect: the budget class is read from what an error says."""

    def _budget_spent(self, exc: Exception) -> bool:
        return super()._budget_spent(exc) or "run_budget_exhausted" in str(exc)


class DeadlinePerAttemptOrchestrator(FakeOrchestrator):
    """Defect: every attempt gets the whole ``max_runtime_s`` again."""

    def _arm_deadline(self, run_id: str) -> None:
        pass

    def _attempt_failed(self, run_id: str) -> None:
        r = self._runs[run_id]
        seconds = self._opts[r["name"]]["runtime"]
        if seconds is None:
            return
        for timer in r.get("attempt_timers", []):
            timer.cancel()
        r["attempt_timers"] = [threading.Timer(seconds, self._expire, (run_id,))]
        for timer in r["attempt_timers"]:
            timer.daemon = True
            self._timers.append(timer)
            timer.start()


class TracePerAttemptOrchestrator(FakeOrchestrator):
    """Defect: every attempt starts a trace of its own."""

    def _attempt_trace(self, r: Mapping[str, Any]) -> str:
        return self._new_trace() if r["attempts"] > 1 else r["trace"]


class ResubmitKeepsTraceOrchestrator(FakeOrchestrator):
    """Defect: a resubmit reuses its parent's trace, so two runs cannot be told apart."""

    def _link(self, new: dict[str, Any], old: Mapping[str, Any]) -> None:
        new["trace"], new["parent_trace"] = old["trace"], old["trace"]


#: what a run record holds that the export does not: the process's own clock and admission
_NOT_MOVED = ("deadline", "timed", "wanted", "backend")
_PUBLIC = ("state", "attempts", "result", "error", "params")


class PortableOrchestrator(TreePortable, FakeOrchestrator):
    """The orchestrator fake with ``jsonl`` export/import: ``runs.jsonl``, one run to a line
    (with what is left of its deadline), and ``fleet.json``."""

    features = FakeOrchestrator.features | {"portable"}
    slot = "orchestration"
    export_formats = ("jsonl",)

    def _keys_by_run(self):
        return {run_id: key for (_, key), run_id in self._keys.items()}

    def _ordered(self):
        return sorted(self._runs.items(), key=lambda item: item[1]["seq"])

    def inventory(self):
        with self._cv:
            keys = self._keys_by_run()
            return {
                "stopped": self._stopped,
                "runs": [
                    {
                        "run_id": run_id,
                        "job": r["name"],
                        "idempotency_key": keys.get(run_id),
                        **{f: copy.deepcopy(r[f]) for f in _PUBLIC},
                    }
                    for run_id, r in self._ordered()
                ],
            }

    def _write(self, dest):
        with self._cv:
            keys, rows = self._keys_by_run(), []
            for run_id, r in self._ordered():
                row = {k: v for k, v in r.items() if k not in _NOT_MOVED}
                row["placements"] = [[p.attempt, p.backend, p.lane] for p in r["placements"]]
                due = r["deadline"]
                row["deadline_left"] = None if due is None else max(due - time.monotonic(), 0.001)
                if r["state"] == "running":
                    row["state"], row["error"] = "failed", "orchestrator moved: worker lost"
                rows.append({"run_id": run_id, "idempotency_key": keys.get(run_id), **row})
            fleet = {"stopped": self._stopped, "submitted": self._n, "runs": len(rows)}
        try:
            body = b"".join(map(canonical_json, rows))
        except (TypeError, ValueError):
            raise ValueError("a run's parameters or result is not a JSON value") from None
        (dest / "runs.jsonl").write_bytes(body)
        (dest / "fleet.json").write_bytes(canonical_json(fleet))

    def _load(self, staged):
        if set(staged) != {"runs.jsonl", "fleet.json"}:
            raise ValueError("an orchestration export is runs.jsonl and fleet.json")
        fleet = json.loads(staged["fleet.json"].decode("utf-8"))
        runs, keys = {}, {}
        for row in json_lines(staged["runs.jsonl"]):
            run_id, key, left = (
                row.pop("run_id"),
                row.pop("idempotency_key"),
                row.pop("deadline_left"),
            )
            if run_id in runs or row["state"] not in ("queued", *TERMINAL):
                raise ValueError("a run is there twice, or in no state a move leaves")
            if run_id != f"run-{row['seq']}":
                raise ValueError("a run's id is not its number")
            row["placements"] = [Placement(*p) for p in row["placements"]]
            runs[run_id] = {
                **row,
                "deadline": left,
                "timed": False,
                "wanted": False,
                "backend": None,
            }
            if not isinstance(key, str) or not key or (row["name"], key) in keys:
                raise ValueError("every run has a key of its own")
            keys[(row["name"], key)] = run_id
        if len(runs) != fleet["runs"]:
            raise ValueError("runs.jsonl does not hold as many runs as fleet.json says")
        submitted = int(fleet["submitted"])
        # 5: the next run takes the next number, which no run of the export may have
        if submitted < max((r["seq"] for r in runs.values()), default=0):
            raise ValueError("the counter is below the highest run number")
        return runs, keys, submitted, bool(fleet["stopped"])

    def _apply(self, loaded):
        with self._cv:
            runs, keys, n, stopped = loaded
            self._keep_ended(runs, keys)
            stopped = self._keep_stop(stopped)
            n = max(n, self._n)  # a number is never given out twice
            self.close()  # the replaced runs' timers
            self._holds.clear()  # and their workers: what they return is discarded
            self._runs, self._keys, self._n, self._stopped = runs, keys, n, stopped
            for run_id, r in self._runs.items():
                if r["deadline"] is not None and r["state"] == "queued":
                    timer = threading.Timer(r["deadline"], self._expire, (run_id,))
                    timer.daemon = True
                    self._timers.append(timer)
                    r["deadline"] += time.monotonic()
                    timer.start()
            self._cv.notify_all()

    def _keep_stop(self, imported):
        """An import never lifts a fleet stop."""
        return imported or self._stopped

    def _keep_ended(self, runs, keys):
        """An import never makes a run execute again: a run that has ended here keeps its whole
        record whatever the export says, and one executing here ends failed unless the export has
        it ended.  Raises, with nothing changed, where the export has another run under its id."""
        mine = {run_id: key for key, run_id in self._keys.items()}
        for run_id, r in self._runs.items():
            if r["state"] == "queued":
                continue
            key = mine[run_id]
            theirs = keys.get(key)
            if r["state"] == "running" and theirs and runs[theirs]["state"] != "queued":
                continue
            if theirs != run_id and run_id in runs:
                raise ImportRefused(["the store and the export each have a run of one id"])
            if theirs:
                del runs[theirs]
            record = copy.deepcopy(r)
            if record["state"] == "running":
                record.update(state="failed", error="orchestrator moved: worker lost")
            runs[run_id] = {**record, "deadline": None}
            keys[key] = run_id

    def _place(self, run_id):
        # an imported run waits until its job is defined here
        return super()._place(run_id) if self._runs[run_id]["name"] in self._jobs else None

    # -- what the defects work on --------------------------------------------------------------

    def _state(self):
        with self._cv:
            return copy.deepcopy((self._runs, self._keys, self._n, self._stopped))

    def _set(self, state):
        with self._cv:
            self._runs, self._keys, self._n, self._stopped = copy.deepcopy(state)

    def _keep(self, held, new):
        return {**new[0], **held[0]}, {**new[1], **held[1]}, max(held[2], new[2]), new[3]

    def _lose(self, state):
        runs, keys, n, stopped = state
        gone = max(runs, key=lambda run_id: runs[run_id]["seq"])
        del runs[gone]
        return runs, {k: v for k, v in keys.items() if v != gone}, n, stopped

    def _rekey(self, state):
        return state[0], {}, state[2], state[3]

    def _strip(self, state):
        for r in state[0].values():
            r["result"] = None
        return state

    def _double(self, held, new):
        for run_id in held[0]:
            if run_id in new[0]:
                new[0][f"{run_id}-again"] = dict(new[0][run_id])
        return new


class LostOrchestrator(LosesARecord, PortableOrchestrator):
    pass


class KeylessOrchestrator(ChangesIds, PortableOrchestrator):
    pass


class ResultlessPortableOrchestrator(DropsDetail, PortableOrchestrator):
    pass


class DoublingOrchestrator(DoublesHeldRecords, PortableOrchestrator):
    pass


class MemoryOrchestrator(ImportsFromMemory, PortableOrchestrator):
    pass


class KeepingOrchestrator(KeepsHeldRecords, PortableOrchestrator):
    pass


class HalfOrchestrator(ImportsBeforeRefusing, PortableOrchestrator):
    pass


class SlotlessOrchestrator(IgnoresTheSlot, PortableOrchestrator):
    pass


class RequeuesRunningOrchestrator(PortableOrchestrator):
    """Defect: a run that was executing at the export is queued again in the new product."""

    def _write(self, dest):
        running = [r for r in self._runs.values() if r["state"] == "running"]
        for r in running:
            r["state"] = "queued"
        try:
            super()._write(dest)
        finally:
            for r in running:
                r["state"] = "running"


class UnstoppingOrchestrator(PortableOrchestrator):
    """Defect: the export's fleet stop replaces the held one."""

    def _keep_stop(self, imported):
        return imported


class RevivingOrchestrator(PortableOrchestrator):
    """Defect: a run ended since the export is queued again by the import."""

    def _keep_ended(self, runs, keys):
        return
