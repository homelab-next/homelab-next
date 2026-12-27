# SPDX-License-Identifier: Apache-2.0
"""A run's trace, run token and tool-call budget at the broker (ADR-0047 decisions 1, 5, 6, 7).

The broker means by each word what the gateway means (``orchestrator/internal/gateway``).  A
present run token that does not verify is ``run-token-invalid``; one for another profile than
the peer's, or for another trace than the request's, is ``run-token-mismatch``; an absent one on
and after the manifest's ``run_binding_required_from`` is ``run-token-required``.  The token
never says who is calling: the peer does.  A trace without a token is recorded unverified and
grants and charges nothing.

A verified run is held to its token's ``max_tool_calls``: every ``call`` and ``submit`` counts
one, whatever becomes of it (a submitted request is not counted again when it runs), except the
wrap-up tools, which count against ``wrap_up_calls`` alone.  The counts are one file per trace
under ``<state>/run-budgets``, changed under one ``flock`` and dropped once the token has
expired.

With no ``run_token_keys`` in the manifest a presented token is not looked at.  The token is
given to :func:`homelabnext.orchestration.trace.verify_run_token` and kept nowhere: not in a
:class:`Run`, a file, a record, an error or a log line.

A part of :class:`homelabnext.broker.service.BrokerService`."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
from collections.abc import Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import UTC, date
from pathlib import Path
from typing import Any

from conformance.protocols.broker import Denied
from homelabnext.orchestration.trace import (
    AUDIENCE_BROKER,
    MIN_KEY_BYTES,
    TraceError,
    new_span_id,
    parse_traceparent,
    verify_run_token,
)

from .common import ManifestError, _carry, _reasoned, log
from .state import StateError, replace_temp

__all__ = ["RUN_REASONS", "Run", "RunCounter", "run_problems"]

RUN_TOKEN_INVALID = "run-token-invalid"
RUN_TOKEN_MISMATCH = "run-token-mismatch"
RUN_TOKEN_REQUIRED = "run-token-required"
RUN_BUDGET_EXHAUSTED = "run-budget-exhausted"
#: the run's count could not be read or written: nothing is run
RUN_BUDGET_UNAVAILABLE = "run-budget-unavailable"
RUN_REASONS = (RUN_TOKEN_INVALID, RUN_TOKEN_MISMATCH, RUN_TOKEN_REQUIRED, RUN_BUDGET_EXHAUSTED)
#: a token's ``wrap_up_tools`` and ``wrap_up_calls`` when it has none, as the gateway takes them
DEFAULT_WRAP_UP_TOOLS = ("finding.file", "finding.write", "recall.ack")
DEFAULT_WRAP_UP_CALLS = 2
#: how long a count is kept after its token's ``exp``
KEEP_S = 86_400


#: a listed name of this form is an action's own, not one a runtime has put a prefix on
_ACTION_NAME = re.compile(r"[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+")


def _form(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", name)


def is_wrap_up(listed: Iterable[str], action: str) -> bool:
    """Whether ``action`` is one of the ``listed`` wrap-up tools.  Every character outside
    ``[A-Za-z0-9]`` reads as ``_``, and a listed name may carry a prefix ending in ``_``: one
    profile list holds tool names as the runtime shows them (``mcp__broker__finding_write``) or
    action names (``finding.write``), which match whole."""
    own = _form(action)
    return any(
        _form(n) == own or (not _ACTION_NAME.fullmatch(n) and _form(n).endswith("_" + own))
        for n in listed
    )


_EARLIEST = date(2020, 1, 1)


@dataclass(frozen=True)
class Run:
    """What the broker knows of the run a request belongs to; never its token."""

    caller: str
    traceparent: str
    trace_id: str
    parent_span_id: str
    span_id: str
    verified: bool = False
    run_id: str | None = None
    exp: int = 0
    max_tool_calls: int = 0
    wrap_up_calls: int = 0
    wrap_up_tools: tuple[str, ...] = ()

    def audit(self) -> dict[str, Any]:
        out = {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "trace_verified": self.verified,
        }
        if self.run_id is not None:
            out["run_id"] = self.run_id
        return out

    def doc(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_doc(cls, doc: Any) -> Run | None:
        if not isinstance(doc, Mapping):
            return None
        return cls(**{**doc, "wrap_up_tools": tuple(doc["wrap_up_tools"])})


#: the run of the request being served on this thread
_RUN: ContextVar[Run | None] = ContextVar("hnx_broker_run", default=None)


class Exhausted(Exception):
    def __init__(self, budget: str, limit: int, used: int) -> None:
        super().__init__(budget)
        self.budget, self.limit, self.used = budget, limit, used


class RunCounter:
    """The counts of each verified run, durable, one file per trace."""

    def __init__(self, state_root: str | os.PathLike[str]) -> None:
        self.root = Path(state_root) / "run-budgets"

    @contextlib.contextmanager
    def _locked(self) -> Iterator[int]:
        """The directory's descriptor, under its ``flock`` (one per holder, so threads of one
        process wait for each other as processes do)."""
        self.root.mkdir(mode=0o700, exist_ok=True)
        dir_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            yield dir_fd
        finally:
            os.close(dir_fd)

    def _read(self, trace_id: str) -> dict[str, int]:
        try:
            text = (self.root / f"{trace_id}.json").read_text(encoding="utf-8")
        except FileNotFoundError:
            return {"calls": 0, "wrap_up": 0, "exp": 0}
        doc = json.loads(text)  # a damaged count raises: it is never read as none spent
        return {k: int(doc[k]) for k in ("calls", "wrap_up", "exp")}

    def take(self, run: Run, action: str) -> None:
        """Count one request of ``run``, or raise :class:`Exhausted` and count nothing."""
        wrap = is_wrap_up(run.wrap_up_tools, action)
        key, name, limit = (
            ("wrap_up", "wrap_up_calls", run.wrap_up_calls)
            if wrap
            else ("calls", "tool_calls", run.max_tool_calls)
        )
        with self._locked() as dir_fd:
            doc = self._read(run.trace_id)
            if doc[key] >= limit:
                raise Exhausted(name, limit, doc[key])
            doc[key] += 1
            doc["exp"] = max(doc["exp"], run.exp)
            replace_temp(f"{run.trace_id}.json", json.dumps(doc).encode(), dir_fd=dir_fd)

    def left(self, run: Run) -> tuple[int, int]:
        """(tool calls left, wrap-up calls left)."""
        with self._locked():
            doc = self._read(run.trace_id)
        return (
            max(run.max_tool_calls - doc["calls"], 0),
            max(run.wrap_up_calls - doc["wrap_up"], 0),
        )

    def prune(self, now: float) -> None:
        """Drop the counts of runs whose token expired a day ago or longer."""
        if not self.root.is_dir():
            return
        with self._locked():
            for path in self.root.glob("*.json"):
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    # kept a day past exp: a later token of the same trace must not start afresh
                    if json.loads(path.read_text(encoding="utf-8"))["exp"] + KEEP_S <= now:
                        path.unlink()


def _day(value: Any) -> date | None:
    try:
        day = date.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return day if day >= _EARLIEST and day.isoformat() == value else None


def run_problems(manifest: Mapping[str, Any], docs: list[Mapping[str, Any]]) -> list[str]:
    """What the manifest's run token fields get wrong beyond their schema, and a handler that
    asks for a secret only the broker holds."""
    out = []
    keys = manifest.get("run_token_keys") or {}
    if "run_binding_required_from" in manifest:
        if _day(manifest["run_binding_required_from"]) is None:
            out.append("run_binding_required_from: a date YYYY-MM-DD, 2020-01-01 or later")
        if not keys:
            out.append("run_binding_required_from: needs run_token_keys")
    own = dict.fromkeys(keys.values(), "a run token key")
    if "honeytokens" in manifest:
        own[manifest["honeytokens"].get("digest_key")] = "the honeytoken digest key"
    for doc in docs:
        for name in sorted(set(doc.get("secrets", [])) & set(own)):
            out.append(
                f"{doc.get('action')}: secret {name} is {own[name]}; no handler is given one"
            )
    return out


class _RunsMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    def _init_runs(self) -> None:
        self.run_counter = RunCounter(self.state.root)
        names = self.manifest.get("run_token_keys") or {}
        self._run_key_names: dict[str, str] = dict(names)
        self._run_keys: dict[str, bytes] | None = None
        value = self.manifest.get("run_binding_required_from")
        self.run_binding_required_from = _day(value)
        if value is not None and (self.run_binding_required_from is None or not names):
            raise ManifestError(["run_binding_required_from: a date, with run_token_keys"])

    def run_keys(self) -> dict[str, bytes]:
        """``{kid: key}`` from the broker's secrets, read once; a configured key that cannot be
        read is an error naming the secret, never a broker that verifies nothing."""
        if self._run_keys is None:
            keys, problems = {}, []
            for kid, name in self._run_key_names.items():
                try:
                    key = self.resolve_secret(name).encode("utf-8")
                except Exception:
                    problems.append(f"run_token_keys.{kid}: secret {name} cannot be read")
                    continue
                if len(key) < MIN_KEY_BYTES:
                    problems.append(
                        f"run_token_keys.{kid}: secret {name} is shorter than {MIN_KEY_BYTES} bytes"
                    )
                keys[kid] = key
            if problems:
                raise ManifestError(problems)
            self._run_keys = keys
        return self._run_keys

    def _binding_due(self) -> bool:
        day = self.run_binding_required_from
        return day is not None and self._now().astimezone(UTC).date() >= day

    def runs_conformance(self, own_manifest: bool) -> None:
        """The conformance factory's hooks for the features ``trace-context`` and
        ``run-budgets``, on its empty manifest only: a key of its own, and the date."""
        if own_manifest:
            return
        key = secrets.token_hex(32)
        self._run_key_names = {"conformance": "CONFORMANCE"}
        self._run_keys = {"conformance": key.encode("ascii")}

        def require(required: bool) -> None:
            self.run_binding_required_from = _EARLIEST if required else None

        def run_call(caller, command, args, *, trace=None, run_token=None):
            with self.as_run(caller, "call", trace, run_token, action=command):
                return self.call(caller, command, args)

        self.run_key = lambda: ("conformance", key.encode("ascii"))
        self.run_clock = lambda: self._now().timestamp()
        self.require_run_tokens = require
        self.run_call = run_call
        self.run_records = self.audit_documents
        self.features = self.features | {"trace-context", "run-budgets"}

    @contextlib.contextmanager
    def as_run(
        self,
        caller: str,
        operation: str,
        trace: Any = None,
        run_token: Any = None,
        *,
        action: Any = None,
        request_id: Any = None,
    ) -> Iterator[None]:
        """Serve one request of ``caller`` (the peer's profile) as part of the run its ``trace``
        and ``run_token`` name, or refuse it (audited).  What is done inside is recorded with
        the trace and, when the token verifies, counted on the run."""
        try:
            parent = parse_traceparent(trace)
        except TraceError:
            parent = None  # no trace: a token then matches none
        run = None
        if parent is not None:
            run = Run(caller, trace, parent.trace_id, parent.span_id, new_span_id())
        keys = self.run_keys() if self._run_key_names else {}
        reason = ""
        if keys and run_token is not None:
            try:
                claims = verify_run_token(
                    run_token,
                    keys=keys,
                    audience=AUDIENCE_BROKER,
                    now=self._now().timestamp(),
                    trace_id=parent.trace_id if parent else None,
                    profile=caller,
                )
            except TraceError as exc:
                reason = RUN_TOKEN_MISMATCH if exc.mismatch else RUN_TOKEN_INVALID
            else:
                budgets = claims.budgets
                tools = budgets.get("wrap_up_tools", DEFAULT_WRAP_UP_TOOLS)
                run = Run(
                    **{**run.doc(), "wrap_up_tools": tuple(tools)}
                    | {
                        "verified": True,
                        "run_id": claims.run_id,
                        "exp": claims.exp,
                        "max_tool_calls": budgets["max_tool_calls"],
                        "wrap_up_calls": budgets.get("wrap_up_calls", DEFAULT_WRAP_UP_CALLS),
                    }
                )
        elif run_token is None and self._binding_due():
            reason = RUN_TOKEN_REQUIRED
        ctx = _RUN.set(run)
        try:
            if reason:
                self._audit(
                    caller,
                    action if isinstance(action, str) else "",
                    operation,
                    "denied",
                    reason=reason,
                    request_id=request_id[:128]
                    if isinstance(request_id, str) and request_id
                    else None,
                )
                raise Denied("the request is not bound to a run", reason=reason)
            yield
        finally:
            _RUN.reset(ctx)

    def _token_run_problem(self, run: Run | None) -> str:
        """Why a Code Mode call of an execution bound to ``run`` is refused, or ``""``."""
        if run is not None and run.verified:
            return RUN_TOKEN_INVALID if not self._now().timestamp() < run.exp else ""
        return RUN_TOKEN_REQUIRED if self._binding_due() else ""

    def _take_run(self, caller, request, operation, args, spec) -> None:
        """Count one request on the caller's verified run, or refuse it (audited)."""
        run = _RUN.get()
        if run is None or not run.verified or run.caller != caller:
            return
        extra = {"request_id": request["request_id"], "request_digest": request["digest"]}
        budget = None
        try:
            self.run_counter.take(run, request["action"])
            return
        except Exhausted as exc:
            budget = {"budget": exc.budget, "limit": exc.limit, "used": exc.used}
        except (OSError, StateError, ValueError, KeyError, TypeError) as exc:
            log.error("a run's count cannot be kept (%s): nothing is run", type(exc).__name__)
        reason = RUN_BUDGET_EXHAUSTED if budget else RUN_BUDGET_UNAVAILABLE
        self._audit(
            caller,
            request["action"],
            operation,
            "denied" if budget else "error",
            reason=reason,
            args=args,
            spec=spec,
            budget=budget,
            **extra,
        )
        if budget:
            err: Any = Denied(
                f"the run's {budget['budget']} budget is spent: limit {budget['limit']}, "
                f"used {budget['used']}",
                reason=reason,
            )
        else:
            err = _reasoned("the run's budget cannot be counted; nothing was run", reason)
        raise _carry(err, request)
