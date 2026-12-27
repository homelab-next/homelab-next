# SPDX-License-Identifier: Apache-2.0
"""The broker's part of the fleet stop (ADR-0047 decision 11; docs/broker.md, "Fleet stop").

Two switches, read on every request, nothing cached: the local **stop file** (anything at its name
stops the broker; only root on the host sets and clears it) and the broker's own **stop flag**, a
file in its state directory, set and cleared by :meth:`_FleetMixin.fleet_stop` and
:meth:`_FleetMixin.fleet_start`.  A switch that cannot be read reads as stopped.  The switch names
and reasons are the controller's (``orchestrator/internal/fleetstop``).

While stopped, every request of an agent principal is refused ``fleet-stopped`` before any other
check, count, approval or connector: :meth:`_FleetMixin.refuse_if_stopped` is the first line of
each of them, here and in the socket transport.  Operator operations and relays are served.

A part of :class:`homelabnext.broker.service.BrokerService`."""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from conformance.protocols.broker import BrokerError, Denied

from . import approver_kind, approver_refusal
from .common import (
    _AUDIT_FAILURES,
    AUDIT_INCOMPLETE,
    AUDIT_UNAVAILABLE,
    UNKNOWN_TOKEN_CALLER,
    _reasoned,
    _Refused,
    log,
)

#: every agent request's refusal while the fleet is stopped
FLEET_STOPPED = "fleet-stopped"
#: the one fleet action a manifest may declare (an agent's approval-gated *request* to stop), its
#: handler, and the operator operations: ``fleet.start`` is never an action
STOP_ACTION = "fleet.stop"
START_ACTION = "fleet.start"
STOP_HANDLER = "builtin/fleet-stop"
#: the state directory's file that is the broker's own stop flag
FLAG_NAME = "fleet-stop-flag"
_STOPPED_MESSAGE = (
    "the fleet is stopped: no agent request is served until the operator starts it again"
)

SWITCH_FILE, SWITCH_FLAG = "stop-file", "stop-flag"
SET = "set"
NOT_A_FILE = "not a regular file"
NO_DIRECTORY = "its directory is missing"
PERMISSION = "permission denied"
UNREADABLE = "cannot be read"
NOT_STORED = "the stop could not be stored"
BEING_STORED = "a stop is being stored"


def read_switch(path: Path) -> str:
    """Why the switch file at ``path`` holds, or ``""`` when it is absent.  Anything at the name
    holds.  Absent means the name is missing from a directory that is there."""
    try:
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            try:
                parent = os.stat(path.parent).st_mode
            except FileNotFoundError:
                return NO_DIRECTORY
            return "" if stat.S_ISDIR(parent) else UNREADABLE
    except PermissionError:
        return PERMISSION
    except OSError:
        return UNREADABLE
    return SET if stat.S_ISREG(mode) else NOT_A_FILE


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class FleetStop:
    """The two switches.  ``flag`` is in the broker's own state; ``stop_file`` None: no stop
    file is configured."""

    def __init__(self, flag: Path, stop_file: str | os.PathLike[str] | None = None) -> None:
        self.flag = flag
        self.stop_file = Path(stop_file) if stop_file else None
        self._lock = threading.Lock()  # one stop or start at a time
        self._unstored = False  # a stop the disk did not take: it holds until restart or start
        self._pending = 0  # stops under way: they hold from their first step
        self._pending_lock = threading.Lock()

    @classmethod
    def in_state(cls, root: Path, stop_file: str | os.PathLike[str] | None) -> FleetStop:
        return cls(root / FLAG_NAME, stop_file)

    def state(self) -> dict[str, Any]:
        held = []
        if self.stop_file is not None and (reason := read_switch(self.stop_file)):
            held.append({"switch": SWITCH_FILE, "reason": reason})
        reason = read_switch(self.flag)
        if not reason:
            reason = NOT_STORED if self._unstored else BEING_STORED if self._pending else ""
        if reason:
            held.append({"switch": SWITCH_FLAG, "reason": reason})
        return {"fleet_stopped": bool(held), "held_by": held}

    def stopped(self) -> bool:
        return self.state()["fleet_stopped"]

    def stop(self) -> None:
        """Set the flag.  When it cannot be written the broker is stopped all the same, until
        the process ends or a start, and ``OSError`` says it will not survive a restart."""
        with self._pending_lock:
            self._pending += 1
        try:
            with self._lock:
                self._unstored = True
                self._write()
                self._unstored = False
        finally:
            with self._pending_lock:
                self._pending -= 1

    def _write(self) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".fleet-stop-", dir=self.flag.parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(b"stopped\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.flag)
            _sync_dir(self.flag.parent)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp)  # gone already after the rename

    def start(self) -> None:
        """Clear the flag.  The stop file stays: only root on the host removes it."""
        with self._lock:
            # a broker that is stopped by its flag stays so, in memory, until the removal is on
            # disk; one that is not stopped is not stopped by a start that fails
            if read_switch(self.flag):
                self._unstored = True
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.flag)
            _sync_dir(self.flag.parent)
            self._unstored = False


def fleet_problems(a: Mapping[str, Any]) -> list[str]:
    """ADR-0047 decision 11: an agent may only *request* ``fleet.stop``, approval-gated, and
    ``fleet.start`` is never an action."""
    if a["action"] == START_ACTION:
        return [f"{START_ACTION} is the operator's operation, never an action"]
    if a["action"] != STOP_ACTION or a["handler"] != STOP_HANDLER or "lane" in a:
        return [f"{a['action']}: {STOP_ACTION}, and only it, has the handler {STOP_HANDLER}"]
    out = []
    if a["tier"] != "privileged" or a["requires_approval"] is not True:
        out.append(f"{STOP_ACTION}: tier privileged with requires_approval true")
    if (a.get("risk") or {}).get("relaxable"):
        out.append(f"{STOP_ACTION}: never relaxable")
    return out


class _FleetMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    def fleet_conformance(self, own_manifest: bool) -> None:
        """The conformance factory's hooks for the suite's ``fleet-stop`` feature.  On its empty
        manifest: a person the broker takes a stop from, and ``restart``, which reads the switches
        from disk again as a new process does (the fleet stop drill restarts the real one).  A
        site's manifest names its own operators, so the feature is not claimed there."""
        if own_manifest:
            self.features = self.features - {"fleet-stop"}
            return
        self.manifest.setdefault("approvers", []).append(
            {"issuer": "sso", "subject": "conformance-operator", "kind": "human"}
        )
        self.fleet_operator = "sso:conformance-operator"
        self.features = self.features | {"fault-injection"}

        def restart() -> None:
            self.fleet = FleetStop(self.fleet.flag, self.fleet.stop_file)
            # and a run's counts: only what is on disk outlives a process
            self.run_counter = type(self.run_counter)(self.state.root)

        self.restart = restart

    def fleet_state(self) -> dict[str, Any]:
        """``{fleet_stopped, held_by: [{switch, reason}]}``: what the health operation answers."""
        return self.fleet.state()

    def refuse_if_stopped(
        self, caller: Any, operation: str, action: Any = "", request_id: Any = None
    ) -> None:
        """Raise ``fleet-stopped`` for an agent's request while stopped.  Audited with who asked,
        once per caller, peer and window, the rest counted (``args.coalesced``), so agents
        retrying cannot fill the trail."""
        if not self.fleet.stopped():
            return
        who = (caller if isinstance(caller, str) else repr(caller))[:256] or "<none>"
        held = self._coalesce(f"{FLEET_STOPPED}|{who}")
        if held is not None:
            rid = request_id[:128] if isinstance(request_id, str) and request_id else None
            try:
                self._audit(
                    who,
                    action if isinstance(action, str) else "",
                    operation,
                    "denied",
                    reason=FLEET_STOPPED,
                    request_id=rid,
                    args={"coalesced": held} if held else None,
                )
            except _AUDIT_FAILURES as exc:  # still refused, and said so
                log.error("a fleet-stopped refusal cannot be audited (%s)", exc)
        raise Denied(_STOPPED_MESSAGE, reason=FLEET_STOPPED)

    def token_actor(self, bearer: Any) -> str:
        """Who a presented token is, for a record: reading it counts and admits nothing."""
        try:
            tok = self.tokens.by_secret(bearer) if isinstance(bearer, str) else None
        except OSError:
            tok = None
        return tok["claims"]["actor"] if tok else UNKNOWN_TOKEN_CALLER

    # ---------------------------------------------------------------- an agent's request
    def _check_stop_args(self, args: Mapping[str, Any]) -> None:
        why = args.get("reason", "")
        if set(args) - {"reason"} or not (isinstance(why, str) and len(why) <= 500):
            raise _Refused("invalid", "invalid-params", "params: reason, at most 500 chars")

    def _run_stop(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """An agent's approved ``fleet.stop``.  A person approved it, or it does not run:
        containment is never an agent's to take."""
        approval = self._latest_approval(request["request_id"])
        if approval is None or approver_kind(self._view(), approval["approver"]) != "human":
            raise _Refused("denied", "approval-agent-approver", f"{STOP_ACTION} needs a person")
        try:
            self._set_flag(
                request["actor"],
                request_id=request["request_id"],
                approval_id=approval["approval_id"],
            )
        except BrokerError as exc:
            reason = getattr(exc, "reason", "") or "fleet-stop-not-stored"
            raise _Refused("error", reason, str(exc)) from None
        return self.fleet.state()

    # ---------------------------------------------------------------- the operator's operations
    def _fleet_operator(self, who: str, action: str, operation: str) -> None:
        """Refuse anyone but an allowlisted human approver (``who`` is ``issuer:subject``, as an
        approval relay authenticated them)."""
        issuer, sep, subject = who.partition(":")
        approver = {"issuer": issuer, "subject": subject}
        view = self._view()
        refused = approver_refusal(view, {"actor": ""}, approver)
        if refused is None and approver_kind(view, approver) != "human":
            refused = "approval-agent-approver"  # whatever allow_agent_approvers says
        if refused or not sep:
            refused = refused or "approval-approver-not-allowed"
            self._audit(who, action, operation, "denied", reason=refused)
            raise Denied(f"{who!r} may not {action}", reason=refused)

    def fleet_stop(self, operator: str) -> dict[str, Any]:
        """Set the stop flag for the person ``operator``; the answer is the state."""
        self._fleet_operator(operator, STOP_ACTION, "fleet-stop")
        self._set_flag(operator)
        return self.fleet.state()

    def _set_flag(self, who: str, **extra: Any) -> None:
        """Stop first, then record: a trail that cannot be written never delays a stop."""
        try:
            self.fleet.stop()
        except OSError as exc:
            log.error("fleet stop by %s: the flag cannot be stored (%s)", who, exc)
            with contextlib.suppress(*_AUDIT_FAILURES):
                self._audit(
                    who,
                    STOP_ACTION,
                    "fleet-stop",
                    "error",
                    reason="fleet-stop-not-stored",
                    **extra,
                )
            raise _reasoned(
                "stopped, but the stop could not be stored and a restart would lose it: "
                "create the stop file on the host",
                "fleet-stop-not-stored",
            ) from None
        log.warning("fleet stopped by %s", who)
        try:
            self._audit(who, STOP_ACTION, "fleet-stop", "ok", **extra)
        except _AUDIT_FAILURES as exc:
            log.error("the fleet is stopped; the record cannot be written (%s)", exc)
            raise _reasoned(
                "the fleet is stopped but the stop could not be audited", AUDIT_INCOMPLETE
            ) from None

    def fleet_start(self, operator: str) -> dict[str, Any]:
        """Clear the stop flag for the person ``operator``; the answer says whether a stop file
        still holds the broker.  Without a record there is no start."""
        self._fleet_operator(operator, START_ACTION, "fleet-start")
        try:
            self._audit(operator, START_ACTION, "fleet-start", "started")
        except _AUDIT_FAILURES as exc:
            log.error("not started: the audit trail cannot be written (%s)", exc)
            raise _reasoned(
                "the audit trail cannot be written; the fleet stays stopped", AUDIT_UNAVAILABLE
            ) from None
        try:
            self.fleet.start()
        except OSError as exc:
            log.error("fleet start by %s: the flag cannot be cleared (%s)", operator, exc)
            with contextlib.suppress(*_AUDIT_FAILURES):
                self._audit(
                    operator,
                    START_ACTION,
                    "fleet-start",
                    "error",
                    reason="fleet-start-not-stored",
                )
            now = "stays stopped" if self.fleet.stopped() else "is not stopped"
            raise _reasoned(
                f"the start could not be stored; this broker {now}: start again",
                "fleet-start-not-stored",
            ) from None
        log.warning("fleet start by %s", operator)
        try:
            self._audit(operator, START_ACTION, "fleet-start", "ok")
        except _AUDIT_FAILURES as exc:  # the started record stands
            raise _reasoned(
                f"started, but the outcome could not be audited ({type(exc).__name__})",
                AUDIT_INCOMPLETE,
            ) from None
        return self.fleet.state()
