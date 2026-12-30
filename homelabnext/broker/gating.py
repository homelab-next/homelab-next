# SPDX-License-Identifier: Apache-2.0
"""The broker's side of the risk gate (ADR-0054): judging each admitted request
(:mod:`homelabnext.broker.gate` says what the judgement is), keeping its record for the audit
trail, and the notices of runs the gate lets through and tells the operator about.

A part of :class:`homelabnext.broker.service.BrokerService` (its module doc says how the parts
fit); the methods read and write the service's own attributes, set in its ``__init__``."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Any

from conformance.protocols.broker import Denied

from . import gate as _gate
from .common import (
    _SVC_RE,
    PAGE_RETRY_S,
    RISK_NOTICE_CLEARED,
    RISK_NOTICE_TITLE,
    RISK_NOTICE_WINDOW_S,
    _carry,
    log,
)
from .state import StateError


class _GatingMixin:
    """Mixed into :class:`~homelabnext.broker.service.BrokerService`; not used on its own."""

    def _init_gate(self, config: _gate.RiskConfig | None) -> None:
        #: the risk gate (ADR-0054); None: not configured or off
        self.gate = _gate.RiskGate(config) if config is not None and config.mode != "off" else None
        #: the emergency switch's file, kept with the gate off too: a policy approval asks it
        self.emergency_file = config.emergency_file if config is not None else None
        self._notices: dict[str, dict[str, Any]] = {}  # action -> its notice not yet sent
        self._notice_sent: dict[str, float] = {}  # action -> when its last notice went out
        self._notice_lock = threading.Lock()

    def _register_gate_pair(self, notifier: Any) -> None:
        if self.gate is not None:  # a broker without a gate holds no risk pair
            notifier.register_pair(RISK_NOTICE_TITLE, RISK_NOTICE_CLEARED)

    def _attach_risk(self, record: dict[str, Any]) -> None:
        """Put the judgement of the record's own request on an audit record."""
        judged = _gate.CURRENT.get()
        if (
            judged is not None
            and record["operation"] in _gate.RECORDED_OPERATIONS
            and judged[0] == record.get("request_id")
        ):
            record["risk"] = judged[1]

    def _start_gate(self) -> None:
        policy, digest, error = self.gate.policy()
        config = self.gate.config
        if error:
            log.error("risk gate (%s): %s: %s", config.mode, error, config.policy)
        else:
            log.info("risk gate: %s, policy %s %s", config.mode, policy.policy_id, digest)
        now = self._now().timestamp()
        try:
            self.gate.seed(self.state.audit_records(newest_first=True), now)
        except (OSError, StateError):
            log.exception("the risk gate's rate window could not be refilled from the trail")

    def _gated(
        self,
        request: Mapping[str, Any],
        decision: dict[str, Any],
        operation: str,
        args: Mapping[str, Any],
        spec: Any,
    ) -> dict[str, Any]:
        """An admitted request's ``decision`` as the gate leaves it (``_admit``'s last step), or
        its audited refusal.  A manifest in shadow runs nothing, so the gate only records."""
        judged = self._judge(
            request, decision, runs=operation == "call" and bool(decision["enforced"])
        )
        if judged is None or not (judged.enforced and decision["enforced"]):
            return decision
        if judged.refuse:
            self._audit(
                request["actor"],
                request["action"],
                operation,
                "denied",
                reason=judged.refuse,
                args=args,
                spec=spec,
                request_id=request["request_id"],
                request_digest=request["digest"],
            )
            err = Denied(judged.message(request["action"]), reason=judged.refuse)
            raise _carry(err, request)
        if judged.approval_required is True:
            held = {"gate_held": True} if decision["verdict"] == "allow" else {}
            return dict(decision, verdict="needs-approval", reason="approval-required", **held)
        if judged.approval_required is False:
            return dict(decision, verdict="allow", reason="allowed")
        return decision

    def _judge(
        self,
        request: Mapping[str, Any],
        decision: Mapping[str, Any],
        *,
        runs: bool = False,
        held: bool = False,
        approved: bool = False,
    ) -> _gate.Judgement | None:
        """The gate's judgement of ``request``, which ``decision`` (the manifest's) already
        decided; None without a gate.  Its record goes on this operation's audit records
        (:data:`homelabnext.broker.gate.CURRENT`).  ``runs``: the action runs now unless held,
        so an unapproved run is counted, under the same lock as the count was read."""
        if self.gate is None:
            return None
        action = request["action"]
        existing = decision["verdict"]
        try:
            entry = next((a for a in self._view()["actions"] if a["action"] == action), None)
            target = request.get("target")
            if not (isinstance(target, str) and _SVC_RE.fullmatch(target)):
                target = None
            with self.gate.lock:
                now = self._now().timestamp()
                judged = self.gate.judge(
                    entry,
                    action,
                    request["actor"],
                    existing=existing,
                    target=target,
                    notifier=self.notifier is not None,
                    now=now,
                    held=held,
                    approved=approved,
                )
                if runs and not approved and judged.record["verdict"] == "allow":
                    self.gate.ran_unapproved(action, now)
        except Exception:  # shadow never changes a decision; enforce never fails open
            log.exception("%s: the risk gate failed", action)
            judged = self.gate.broken(existing)
        _gate.CURRENT.set((request["request_id"], judged.record))
        return judged

    def _risk_notice(self, request: Mapping[str, Any], outcome: str) -> None:
        """Queue the notice of an ``auto_notify`` run (ADR-0054 decision 8) and send what is due.
        Coalesced per action: one notice per :data:`RISK_NOTICE_WINDOW_S`, naming how many."""
        judged = _gate.CURRENT.get()
        if self.notifier is None or judged is None or judged[0] != request["request_id"]:
            return
        block = judged[1]
        if not block.get("notice"):
            return
        target = f" on {block['target']}" if block.get("target") else ""
        body = (
            f"{request['actor']} ran {request['action']}{target}: {outcome} "
            f"({request['request_id']}); score {block['score']}: " + "; ".join(block["reasons"])
        )
        with self._notice_lock:
            waiting = self._notices.get(request["action"], {"count": 0})
            self._notices[request["action"]] = {
                "count": waiting["count"] + 1,
                "body": body[:1500],
                "actor": request["actor"],
                "request_id": request["request_id"],
            }
        self.flush_notices()

    def flush_notices(self) -> int:
        """Send every queued notice that is due; one that cannot be sent stays queued and is
        retried (on the next notice and on :meth:`poll_pages`).  The queue is this process's:
        the audit trail keeps what ran."""
        if self.notifier is None:
            return 0
        from homelabnext.notify.core import Message

        sent = 0
        now = self._mono()
        with self._notice_lock:
            due = {
                action: self._notices.pop(action)
                for action in list(self._notices)
                if now - self._notice_sent.get(action, float("-inf")) >= RISK_NOTICE_WINDOW_S
            }
            for action in due:
                self._notice_sent[action] = now
        for action, notice in due.items():
            key = f"broker-risk-notice-{action}"
            body = notice["body"]
            if notice["count"] > 1:
                body = f"{notice['count']} runs of {action}; the last: {body}"
            msg = Message(key=key, title=RISK_NOTICE_TITLE, body=body)
            if self._notify(
                key,
                notice["request_id"],
                msg,
                request_id=notice["request_id"],
                actor=notice["actor"],
            ):
                sent += 1
                continue
            with self._notice_lock:
                self._notice_sent.pop(action, None)
                later = self._notices.get(action)
                self._notices[action] = (
                    notice if later is None else dict(later, count=later["count"] + notice["count"])
                )
            self._wake_at(now + PAGE_RETRY_S)
        with self._notice_lock:
            waiting = list(self._notices)
        for action in waiting:
            if action in self._notice_sent:
                self._wake_at(self._notice_sent[action] + RISK_NOTICE_WINDOW_S)
        return sent
