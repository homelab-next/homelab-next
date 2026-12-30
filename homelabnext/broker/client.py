# SPDX-License-Identifier: Apache-2.0
"""A client for a running broker's Unix socket (:mod:`homelabnext.broker.server`).

``BrokerClient(socket_path)`` sends one request per connection and returns the result, or
raises the broker contract's exception (:class:`~conformance.protocols.broker.Denied`,
:class:`~conformance.protocols.broker.InvalidArguments` or
:class:`~conformance.protocols.broker.BrokerError`) with the broker's machine ``reason``.  It
never sends an identity: the broker takes it from this process's credentials.  The CLI
(``hnx broker ... --socket``), the broker MCP server and the hub's approvals page use it.

Stdlib only.  ``timeout_s`` bounds connecting and the whole exchange; keep it above the longest
handler timeout of the actions you run.

A request of an agent's run also carries the run's ``trace`` and ``run_token`` (ADR-0047
decision 5) when the client is given them or finds them among the run's inputs, under the names
the agent-runner contract gives them in ``$CREDENTIALS_DIRECTORY``: ``spec`` (its ``trace``) and
``run-token-broker``.  They go with a caller's operations only, over the socket, never on a
command line.
"""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Mapping
from typing import Any

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments

from .tokens import BEARER_PREFIX, MAX_BEARER_BYTES

__all__ = [
    "DEFAULT_CLIENT_TIMEOUT_S",
    "MAX_RESPONSE_BYTES",
    "RECORDS_HTTP",
    "BrokerClient",
    "run_inputs",
]

#: the operations that may carry a run's trace and token (the server's ``CALLER_OPS``)
_RUN_OPS = frozenset(
    {"actions", "call", "submit", "status", "run", "cancel", "pending-for-me", "approvals-waiting"}
)

DEFAULT_CLIENT_TIMEOUT_S = 600.0
MAX_RESPONSE_BYTES = 64 << 20
#: the HTTP status a page answers for a records refusal's ``reason``; any other reason is 403.
#: 409: what was shown is no longer so, show it again
RECORDS_HTTP = {
    "records-digest-mismatch": 409,
    "records-state-conflict": 409,
    "records-not-decidable": 409,
    "records-decided-elsewhere": 409,
    "records-related-missing": 409,
    "record-not-found": 404,
    "records-off": 404,
    "request-invalid": 400,
    "records-note-invalid": 400,
    "records-hold-exempt": 400,
    "records-hold-spent": 400,
    "hold-target-unknown": 400,
    "record-event-invalid": 400,
    "records-state-unavailable": 503,
    "records-write-failed": 503,
}
#: the most read of one of a run's inputs
_MAX_INPUT = 1 << 20


def _sendable_bearer(bearer: Any) -> bool:
    """A bearer line the broker can read: the token prefix, printable ASCII, no line break, at
    most :data:`MAX_BEARER_BYTES`."""
    return (
        isinstance(bearer, str)
        and bearer.startswith(BEARER_PREFIX)
        and bearer.isascii()
        and bearer.isprintable()
        and len(bearer) <= MAX_BEARER_BYTES
    )


def _input(directory: str, name: str) -> str | None:
    """The run's input ``name``, or None when there is none; one that cannot be read raises."""
    try:
        with open(os.path.join(directory, name), encoding="utf-8", errors="replace") as f:
            return f.read(_MAX_INPUT).strip()
    except FileNotFoundError:
        return None


def run_inputs(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """``{trace, run_token}`` of the run this process is part of, each only when it is there."""
    directory = (os.environ if environ is None else environ).get("CREDENTIALS_DIRECTORY")
    if not directory:
        return {}
    out = {}
    token = _input(directory, "run-token-broker")
    if token:  # a run's unit holds an empty file for a token that was not issued
        out["run_token"] = token
    try:
        trace = json.loads(_input(directory, "spec") or "{}").get("trace")
    except (ValueError, AttributeError):
        trace = None  # a spec that is not one names no trace
    if isinstance(trace, str):
        out["trace"] = trace
    return out


def _raise(response: Mapping[str, Any]) -> None:
    reason = str(response.get("error") or "broker-error")
    message = str(response.get("message") or reason)
    kind = response.get("kind")
    if kind == "Denied":
        err: BrokerError = Denied(message, reason=reason)
    else:
        err = InvalidArguments(message) if kind == "InvalidArguments" else BrokerError(message)
        err.reason = reason  # type: ignore[attr-defined]
    for field in ("request_id", "request_digest"):  # the request a refusal was about, if built
        if isinstance(response.get(field), str):
            setattr(err, field, response[field])
    raise err


def _linked(related: str | None) -> dict[str, str]:
    """``related`` as a request field, sent only when given (an older broker refuses it)."""
    return {} if related is None else {"related": related}


class BrokerClient:
    """One broker socket.  Every method is one request (see the server's protocol table)."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        *,
        timeout_s: float = DEFAULT_CLIENT_TIMEOUT_S,
        trace: str | None = None,
        run_token: str | None = None,
    ) -> None:
        self.socket_path = os.fspath(socket_path)
        self.timeout_s = timeout_s
        given = {"trace": trace, "run_token": run_token}
        self._run = {k: v for k, v in given.items() if v is not None}
        #: the recall the last answer named (ADR-0044 decision 9); None without one
        self.recall: str | None = None

    def request(self, op: str, *, bearer: str | None = None, **fields: Any) -> Any:
        """Send ``{"v": 1, "op": op, **fields}`` (None fields dropped); the result or raise.
        ``bearer`` (a sandbox's Code Mode token) goes as its own line ahead of the body, never
        inside it."""
        return self._exchange(op, bearer, fields).get("result")

    def _exchange(self, op: str, bearer: str | None, fields: Mapping[str, Any]) -> dict:
        body = {"v": 1, "op": op, **{k: v for k, v in fields.items() if v is not None}}
        if op in _RUN_OPS:
            body.update(self._run or run_inputs())
        data = json.dumps(body, sort_keys=True).encode("utf-8") + b"\n"
        if bearer is not None:
            if not _sendable_bearer(bearer):  # refused here, unsent, as the broker refuses a token
                raise Denied(
                    "a bearer is one printable ASCII line, a Code Mode token",
                    reason="token-invalid",
                )
            data = bearer.encode("ascii") + b"\n" + data
        raw = self._roundtrip(data)
        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            response = None
        if not isinstance(response, dict) or "ok" not in response:
            err = BrokerError("the broker sent no valid response")
            err.reason = "transport-error"  # type: ignore[attr-defined]
            raise err
        self.recall = response.get("recall")
        if not response["ok"]:
            _raise(response)
        return response

    def _roundtrip(self, data: bytes) -> bytes:
        """The request bytes to the broker, its answer bytes back."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout_s)
            try:
                sock.connect(self.socket_path)
                try:
                    sock.sendall(data)
                    sock.shutdown(socket.SHUT_WR)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # the broker answered without reading (busy, a stranger): read it
                raw = self._receive(sock)
            except OSError as exc:  # TimeoutError included
                err = BrokerError(f"broker socket {self.socket_path}: {exc.strerror or exc}")
                err.reason = "transport-error"  # type: ignore[attr-defined]
                raise err from None
        return raw

    @staticmethod
    def _receive(sock: socket.socket) -> bytes:
        chunks, size = [], 0
        while True:
            try:
                chunk = sock.recv(65536)
            except ConnectionResetError:
                # a broker that answers without reading (busy, a stranger) closes with our
                # request unread, and the kernel reports that as a reset after delivering the
                # answer: a whole answer line already here is the answer; anything less is not
                if chunks and b"".join(chunks).endswith(b"\n"):
                    break
                raise
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise OSError("response too large")
            chunks.append(chunk)
        return b"".join(chunks)

    # ---------------------------------------------------------------- a caller (an agent)
    def actions(self) -> dict[str, Any]:
        """``{caller, actions}``: what this peer may ask for, from the manifest."""
        return self.request("actions")

    def call(
        self,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        target: str | None = None,
        related: str | None = None,
    ) -> Any:
        return self.request(
            "call", action=action, params=dict(params or {}), target=target, **_linked(related)
        )["result"]

    def submit(
        self,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        target: str | None = None,
        related: str | None = None,
    ) -> dict[str, Any]:
        """``{request_id, state, awaiting_approval}``."""
        return self.request(
            "submit", action=action, params=dict(params or {}), target=target, **_linked(related)
        )

    def status(self, request_id: str) -> dict[str, Any]:
        return self.request("status", request_id=request_id)

    def run(self, request_id: str) -> Any:
        return self.request("run", request_id=request_id)["result"]

    def cancel(self, request_id: str) -> dict[str, Any]:
        return self.request("cancel", request_id=request_id)

    def pending_for_me(self) -> list[dict[str, Any]]:
        return self.request("pending-for-me")["requests"]

    def approvals_waiting(self) -> list[dict[str, Any]]:
        """Requests waiting for an approver, read-only (a caller with approvals_view)."""
        return self.request("approvals-waiting")["requests"]

    # ---------------------------------------------------------------- the fleet stop
    def health(self) -> dict[str, Any]:
        """``{status, fleet_stopped, held_by}`` (a relay or an operator)."""
        return self.request("health")

    def fleet_stop(self, issuer: str, subject: str) -> dict[str, Any]:
        """Set the broker's stop flag for the person this relay authenticated."""
        return self.request("fleet-stop", approver={"issuer": issuer, "subject": subject})

    def fleet_start(self, issuer: str, subject: str) -> dict[str, Any]:
        """Clear it; a stop file still holds, and the answer says so."""
        return self.request("fleet-start", approver={"issuer": issuer, "subject": subject})

    # ---------------------------------------------------------------- an approval relay
    def approve(
        self,
        request_id: str,
        issuer: str,
        subject: str,
        *,
        note: str | None = None,
        modified_text: str | None = None,
        modified_param: str | None = None,
        modified_digest: str | None = None,
        policy: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """File an approval for the human ``issuer``/``subject`` this relay authenticated: as
        filed, or with the approver's changes (``modified_text`` replacing the text of request
        param ``modified_param``; a ``modified_digest`` given must be the text's sha256).  The
        relay of the issuer ``policy`` passes ``policy`` instead of a change (ADR-0069)."""
        extra = {
            k: v
            for k, v in (
                ("modified_text", modified_text),
                ("modified_param", modified_param),
                ("modified_digest", modified_digest),
                ("policy", None if policy is None else dict(policy)),
            )
            if v is not None
        }
        return self.request(
            "approve",
            request_id=request_id,
            approver={"issuer": issuer, "subject": subject},
            note=note,
            **extra,
        )

    def deny(
        self, request_id: str, issuer: str, subject: str, *, note: str | None = None
    ) -> dict[str, Any]:
        return self.request(
            "deny",
            request_id=request_id,
            approver={"issuer": issuer, "subject": subject},
            note=note,
        )

    def pending(self) -> list[dict[str, Any]]:
        """Every request awaiting an approver (relay only)."""
        return self.request("pending")["requests"]

    def waiting_counts(self) -> tuple[list[dict[str, Any]], int | None]:
        """:meth:`pending`, and how many records notes wait for a decision (None: the broker
        keeps no records).  One operation (relay only)."""
        got = self.request("pending")
        return got["requests"], got.get("notes")

    def audit(self, *, tail: int = 50, **match: str | None) -> list[dict[str, Any]]:
        """The last ``tail`` audit records matching ``match`` (relay only)."""
        return self.request("audit", tail=tail, **match)["records"]

    # ---------------------------------------------------------------- a relay: records (ADR-0044)
    def _records(self, op: str, issuer: str, subject: str, **fields: Any) -> dict[str, Any]:
        return self.request(op, approver={"issuer": issuer, "subject": subject}, **fields)

    def records_pending(
        self,
        issuer: str,
        subject: str,
        *,
        ceiling: str,
        name: str | None = None,
    ) -> list[dict[str, Any]]:
        """The inbox's notes as ``ceiling`` may see them; with ``name``, that one with its text."""
        got = self._records(
            "records-pending",
            issuer,
            subject,
            ceiling=ceiling,
            name=name,
        )
        return got["notes"]

    def records_decide(
        self,
        issuer: str,
        subject: str,
        *,
        name: str,
        decision: str,
        sha256: str,
        ceiling: str,
        note: str | None = None,
    ) -> dict[str, Any]:
        """``approve``, ``deny`` or ``complete`` the note ``name``, whose digest ``sha256`` the
        person was shown."""
        return self._records(
            "records-decide",
            issuer,
            subject,
            name=name,
            decision=decision,
            sha256=sha256,
            ceiling=ceiling,
            note=note,
        )

    def records_open(self, issuer: str, subject: str, *, ceiling: str) -> dict[str, Any]:
        """The open holds and active recalls as ``ceiling`` may see them (an approver only):
        ``{holds, recalls, addressed, holdable}``."""
        return self._records("records-open", issuer, subject, ceiling=ceiling)

    def hold_place(
        self,
        issuer: str,
        subject: str,
        *,
        target: str,
        title: str,
        reason: str,
        until: str | None = None,
    ) -> dict[str, Any]:
        return self._records(
            "hold-place", issuer, subject, target=target, title=title, reason=reason, until=until
        )

    def hold_release(
        self, issuer: str, subject: str, *, name: str, note: str | None = None
    ) -> dict[str, Any]:
        return self._records("hold-release", issuer, subject, name=name, note=note)

    def recall_raise(
        self,
        issuer: str,
        subject: str,
        *,
        title: str,
        parts: Mapping[str, str],
        drill: bool,
        exercise_id: str | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        return self._records(
            "recall-raise",
            issuer,
            subject,
            title=title,
            parts=dict(parts),
            drill=drill,
            exercise_id=exercise_id,
            body=body,
        )

    def recall_resolve(
        self, issuer: str, subject: str, *, name: str, note: str | None = None
    ) -> dict[str, Any]:
        return self._records("recall-resolve", issuer, subject, name=name, note=note)

    # ---------------------------------------------------------------- the operator
    def agents(self) -> list[str]:
        """The agent keys the broker serves (an operator only: manifest 1.8 ``operators``)."""
        return self.request("agents")["agents"]

    # ---------------------------------------------------------------- Code Mode (manifest 1.7)
    def token_issue(
        self,
        request_id: str,
        *,
        sandbox_id: str,
        actions: list[str],
        max_calls: int | None = None,
        ttl_s: int | None = None,
    ) -> dict[str, Any]:
        """``{secret, claims}``: a token for the running ``codemode.execute`` (runner only).
        The broker answers the secret beside the result, never inside it."""
        fields = {
            "request_id": request_id,
            "sandbox_id": sandbox_id,
            "actions": list(actions),
            "max_calls": max_calls,
            "ttl_s": ttl_s,
        }
        response = self._exchange("token-issue", None, fields)
        return {"claims": response["result"]["claims"], "secret": response["secret"]}

    def token_spend(self, token_id: str, outcome: str = "finished") -> dict[str, Any]:
        return self.request("token-spend", token_id=token_id, outcome=outcome)

    def token_status(self, token_id: str) -> dict[str, Any]:
        return self.request("token-status", token_id=token_id)

    def token_call(
        self,
        token: str,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        target: str | None = None,
        related: str | None = None,
    ) -> dict[str, Any]:
        """A call made with a token (sandbox only), as the token's actor: ``{result, request_id,
        request_digest}``, or ``{state: pending, ...}`` when it needs approval (the token is
        paused)."""
        fields = {"action": action, "params": dict(params or {}), "target": target}
        return self.request("token-call", bearer=token, **fields, **_linked(related))

    def token_submit(
        self,
        token: str,
        action: str,
        params: Mapping[str, Any] | None = None,
        *,
        target: str | None = None,
        related: str | None = None,
    ) -> dict[str, Any]:
        """``{state: pending, request_id, request_digest}``: the token is paused from here on."""
        fields = {"action": action, "params": dict(params or {}), "target": target}
        return self.request("token-submit", bearer=token, **fields, **_linked(related))

    def token_run(self, token: str, request_id: str) -> dict[str, Any]:
        """Run the request an earlier token of the execution paused on, once approved
        (sandbox only): ``{result, request_id, request_digest}``."""
        return self.request("token-run", bearer=token, request_id=request_id)
