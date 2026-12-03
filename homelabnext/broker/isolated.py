# SPDX-License-Identifier: Apache-2.0
"""Run an exec handler under its own user: the broker's client and the handler unit's shim.

The broker holds no privilege to change user (its unit has ``NoNewPrivileges`` and an empty
capability set), and gets none.  Instead each handler has a systemd socket unit with
``Accept=yes`` that only the broker may connect to: systemd starts one short-lived service per
connection as the handler's own user, with the connection as its stdin and stdout.  That service
runs :func:`serve_connection` (``hnx broker handler-exec``), which runs the pinned program with
:func:`homelabnext.broker.execute.run_handler`, so every guarantee of that module holds.  The
``broker`` Ansible role installs the units (docs/broker.md "Handlers and their users").

What each side trusts:

* The **shim** takes the handler document and program from its own command line, which the
  root-owned unit fixes: the broker cannot name another file, argv, timeout or secret list.  From
  the connection it takes only the params, the request's ``HNX_BROKER_*`` values and the digest
  the broker validated (refused when it is not the document's).  It answers only the broker's uid
  (``SO_PEERCRED``).  Secrets come from the shim's own environment (the unit's
  ``EnvironmentFile``), so the broker never holds them, and the output is redacted before it
  leaves the unit.
* The **broker** treats the answer as the handler's: bounded in size, checked field by field, and
  a reason it does not know is ``handler-unit-failed``.

One request, one answer: a JSON object, ended by the sender shutting down its writing side.
"""

from __future__ import annotations

import base64
import binascii
import json
import pwd
import shutil
import socket
import struct
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import execute as _exec

__all__ = [
    "REASONS",
    "UNIT_FAILED",
    "UNIT_UNAVAILABLE",
    "run_isolated",
    "serve_connection",
    "socket_path",
]

PROTOCOL_VERSION = 1
#: nothing ran: the handler's socket is missing or refuses the broker
UNIT_UNAVAILABLE = "handler-unit-unavailable"
#: the connection was made and no usable answer came back: the handler may have run
UNIT_FAILED = "handler-unit-failed"
#: the refusals and failures a handler unit may report, with their audit outcome
REASONS: Mapping[str, str] = {
    "handler-digest-mismatch": "denied",
    "handler-missing": "denied",
    "handler-path-escape": "denied",
    "handler-spawn-failed": "error",
    "handler-io-error": "error",
    "secret-unavailable": "error",
    UNIT_FAILED: "error",
}
ENV_KEYS = frozenset(
    {"HNX_BROKER_ACTION", "HNX_BROKER_REQUEST_ID", "HNX_BROKER_ACTOR", "HNX_BROKER_TARGET"}
)
MAX_REQUEST_BYTES = 4 << 20
#: how long the shim waits for the broker's request, and the broker beyond the handler's timeout
REQUEST_TIMEOUT_S = 30.0
ANSWER_GRACE_S = 30.0


def socket_path(socket_dir: str | Path, action: str) -> Path:
    """``<dir>/<action>.sock``, the name the role gives the action's socket unit."""
    return Path(socket_dir) / f"{action}.sock"


def _receive(
    sock: socket.socket, cap: int, wait_s: float, clock: Callable[[], float] = time.monotonic
) -> bytes:
    """Everything the peer sends until it shuts down its side; ``ValueError`` past ``cap``,
    ``TimeoutError`` after ``wait_s``."""
    deadline = clock() + wait_s
    data = bytearray()
    while True:
        left = deadline - clock()
        if left <= 0:
            raise TimeoutError("no complete message in time")
        sock.settimeout(left)
        chunk = sock.recv(65536)
        if not chunk:
            return bytes(data)
        data += chunk
        if len(data) > cap:
            raise ValueError("the message is too large")


# ---------------------------------------------------------------- the broker's side
def run_isolated(
    path: str | Path,
    *,
    digest: str,
    params: Mapping[str, Any],
    env: Mapping[str, str],
    run_dir: str | Path,
    timeout_s: float,
    max_output: int = _exec.DEFAULT_MAX_OUTPUT,
    grace_s: float = ANSWER_GRACE_S,
) -> _exec.ExecResult:
    """Ask the handler unit behind the socket at ``path`` to run its handler once.  Raises
    :class:`~homelabnext.broker.execute.ExecError`; there is no fallback to running it here."""
    request = json.dumps(
        {
            "v": PROTOCOL_VERSION,
            "handler_digest": digest,
            "params": dict(params),
            "env": dict(env),
        }
    ).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(REQUEST_TIMEOUT_S)
        try:
            sock.connect(str(path))
        except OSError:
            raise _exec.ExecError(
                UNIT_UNAVAILABLE, "the handler's unit is not there; nothing was run"
            ) from None
        try:
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            # base64 of two capped streams, and the frame around them
            cap = 2 * (max_output * 4 // 3 + 4096)
            raw = _receive(sock, cap, timeout_s + grace_s)
            result, refusal = _parse_answer(raw, max_output)
        except (OSError, ValueError, TypeError, KeyError, binascii.Error):
            raise _exec.ExecError(UNIT_FAILED, "the handler's unit gave no usable answer") from None
    if refusal is not None:
        raise _exec.ExecError(refusal, "the handler's unit refused or failed", REASONS[refusal])
    try:
        (Path(run_dir) / "stdout").write_bytes(result.stdout)
        (Path(run_dir) / "stderr").write_bytes(result.stderr)
    except OSError:
        raise _exec.ExecError(
            "handler-io-error", "the handler ran; its output cannot be kept"
        ) from None
    return result


def _parse_answer(raw: bytes, max_output: int) -> tuple[_exec.ExecResult | None, str | None]:
    """(result, None), or (None, reason) for a refusal; ``ValueError`` and friends for anything
    that is not an answer."""
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get("v") != PROTOCOL_VERSION:
        raise ValueError("not an answer")
    if doc.get("ok") is not True:
        reason = doc.get("reason")
        return None, reason if isinstance(reason, str) and reason in REASONS else UNIT_FAILED
    exit_code = doc["exit_code"]
    flags = [doc[k] for k in ("stdout_truncated", "stderr_truncated", "timed_out")]
    if type(exit_code) is not int or any(type(f) is not bool for f in flags):
        raise ValueError("not an answer")
    out = base64.b64decode(doc["stdout"], validate=True)
    err = base64.b64decode(doc["stderr"], validate=True)
    # redaction may make a capped stream a little longer than its cap, never twice as long
    if len(out) > 2 * max_output + 4096 or len(err) > 2 * max_output + 4096:
        raise ValueError("more output than the handler may give")
    return _exec.ExecResult(exit_code, out, err, flags[0], flags[1], flags[2]), None


# ---------------------------------------------------------------- the handler unit's side
def _peer_uid(sock: socket.socket) -> int:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)[1]


def _load_doc(path: Path) -> dict[str, Any]:
    from homelabnext._yaml import safe_load

    doc = safe_load(path.read_text(encoding="utf-8"))  # JSON is YAML
    if not isinstance(doc, dict):
        raise ValueError("not a handler document")
    return doc


def _run_request(
    raw: bytes,
    doc: Mapping[str, Any],
    program: Path,
    resolve_secret: Callable[[str], str] | None,
) -> _exec.ExecResult:
    request = json.loads(raw)
    params, env = request["params"], request["env"]
    if (
        request.get("v") != PROTOCOL_VERSION
        or not isinstance(params, dict)
        or not isinstance(env, dict)
        or not set(env) <= ENV_KEYS
        or not all(isinstance(v, str) and "\0" not in v for v in env.values())
        or env.get("HNX_BROKER_ACTION") != doc["action"]
    ):
        raise _exec.ExecError(UNIT_FAILED, "not a request for this handler", "error")
    if request.get("handler_digest") != doc["handler_digest"]:
        raise _exec.ExecError(
            "handler-digest-mismatch",
            "the broker and this unit hold different versions of the handler",
            "denied",
        )
    run_dir = Path(tempfile.mkdtemp(prefix="hnx-handler-"))  # the unit's own PrivateTmp
    try:
        return _exec.run_handler(
            program,
            doc["handler_digest"],
            params=params,
            run_dir=run_dir,
            timeout_s=doc["timeout_s"],
            argv=doc.get("argv", ()),
            env=env,
            secrets=doc.get("secrets", ()),
            resolve_secret=resolve_secret,
            max_output=doc.get("max_output_bytes", _exec.DEFAULT_MAX_OUTPUT),
        )
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


def serve_connection(
    sock: socket.socket,
    doc_path: str | Path,
    program: str | Path,
    *,
    broker_uid: int,
    resolve_secret: Callable[[str], str] | None = None,
) -> int:
    """Answer the one request on ``sock``.  Returns the shim's exit status: 0 once the handler
    ran (whatever it exited with), 1 for a refusal or a failure to run it."""
    if _peer_uid(sock) != broker_uid:
        print("handler-exec: the peer is not the broker; nothing was run", file=sys.stderr)
        return 1
    try:
        doc = _load_doc(Path(doc_path))
        raw = _receive(sock, MAX_REQUEST_BYTES, REQUEST_TIMEOUT_S)
        res = _run_request(raw, doc, Path(program), resolve_secret)
        answer = {
            "v": PROTOCOL_VERSION,
            "ok": True,
            "exit_code": res.exit_code,
            "stdout": base64.b64encode(res.stdout).decode("ascii"),
            "stderr": base64.b64encode(res.stderr).decode("ascii"),
            "stdout_truncated": res.stdout_truncated,
            "stderr_truncated": res.stderr_truncated,
            "timed_out": res.timed_out,
        }
        status = 0
    except Exception as exc:  # every failure is answered; none carries the handler's own text
        reason = exc.reason if isinstance(exc, _exec.ExecError) else UNIT_FAILED
        print(f"handler-exec: {reason} ({type(exc).__name__})", file=sys.stderr)
        answer = {"v": PROTOCOL_VERSION, "ok": False, "reason": reason}
        status = 1
    try:
        sock.settimeout(REQUEST_TIMEOUT_S)
        sock.sendall(json.dumps(answer).encode())
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        print("handler-exec: the broker did not take the answer", file=sys.stderr)
        return 1
    return status


def main(doc_path: str, program: str, broker_user: str) -> int:
    """``hnx broker handler-exec``: the connection is stdin (the unit's ``StandardInput=socket``)."""
    try:
        broker_uid = pwd.getpwnam(broker_user).pw_uid
        sock = socket.socket(fileno=0)
        if sock.family != socket.AF_UNIX:
            raise OSError("not a Unix socket")
    except (KeyError, OSError):
        print(
            "handler-exec: needs the broker's user and a Unix socket on stdin (its unit)",
            file=sys.stderr,
        )
        return 2
    return serve_connection(sock, doc_path, program, broker_uid=broker_uid)
