# SPDX-License-Identifier: Apache-2.0
"""The runner service's client: what ``codemode.execute``'s handler runs (ADR-0031 CM-8a).

:func:`execute` sends one execution request to the service's Unix socket
(:mod:`homelabnext.codemode.service`) and returns the ``codemode/execution_result`` it answers;
``hnx codemode execute-client --socket PATH`` is the handler's program: the validated params as
JSON on stdin, the request's identity in ``HNX_BROKER_REQUEST_ID`` and ``HNX_BROKER_ACTOR`` (as
every exec handler is given them, ``docs/broker.md``), the result as JSON on stdout.

The client holds **no key and no secret**: it connects to a socket path.  When the service is on
another host the hop is the handler unit's, an SSH login with one key, and that unit needs
``network: true``; that key is not this program's.  Stdlib and the broker client's reader only.
"""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Mapping
from typing import Any

from homelabnext.broker.client import BrokerClient

__all__ = ["DEFAULT_TIMEOUT_S", "ClientError", "execute"]

#: seconds the whole exchange may take; keep it above the handler document's ``timeout_s``
DEFAULT_TIMEOUT_S = 600.0


class ClientError(RuntimeError):
    """The service refused, or could not be reached; ``reason`` is the machine name, and
    ``unreachable`` says nothing was heard from it."""

    def __init__(self, reason: str, message: str = "", *, unreachable: bool = False) -> None:
        super().__init__(f"{reason}: {message}" if message else reason)
        self.reason = reason
        self.unreachable = unreachable


def execute(
    socket_path: str | os.PathLike[str],
    request: Mapping[str, Any],
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """One execution request (``{request_id, actor, params}``) answered with its result."""
    data = json.dumps(dict(request), sort_keys=True).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            sock.connect(os.fspath(socket_path))
            try:
                sock.sendall(data)
                sock.shutdown(socket.SHUT_WR)
            except (BrokenPipeError, ConnectionResetError):
                pass  # refused before it read us: its answer is already here
            raw = BrokerClient._receive(sock)
        except OSError as exc:  # a timeout included
            raise ClientError(
                "runner-unreachable", exc.strerror or str(exc), unreachable=True
            ) from None
    try:
        response = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        response = None
    if not isinstance(response, dict) or "ok" not in response:
        raise ClientError("runner-unreachable", "no valid answer", unreachable=True)
    if not response["ok"]:
        raise ClientError(str(response.get("reason", "refused")), str(response.get("message", "")))
    result = response.get("result")
    if not isinstance(result, dict):
        raise ClientError("runner-unreachable", "no result in the answer", unreachable=True)
    return result
