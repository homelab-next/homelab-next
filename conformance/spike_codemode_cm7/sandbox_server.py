# SPDX-License-Identifier: Apache-2.0
"""The warm slot's process inside the sandbox: ``python -I -B sandbox_server.py CTL BROKER``.

It connects out to the host's control socket (so the host creates every socket and the
sandbox only connects), warms the reference forking executor (the fresh-child-per-run engine
of ``conformance/fakes/code_executor.py``, here a tripwire inside the real boundary, not the
boundary), says ``ready``, then serves one request line at a time: it relays a TCP endpoint on
the sandbox's own loopback to the host's broker socket, runs the program and answers with the
result as one JSON line.  Staged, with its imports, into a read-only directory by the host.
"""

from __future__ import annotations

import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wire import RAISED, Relay, read_line, result_to_dict

from conformance.fakes.code_executor import ForkingExecutor, _Zygote
from conformance.protocols.codemode_executor import BrokerEndpoint, Limits


def _unix(path: str) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
    except OSError:
        s.close()
        raise
    return s


def handle(ex: ForkingExecutor, req: dict, broker_path: str) -> dict:
    host, port = req["host"], int(req["port"])
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((host, port))
        listener.listen(16)
    except OSError as exc:
        listener.close()
        return {"result": {"status": "error", "error": {"kind": "sandbox",
                "message": f"no relay on the sandbox loopback: {exc}"}, "output": ""}}  # fmt: skip
    relay = Relay(listener, lambda: _unix(broker_path))
    try:
        res = ex.run(
            req["program"],
            language=req["language"],
            broker=BrokerEndpoint(host, port, req["token"]),
            limits=Limits(**req["limits"]),
            prelude=req.get("prelude", ""),
        )
        return {"result": result_to_dict(res)}
    except tuple(RAISED.values()) as exc:
        return {"raise": type(exc).__name__, "message": str(exc)}
    finally:
        relay.close()


def main(ctl_path: str, broker_path: str) -> None:
    ex = ForkingExecutor()
    _Zygote.get()  # warm: the zygote every run forks from exists before ``ready``
    ctl = _unix(ctl_path)
    ctl.sendall(b'{"ready": true}\n')
    while True:
        line = read_line(ctl)
        if not line:
            break
        ctl.sendall(json.dumps(handle(ex, json.loads(line), broker_path)).encode() + b"\n")
    ex.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
