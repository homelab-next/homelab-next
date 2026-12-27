#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: codemode-health-probe
#   kind: tool
#   purpose: For module codemode's health hook, say how the runner service and the broker answer this user, and whether this user can open a TCP connection to a closed loopback port.
#   owner: platform
#   trigger: [role:codemode]
#   inputs: "`ask SOCKET`, `tcp PORT` or `link ROLE SOCKET`"
#   outputs: one line on stdout (a refusal's reason, `connected`, an errno name or `timeout`)
#   exit:
#     "0": a line was printed
#     "1": bad arguments
"""The health probe of module codemode: one line of output, whatever happens.

``ask SOCKET`` sends a request the service must refuse and prints the refusal's reason
(``request-malformed`` for a listed peer, ``peer-refused`` for any other).  ``tcp PORT`` tries the
loopback port and prints ``connected``, the errno's name or ``timeout``.  ``link runner|sandbox
SOCKET`` asks the broker through a link something that changes nothing and prints its reason
(``unknown-token`` for the runner login, ``token-invalid`` for the sandbox login); it needs the
runtime release's interpreter."""

import contextlib
import errno
import json
import socket
import sys


def ask(path: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        try:
            s.connect(path)
            # refused before it was read, the send may fail: the answer is already here
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                s.sendall(b"{}\n")
            return str(json.loads(s.makefile("rb").readline()).get("reason"))
        except (OSError, ValueError) as exc:
            return f"no-answer: {type(exc).__name__}"


def tcp(port: int) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        try:
            s.connect(("localhost", port))  # IPv4: the socket is AF_INET
        except OSError as exc:
            return errno.errorcode.get(exc.errno or 0, "timeout")
        return "connected"


def link(role: str, path: str) -> str:
    from homelabnext.broker.client import BEARER_PREFIX, BrokerClient

    client = BrokerClient(path)
    try:
        if role == "runner":
            client.token_status("health-probe")  # no such token: only a runner is told so
        else:
            client.token_call(BEARER_PREFIX + "health-probe", "health.probe")  # likewise a sandbox
    except Exception as exc:  # the reason is the answer
        return str(getattr(exc, "reason", "") or f"no-answer: {type(exc).__name__}")
    return "answered"


if __name__ == "__main__":
    what, args = sys.argv[1], sys.argv[2:]
    if what == "link":
        print(link(*args))
    else:
        print(ask(args[0]) if what == "ask" else tcp(int(args[0])))
