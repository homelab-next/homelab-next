#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: codemode-health-probe
#   kind: tool
#   purpose: For module codemode's health hook, say how the runner service answers this user, and whether this user can open a TCP connection to a closed loopback port.
#   owner: platform
#   trigger: [role:codemode]
#   inputs: "`ask SOCKET` or `tcp PORT`"
#   outputs: one line on stdout (a refusal's reason, `connected`, an errno name or `timeout`)
#   exit:
#     "0": a line was printed
#     "1": bad arguments
"""The health probe of module codemode: one line of output, whatever happens.

``ask SOCKET`` sends a request the service must refuse and prints the refusal's reason
(``request-malformed`` for a listed peer, ``peer-refused`` for any other).  ``tcp PORT`` tries the
loopback port and prints ``connected``, the errno's name or ``timeout``."""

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


if __name__ == "__main__":
    what, arg = sys.argv[1], sys.argv[2]
    print(ask(arg) if what == "ask" else tcp(int(arg)))
