# SPDX-License-Identifier: Apache-2.0
"""A free port for a service another process opens a moment later.

Asking the kernel (bind to port 0, read the number, close) names a port of the range it also hands
to outgoing connections. Between the close and the service's own bind any connection on the host
can be given that very port, and the service fails with "Address already in use" (a run of the
orchestration suite, 2026-12-31). A port below that range is only taken by who names it.
"""

from __future__ import annotations

import random
import socket
from pathlib import Path

__all__ = ["free_port"]

#: first and last port of the kernel's own range for outgoing connections
RANGE = Path("/proc/sys/net/ipv4/ip_local_port_range")
FIRST, SPAN, TRIES = 1024, 12000, 200


def _outgoing_from() -> int:
    """Where the range of outgoing connections starts; Linux's default when it cannot be read."""
    try:
        return int(RANGE.read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def free_port(host: str) -> int:
    """A port of ``host`` nobody listens on, below the range of outgoing connections."""
    end = _outgoing_from()
    start = max(FIRST, end - SPAN)
    for _ in range(TRIES if end > start else 0):
        port = random.randrange(start, end)
        with socket.socket() as s:
            try:
                s.bind((host, port))
            except OSError:
                continue
            return port
    with socket.socket() as s:  # a host whose range starts at the bottom: the kernel's choice
        s.bind((host, 0))
        return s.getsockname()[1]
