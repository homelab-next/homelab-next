# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY baseline arm, for comparison only: the same slot under a hardened systemd unit.

Private network (the unit's own loopback only), private PIDs, a syscall filter, a read-only
filesystem, no capabilities, no new privileges, a dynamic non-root user, cgroup limits.  There is
no user-space kernel: the program runs on the host's own, so this is the "no gVisor" figure for
the numbers.  It is not offered as a candidate on its own.

:class:`UnshareLauncher` is the same slot in a bare user and network namespace (``unshare -Urn``,
loopback only, no root needed): not a hardened arm, a way to run the whole host-side path (the
relay, the server, the 18 checks) on a machine without root, and the lightest baseline.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from .slot_core import SlotExecutor, SlotPaths, memory_of

PYTHON = "/usr/bin/python3"


def systemd_run_args(
    unit: str,
    paths: SlotPaths,
    *,
    python: str = PYTHON,
    memory_max: str = "1G",
    tasks_max: int = 256,
) -> list[str]:
    """``systemd-run`` arguments for one slot's unit (a pure function; the tests pin it)."""
    props = [
        "PrivateNetwork=yes",
        "PrivatePIDs=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "DynamicUser=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallFilter=@system-service",
        "SystemCallErrorNumber=EPERM",
        "LockPersonality=yes",
        "MemoryMax=" + memory_max,
        f"TasksMax={tasks_max}",
        "CPUQuota=100%",
        "LimitCORE=0",
    ]
    args = ["systemd-run", "--quiet", "--collect", f"--unit={unit}"]
    for p in props:
        args += ["--property", p]
    args += ["--setenv=HOME=/tmp", "--setenv=LC_ALL=C.UTF-8", "--setenv=PYTHONDONTWRITEBYTECODE=1"]
    args += [python, "-I", "-B", str(paths.stage / "sandbox_server.py"), str(paths.ctl),
             str(paths.broker)]  # fmt: skip
    return args


def unshare_args(paths: SlotPaths, *, python: str | None = None) -> list[str]:
    """``unshare`` arguments for a slot in its own (loopback-only) network namespace."""
    server = [python or sys.executable, "-I", "-B", str(paths.stage / "sandbox_server.py"),
              str(paths.ctl), str(paths.broker)]  # fmt: skip
    return ["unshare", "-Urn", "sh", "-c", 'ip link set lo up; exec "$@"', "sh", *server]


class UnshareLauncher:
    def __init__(self, paths: SlotPaths) -> None:
        self.paths = paths
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(unshare_args(self.paths), stdin=subprocess.DEVNULL, env={})

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()

    def memory(self) -> dict[str, Any]:
        out = memory_of([self.proc.pid] if self.proc else [])
        out["method"] = "the server process"
        return out


class SystemdLauncher:
    def __init__(self, paths: SlotPaths) -> None:
        self.paths = paths
        self.unit = "hnx-cm7-" + paths.root.name + "-" + paths.root.parent.name

    def start(self) -> None:
        subprocess.run(systemd_run_args(self.unit, self.paths), check=True, timeout=60)

    def stop(self) -> None:
        subprocess.run(
            ["systemctl", "stop", self.unit], check=False, capture_output=True, timeout=30
        )

    def memory(self) -> dict[str, Any]:
        show = subprocess.run(
            ["systemctl", "show", "-p", "ControlGroup", "--value", self.unit],
            capture_output=True, text=True, check=False, timeout=20,
        ).stdout.strip()  # fmt: skip
        procs = Path("/sys/fs/cgroup" + show) / "cgroup.procs" if show else None
        try:
            pids = [int(x) for x in procs.read_text().split()] if procs else []
        except OSError:
            pids = []
        out = memory_of(pids)
        out["method"] = "processes in the unit's cgroup"
        return out


def make_executor() -> SlotExecutor:
    return SlotExecutor(SystemdLauncher, name="systemd")


def make_unshare_executor() -> SlotExecutor:
    return SlotExecutor(UnshareLauncher, name="unshare")
