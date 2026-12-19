# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY spike adapter: the executor contract over a warm gVisor (``runsc``) sandbox per slot.

Python runs inside gVisor with no network interface (``--network=none``: only the sandbox's own
loopback), a read-only root with only the host's ``/usr`` bound in read-only, a tmpfs for
``/tmp``, a non-root user, no capabilities, ``no_new_privs``, and cgroup and rlimit limits as the
outer backstop.  The broker is reached over a host-created unix socket that is bind-mounted in
(``--host-uds=open``: the sandbox may connect to host sockets it is given, which is the one hole
this design makes and the reason the socket directory holds nothing else).  The per-run caps
(CPU, memory, wall, output) are enforced by the in-sandbox engine's watcher and by the host's
wall timer; the cgroup limits are a backstop above them.

The builders below are pure functions (the unit tests pin them); only :class:`GvisorLauncher`
touches the machine, and it needs root and ``runsc``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .slot_core import SlotExecutor, SlotPaths, memory_of, pids_matching

NOBODY = 65534
#: where the host's files appear inside the sandbox
IN_STAGE, IN_RUN = "/opt/hnx", "/run/hnx"
PYTHON = "/usr/bin/python3"
#: the host's usr tree is the sandbox's, read-only; the root's other system dirs link into it
ROOT_LINKS = {"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib64": "usr/lib64"}
ROOT_DIRS = ("usr", "opt/hnx", "run/hnx", "tmp", "proc", "etc")
#: outer limits of the slot's cgroup (the per-run caps sit well below them)
SLOT_MEMORY_BYTES = 1 << 30
SLOT_PIDS = 256
SLOT_TMP_BYTES = 64 << 20


def server_args(*, python: str = PYTHON) -> list[str]:
    """The command the sandbox runs: the staged server, socket paths as the sandbox sees them."""
    return [python, "-I", "-B", f"{IN_STAGE}/sandbox_server.py", f"{IN_RUN}/ctl.sock",
            f"{IN_RUN}/broker.sock"]  # fmt: skip


def oci_config(
    *,
    stage: Path,
    run_dir: Path,
    host_usr: str = "/usr",
    run_dir_mode: str = "ro",
    memory_bytes: int = SLOT_MEMORY_BYTES,
    pids: int = SLOT_PIDS,
    tmp_bytes: int = SLOT_TMP_BYTES,
) -> dict[str, Any]:
    """The OCI runtime spec of one slot: what the sandbox is, as data (read back by the tests)."""
    bind = ["rbind", "nosuid", "nodev"]
    return {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False,
            "user": {"uid": NOBODY, "gid": NOBODY},
            "args": server_args(),
            "env": ["PATH=/usr/bin", "HOME=/tmp", "LC_ALL=C.UTF-8", "PYTHONDONTWRITEBYTECODE=1"],
            "cwd": "/",
            "capabilities": {
                k: [] for k in ("bounding", "effective", "inheritable", "permitted", "ambient")
            },
            "noNewPrivileges": True,
            "rlimits": [
                {"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024},
                {"type": "RLIMIT_CORE", "hard": 0, "soft": 0},
            ],
        },
        "root": {"path": "rootfs", "readonly": True},
        "hostname": "sandbox",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {
                "destination": "/tmp",
                "type": "tmpfs",
                "source": "tmpfs",
                "options": ["nosuid", "nodev", f"size={tmp_bytes}", "mode=1777"],
            },
            {"destination": "/usr", "type": "bind", "source": host_usr, "options": [*bind, "ro"]},
            {
                "destination": IN_STAGE,
                "type": "bind",
                "source": str(stage),
                "options": [*bind, "ro"],
            },
            {
                "destination": IN_RUN,
                "type": "bind",
                "source": str(run_dir),
                "options": [*bind, run_dir_mode],
            },
        ],
        "linux": {
            "namespaces": [{"type": t} for t in ("pid", "ipc", "uts", "mount", "network")],
            "resources": {
                "memory": {"limit": memory_bytes},
                "pids": {"limit": pids},
                "cpu": {"quota": 100000, "period": 100000},
            },
        },
    }


def runsc_args(
    runsc: str,
    state_root: str,
    *,
    platform: str = "systrap",
    cgroups: bool = True,
) -> list[str]:
    """The global flags every ``runsc`` call of a slot carries (the network is off for all)."""
    flags = [runsc, f"--root={state_root}", "--network=none", "--host-uds=open",
             f"--platform={platform}"]  # fmt: skip
    if not cgroups:
        flags.append("--ignore-cgroups")
    return flags


def run_args(flags: list[str], bundle: str, container_id: str) -> list[str]:
    return [*flags, "run", f"--bundle={bundle}", "--detach", container_id]


def kill_args(flags: list[str], container_id: str) -> list[str]:
    return [*flags, "kill", container_id, "KILL"]


def delete_args(flags: list[str], container_id: str) -> list[str]:
    return [*flags, "delete", "--force", container_id]


class GvisorLauncher:
    """Starts and stops one slot's sandbox with ``runsc``; needs root."""

    def __init__(
        self,
        paths: SlotPaths,
        *,
        runsc: str = "runsc",
        platform: str = "systrap",
        cgroups: bool = True,
        run_dir_mode: str = "ro",
    ) -> None:
        self.paths = paths
        self.id = "hnx-cm7-" + paths.root.name + "-" + str(os.getpid())
        self.bundle = paths.root / "bundle"
        self.state = paths.root / "state"
        self.flags = runsc_args(runsc, str(self.state), platform=platform, cgroups=cgroups)
        self.run_dir_mode = run_dir_mode
        self.log = paths.root / "runsc.log"

    def _write_bundle(self) -> None:
        import json

        rootfs = self.bundle / "rootfs"
        for d in ROOT_DIRS:
            (rootfs / d).mkdir(parents=True, exist_ok=True)
        for name, target in ROOT_LINKS.items():
            link = rootfs / name
            if not link.is_symlink():
                link.symlink_to(target)
        self.state.mkdir(exist_ok=True)
        cfg = oci_config(
            stage=self.paths.stage, run_dir=self.paths.ctl.parent, run_dir_mode=self.run_dir_mode
        )
        (self.bundle / "config.json").write_text(json.dumps(cfg, indent=1))

    def start(self) -> None:
        self._write_bundle()
        with self.log.open("wb") as log:
            subprocess.run(
                run_args(self.flags, str(self.bundle), self.id),
                check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=60,
            )  # fmt: skip

    def stop(self) -> None:
        for args in (kill_args(self.flags, self.id), delete_args(self.flags, self.id)):
            subprocess.run(args, check=False, capture_output=True, timeout=30)

    def memory(self) -> dict[str, Any]:
        """The host-side memory of the slot's processes (sentry, gofer): they carry its id."""
        out = memory_of(pids_matching(self.id))
        out["method"] = "processes whose command line holds the container id"
        return out


def make_executor(runsc: str = "runsc", **kw: Any) -> SlotExecutor:
    return SlotExecutor(lambda paths: GvisorLauncher(paths, runsc=runsc, **kw), name="gvisor")


def runsc_info(runsc: str) -> dict[str, Any]:
    """The binary's version and sha256, for the results file."""
    import hashlib

    path = shutil.which(runsc) or runsc
    info: dict[str, Any] = {"path": path}
    try:
        info["version"] = subprocess.run(
            [path, "--version"], capture_output=True, text=True, timeout=20, check=False
        ).stdout.strip()
        info["sha256"] = hashlib.sha256(Path(path).resolve().read_bytes()).hexdigest()
    except OSError as exc:
        info["error"] = str(exc)
    return info
