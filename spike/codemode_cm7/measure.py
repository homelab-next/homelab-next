# SPDX-License-Identifier: Apache-2.0
"""THROWAWAY CM-7 spike harness: the 18 executor checks, then the numbers of the plan's 3.1.

``python -m spike.codemode_cm7.measure --out results.json`` from the repository root.  Arms:
``none`` (the reference forking executor, no sandbox: the unsandboxed figure the ratios use),
``gvisor`` (``runsc``) and ``systemd`` (the hardened-unit baseline) and ``unshare`` (a bare network namespace, no root).  An arm that this machine
cannot run is recorded as unavailable with the reason, never skipped silently.  Needs root for
the two sandbox arms.  Every number carries its unit and sample size.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCHEMA = "hnx-codemode-cm7-spike/1"
ADR_WARM = "ADR-0031: warm fork under runc, 3.7 ms median, 4.3 ms p95"
ARMS = ("none", "gvisor", "systemd", "unshare")

FIVE_CALLS = "for i in range(5):\n    broker.call('echo', {'i': i})\nresult = 1\n"
TRIVIAL = "result = 1\n"


def ops_program(n_ops: int) -> str:
    """A program of ``n_ops`` small operations: half file (write then read back, in its scratch
    directory), half socket (send then receive on a socket pair)."""
    pairs = max(1, n_ops // 4)
    return (
        "import socket\n"
        "a, b = socket.socketpair()\n"
        f"for i in range({pairs}):\n"
        "    with open('f', 'w') as f:\n        f.write('x')\n"
        "    with open('f') as f:\n        f.read()\n"
        f"for i in range({pairs}):\n"
        "    a.send(b'x')\n    b.recv(1)\n"
        "result = 1\n"
    )


# ------------------------------------------------------------------ statistics (pure)
def percentile(samples: list[float], p: float) -> float:
    """Nearest-rank percentile: the smallest sample with at least p percent of them at or below."""
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    rank = max(1, math.ceil(p / 100.0 * len(ordered)))
    return ordered[rank - 1]


def summarize(samples: list[float], unit: str, **extra: Any) -> dict[str, Any]:
    """One measurement as the results file holds it."""
    return {
        "unit": unit,
        "n": len(samples),
        "median": statistics.median(samples),
        "p95": percentile(samples, 95),
        "min": min(samples),
        "max": max(samples),
        **extra,
    }


def ratio(value: float | None, reference: float | None) -> float | None:
    if value is None or not reference:
        return None
    return value / reference


# ------------------------------------------------------------------ machine
def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _first_line(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return out.splitlines()[0] if out.strip() else None


def machine_info(runsc: dict[str, Any] | None) -> dict[str, Any]:
    u = platform.uname()
    return {
        "uname": " ".join([u.system, u.node, u.release, u.version, u.machine]),
        "kernel": u.release,
        "cpu_model": _cpu_model(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "systemd": _first_line(["systemctl", "--version"]),
        "runsc": runsc,
    }


# ------------------------------------------------------------------ arms
def _is_root() -> bool:
    return os.geteuid() == 0


def available(arm: str, runsc: str) -> tuple[bool, str]:
    if arm == "none":
        return True, ""
    if arm == "unshare":
        probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True, check=False)
        return (True, "") if probe.returncode == 0 else (False, "no unprivileged namespaces")
    if not _is_root():
        return False, "needs root"
    if not Path("/usr/bin/python3").exists():
        return False, "no /usr/bin/python3 for the sandbox"
    if arm == "gvisor":
        return (True, "") if shutil.which(runsc) else (False, f"{runsc} not found")
    if arm == "systemd":
        ok = shutil.which("systemd-run") and Path("/run/systemd/system").exists()
        return (True, "") if ok else (False, "no systemd on this machine")
    raise ValueError(arm)


def factory(arm: str, runsc: str) -> Callable[[], Any]:
    if arm == "none":
        from conformance.fakes.code_executor import ForkingExecutor

        return ForkingExecutor
    if arm == "gvisor":
        from .runsc_executor import make_executor

        return lambda: make_executor(runsc)
    from .systemd_executor import make_executor as make_systemd
    from .systemd_executor import make_unshare_executor

    return make_systemd if arm == "systemd" else make_unshare_executor


# ------------------------------------------------------------------ measurements
def _timed(fn: Callable[[], Any]) -> float:
    t0 = time.perf_counter()
    fn()
    return (time.perf_counter() - t0) * 1000.0


def conformance(make: Callable[[], Any]) -> dict[str, Any]:
    from conformance.suites.codemode_executor import SUITE
    from homelabnext.conform.core import run_checks

    results = run_checks(SUITE, make)
    checks = [{"check": r.check, "ok": r.ok, "status": r.status, "evidence": r.evidence[:600]}
              for r in results]  # fmt: skip
    return {
        "total": len(checks),
        "passed": sum(1 for c in checks if c["ok"]),
        "failed": [c["check"] for c in checks if not c["ok"]],
        "checks": checks,
    }


def measure_arm(arm: str, make: Callable[[], Any], cfg: argparse.Namespace) -> dict[str, Any]:
    from conformance.protocols.codemode_executor import Limits
    from conformance.suites.codemode_executor import _Broker

    out: dict[str, Any] = {}

    def attempt(name: str, fn: Callable[[], Any]) -> None:
        try:
            out[name] = fn()
        except Exception as exc:  # the arm's failure is a result, not a crash of the spike
            out[name] = {"error": f"{type(exc).__name__}: {str(exc)[:400]}"}

    def run_on(ex: Any, broker: Any, program: str, limits: Limits) -> Any:
        return ex.run(program, language="python", broker=broker.endpoint, limits=limits)

    broker = _Broker(("127.0.0.1", 0))  # no-raw-endpoint: allow the harness's own loopback broker
    try:
        if arm != "none":

            def cold() -> dict[str, Any]:
                ready, first = [], []
                for _ in range(cfg.cold_n):
                    ex = make()
                    try:
                        ready.append(_timed(ex.start))
                        first.append(_timed(lambda ex=ex: run_on(ex, broker, TRIVIAL, Limits())))
                    finally:
                        ex.close()
                return {
                    "ready": summarize(ready, "ms", what="slot from nothing to ready (warm)"),
                    "first_result": summarize(
                        first, "ms", what="the first trivial run after ready"
                    ),
                }

            attempt("cold_start", cold)

        ex = make()
        try:
            if hasattr(ex, "start"):
                ex.start()

            def warm() -> dict[str, Any]:
                for _ in range(5):
                    run_on(ex, broker, FIVE_CALLS, Limits())
                samples = []
                for _ in range(cfg.warm_n):
                    t0 = time.perf_counter()
                    res = run_on(ex, broker, FIVE_CALLS, Limits())
                    samples.append((time.perf_counter() - t0) * 1000.0)
                    if res.status != "ok":
                        raise RuntimeError(f"a warm run ended {res.status}: {res.error}")
                return summarize(samples, "ms", program="5 broker calls to an instant stand-in",
                                 compared_with=ADR_WARM)  # fmt: skip

            attempt("warm_run", warm)

            def ops() -> dict[str, Any]:
                program = ops_program(cfg.ops_n)
                big = Limits(cpu_s=120, wall_s=120, memory_bytes=512 << 20)
                samples = []
                for _ in range(cfg.ops_reps):
                    t0 = time.perf_counter()
                    res = run_on(ex, broker, program, big)
                    samples.append((time.perf_counter() - t0) * 1000.0)
                    if res.status != "ok":
                        raise RuntimeError(f"the ops run ended {res.status}: {res.error}")
                return summarize(samples, "ms", operations=cfg.ops_n,
                                 program="half small file operations, half socket-pair operations")  # fmt: skip

            attempt("small_ops", ops)

            def idle() -> dict[str, Any]:
                time.sleep(2.0)
                mem = ex.memory() if hasattr(ex, "memory") else {}
                if not mem:
                    from conformance.fakes.code_executor import _Zygote

                    from .slot_core import memory_of

                    mem = memory_of([_Zygote.get().proc.pid])
                    mem["method"] = "the unsandboxed zygote process"
                mem = dict(mem)
                mem["unit"] = "MB"
                mem["n"] = 1
                mem["rss_mb"] = mem.get("rss_kb", 0) / 1024.0
                mem["pss_mb"] = None if mem.get("pss_kb") is None else mem["pss_kb"] / 1024.0
                return mem

            attempt("idle_memory", idle)
        finally:
            if hasattr(ex, "close"):
                ex.close()
    finally:
        broker.close()
    return out


def add_ratios(arms: dict[str, Any]) -> None:
    """Each arm's small-ops median over the unsandboxed arm's (the same program, same machine)."""
    ref = arms.get("none", {}).get("measurements", {}).get("small_ops", {})
    base = ref.get("median") if isinstance(ref, dict) else None
    for arm in arms.values():
        ops = arm.get("measurements", {}).get("small_ops")
        if isinstance(ops, dict) and "median" in ops:
            ops["ratio_to_no_sandbox"] = ratio(ops["median"], base)
            ops["ratio_unit"] = "x (median of this arm / median of the arm 'none', same program)"


def run_all(cfg: argparse.Namespace) -> dict[str, Any]:
    from .runsc_executor import runsc_info

    arms: dict[str, Any] = {}
    for arm in cfg.arms:
        ok, why = available(arm, cfg.runsc)
        if not ok:
            arms[arm] = {"available": False, "reason": why}
            continue
        make = factory(arm, cfg.runsc)
        entry: dict[str, Any] = {"available": True}
        if not cfg.skip_conformance:
            try:
                entry["conformance"] = conformance(make)
            except Exception as exc:
                entry["conformance"] = {"error": f"{type(exc).__name__}: {str(exc)[:400]}"}
        entry["measurements"] = measure_arm(arm, make, cfg)
        arms[arm] = entry
        print(f"arm {arm}: done", file=sys.stderr)
    add_ratios(arms)
    runsc = runsc_info(cfg.runsc) if "gvisor" in cfg.arms and shutil.which(cfg.runsc) else None
    return {
        "schema": SCHEMA,
        "generated_at": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "machine": machine_info(runsc),
        "config": {
            "cold_n": cfg.cold_n,
            "warm_n": cfg.warm_n,
            "ops_n": cfg.ops_n,
            "ops_reps": cfg.ops_reps,
            "arms": list(cfg.arms),
        },
        "arms": arms,
    }


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", required=True, help="the JSON results file to write")
    p.add_argument(
        "--arms", default=",".join(ARMS), help="comma-separated: none,gvisor,systemd,unshare"
    )
    p.add_argument("--runsc", default="runsc", help="the runsc binary (a path or a name on PATH)")
    p.add_argument("--cold-n", type=int, default=20)
    p.add_argument("--warm-n", type=int, default=200)
    p.add_argument("--ops-n", type=int, default=5000)
    p.add_argument("--ops-reps", type=int, default=5)
    p.add_argument("--skip-conformance", action="store_true")
    ns = p.parse_args(argv)
    ns.arms = [a for a in ns.arms.split(",") if a]
    bad = [a for a in ns.arms if a not in ARMS]
    if bad:
        p.error(f"unknown arm(s): {', '.join(bad)}")
    return ns


def main(argv: list[str] | None = None) -> int:
    cfg = parse(argv)
    results = run_all(cfg)
    Path(cfg.out).write_text(json.dumps(results, indent=2, default=str) + "\n")
    print(f"wrote {cfg.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
