#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-cold-start
#   kind: tool
#   purpose: Start the lab-in-a-box tier by tier, stop or kill it, start it again and read back data.
#   owner: lab-in-a-box
#   trigger: [script:lab-smoke]
#   inputs: the compose command after --, docker-compose.yml, examples/services.yml, LAB_ settings; --server-secrets
#   outputs: cold-start.json in --report-dir
#   exit:
#     "0": both tiered starts healthy and the data written before the stop read back
#     "1": no order, a tier failed, the stop failed or the data did not read back
#     "2": usage
"""The cold-start rehearsal (ADR-0042 decision 8), run by the lab smoke script.

Stop whatever runs, start the stack tier by tier in the order the recovery graph derives
(``homelabnext.recovery.stack``), write one row through the query engine, then stop the stack
cleanly (``--mode cold-start``) or kill every container (``--mode power-cut``), start it tier by
tier again and read the row back.  A tier is healthy before the next starts: compose's health
state, or exit 0 for a one-shot; a service with no health check is named in the report.  The
stack is left up: the caller runs its checks and tears it down.

``--server-secrets`` (the compose command names ``server-secrets.yml``): the secret store is a
manual gate of the order.  After its tier it is unsealed (:mod:`server_secrets`), at the first
start and again after the restart, before the next tier starts.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

import server_secrets  # noqa: E402
import yaml  # noqa: E402
from smoke_checks import MARKER, read_marker, write_marker  # noqa: E402

from homelabnext.recovery import stack  # noqa: E402
from homelabnext.registry.model import load  # noqa: E402

POLL_S = 2.0
LOG_LINES, LOG_WIDTH = 20, 300
CREDENTIAL = ("SECRET", "PASSWORD", "TOKEN")


class Failed(Exception):
    """A step that ends the rehearsal; ``detail`` goes into the report."""

    def __init__(self, reason: str, **detail: Any) -> None:
        super().__init__(reason)
        self.detail = {"reason": reason, **detail}


def mask(text: str) -> str:
    for name, value in os.environ.items():
        if len(value) >= 4 and (any(w in name for w in CREDENTIAL) or name.endswith("_KEY")):
            text = text.replace(value, "***")
    return text


def unexpected(exc: Exception) -> Failed:
    """Any other error, so that the report is still written and says it."""
    traceback.print_exc()
    return Failed(f"unexpected error: {type(exc).__name__}: {mask(str(exc))[:LOG_WIDTH]}")


class Stack:
    def __init__(
        self,
        compose: Sequence[str],
        services: dict[str, Any],
        wait_s: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.compose, self.services = list(compose), services
        self.wait_s, self.clock, self.sleep = wait_s, clock, sleep
        #: run when the tier that holds the secret store is up, before the next tier
        self.gate: Callable[[], None] | None = None
        self.unchecked: dict[str, str] = {}
        #: services something waits to finish
        self.one_shots = {
            dep
            for s in services.values()
            for dep, cond in stack.depends_on(s).items()
            if cond == "service_completed_successfully"
        }

    def run(self, *args: str, timeout: float | None = 120) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                [*self.compose, *args], capture_output=True, text=True, timeout=timeout
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return subprocess.CompletedProcess(args, 1, "", f"{exc.__class__.__name__}")

    def must(self, *args: str, timeout: float | None = 120) -> str:
        p = self.run(*args, timeout=timeout)
        if p.returncode != 0:
            tail = "\n".join((p.stderr or p.stdout).strip().splitlines()[-LOG_LINES:])
            raise Failed(f"docker compose {args[0]} failed ({p.returncode}): {mask(tail)}")
        return p.stdout

    def log_tail(self, service: str) -> list[str]:
        out = self.run("logs", "--no-color", "--tail", str(LOG_LINES), service).stdout
        return [mask(line)[:LOG_WIDTH] for line in out.splitlines()[-LOG_LINES:]]

    def judge(self, service: str) -> tuple[bool, str]:
        """``(done, what was seen)``; raises Failed for a state that will not get better."""
        out = self.run(
            "ps", "-a", "--format", "{{.State}}|{{.ExitCode}}|{{.Health}}", service
        ).stdout
        answer = (out.strip().splitlines() or ["||"])[0]
        if answer.count("|") != 2:
            raise Failed(f"docker compose ps answered {mask(answer)[:LOG_WIDTH]!r}")
        state, code, health = answer.split("|")
        checked = "healthcheck" in self.services[service]
        if state == "exited":
            if code == "0" and not checked:
                return True, "exited 0"
            raise Failed(f"exited with code {code}")
        if health == "unhealthy":
            raise Failed("unhealthy")
        if state == "running" and service not in self.one_shots:
            if not checked:
                return True, "running, no health check"
            if health == "healthy":
                return True, "healthy"
        return False, " ".join(filter(None, (state, health))) or "no container"

    def start_tier(self, members: list[str]) -> None:
        try:
            self.must("up", "-d", "--no-deps", "--no-build", *members, timeout=None)
        except Failed as exc:
            exc.detail["services"] = members
            raise
        deadline = self.clock() + self.wait_s
        waiting = dict.fromkeys(members, "")
        while waiting:
            for service in list(waiting):
                try:
                    done, seen = self.judge(service)
                except Failed as exc:
                    exc.detail.update(service=service, log=self.log_tail(service))
                    raise
                waiting[service] = seen
                if done:
                    del waiting[service]
                    if "healthcheck" not in self.services[service]:
                        self.unchecked[service] = seen
            if waiting and self.clock() >= deadline:
                service, seen = next(iter(waiting.items()))
                raise Failed(
                    f"not healthy within {self.wait_s:g} s (last seen: {seen})",
                    service=service,
                    log=self.log_tail(service),
                )
            if waiting:
                self.sleep(POLL_S)
        if self.gate and "secrets" in members:
            try:
                self.gate()
            except server_secrets.GateError as exc:
                raise Failed(f"unseal: {exc}", service="secrets") from None


def start(st: Stack, tiers: list[list[str]], phase: str, report: dict[str, Any]) -> None:
    rows = [{"tier": i, "services": m, "state": "not-started"} for i, m in enumerate(tiers, 1)]
    report["phases"].append({"phase": phase, "tiers": rows})
    for row in rows:
        print(f"cold_start: {phase}: tier {row['tier']}: {' '.join(row['services'])}", flush=True)
        try:
            st.start_tier(row["services"])
        except Exception as exc:
            row["state"] = "failed"
            failure = exc if isinstance(exc, Failed) else unexpected(exc)
            failure.detail.update(phase=phase, tier=row["tier"])
            raise failure from None
        row["state"] = "healthy"


def query_url() -> str:
    return f"http://{os.environ.get('LAB_BIND', '')}:{os.environ.get('LAB_PORT_QUERY', '')}"


def marker(step: str, run: Callable[[], Any]) -> Any:
    try:
        return run()
    except Exception as exc:  # a refused connection is as much a failure as a query error
        raise Failed(f"{step}: {mask(str(exc))[:LOG_WIDTH]}") from None


def rehearse(st: Stack, a: argparse.Namespace, report: dict[str, Any]) -> None:
    active = st.must("config", "--services").split()
    reg = load(a.registry)
    tiers, problems = stack.tiers(st.services, active, reg)
    if problems:
        raise Failed(f"no start order: {'; '.join(problems)}")
    report["no_registry_row"] = sorted(n for n in active if not stack.row_of(reg, st.services[n]))
    if not a.no_build:
        st.must("build", timeout=None)
    st.must("stop", timeout=300)
    gate = None
    if a.server_secrets:
        try:
            st.gate = gate = server_secrets.from_environment()
        except server_secrets.GateError as exc:
            raise Failed(f"unseal: {exc}") from None
    start(st, tiers, "first start", report)
    token = secrets.token_hex(8)
    marker("writing the marker before the stop", lambda: write_marker(query_url(), token))
    how = "kill" if a.mode == "power-cut" else "stop"
    print(f"cold_start: {a.mode}: docker compose {how}", flush=True)
    st.must(how, timeout=300)
    still = st.must("ps", "--status", "running", "--services").split()
    if still:
        raise Failed(f"still running after docker compose {how}: {', '.join(still)}")
    start(st, tiers, "restart", report)
    got = marker("reading the marker after the restart", lambda: read_marker(query_url()))
    if got != [[token]]:
        raise Failed(f"data did not survive: wrote {token}, read back {got}")
    report["data"] = f"a row written to {MARKER} before the {how} read back after the restart"
    print(f"cold_start: {a.mode}: the data written before the {how} read back", flush=True)
    if gate:
        if gate.unsealed != 2:
            raise Failed(f"the secret store was unsealed {gate.unsealed} times, not twice")
        report["secrets"] = f"server mode: came back sealed after the {how} and was unsealed"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mode", required=True, choices=("cold-start", "power-cut"))
    ap.add_argument("--report-dir", required=True, type=Path)
    ap.add_argument("--wait", type=float, default=420, help="seconds a tier may take")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--server-secrets", action="store_true", help="unseal the secret store")
    ap.add_argument("--compose-file", type=Path, default=HERE / "docker-compose.yml")
    ap.add_argument("--registry", type=Path, default=ROOT / "examples" / "services.yml")
    ap.add_argument("compose", nargs="+", help="the docker compose command, after --")
    a = ap.parse_args(argv)
    report: dict[str, Any] = {"mode": a.mode, "ok": False, "phases": [], "failed": None}
    unchecked: dict[str, str] = {}
    try:
        try:
            services = yaml.safe_load(a.compose_file.read_text(encoding="utf-8"))["services"]
            st = Stack(a.compose, services, a.wait)
            unchecked = st.unchecked
            rehearse(st, a, report)
        except Failed:
            raise
        except Exception as exc:
            raise unexpected(exc) from None
        report["ok"] = True
    except Failed as exc:
        report["failed"] = d = exc.detail
        where = " ".join(f"{k} {d[k]}" for k in ("phase", "tier", "service") if k in d)
        print(f"cold_start: {a.mode} failed: {where}: {d['reason']}", file=sys.stderr)
        for line in d.get("log", []):
            print(f"cold_start:   {line}", file=sys.stderr)
        if "tier" in d:
            print("cold_start: the later tiers were not started", file=sys.stderr)
    report["no_health_check"] = unchecked
    for name, seen in unchecked.items():
        print(f"cold_start: {name} has no health check ({seen})", flush=True)
    a.report_dir.mkdir(parents=True, exist_ok=True)
    (a.report_dir / "cold-start.json").write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
