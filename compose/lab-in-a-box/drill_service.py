#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-service-drill
#   kind: tool
#   purpose: Dump the lab's catalog database, restore it into a throw-away instance and run the lake-catalog suite on it.
#   owner: lab-in-a-box
#   trigger: [script:lab-smoke]
#   inputs: the compose command after -- (without -f), a running stack, examples/services.yml, targets/lake-catalog.yml, LAB_ settings
#   outputs: drills.json in --report-dir
#   exit:
#     "0": the restored catalog matched its fingerprint and passed the suite within the row's rto
#     "1": the drill failed; drills.json says why
#     "2": usage
"""The service restore drill of the lab (ADR-0042 decision 3), run by the lab smoke script.

The catalog is stopped, its database dumped by the export runner of role ``compose_app``, and
started again.  The dump is restored into ``drill.yml``, a second project on an internal network
of its own, its fingerprint compared, the ``lake-catalog`` suite run inside that network, and the
project removed with its volumes, as is the folder that held the dump.  The order and the verdict
are :mod:`homelabnext.recovery.service_drill`'s.  Command output is never printed: it may quote
the dumped data.
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from homelabnext.recovery import drill_target, service_drill  # noqa: E402
from homelabnext.registry.model import load  # noqa: E402
from homelabnext.runs import run_dir  # noqa: E402

ROW = "lake-catalog"
EXPORT_RUNNER = ROOT / "ansible/roles/compose_app/files/hnx-export-run.py"
#: the query engine's port in the drill instance (config/drill), published by nothing
QUERY_PORT = 18080
#: the drill instance: the catalog by its service name, the query engine over loopback
ENDPOINTS = {
    "lake-catalog": "http://drill-catalog:8181",  # no-raw-endpoint: allow the drill's own service
    "lake-query": f"http://127.0.0.1:{QUERY_PORT}",  # no-raw-endpoint: allow the drill's loopback
}
#: the stack's service that writes the database, stopped while it is dumped
WRITER = "lake-catalog"


def export_runner() -> Any:
    spec = importlib.util.spec_from_file_location("hnx_export_run", EXPORT_RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(argv: Sequence[str], timeout: float = 900, **kwargs: Any) -> str:
    """The command's output; an error that names its exit code and nothing it printed."""
    p = subprocess.run(list(argv), capture_output=True, timeout=timeout, **kwargs)
    if p.returncode != 0:
        print(f"drill_service: {argv[0]} exited {p.returncode}", flush=True)
        raise RuntimeError(f"exit {p.returncode}")
    return p.stdout.decode("utf-8", "replace")


def image_gone(ref: str) -> bool:
    """True when the registry says it no longer holds ``ref``; not when it could not be asked."""
    p = subprocess.run(["docker", "pull", "--quiet", ref], capture_output=True, timeout=900)
    said = p.stderr.decode("utf-8", "replace")
    return p.returncode != 0 and bool(re.search(r"manifest unknown|: not found", said))


class Stack:
    """The running lab: take the dump."""

    def __init__(self, compose: Sequence[str], work: Path) -> None:
        self.compose = [*compose, "-f", str(HERE / "docker-compose.yml")]
        self.work = work
        #: the dumped image's name without its tag: the digest alone says what runs
        self.repository = ""

    def dump(self, app: str, job: str) -> service_drill.DumpSet:
        services = yaml.safe_load((HERE / "docker-compose.yml").read_text())["services"]
        image = services[job]["image"]
        export = self.work / "export"
        manifest = self.work / "export-job.json"
        manifest.write_text(
            json.dumps(
                {
                    "app": app,
                    "export_dir": str(export),
                    "compose_file": str(HERE / "docker-compose.yml"),
                    "jobs": [{"service": job, "engine": "postgres"}],
                    "images": {job: image},
                }
            )
        )
        command([*self.compose, "stop", WRITER])
        try:
            env = {**os.environ, "HNX_EXPORT_STAGE_ROOT": str(self.work / "stage")}
            command([sys.executable, str(EXPORT_RUNNER), "--manifest", str(manifest)], env=env)
        finally:
            command([*self.compose, "start", WRITER])
        dumps = service_drill.newest([export], app, job)
        self.repository = re.sub(r":[^/:]+$", "", image.split("@", 1)[0])
        return dumps


class Instance:
    """``drill.yml`` under a project name of its own."""

    def __init__(self, compose: Sequence[str], stack: Stack, work: Path) -> None:
        self.project = f"hnx-lab-drill-{secrets.token_hex(4)}"
        self.compose = [*compose, "-p", self.project, "-f", str(HERE / "drill.yml")]
        self.stack, self.work = stack, work
        self.mount = work / "mount"
        self.env = {**os.environ, "LAB_DRILL_DIR": str(self.mount), "LAB_DRILL_DB_IMAGE": ""}
        self.counts = export_runner()

    def dc(self, *args: str, **kwargs: Any) -> str:
        return command([*self.compose, *args], env=self.env, **kwargs)

    def _db(self, script: str, database: str, *args: str, **kwargs: Any) -> str:
        return self.dc(
            "exec", "-T", "drill-db", "sh", "-c", script, "sh", database, *args, **kwargs
        )

    def start(self, digests: Mapping[str, str]) -> None:
        self.mount.mkdir(mode=0o755)
        self.mount.chmod(0o755)  # the runner's container reads it as another user
        (digest,) = set(digests.values())
        self.env["LAB_DRILL_DB_IMAGE"] = f"{self.stack.repository}@{digest}"
        try:
            self.dc("up", "-d", "--wait", "--wait-timeout", "420", "drill-db")
        except RuntimeError:
            if image_gone(self.env["LAB_DRILL_DB_IMAGE"]):
                raise service_drill.ImageGone from None
            raise

    def restore(self, entry: str, dumps: service_drill.DumpSet) -> None:
        # roles first: the databases' objects belong to them.  A role that is already there is
        # an expected error of this file, so psql is not told to stop at one
        for dump in sorted(dumps.files, key=lambda d: d.name.endswith(".dump")):
            data = dump.path.read_bytes()
            if dump.name.endswith(".dump"):
                script = (
                    'createdb -U "$POSTGRES_USER" "$1" 2>/dev/null; '
                    'exec pg_restore --exit-on-error -U "$POSTGRES_USER" -d "$1"'
                )
                self._db(script, dump.name.removesuffix(".dump"), input=data)
            else:
                self._db('exec psql -U "$POSTGRES_USER" -d "$1"', "postgres", input=data)

    def fingerprint(self, entry: str, dump: service_drill.Dump) -> Mapping[str, int]:
        database = dump.name.removesuffix(".dump")
        # the very query the export runner counted with
        out = self._db(self.counts.PG_SH, database, self.counts.PG_COUNTS)
        return self.counts.parse_counts(out)

    def serve(self) -> None:
        self.dc("up", "-d", "--wait", "--wait-timeout", "420", "--no-build", "drill-runner")

    def suite(self, target: drill_target.Rendered) -> bool:
        path = self.mount / "target.yml"
        path.write_text(yaml.safe_dump(target.doc), encoding="utf-8")
        path.chmod(0o644)
        env = [x for k, v in target.environment.items() for x in ("-e", f"{k}={v}")]
        p = subprocess.run(
            [*self.compose, "exec", "-T", *env, "drill-runner", "python", "-m", "homelabnext.cli",
             "conform", "run", target.capability, "--target", "/drill/target.yml", "--claimed"],
            env=self.env, capture_output=True, text=True, timeout=900,
        )  # fmt: skip
        # the failed checks' names, never their evidence
        for name in re.findall(r"^  \[FAIL\] ([a-z0-9-]+)", p.stdout, re.MULTILINE):
            print(f"drill_service: check failed: {name}", flush=True)
        return p.returncode == 0

    def teardown(self) -> list[str]:
        left = []
        try:
            self.env["LAB_DRILL_DB_IMAGE"] = self.env["LAB_DRILL_DB_IMAGE"] or "none"
            self.dc("down", "--volumes", "--remove-orphans")
        except Exception:
            left.append("the drill project (down failed)")
        label = f"label=com.docker.compose.project={self.project}"
        for what, argv in (
            ("containers", ["docker", "ps", "-aq"]),
            ("volumes", ["docker", "volume", "ls", "-q"]),
            ("networks", ["docker", "network", "ls", "-q"]),
        ):
            try:
                if command([*argv, "--filter", label]).strip():
                    left.append(what)
            except Exception:
                left.append(f"{what} (could not list)")
        # the dumps stay: the drill may start again; main() removes them with their folder
        shutil.rmtree(self.mount, ignore_errors=True)
        if self.mount.exists():
            left.append("the mounted folder")
        for what in left:
            print(f"drill_service: teardown left: {what}", flush=True)
        return left


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report-dir", required=True, type=Path)
    ap.add_argument("compose", nargs="+", help="the docker compose command without -f, after --")
    a = ap.parse_args(argv)
    registry = load(ROOT / "examples" / "services.yml")
    target = yaml.safe_load((HERE / "targets" / f"{ROW}.yml").read_text())
    records = a.report_dir / "drills.json"
    work = run_dir(f"service-drill-{secrets.token_hex(6)}", ROOT).resolve()
    stack = Stack(a.compose, work)
    try:
        record = service_drill.run(
            registry.services[ROW].recovery or {},
            render=lambda: drill_target.render(
                registry,
                ROW,
                target,
                ENDPOINTS,
                site=None,
                drill_ports=frozenset({QUERY_PORT}),
                published=drill_target.published_ports(HERE / "docker-compose.yml"),
            ),
            dumps_of=stack.dump,
            instance=Instance(a.compose, stack, work),
            clock=time.monotonic,
            now=datetime.datetime.now(datetime.UTC),
            say=lambda line: print(f"drill_service: {line}", flush=True),
            keep=lambda first: service_drill.save(records, ROW, first),
        )
    finally:
        # a drill that stopped before its instance has a dump here and no teardown
        shutil.rmtree(work, ignore_errors=True)
    if work.exists():
        print("drill_service: teardown left: the folder with the dump", flush=True)
        record.pop("last_verified", None)
        record["verified"] = False
        record["last_failure"] = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        record["failure"] = f"teardown-failed: {service_drill.REASONS['teardown-failed']}"
    a.report_dir.mkdir(parents=True, exist_ok=True)
    service_drill.save(records, ROW, record)
    if record["verified"]:
        print(f"drill_service: {ROW} restored and passed in {record['duration']} s")
        return 0
    why = record.get("failure") or record.get("not_proven")
    print(f"drill_service: {ROW} FAILED: {why}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    # a job's time limit: unwind, so that the drill project and the folder with the dump go
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
