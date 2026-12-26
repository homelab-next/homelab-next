# SPDX-License-Identifier: Apache-2.0
"""CI runs `make precheck` in parallel parts (tools/precheck.sh, PRECHECK_PART).  Red when a part of
precheck is in no job: the recipes of the parts ci.yml names must add up to precheck-run's, and the
required check test-ok must ask for every job that runs a part."""

from __future__ import annotations

import os
import re
import subprocess
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]


def _runs() -> dict[str, list[list[str]]]:
    """job -> the parts of precheck it runs, each as the command that runs it: precheck.sh with
    its PRECHECK_PART, or `make <target>` in a matrix job (one step per matrix value)."""
    out: dict[str, list[list[str]]] = {}
    for name, job in JOBS.items():
        matrix = job.get("strategy", {}).get("matrix", {}).get("part")
        guarded = []
        for step in job.get("steps", []):
            make = re.match(r"make (precheck|static-tests|invariants)\b", step.get("run", ""))
            if not make:
                continue
            if make[1] == "precheck":
                part = step.get("env", {}).get("PRECHECK_PART", "all")
                out.setdefault(name, []).append(["precheck.sh", part])
                continue
            guard = re.fullmatch(r"matrix\.part == '([\w-]+)'", step.get("if", ""))
            assert guard and guard[1] == make[1], f"{name}: {step}"
            guarded.append(guard[1])
            out.setdefault(name, []).append(["make", make[1]])
        if guarded:
            assert guarded == matrix, f"{name}: matrix {matrix}, steps {guarded}"
    return out


def _recipes(tmp_path: Path, how: list[str]) -> Counter:
    """What ``how`` would run, as a dry run of make (precheck.sh: its own make call)."""
    real = subprocess.run(["which", "make"], capture_output=True, text=True, check=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "HNX_", "PRECHECK_"))}
    if how[0] == "make":
        command = [real.stdout.strip(), "-n", how[1], "BASE=HEAD"]
    else:
        shim = tmp_path / how[1] / "make"
        shim.parent.mkdir(parents=True)
        shim.write_text(f'#!/bin/sh\nexec {real.stdout.strip()} -n "$@"\n')
        shim.chmod(0o755)
        env |= {"PATH": f"{shim.parent}{os.pathsep}{env['PATH']}", "PRECHECK_PART": how[1]}
        env |= {"BASE": "HEAD", "PRECHECK_SMALL_MACHINE": "1", "PRECHECK_SLOTS": "0"}  # a dry run
        command = ["bash", str(ROOT / "tools/precheck.sh")]
    run = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    return Counter(x for x in run.stdout.splitlines() if not x.startswith(("precheck:", "make")))


def test_the_parts_ci_runs_add_up_to_the_whole_of_precheck(tmp_path):
    hows = [how for values in _runs().values() for how in values]
    whole = _recipes(tmp_path / "whole", ["precheck.sh", "all"])
    together = sum((_recipes(tmp_path, how) for how in hows), Counter())
    assert not whole - together, f"in no CI job: {sorted(whole - together)}"


def test_test_ok_needs_every_job_that_runs_a_part():
    gate = JOBS["test-ok"]
    script = gate["steps"][-1]["run"]
    for job in _runs():
        assert job in gate["needs"], job
        var = next(
            k for k, v in gate["steps"][-1]["env"].items() if v == f"${{{{ needs.{job}.result }}}}"
        )
        # once in the docs-only branch and once in the full one
        assert script.count(f'[ "${var}" = success ]') == 2, job
