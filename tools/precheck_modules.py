#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: precheck-modules
#   kind: tool
#   purpose: Run the tests of tests/modules that the change since BASE can affect, so a red module test shows before the push and not only in CI.
#   owner: maintainers
#   trigger: [make:module-tests]
#   inputs: --base and the working tree (tracked changes and new files); the selection rules of tools/test_selection.py; the CI variable (when set, nothing runs here)
#   outputs: one line naming the files run, or why none or not all; pytest's output
#   exit:
#     "0": the selected tests passed, or there was nothing to run here
#     "1": a selected test failed
#     "2": git could not compare with the base
"""The module tests of `make precheck`: CI's own rules (tools/test_selection.py) decide what a
changed role or module can affect, and only those files of ``tests/modules`` run.  Shared code
does not run them all here (measured: about five minutes on 16 cores); CI does that."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_selection  # the one copy of the rules

ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = "tests/modules"
#: CI's test jobs' markers (the Makefile's PYTEST_ARGS)
MARKERS = "not live and not experimental and not static and not perf"


def changed(root: Path, base: str) -> list[str]:
    """Every path that differs from ``base``: committed, staged, unstaged and new."""
    out: set[str] = set()
    for command in (["diff", "-z", "--no-renames", "--name-only", base, "--"],
                    ["ls-files", "-z", "--others", "--exclude-standard"]):  # fmt: skip
        done = subprocess.run(["git", "-C", str(root), *command], capture_output=True, check=True)
        out.update(p for p in done.stdout.decode("utf-8", "surrogateescape").split("\0") if p)
    return sorted(out)


def shared(path: str) -> bool:
    """Code every module may use. Not: a role, a module, a test file, a document, or a test
    suite's own helpers."""
    if test_selection.place(path) is not None:
        return False
    parts = path.split("/")
    return not (parts[0] == "tests" and len(parts) > 2 and parts[1] != "modules")


def plan(tree: test_selection.Tree, paths: list[str]) -> tuple[list[str], str]:
    """``(the test files to run, the line that says which and why)``."""
    files = [
        p
        for p in tree.files
        if p.rsplit("/", 1)[0] == DIRECTORY
        and test_selection.is_test_file(p)
        and (tree.root / p).is_file()
    ]
    because = next((p for p in paths if shared(p)), None)
    rest = f"; {because} is shared: CI runs the rest" if because else ""
    touched = [p for p in paths if (test_selection.place(p) or ("", []))[0] in ("subject", "test")]
    if not touched:
        return [], f"no role, module or test changed{rest}"
    selection = test_selection.select(tree, touched, shards=1, keyorder=1, parts=1)
    run = [p for p in files if p not in selection.ignore]
    return run, f"{len(run)} of {len(files)} files of {DIRECTORY}{rest}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", default="")
    ap.add_argument("--repo", default=str(ROOT))
    ap.add_argument("--list", action="store_true", help="say what would run, run nothing")
    ns = ap.parse_args(argv)
    if os.environ.get("CI") and not ns.list:
        print("module-tests: left to CI's test shards")
        return 0
    if not ns.base:
        print("module-tests: SKIPPED, no base to compare with: no module test ran here")
        return 0
    root = Path(ns.repo)
    try:
        paths = changed(root, ns.base)
        tree = test_selection.Tree.read(root)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"module-tests: cannot compare with {ns.base}: {exc}", file=sys.stderr)
        return 2
    # a new test file counts before it is added to git
    tree.files = sorted({*tree.files, *(p for p in paths if (root / p).is_file())})
    run, why = plan(tree, paths)
    print(f"module-tests: {why}", flush=True)
    for path in run:
        print(f"module-tests:   {path}")
    if ns.list or not run:
        return 0
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "auto",
               "-m", MARKERS, *run]  # fmt: skip
    code = subprocess.run(command, cwd=root, check=False).returncode
    # 5: every collected test was deselected by the markers
    return 0 if code in (0, 5) else 1


if __name__ == "__main__":
    sys.exit(main())
