#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: precheck-modules
#   kind: tool
#   purpose: Run the tests that name what the change since BASE touched, from every test folder, so a red module or role test shows before the push and not only in CI.
#   owner: maintainers
#   trigger: [make:module-tests]
#   inputs: --base and the working tree (tracked changes and new files); the test files and module.yml files of --repo; the CI variable (when set, nothing runs here)
#   outputs: one line naming the files run, or why none or not all; pytest's output
#   exit:
#     "0": the selected tests passed, or there was nothing to run here
#     "1": a selected test failed
#     "2": git could not compare with the base
"""The module and role tests of `make precheck`: the DIRECT tests of what changed, from every test
folder.  CI's selection (tools/test_selection.py) is wide on purpose and stays CI's.

A test file runs when it is itself changed, or, for a changed module or role, when

* its name starts with ``test_<module or role>``, or with ``test_<adapter>`` of a slot the module provides;
* its text names the module or role: ``modules/<name>``, ``roles/<name>`` (also as ``"modules" / "<name>"``;
  the bare word is not enough, many are everyday words);
* its text names a template, script or task file that only this role or module has (``a-script``,
  ``some_tasks``).

The ``static`` rules run in ``static-tests`` anyway and are deselected here.

The tests run as CI's do (``ci_local.Host``): no network, a runner's PATH, the folders that installed
modules leave on this machine hidden.  A role test that reads one of them passes here and fails there
(LL-824).  Where ``sudo -n unshare`` is not allowed they run as they are, and the output says so.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_local  # the one copy of what a runner looks like
import test_selection  # the one copy of the rules

ROOT = Path(__file__).resolve().parents[1]
#: CI's test jobs' markers (the Makefile's PYTEST_ARGS)
MARKERS = "not live and not experimental and not static and not perf"
FLOOR = "tools/tests/test_coverage_floor.py::test_this_repo_meets_the_floor"


def changed(root: Path, base: str) -> list[str]:
    """Every path that differs from ``base``: committed, staged, unstaged and new."""
    out: set[str] = set()
    for command in (["diff", "-z", "--no-renames", "--name-only", base, "--"],
                    ["ls-files", "-z", "--others", "--exclude-standard"]):  # fmt: skip
        done = subprocess.run(["git", "-C", str(root), *command], capture_output=True, check=True)
        out.update(p for p in done.stdout.decode("utf-8", "surrogateescape").split("\0") if p)
    return sorted(out)


def _word(word: str) -> str:
    return rf"(?<![A-Za-z0-9_-]){re.escape(word)}(?![A-Za-z0-9_-])"


def own_files(tree: test_selection.Tree, directories: set[str]) -> set[str]:
    """The names of the templates, scripts and task files that only one of ``directories`` has:
    ``main`` or ``docker-compose`` say nothing about which role a test means."""
    owners: dict[str, set[str]] = {}
    for path in tree.files:
        subject = test_selection.subject_of(path)
        if subject and {"templates", "files", "tasks"} & set(path.split("/")):
            name = re.sub(r"\.(py|sh|ya?ml|json)$", "", path.rsplit("/", 1)[1].removesuffix(".j2"))
            owners.setdefault(name, set()).add(subject[-1][1])
    return {
        name
        for name, where in owners.items()
        if len(where) == 1
        and len(name) >= 8
        and re.search("[-_]", name)
        and not name.startswith("_")  # __init__
        and any(f"{d}/".startswith(f"{m}/") for d in where for m in directories)
    }


def adapters(tree: test_selection.Tree, directories: set[str]) -> set[str]:
    """``inference_server`` of ``adapter: a.b.inference_server:make`` in a module's module.yml: the
    tests of a slot's providers are named for it, never for a product."""
    found: set[str] = set()
    for directory in directories:
        text = tree.text(f"{directory}/module.yml")
        found.update(re.findall(r"adapter:\s*[\w.]*?(\w+):\w+", text))
    return found


def plan(tree: test_selection.Tree, paths: list[str]) -> tuple[list[str], str]:
    """``(the test files to run, the line that says which and why)``."""
    tests = [p for p in tree.files if test_selection.is_test_file(p) and (tree.root / p).is_file()]
    directories: set[str] = set()
    rest = []
    for path in paths:
        subject = test_selection.subject_of(path)
        if subject:
            directories.update(directory for _, directory in subject)
        elif not test_selection.is_test_file(path):
            rest.append(path)
    run = {p for p in tests if p in paths}
    if directories:
        names = {d.rsplit("/", 1)[1] for d in directories}
        stems = names | adapters(tree, directories)
        stem = re.compile(rf"test_(?:{'|'.join(map(re.escape, sorted(stems)))})(?:_|\.py)")
        either = "|".join(map(re.escape, sorted(names)))
        said = [
            rf"(?:modules|roles)(?:/|[\"']\s*[/,]\s*[\"'])(?:{either})(?![A-Za-z0-9_-])",
            *map(_word, sorted(own_files(tree, directories))),
        ]
        text = re.compile("|".join(said))
        run |= {p for p in tests if stem.match(p.rsplit("/", 1)[1]) or text.search(tree.text(p))}
    more = f"; {rest[0]} is neither: CI runs what that can affect" if rest else ""
    if not directories and not run:
        return [], f"no role, module or test changed{more}"
    what = ", ".join(sorted({d.rsplit("/", 1)[1] for d in directories})) or "the changed tests"
    return sorted(run), f"{len(run)} test file(s) that name {what}; CI runs the rest{more}"


#: what the tests get of the caller's environment.  The wrapper puts it on a command line, which every
#: user of the machine can read: nothing that could hold a secret
PASSED_ON = ("LANG", "LC_ALL", "PYTEST_ADDOPTS", "PYTEST_XDIST_AUTO_NUM_WORKERS", "PYTHONPATH", "TMPDIR")  # fmt: skip


def as_on_a_runner(command: list[str], workdir: Path) -> tuple[list[str], dict[str, str] | None]:
    """``(the command as a test job of CI runs it, its environment)``, or the command as it is."""
    host = ci_local.Host(sys.executable)
    if not host.netns:
        print(
            "module-tests: no `sudo -n unshare` here: the tests see this machine's own folders "
            "and programs, CI's do not",
            flush=True,
        )
        return command, None
    print(f"module-tests: {host.hide_the_seat(workdir)}", flush=True)
    return host.wrap(command, {k: os.environ[k] for k in PASSED_ON if k in os.environ}, True)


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
    # worksteal: the slow role tests lie side by side, and in fixed blocks a few workers had most
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "auto",
               "--dist", "worksteal", "--durations", "15", "-m", MARKERS, *run]  # fmt: skip
    if "tools/tests/test_coverage_floor.py" in run:  # the whole suite again: CI's coverage job
        command += ["--deselect", FLOOR]
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as workdir:
        command, env = as_on_a_runner(command, Path(workdir))
        code = subprocess.run(command, cwd=root, env=env, check=False).returncode
    print(f"module-tests: {len(run)} file(s) took {time.monotonic() - start:.0f}s")
    # 5: every collected test was deselected by the markers
    return 0 if code in (0, 5) else 1


if __name__ == "__main__":
    sys.exit(main())
