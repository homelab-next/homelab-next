# SPDX-License-Identifier: Apache-2.0
"""A test run started from a git hook cannot reach the hook's repository (the root ``conftest.py``).

A test's ``git init``, under an inherited ``GIT_DIR``, has set ``core.bare`` in a real clone and
emptied its index."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
#: one test of tools/tests and one of tests that make a repository of their own
PROBES = [
    "tools/tests/test_precheck_modules.py::test_a_changed_test_file_runs_alone",
    "tests/modules/test_swap_evidence.py::test_the_store_must_be_on_the_base",
]


def test_git_variables_of_a_hook_do_not_reach_a_test(tmp_path):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PYTEST_"))}
    other = tmp_path / "other"
    other.mkdir()
    (other / "kept").write_text("kept\n")
    git = ["git", "-C", str(other), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "c"]):
        subprocess.run([*git, *args], env=clean, check=True)

    def state() -> list[bytes]:
        return [(other / ".git" / name).read_bytes() for name in ("HEAD", "index", "config")] + [
            subprocess.run([*git, "rev-parse", "HEAD"], env=clean, capture_output=True).stdout
        ]

    before = state()
    hook = {"GIT_DIR": str(other / ".git"), "GIT_INDEX_FILE": str(other / ".git" / "index")}
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *PROBES]
    run = subprocess.run(command, cwd=ROOT, env=clean | hook, capture_output=True, text=True)
    assert state() == before
    assert run.returncode == 0 and "2 passed" in run.stdout, run.stdout + run.stderr
