# SPDX-License-Identifier: Apache-2.0
"""ADR-0051 step 3 retired the exec runner's conformance body: the orchestration suite's sessions
run under the agent runner, as ``conformance/fakes/orchestration_session_body.py``. No file names
the old body any more, outside the decision records that tell its history (``docs/adr/``)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
#: the old body's module name, spelled in two parts so this file does not name it
OLD = "llm_orchestrator" + "_hermes"


@pytest.mark.static
def test_no_file_names_the_old_runner_body():
    assert not (ROOT / "conformance" / "fakes" / f"{OLD}.py").exists()
    found = subprocess.run(
        ["git", "grep", "-l", "-F", OLD, "--", ".", ":(exclude)docs/adr/"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert found.returncode in (0, 1), found.stderr  # 1: no match
    assert found.stdout == "", f"files naming the old runner body:\n{found.stdout}"
