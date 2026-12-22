# SPDX-License-Identifier: Apache-2.0
"""tools/precheck.sh: what a gate calls as ``python3`` is the interpreter ``PY`` names, also when
the venv it belongs to is not active (a push hook). The real script runs, with a stub ``make``."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _exe(path: Path, body: str = "#!/bin/sh\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _seen_python3(tmp_path: Path, py: str, path_first: list[Path]) -> str:
    stub = _exe(tmp_path / "stub" / "make", '#!/bin/sh\necho "SEEN $(command -v python3)"\n')
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HNX_", "PRECHECK_"))}
    env |= {"PY": py, "BASE": "HEAD", "TMPDIR": str(tmp_path)}
    env["PATH"] = os.pathsep.join([str(stub.parent), *map(str, path_first), env["PATH"]])
    r = subprocess.run(
        ["bash", str(ROOT / "tools" / "precheck.sh")], env=env, capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return next(line[5:] for line in r.stdout.splitlines() if line.startswith("SEEN "))


@pytest.mark.parametrize("name", ["python", "python3"])
def test_python3_is_the_one_beside_py_when_its_venv_is_not_active(tmp_path, name):
    system = _exe(tmp_path / "system" / "python3")
    venv = tmp_path / "venv" / "bin"
    _exe(venv / "python3")
    _exe(venv / "python")
    assert _seen_python3(tmp_path, str(venv / name), [system.parent]) == str(venv / "python3")


def test_the_default_interpreter_leaves_the_path_alone(tmp_path):
    first = _exe(tmp_path / "first" / "python3")
    assert _seen_python3(tmp_path, "python3", [first.parent]) == str(first)
