# SPDX-License-Identifier: Apache-2.0
"""The role refuses an apply record's folder inside the hub's state folder, however either path is
written (role status_hub, tasks/validate.yml).  The tasks themselves are run."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TASKS = ROOT / "ansible/roles/status_hub/tasks/validate.yml"


def _check(tmp_path: Path, state: str, applies: str) -> subprocess.CompletedProcess:
    tasks = [t for t in yaml.safe_load(TASKS.read_text()) if "apply record" in t["name"]]
    play = tmp_path / "play.yml"
    play.write_text(
        yaml.safe_dump(
            [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
        )
    )
    values = {
        "status_hub_state_dir": state,
        "status_hub_applies_dir": applies,
        "ansible_python_interpreter": sys.executable,
    }
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", json.dumps(values), str(play)],
        capture_output=True,
        text=True,
        check=False,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "ANSIBLE_HOME": str(tmp_path / ".ansible"),
        },
    )


@pytest.mark.parametrize(
    ("state", "applies"),
    [
        ("state/", "state/applies"),
        ("state//", "state"),
        ("state/.", "state/applies"),
        ("/state", "state/applies"),
        ("state-link", "state/applies"),
        ("state", "applies-link"),
    ],
)
def test_a_folder_inside_the_state_folder_is_refused(tmp_path, state, applies):
    (tmp_path / "state/applies").mkdir(parents=True)
    (tmp_path / "state-link").symlink_to(tmp_path / "state")
    (tmp_path / "applies-link").symlink_to(tmp_path / "state/applies")
    r = _check(tmp_path, f"{tmp_path}/{state}", f"{tmp_path}/{applies}")
    assert r.returncode != 0 and "must be outside" in r.stdout, r.stdout + r.stderr


def test_a_folder_beside_the_state_folder_is_taken(tmp_path):
    r = _check(tmp_path, f"{tmp_path}/state/", f"{tmp_path}/state-applies")
    assert r.returncode == 0, r.stdout + r.stderr
