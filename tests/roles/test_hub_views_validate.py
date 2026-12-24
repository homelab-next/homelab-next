# SPDX-License-Identifier: Apache-2.0
"""The status hub's install judges a lab's views.yml before it replaces the live one (role status_hub, tasks/main.yml).

The task itself is run, with the checker of this tree as the installed ``hnx`` and without the owner and group (the test is
not root)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import fake

ROOT = Path(__file__).resolve().parents[2]
TASKS = ROOT / "ansible/roles/status_hub/tasks/main.yml"
VIEWS = ROOT / "examples/status/views.yml"


def _install(tmp_path: Path, views: str) -> subprocess.CompletedProcess:
    (task,) = [
        t
        for t in yaml.safe_load(TASKS.read_text())
        if (t.get("ansible.builtin.copy") or {}).get("src") == "{{ status_hub_views_file }}"
    ]
    for key in ("owner", "group"):
        del task["ansible.builtin.copy"][key]
    config = tmp_path / "etc"
    config.mkdir(exist_ok=True)
    shutil.copy(ROOT / "examples/services.yml", config / "services.yml")
    new = tmp_path / "views.yml"
    new.write_text(views)
    hnx = tmp_path / "hnx"
    fake(
        hnx,
        "import os, sys\n"
        f"os.environ['PYTHONPATH'] = {str(ROOT)!r}\n"
        f"os.execv({sys.executable!r}, [{sys.executable!r}, '-m', 'homelabnext.cli', *sys.argv[1:]])\n",
    )
    play = tmp_path / "play.yml"
    play.write_text(
        yaml.safe_dump(
            [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [task]}]
        )
    )
    values = {
        "status_hub_views_file": str(new),
        "status_hub_config_dir": str(config),
        "status_hub_hnx_bin": str(hnx),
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


def test_a_good_views_file_is_installed(tmp_path):
    r = _install(tmp_path, VIEWS.read_text())
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "etc/views.yml").read_text() == VIEWS.read_text()


@pytest.mark.parametrize(
    "unknown",
    [{"panel": "a-panel-of-a-later-release"}, {"a_key_of_a_later_release": True}],
)
def test_an_unknown_panel_or_key_leaves_the_live_file(tmp_path, unknown):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/views.yml").write_text("the live file\n")
    doc = yaml.safe_load(VIEWS.read_text())
    doc["menu"][0].update(unknown)
    r = _install(tmp_path, yaml.safe_dump(doc, sort_keys=False))
    assert r.returncode != 0, r.stdout
    assert "failed to validate" in r.stdout and "invalid views" in r.stdout, r.stdout
    assert (tmp_path / "etc/views.yml").read_text() == "the live file\n"
