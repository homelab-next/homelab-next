# SPDX-License-Identifier: Apache-2.0
"""``ansible_playbook_python`` is the path of the control machine's Python. On a managed host it
usually does not exist, so only a task that runs on the control machine may use it."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORD = "ansible_playbook_python"
FILES = sorted(
    path
    for pattern in ("ansible/roles/*/*/**/*.yml", "modules/*/roles/*/*/**/*.yml")
    for path in ROOT.glob(pattern)
    if WORD in path.read_text(encoding="utf-8")
)


def misplaced(tasks, on_controller=False):
    """The names of the tasks that would run the control machine's Python on a managed host."""
    found = []
    for task in tasks or []:
        here = on_controller or task.get("delegate_to") == "localhost"
        blocks = {k: v for k, v in task.items() if k in ("block", "rescue", "always")}
        for inner in blocks.values():
            found += misplaced(inner, here)
        own = {k: v for k, v in task.items() if k not in blocks}
        if WORD in str(own) and not here:
            found.append(task.get("name", "?"))
    return found


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_only_the_control_machine_uses_its_own_python(path):
    tasks = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(tasks, list), "a setting must not hold the control machine's Python"
    assert misplaced(tasks) == []


def test_the_check_sees_a_task_on_a_managed_host():
    run = {"name": "run", "ansible.builtin.script": {"executable": "{{ ansible_playbook_python }}"}}
    assert misplaced([run]) == ["run"]
    assert misplaced([{"name": "b", "block": [run]}]) == ["run"]
    assert misplaced([{"name": "b", "delegate_to": "localhost", "block": [run]}]) == []
    assert misplaced([{**run, "delegate_to": "localhost"}]) == []
