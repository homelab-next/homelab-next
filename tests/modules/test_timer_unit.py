# SPDX-License-Identifier: Apache-2.0
"""A ``timer:`` job's ``unit`` is a timer its role names (ADR-0040 plan step 12)."""

from __future__ import annotations

from pathlib import Path

import pytest

from homelabnext.modules import loader, mounts

ROOT = Path(__file__).resolve().parents[2]
JOB = {"timer": "timer:feed/pull", "unit": "hnx-feed-pull"}

HELPERS = """
- ansible.builtin.template:
    src: helper.j2
    dest: "/etc/systemd/system/hnx-feed-{{ item.0 }}.{{ item.1 }}"
  loop: "{{ ['pull'] | product(['service', 'timer']) | list }}"
"""


def _role(tmp_path: Path, files: dict[str, str]) -> Path:
    role = tmp_path / "roles" / "feed"
    role.mkdir(parents=True)
    for name, text in files.items():
        (role / name).parent.mkdir(exist_ok=True)
        (role / name).write_text(text)
    return tmp_path


def _check(mod_dir: Path, job: dict = JOB) -> tuple[list[str], list[str]]:
    return loader._timer_unit_problems("feed", {"contributes": {"scheduler_jobs": [job]}}, mod_dir)


@pytest.mark.parametrize(
    "files",
    [
        {"files/hnx-feed-pull.timer": "[Timer]\n"},
        {"templates/hnx-feed-pull.timer.j2": "[Timer]\n"},
        {
            "vars/main.yml": "feed_unit: hnx-feed-pull\n",
            "tasks/main.yml": "- ansible.builtin.systemd_service:\n"
            "    name: '{{ feed_unit }}.timer'\n",
        },
        {"tasks/main.yml": HELPERS},
        {
            "defaults/main.yml": "feed_timers: [hnx-feed-pull.timer]\n",
            "tasks/main.yml": "- ansible.builtin.systemd_service:\n"
            "    name: '{{ item }}'\n  loop: '{{ feed_timers }}'\n",
        },
        {
            "defaults/main.yml": "feed_units: [hnx-feed-pull]\n",
            "tasks/main.yml": "- ansible.builtin.systemd_service:\n"
            "    name: '{{ item }}.timer'\n  loop: '{{ feed_units }}'\n",
        },
    ],
)
def test_a_unit_the_role_names_passes(tmp_path, files):
    assert _check(_role(tmp_path, files)) == ([], [])


def test_a_unit_no_file_or_task_names_is_refused(tmp_path):
    mod_dir = _role(tmp_path, {"files/hnx-feed-other.timer": "[Timer]\n"})
    problems, notes = _check(mod_dir)
    assert "unit hnx-feed-pull is not a timer role:feed names" in problems[0] and not notes
    assert _check(mod_dir, {"timer": "timer:feed/pull"}) == ([], [])


def test_a_name_that_cannot_be_resolved_is_a_note(tmp_path):
    task = "- ansible.builtin.systemd_service:\n    name: '{{ somewhere_else }}.timer'\n"
    problems, notes = _check(_role(tmp_path, {"tasks/main.yml": task}))
    assert not problems and "cannot be resolved" in notes[0]


def test_a_templated_systemd_name_that_yields_nothing_is_a_note(tmp_path):
    task = "- ansible.builtin.systemd_service:\n    name: '{{ item }}'\n  loop: '{{ elsewhere }}'\n"
    problems, notes = _check(_role(tmp_path, {"tasks/main.yml": task}))
    assert not problems and "cannot be resolved" in notes[0]


def test_a_timer_only_an_absent_task_names_is_not_installed(tmp_path):
    task = (
        "- block:\n    - ansible.builtin.file:\n"
        "        path: /etc/systemd/system/hnx-feed-pull.timer\n        state: absent\n"
    )
    problems, _ = _check(_role(tmp_path, {"tasks/main.yml": task}))
    assert problems


def test_every_shipped_unit_is_named_by_its_role():
    seen = 0
    for manifest in sorted((ROOT / "modules").glob("*/module.yml")):
        doc = loader.load_yaml(manifest)
        for job in doc.get("contributes", {}).get("scheduler_jobs", []):
            if "timer" not in job:
                continue
            role = job["timer"].removeprefix("timer:").split("/")[0]
            names, _ = mounts.timer_names(doc["id"], manifest.parent, role)
            assert job["unit"] in names, (doc["id"], job)
            seen += 1
    assert seen >= 10
