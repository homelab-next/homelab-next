# SPDX-License-Identifier: Apache-2.0
"""The ``range-composer`` module: a draft with one role that only makes the state directory."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "range-composer"
ROLE = MODULE / "roles" / "range_composer"
MANIFEST = yaml.safe_load((MODULE / "module.yml").read_text())


def test_the_manifest_is_a_draft_feature_with_one_runner_and_no_egress():
    m = MANIFEST
    assert (m["id"], m["kind"], m["status"]) == ("range-composer", "feature", "draft")
    assert [h["role"] for h in m["requires"]["hosts"]] == ["runner"]
    assert not m.get("egress") and "slot" not in m
    assert not list(MODULE.rglob("*.timer*")) and not list(MODULE.rglob("*.service*"))


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(ROLE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


#: the refusal's own words: a task name must not be able to satisfy a test
REFUSED = "is not an empty directory"


def _remove(tmp_path: Path, state: Path) -> subprocess.CompletedProcess:
    return _play(tmp_path, MODULE / "playbooks" / "remove.yml", state)


def _play(tmp_path: Path, book: Path, state: Path | str) -> subprocess.CompletedProcess:
    (tmp_path / "inv.ini").write_text(
        "[mod_range_composer_runner]\nlocalhost ansible_connection=local\n"
    )
    given = {
        "range_composer_state_dir": str(state),
        "range_composer_logical_id": "range-composer",
        "ansible_become": False,
        "ansible_python_interpreter": sys.executable,
    }
    (tmp_path / "vars.json").write_text(json.dumps(given))
    env = dict(
        os.environ,
        ANSIBLE_ROLES_PATH=str(MODULE / "roles"),
        ANSIBLE_HOME=str(tmp_path / ".ansible"),
        ANSIBLE_NOCOLOR="1",
    )
    return subprocess.run(
        ["ansible-playbook", "-i", "inv.ini", "-e", "@vars.json", str(book)],
        capture_output=True, text=True, env=env, cwd=tmp_path, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize("name", ["one.state.json", ".one.state.json.tmp"])
def test_remove_refuses_while_a_state_file_exists(tmp_path, name):
    state = tmp_path / "state"
    state.mkdir()
    (state / name).write_text("{}")
    r = _remove(tmp_path, state)
    assert r.returncode != 0 and REFUSED in r.stdout, r.stdout + r.stderr
    assert (state / name).read_text() == "{}"


def test_remove_refuses_a_directory_it_cannot_list(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0)
    try:
        r = _remove(tmp_path, state)
        assert r.returncode != 0 and REFUSED in r.stdout, r.stdout + r.stderr
        assert state.is_dir()
    finally:
        if state.is_dir():
            state.chmod(0o750)


def test_remove_does_not_follow_a_link(tmp_path):
    (tmp_path / "real").mkdir()
    state = tmp_path / "state"
    state.symlink_to(tmp_path / "real")
    r = _remove(tmp_path, state)
    assert r.returncode != 0 and REFUSED in r.stdout, r.stdout + r.stderr
    assert state.is_symlink() and (tmp_path / "real").is_dir()


@pytest.mark.parametrize("path,ok", [("/srv/ranges", True), ("/srv", False), ("srv/ranges", False)])
def test_validate_holds_the_path_to_the_role_pattern(tmp_path, path, ok):
    book = tmp_path / "validate.yml"
    book.write_text(
        "- hosts: mod_range_composer_runner\n  gather_facts: false\n  tasks:\n"
        "    - ansible.builtin.include_role: {name: range_composer, tasks_from: readiness}\n"
    )
    r = _play(tmp_path, book, Path(path) if path.startswith("/") else path)
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert ok or "two levels deep" in r.stdout


def test_remove_holds_the_path_to_the_role_pattern(tmp_path):
    r = _remove(tmp_path, Path(f"{tmp_path}/x/../state"))
    assert r.returncode != 0 and "canonical" in r.stdout, r.stdout + r.stderr


def test_remove_never_deletes_recursively():
    text = (MODULE / "playbooks" / "remove.yml").read_text()
    assert "rmdir" in text and "state: absent" not in text


def test_remove_leaves_a_state_path_that_is_not_a_directory(tmp_path):
    state = tmp_path / "state"
    state.write_text("kept")
    r = _remove(tmp_path, state)
    assert r.returncode != 0 and state.read_text() == "kept", r.stdout


def test_remove_has_nothing_to_do_without_the_directory(tmp_path):
    r = _remove(tmp_path, tmp_path / "state")
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]


def test_remove_deletes_the_empty_state_directory(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    r = _remove(tmp_path, state)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
    assert not state.exists()
