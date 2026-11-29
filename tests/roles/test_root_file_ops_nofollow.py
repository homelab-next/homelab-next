# SPDX-License-Identifier: Apache-2.0
"""Root-run tasks that act on paths a container or service account can write never follow a link.

The theme is CWE-59/CWE-367: a task runs as root on a path inside a directory the application (or a
less-privileged service) owns, so a link it plants there turns the task into a chown, chmod, read
or write of any host path.  The static rules below keep the pattern from coming back; the runtime
tests run the changed tasks against a tree with planted links and check the target is untouched."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TASK_DIRS = [ROOT / "ansible" / "roles", ROOT / "modules"]
VECTOR_TOOL = ROOT / "modules/vector/roles/vector/files/hnx_modules/vector/checkpoint_copy.py"

# file tasks with recurse: true that may follow links, and why (path -> reason); empty on purpose
RECURSE_FOLLOW_ALLOWED: dict[str, str] = {}


def _tasks(items):
    for t in items or []:
        if not isinstance(t, dict):
            continue
        yield t
        for key in ("block", "rescue", "always"):
            yield from _tasks(t.get(key))


def _task_files():
    for base in TASK_DIRS:
        yield from base.rglob("tasks/*.yml")


def _file_tasks(path: Path):
    try:
        doc = yaml.safe_load(path.read_text())
    except yaml.YAMLError:
        return
    if not isinstance(doc, list):
        return
    for t in _tasks(doc):
        args = t.get("ansible.builtin.file")
        if isinstance(args, dict):
            yield t, args


# ---------------------------------------------------------------- static rules


@pytest.mark.static
def test_a_recursive_file_task_never_follows_links():
    bad = []
    for p in _task_files():
        for t, a in _file_tasks(p):
            if a.get("recurse") in (True, "true", "yes") and a.get("follow") is not False:
                key = f"{p.relative_to(ROOT)}::{t.get('name')}"
                if key not in RECURSE_FOLLOW_ALLOWED:
                    bad.append(key)
    assert not bad, (
        "ansible.builtin.file with recurse: true and no follow: false chases every link in the "
        "tree to its target as root (CWE-59); add follow: false, or allow it with a reason: "
        + "; ".join(bad)
    )


@pytest.mark.static
def test_the_allowlist_has_no_stale_entries():
    seen = {
        f"{p.relative_to(ROOT)}::{t.get('name')}" for p in _task_files() for t, _ in _file_tasks(p)
    }
    assert set(RECURSE_FOLLOW_ALLOWED) <= seen


# (file, task name) whose container-owned target must not be followed by root's state=directory
NOFOLLOW_DIRECTORY_TASKS = [
    (
        "modules/cti-pipeline/roles/cti_pipeline/tasks/dirs.yml",
        "Create each lane's root and its working directories (the lane's user's alone)",
    ),
    (
        "modules/cti-pipeline/roles/cti_pipeline/tasks/dirs.yml",
        "Create each lane's handoff directory (the lane user's, read by that lane's group only; new entries inherit the group)",
    ),
    (
        "modules/media/roles/media/tasks/dirs.yml",
        "Create the data root, the config directory, the cache and the export directory",
    ),
]


@pytest.mark.static
@pytest.mark.parametrize(("rel", "name"), NOFOLLOW_DIRECTORY_TASKS)
def test_a_directory_task_inside_a_container_tree_does_not_follow(rel, name):
    hits = [a for t, a in _file_tasks(ROOT / rel) if t.get("name") == name]
    assert len(hits) == 1, f"{rel}: task {name!r} not found"
    assert hits[0].get("follow") is False


EXPORT_IS_THE_APPS = re.compile(r"/export\"[^}\n]*owner: \"\{\{ \w+_uid")
STAGING_NAME = re.compile(r"/export/\.(new|restoring|library\.tar\.tmp)")


@pytest.mark.static
def test_root_writes_nothing_inside_the_applications_export_staging_names():
    """export/ is the application's. Root builds in the data root and only renames in (mv -T) or
    removes there; a file/copy/template write under export/.<staging> is the old flaw."""
    writers = ("ansible.builtin.file", "ansible.builtin.copy", "ansible.builtin.template")
    bad = []
    for p in _task_files():
        # only a role whose export/ is made over to an application's uid (a root-owned export/ is not)
        dirs = p.parent / "dirs.yml"
        if not dirs.exists() or not EXPORT_IS_THE_APPS.search(dirs.read_text()):
            continue
        doc = yaml.safe_load(p.read_text())
        for t in _tasks(doc if isinstance(doc, list) else []):
            for mod in writers:
                a = t.get(mod)
                if not isinstance(a, dict) or a.get("state") == "absent":
                    continue
                if STAGING_NAME.search(str(a.get("path") or a.get("dest") or "")):
                    bad.append(f"{p.relative_to(ROOT)}::{t.get('name')}")
    assert not bad, bad


@pytest.mark.static
def test_the_export_timers_root_scripts_and_units_are_roots_whatever_the_app_owner_is():
    p = ROOT / "ansible/roles/compose_app/tasks/export_timer.yml"
    wanted = {
        "Create the script directory",
        "Install the dump script",
        "Write the manifest",
        "Write the service unit",
        "Write the timer unit",
    }
    seen = set()
    for t in _tasks(yaml.safe_load(p.read_text())):
        if t.get("name") in wanted:
            a = next(v for k, v in t.items() if k.startswith("ansible.builtin."))
            assert (a["owner"], a["group"]) == (
                "{{ compose_app_root_owner }}",
                "{{ compose_app_root_group }}",
            ), t["name"]
            seen.add(t["name"])
    assert seen == wanted


# ----------------------------------------------------------- runtime: compose_app restore


def run_tasks(tmp_path: Path, tasks_file: Path, extra: dict):
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "tasks": [{"ansible.builtin.include_tasks": str(tasks_file)}],
        }
    ]
    pb = tmp_path / "play.yml"
    pb.write_text(yaml.safe_dump(play))
    ev = tmp_path / "vars.json"
    ev.write_text(json.dumps(extra))
    env = dict(
        os.environ, ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_LOCALHOST_WARNING="False"
    )
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{ev}", str(pb)],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )


@pytest.mark.requires_tool("ansible-playbook")
def test_the_restore_copy_neither_reads_nor_writes_through_links(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "f").write_text("host file")
    secret = tmp_path / "secret"
    secret.write_text("host secret")
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "d" / "f").write_text("restored")
    (src / "plain").write_text("2")
    os.symlink(secret, src / "leak")  # a link the container left in the backup source
    data = tmp_path / "data"
    data.mkdir()
    os.symlink(victim, data / "d")  # a link the container planted in the data directory
    r = run_tasks(
        tmp_path,
        ROOT / "ansible/roles/compose_app/tasks/restore.yml",
        {"compose_app_restore_source": str(src), "compose_app_data_dir": str(data)},
    )
    assert (victim / "f").read_text() == "host file", r.stdout
    assert [p.name for p in victim.iterdir()] == ["f"]
    leak = data / "leak"
    assert not leak.exists() or leak.is_symlink()  # never a regular file holding the secret
    assert secret.read_text() == "host secret"


@pytest.mark.requires_tool("ansible-playbook")
def test_a_clean_restore_still_restores(tmp_path):
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "d" / "f").write_text("restored")
    data = tmp_path / "data"
    (data / "d").mkdir(parents=True)
    (data / "d" / "f").write_text("old")
    r = run_tasks(
        tmp_path,
        ROOT / "ansible/roles/compose_app/tasks/restore.yml",
        {"compose_app_restore_source": str(src), "compose_app_data_dir": str(data)},
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert (data / "d" / "f").read_text() == "restored"


# ------------------------------------------------------------------ vector checkpoint tool


def _tool():
    spec = importlib.util.spec_from_file_location("vector_checkpoints", VECTOR_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _state(tmp_path: Path):
    state = tmp_path / "state"
    for comp, body in (("siem_alerts", '{"a": 1}'), ("siem_archives", '{"b": 2}')):
        (state / comp).mkdir(parents=True)
        (state / comp / "checkpoints.json").write_text(body)
    return state


def test_export_copies_each_checkpoint_and_nothing_else(tmp_path, capsys):
    tool = _tool()
    state = _state(tmp_path)
    (state / "buffer" / "v2").mkdir(parents=True)
    (state / "buffer" / "v2" / "buffer.db").write_text("not exported")
    out = tmp_path / "out"
    out.mkdir()
    tool.export(str(state), str(out))
    assert sorted(p.name for p in out.iterdir()) == ["siem_alerts.json", "siem_archives.json"]
    assert (out / "siem_alerts.json").read_text() == '{"a": 1}'
    assert oct((out / "siem_alerts.json").stat().st_mode & 0o777) == "0o600"
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [r["component"] for r in rows] == ["siem_alerts", "siem_archives"]


def test_export_never_reads_through_a_planted_link(tmp_path):
    tool = _tool()
    state = _state(tmp_path)
    secret = tmp_path / "host-secret"
    secret.write_text("host secret")
    (state / "siem_alerts" / "checkpoints.json").unlink()
    os.symlink(secret, state / "siem_alerts" / "checkpoints.json")  # file swapped for a link
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "checkpoints.json").write_text("host dir content")
    os.symlink(other, state / "evil")  # directory swapped for a link
    out = tmp_path / "out"
    out.mkdir()
    tool.export(str(state), str(out))
    assert sorted(p.name for p in out.iterdir()) == ["siem_archives.json"]


def test_export_skips_a_pipe_instead_of_hanging(tmp_path):
    tool = _tool()
    state = _state(tmp_path)
    (state / "siem_alerts" / "checkpoints.json").unlink()
    os.mkfifo(state / "siem_alerts" / "checkpoints.json")
    out = tmp_path / "out"
    out.mkdir()
    tool.export(str(state), str(out))
    assert sorted(p.name for p in out.iterdir()) == ["siem_archives.json"]


def test_put_writes_through_a_temporary_name_and_renames(tmp_path):
    tool = _tool()
    state = _state(tmp_path)
    src = tmp_path / "siem_alerts.json"
    src.write_text('{"a": 9}')
    tool.put(str(state), str(src), "siem_alerts", os.getuid(), os.getgid())
    got = state / "siem_alerts" / "checkpoints.json"
    assert got.read_text() == '{"a": 9}' and oct(got.stat().st_mode & 0o777) == "0o600"
    assert sorted(p.name for p in (state / "siem_alerts").iterdir()) == ["checkpoints.json"]


def test_put_refuses_a_component_directory_replaced_by_a_link(tmp_path):
    tool = _tool()
    state = _state(tmp_path)
    victim = tmp_path / "victim"
    victim.mkdir()
    (state / "siem_alerts" / "checkpoints.json").unlink()
    (state / "siem_alerts").rmdir()
    os.symlink(victim, state / "siem_alerts")
    src = tmp_path / "siem_alerts.json"
    src.write_text("{}")
    with pytest.raises(SystemExit):
        tool.put(str(state), str(src), "siem_alerts", os.getuid(), os.getgid())
    assert list(victim.iterdir()) == []


def test_put_refuses_a_source_that_is_a_link_or_a_bad_component(tmp_path):
    tool = _tool()
    state = _state(tmp_path)
    real = tmp_path / "real"
    real.write_text("{}")
    link = tmp_path / "link.json"
    os.symlink(real, link)
    with pytest.raises(SystemExit):
        tool.put(str(state), str(link), "siem_alerts", os.getuid(), os.getgid())
    with pytest.raises(SystemExit):
        tool.put(str(state), str(real), "../escape", os.getuid(), os.getgid())


def test_the_tool_runs_as_the_role_runs_it(tmp_path):
    """python3 -I -c <source> ARGS: the way the role invokes it (the header must not break -c)."""
    state = _state(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    r = subprocess.run(
        [sys.executable, "-I", "-c", VECTOR_TOOL.read_text(), "export", str(state), str(out)],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert len(r.stdout.splitlines()) == 2
