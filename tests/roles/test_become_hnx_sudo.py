# SPDX-License-Identifier: Apache-2.0
"""ansible/plugins/become/hnx_sudo.py: a task's environment arrives, and sudo never sees it on its
command line (which it logs).  The plays run for real on localhost, against a sudo that writes its
arguments to a file."""

from __future__ import annotations

import configparser
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "ansible/plugins/become/hnx_sudo.py"
VALUE = 'it\'s a "probe" $HOME `x` \\ é\nsecond line'

pytest.importorskip("ansible")
_spec = importlib.util.spec_from_file_location("hnx_sudo", PLUGIN)
hnx_sudo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hnx_sudo)

# As sudo does: the environment is dropped unless -E is given, minus sudo's own list either way
FAKE_SUDO = """#!{python} -I
import json, os, re, sys
args = sys.argv[1:]
with open({log!r}, "a") as f:
    f.write(json.dumps(args) + "\\n")
keep = {{}}
while args and args[0].startswith("-"):
    a = args.pop(0)
    if a == "-u":
        args.pop(0)
    elif a == "-E":
        keep = {{k: v for k, v in os.environ.items() if not re.fullmatch("PYTHONPATH|LD_.*", k)}}
keep.update(PATH={path!r}, HOME={home!r}, USER="root")
os.execve(args[0], args, keep)
"""


@pytest.fixture
def play(tmp_path):
    log = tmp_path / "sudo.log"
    fake = tmp_path / "sudo"
    home = tmp_path / "root-home"
    home.mkdir()
    fake.write_text(
        FAKE_SUDO.format(
            python=sys.executable, log=str(log), path=os.environ["PATH"], home=str(home)
        )
    )
    fake.chmod(0o755)

    def run(tasks, method="hnx_sudo", pipelining=True, **play_vars):
        book = [
            {
                "hosts": "all",
                "gather_facts": False,
                "become": True,
                "tasks": tasks,
                "vars": {
                    "ansible_python_interpreter": sys.executable,
                    "ansible_become_exe": str(fake),
                    "ansible_become_method": method,
                    "ansible_async_dir": str(tmp_path / "jobs"),
                    "value": VALUE,
                    **play_vars,
                },
            }
        ]
        (tmp_path / "play.yml").write_text(yaml.safe_dump(book))
        r = subprocess.run(
            ["ansible-playbook", "-i", "one.example.com,", "-c", "local", "play.yml"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            env={
                **{k: v for k, v in os.environ.items() if not k.startswith("ANSIBLE")},
                "ANSIBLE_CONFIG": str(ROOT / "ansible/ansible.cfg"),
                "ANSIBLE_HOME": str(tmp_path / ".ansible"),
                "ANSIBLE_PIPELINING": str(pipelining),
                "LOGIN_ONLY": "of the login user",
            },
        )
        calls = [json.loads(x) for x in log.read_text().splitlines()] if log.is_file() else []
        return r, calls

    return run


def _writes(name: str = "out", **task) -> dict:
    """A task that writes the environment its command sees to the file ``name``."""
    code = f"import json,os; json.dump(dict(os.environ), open({name!r}, 'w'))"
    return {
        "ansible.builtin.command": {
            "argv": [sys.executable, "-I", "-c", code],
            "chdir": "{{ playbook_dir }}",
        },
        "environment": {"PROBE_KEY": "{{ value }}"},
        **task,
    }


def _logged(calls) -> str:
    return "\n".join(" ".join(c) for c in calls)


@pytest.mark.parametrize("pipelining", [True, False])
def test_the_value_arrives_and_is_not_in_what_sudo_logs(play, tmp_path, pipelining):
    r, calls = play([_writes()], pipelining=pipelining)
    assert r.returncode == 0, r.stdout + r.stderr
    seen = json.loads((tmp_path / "out").read_text())
    assert seen["PROBE_KEY"] == VALUE
    assert "LOGIN_ONLY" not in seen and seen["HOME"] == str(tmp_path / "root-home")
    assert calls and "PROBE_KEY" not in _logged(calls) and "probe" not in _logged(calls)
    assert "BECOME-SUCCESS" in _logged(calls)  # the command itself is still in the record


def test_the_built_in_plugin_leaks_it(play):
    """The control: with sudo's own plugin the same play shows the value."""
    r, calls = play([_writes()], method="sudo")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PROBE_KEY=" in _logged(calls) and "probe" in _logged(calls)


@pytest.mark.parametrize(
    "task",
    [
        {"become_user": "nobody"},
        {"delegate_to": "localhost"},
        {"async": 30, "poll": 1},
    ],
    ids=["another-user", "delegated", "async"],
)
def test_other_kinds_of_task(play, tmp_path, task):
    r, calls = play([_writes(**task)], ansible_shell_allow_world_readable_temp=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((tmp_path / "out").read_text())["PROBE_KEY"] == VALUE
    assert calls and "PROBE_KEY" not in _logged(calls) and "probe" not in _logged(calls)
    if "become_user" in task:
        assert "nobody" in _logged(calls)
    if "async" in task:  # the job is started, then asked for: neither call may show it
        assert len(calls) >= 2


@pytest.mark.parametrize("folder", ["plain", "é~#", "with space", "a && b"])
def test_a_script_task_with_chdir(play, tmp_path, folder):
    """The script action writes its chdir unquoted in front of the variables."""
    (tmp_path / folder).mkdir()
    (tmp_path / "s.sh").write_text('#!/bin/sh\nprintf %s "$PROBE_KEY" > out\n')
    quoted = folder if folder in ("plain", "é~#") else f"'{folder}'"
    task = {
        "ansible.builtin.script": {"cmd": "s.sh", "chdir": "{{ playbook_dir }}/" + quoted},
        "environment": {"PROBE_KEY": "{{ value }}"},
    }
    r, calls = play([task])
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / folder / "out").read_text() == VALUE
    assert calls and "PROBE_KEY" not in _logged(calls) and "probe" not in _logged(calls)


def test_a_failing_chdir_logs_nothing_either(play):
    task = {
        "ansible.builtin.script": {"cmd": "/bin/true", "chdir": "/no/such (x)"},
        "environment": {"PROBE_KEY": "{{ value }}"},
    }
    r, calls = play([task])
    assert r.returncode != 0
    assert "PROBE_KEY" not in _logged(calls) and "probe" not in _logged(calls)


def test_an_empty_value_and_a_list_of_environments(play, tmp_path):
    env = [{"PROBE_KEY": "{{ value }}"}, {"PROBE_EMPTY": ""}]
    r, calls = play([_writes(environment=env)])
    assert r.returncode == 0, r.stdout + r.stderr
    seen = json.loads((tmp_path / "out").read_text())
    assert (seen["PROBE_KEY"], seen["PROBE_EMPTY"]) == (VALUE, "")
    assert "PROBE_" not in _logged(calls)


def test_a_raw_command_with_its_own_variable(play):
    r, calls = play([{"ansible.builtin.raw": "PROBE_KEY=probe true"}])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "probe" not in _logged(calls)


def test_a_login_shell_and_a_value_sudo_drops_are_refused(play):
    r, calls = play([_writes()], ansible_become_flags="-H -n -i")
    assert r.returncode != 0 and "become_flags has -i" in r.stdout and "PROBE" not in _logged(calls)
    r, calls = play([_writes(environment={"PROBE_KEY": "() { probe; }"})])
    assert r.returncode != 0 and "begins with ()" in r.stdout and "probe" not in _logged(calls)


@pytest.mark.parametrize(
    ("flags", "login"),
    [
        ("-H -S -n", False),
        ("-H -ni", True),
        ("--login", True),
        ("-u builder-i", False),
        ("", False),
    ],
)
def test_which_flags_mean_a_login_shell(flags, login):
    assert bool(hnx_sudo._LOGIN_FLAG.search(flags)) is login


def test_a_variable_that_sudo_drops_stays_in_the_command(play, tmp_path):
    task = _writes(environment={"PYTHONPATH": "/x", "PATH": "/y:/usr/bin", "PROBE_KEY": "k"})
    r, calls = play([task])
    assert r.returncode == 0, r.stdout + r.stderr
    seen = json.loads((tmp_path / "out").read_text())
    assert (seen["PYTHONPATH"], seen["PATH"], seen["PROBE_KEY"]) == ("/x", "/y:/usr/bin", "k")
    assert "PYTHONPATH=/x" in _logged(calls) and "PROBE_KEY" not in _logged(calls)


def test_a_task_without_environment_runs_as_with_sudo(play):
    task = {"ansible.builtin.command": {"argv": ["true"]}}
    r, calls = play([task])
    assert r.returncode == 0, r.stdout + r.stderr
    _, both = play([task], method="sudo")
    strip = re.compile(r"BECOME-SUCCESS-\w+")
    first, second = (strip.sub("", " ".join(c)) for c in (calls[0], both[len(calls)]))
    assert first == second and "-E" not in first


@pytest.mark.parametrize(
    "cmd",
    [
        "A=$(probe) python3",
        "A=1 B=`probe` x",
        'A="x probe" python3',
        "A=1 B=a;probe x",
        "A.B=probe x",
        "cd /x && A.B=probe x",
        "cd /x && A=1 B=$probe x",
    ],
)
def test_a_command_it_cannot_take_apart_is_refused_without_the_value(cmd):
    with pytest.raises(Exception, match="not run") as exc:
        hnx_sudo.take_apart(cmd)
    assert "probe" not in str(exc.value)


def _tracked(*args: str) -> list[str]:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True
    ).stdout.splitlines()


def test_every_configuration_here_uses_the_plugin():
    """An ansible.cfg without it would leak again."""
    paths = _tracked("ls-files", "*ansible*.cfg")
    assert {"ansible/ansible.cfg", "examples/private-overlay/ansible.cfg"} <= set(paths)
    for path in paths:
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(ROOT / path)
        assert cfg["privilege_escalation"]["become_method"] == "hnx_sudo", path
        assert f"/{cfg['defaults']['become_plugins']}".endswith("/plugins/become"), path


def test_nothing_in_the_repository_chooses_another_method():
    out = _tracked("grep", "-n", "-i", "-E", r"become_method.{0,3}[:=]|--become-method|--sudo\b")
    other = [
        x
        for x in out
        if "hnx_sudo" not in x.split(":", 2)[2]
        and not x.startswith(("changelog.d/", "CHANGELOG.md"))
        and not x.startswith("tests/roles/test_become_hnx_sudo.py:")
    ]
    assert other == []


def test_no_secret_has_a_name_that_stays_in_the_log():
    """A secret under one of the names sudo drops would still be logged."""
    if not shutil.which("git"):
        pytest.skip("no git")
    files = subprocess.run(
        ["git", "grep", "-l", "-E", r"^\s+environment:", "--", "*.yml"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    ).stdout.split()
    assert files

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    bad = []

    def walk(node, where):
        if isinstance(node, list):
            for x in node:
                walk(x, where)
        elif isinstance(node, dict):
            env = node.get("environment")
            if isinstance(env, dict):
                bad.extend(
                    f"{where}: {k}"
                    for k, v in env.items()
                    if hnx_sudo.STAYS.fullmatch(str(k))
                    and re.search("secret|passw|token|_ref", str(v))
                )
            for x in node.values():
                walk(x, where)

    for f in files:
        walk(yaml.load((ROOT / f).read_text(), Loader=Loader), f)
    assert bad == []
