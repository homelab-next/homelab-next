# SPDX-License-Identifier: Apache-2.0
"""A wait (``until``) that reads a skipped result must end under ``ansible-playbook --check``.

Under --check a command or shell task is skipped by the module itself: the result is still handed to
``until``, with ``rc`` 0 and an empty ``stdout``, so a wait that needs output runs to its last retry
and fails the dry run (assemblyline, 2026-12-22).  Telling those from the waits that happen to pass
needs an evaluation, so every such wait writes ``ansible_check_mode or (...)``, or never runs under
--check (``when: not ansible_check_mode``).  ``uri`` is skipped by its action plugin, which ends the
task before ``until`` is read (measured with ansible-core 2.19.14 and 2.22.1; the last test here
holds that).

Not covered: a wait that does run under --check (``check_mode: false``, ``slurp``, ``stat``,
``find``) can still use every retry on a first install, where no earlier task made what it waits
for."""

import os
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml
from jinja2 import nodes

ROOT = Path(__file__).resolve().parents[2]
# parse only: nothing is ever rendered
_ENV = jinja2.Environment(autoescape=jinja2.select_autoescape(default_for_string=False))
#: not skipped under --check (they read the host), or (uri) skipped without reaching ``until``
NO_SKIPPED_RESULT = {
    f"{prefix}{name}"
    for prefix in ("", "ansible.builtin.")
    for name in ("find", "slurp", "stat", "uri")
}
#: waits left as they are ("file name: task name", compared as a list, so a second wait of the same
#: key is red).  An entry that no longer applies turns the test red too.
LEFT = [
    # their module was another session's open work when this check was written
    "restore.yml: Wait for the application to answer",
    "workers.yml: Wait for the application's supervisor to answer",
]
NESTED = ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers")


def _expression(text):
    return _ENV.parse(f"{{{{ ({text}) }}}}").body[0].nodes[0]


def _is_check_mode(node) -> bool:
    return isinstance(node, nodes.Name) and node.name == "ansible_check_mode"


def _excludes_check_mode(node) -> bool:
    """``node`` is false under --check: ``not ansible_check_mode``, alone or in an ``and``."""
    if isinstance(node, nodes.And):
        return _excludes_check_mode(node.left) or _excludes_check_mode(node.right)
    return isinstance(node, nodes.Not) and _is_check_mode(node.node)


def _passes_in_check_mode(node) -> bool:
    """``node`` is ``ansible_check_mode or ...``."""
    if not isinstance(node, nodes.Or):
        return False
    return _is_check_mode(node.left) or _passes_in_check_mode(node.left)


def unguarded(doc, check_mode=None, excluded=False) -> list[str]:
    """The names of the tasks in ``doc`` whose ``until`` reads a skipped result unguarded."""
    if isinstance(doc, list):
        return [name for item in doc for name in unguarded(item, check_mode, excluded)]
    if not isinstance(doc, dict):
        return []
    check_mode = doc.get("check_mode", check_mode)
    when = doc.get("when", [])
    excluded = excluded or any(
        isinstance(c, str) and _excludes_check_mode(_expression(c))
        for c in (when if isinstance(when, list) else [when])
    )
    nested = [doc[key] for key in NESTED if isinstance(doc.get(key), list)]
    if nested:
        return unguarded(nested, check_mode, excluded)
    until = doc.get("until")
    if until is None or excluded or check_mode is False or NO_SKIPPED_RESULT & doc.keys():
        return []
    if isinstance(until, str) and _passes_in_check_mode(_expression(until)):
        return []
    return [doc.get("name", "?")]


@pytest.mark.static
def test_every_wait_ends_under_check_mode():
    bad, files = [], 0
    for path in sorted(p for top in ("ansible", "modules") for p in (ROOT / top).rglob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        if "until:" not in text:
            continue
        files += 1
        for doc in yaml.safe_load_all(text):
            bad += [
                (f"{path.name}: {name}", str(path.relative_to(ROOT))) for name in unguarded(doc)
            ]
    assert files > 30, "the walk found too few files to mean anything"
    assert sorted(key for key, _ in bad) == sorted(LEFT), (
        f"write `until: ansible_check_mode or (...)` (or drop a LEFT entry that is fixed): {bad}"
    )


def _task(**keys):
    return {"name": "w", "ansible.builtin.command": {}, "until": "r.rc == 0", **keys}


@pytest.mark.static
@pytest.mark.parametrize(
    "doc",
    [
        [_task()],
        [_task(when="not ansible_check_mode or x")],
        [_task(check_mode=True)],
        [_task(until="r.rc == 0 or ansible_check_mode and x")],
        [{"block": [_task()], "when": "x"}],
        [{"hosts": "all", "tasks": [_task()]}],
        [_task(until=["r.rc == 0"])],
    ],
)
def test_the_check_is_red_for_an_unguarded_wait(doc):
    assert unguarded(doc) == ["w"]


@pytest.mark.static
@pytest.mark.parametrize(
    "doc",
    [
        [_task(until="ansible_check_mode or (r.rc == 0)")],
        [_task(until="ansible_check_mode or r.rc == 0 or r.skipped")],
        [_task(when="x and not ansible_check_mode and (a or b)")],
        [_task(when=["x", "not ansible_check_mode"])],
        [_task(check_mode=False)],
        [{"block": [_task()], "when": "not ansible_check_mode"}],
        [{"block": [_task()], "check_mode": False}],
        [{"name": "w", "ansible.builtin.slurp": {}, "until": "r.content is defined"}],
        [{"name": "w", "ansible.builtin.uri": {}, "until": "r.status == 200"}],
    ],
)
def test_the_check_passes_a_guarded_wait(doc):
    assert unguarded(doc) == []


@pytest.mark.requires_tool("ansible-playbook")
def test_ansible_still_reads_until_after_a_skipped_command_and_not_after_a_skipped_uri(tmp_path):
    """What the rule above rests on: if a release changes either half, the rule changes too."""
    wait = {"register": "r", "retries": 1, "delay": 0, "ignore_errors": True, "until": "false"}
    tasks = [
        {"name": "a uri", "ansible.builtin.uri": {"url": "http://example.invalid/"}, **wait},
        {"name": "a command", "ansible.builtin.command": {"argv": ["true"]}, **wait},
    ]
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(tmp_path / "play.yml"), "--check"],
        capture_output=True, text=True, cwd=tmp_path, check=True,
        env=dict(os.environ, ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_NOCOLOR="1",
                 ANSIBLE_LOCALHOST_WARNING="False"),
    )  # fmt: skip
    assert r.stdout.count("FAILED - RETRYING") == 1, r.stdout
    assert "fatal" not in r.stdout.split("[a command]")[0], r.stdout
