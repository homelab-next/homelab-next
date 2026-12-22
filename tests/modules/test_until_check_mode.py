# SPDX-License-Identifier: Apache-2.0
"""A wait (``until``) that reads a skipped result must end under ``ansible-playbook --check``.

Under --check a command or shell task is skipped by the module itself: the result is still handed to
``until``, with ``rc`` 0 and an empty ``stdout``, so a wait that needs output runs to its last retry
and fails the dry run (assemblyline, 2026-12-22).  Telling those from the waits that happen to pass
needs an evaluation, so every such wait writes ``ansible_check_mode or (...)``, or never runs under
--check (``when: not ansible_check_mode``).  ``uri`` is skipped by its action plugin, which ends the
task before ``until`` is read (measured with ansible-core 2.19.14 and 2.22.1; the last test here
holds that).

The same skip breaks a LATER task that uses what was not read: a ``uri`` result has no ``json`` or
``status`` at all, a command's ``stdout`` is empty (lakekeeper's bootstrap, 2026-12-22).  A task that
reads ``.json``, ``.content``, ``.stdout``, ``.stdout_lines``, ``.status``, ``.rc`` or the ``.results`` of a
loop of such a result has
``not ansible_check_mode`` in its ``when``, starts its ``when`` with ``<result> is not skipped``, or
reads a ``uri`` result through ``| default(...)`` (a skipped command has its keys, so a default does
nothing there); or the read itself carries ``check_mode: false``.  The reads that
did this before the check are listed in ``check_mode_reads_left.txt`` beside it: that list only
shrinks.  Looked at: each module role's task files and each module's playbooks.

Not covered: a wait that does run under --check (``check_mode: false``, ``slurp``, ``stat``,
``find``) can still use every retry on a first install, where no earlier task made what it waits
for."""

import os
import re
import subprocess
from pathlib import Path

import jinja2
import pytest
import yaml
from jinja2 import nodes

ROOT = Path(__file__).resolve().parents[2]
READS_LEFT = Path(__file__).with_name("check_mode_reads_left.txt")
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


def _conditions(task) -> list[str]:
    when = task.get("when", [])
    return [c for c in (when if isinstance(when, list) else [when]) if isinstance(c, str)]


def _tasks(doc, check_mode=None, excluded=False, conditions=()):
    """``(task, its check_mode, never runs under --check, its conditions)`` for every task."""
    if isinstance(doc, list):
        for item in doc:
            yield from _tasks(item, check_mode, excluded, conditions)
        return
    if not isinstance(doc, dict):
        return
    check_mode = doc.get("check_mode", check_mode)
    mine = _conditions(doc)
    excluded = excluded or any(_excludes_check_mode(_expression(c)) for c in mine)
    conditions = (*conditions, *mine)
    nested = [doc[key] for key in NESTED if isinstance(doc.get(key), list)]
    if nested:
        yield from _tasks(nested, check_mode, excluded, conditions)
    else:
        yield doc, check_mode, excluded, conditions


def unguarded(doc) -> list[str]:
    """The names of the tasks in ``doc`` whose ``until`` reads a skipped result unguarded."""
    bad = []
    for task, check_mode, excluded, _ in _tasks(doc):
        until = task.get("until")
        if until is None or excluded or check_mode is False or NO_SKIPPED_RESULT & task.keys():
            continue
        if not (isinstance(until, str) and _passes_in_check_mode(_expression(until))):
            bad.append(task.get("name", "?"))
    return bad


#: modules whose result a later task cannot rely on under --check
SKIPPED_READS = {
    f"{prefix}{name}" for prefix in ("", "ansible.builtin.") for name in ("command", "shell", "uri")
}
#: not evaluated on a skipped task, or not a use of another task's result
NOT_A_USE = {"name", "register", "changed_when", "failed_when", "until", "retries", "delay"}


def unread(files) -> list[tuple]:
    """``(file, task name)`` for each task of one role (``{file: its documents}``) that uses a result
    --check skips."""
    tasks = [
        (file, *found) for file, docs in files.items() for doc in docs for found in _tasks(doc)
    ]
    skipped = {}  # result name: every read behind it is a uri
    for _, task, check_mode, excluded, _ in tasks:
        modules = SKIPPED_READS & task.keys()
        if "register" in task and modules and not excluded and check_mode is not False:
            uri = all(m.endswith("uri") for m in modules)
            skipped[task["register"]] = uri and skipped.get(task["register"], True)
    bad = []
    for file, task, _, excluded, conditions in tasks:
        if excluded:
            continue
        body = yaml.safe_dump({k: v for k, v in task.items() if k not in NOT_A_USE}, width=10**6)
        for result, uri in skipped.items():
            if conditions and conditions[0].startswith(f"{result} is not skipped"):
                continue
            # a default helps only where the key is absent: a skipped command has rc 0 and stdout ''
            default = r"(?!\s*\|\s*default\()" if uri else ""
            one = rf"\b{result}\.(?:content|json|stdout_lines|stdout|status|rc)\b{default}"
            many = rf"\b{result}(?:\.results|\[['\"]results['\"]\])"
            if re.search(one, body) or re.search(many, body):
                bad.append((file, task.get("name", "?")))
                break
    return bad


def _roles():
    """``{directory: task files}``: each module role, and each module's playbooks."""
    found = {}
    for pattern in ("*/roles/*/tasks/**/*.yml", "*/roles/*/handlers/*.yml", "*/playbooks/*.yml"):
        for path in sorted((ROOT / "modules").glob(pattern)):
            parts = path.relative_to(ROOT).parts
            key = parts[:4] if parts[2] == "roles" else parts[:3]
            found.setdefault(key, []).append(path)
    return found


@pytest.mark.static
def test_no_task_uses_a_result_a_dry_run_skips():
    bad = []
    for paths in _roles().values():
        files = {p: list(yaml.safe_load_all(p.read_text(encoding="utf-8"))) for p in paths}
        # a templated part of a name is dropped from the key (it names the variable, often a product)
        bad += [
            (f"{p.name}: {re.sub(r' *[(]?{{.*?}}[)]?', '', name)}", str(p.relative_to(ROOT)))
            for p, name in unread(files)
        ]
    left = READS_LEFT.read_text(encoding="utf-8").splitlines()
    assert sorted(key for key, _ in bad) == sorted(x for x in left if x and x[0] != "#"), (
        "give the task `when: not ansible_check_mode`, or the read `check_mode: false` "
        f"(or drop a line of {READS_LEFT.name} that is fixed): {bad}"
    )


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


_READ = {"name": "read", "ansible.builtin.uri": {}, "register": "r"}


def _use(**keys):
    return {"name": "use", "ansible.builtin.assert": {"that": "r.json.ok"}, **keys}


@pytest.mark.static
@pytest.mark.parametrize(
    "docs",
    [
        [_READ, _use()],
        [_READ, _use(when="x")],
        [_READ, {"name": "use", "x": "{{ r.content | from_json }}"}],
        [_READ, {"name": "use", "x": "{{ r.results | map(attribute='status') }}"}],
        [
            {**_READ, "ansible.builtin.command": {}},
            {"name": "use", "x": "{{ r.stdout | default(1) }}"},
        ],
        [_READ, {"name": "use", "ansible.builtin.uri": {}, "when": "not r.json.done"}],
        [{**_READ, "ansible.builtin.command": {}}, {"name": "use", "x": "{{ r.stdout }}"}],
    ],
)
def test_the_check_is_red_for_a_use_of_a_skipped_result(docs):
    assert unread({"f": [docs]}) == [("f", "use")]


@pytest.mark.static
@pytest.mark.parametrize(
    "docs",
    [
        [_READ, _use(when="not ansible_check_mode")],
        [_READ, _use(when=["r is not skipped", "x"])],
        [{**_READ, "check_mode": False}, _use()],
        [{**_READ, "when": "not ansible_check_mode"}, _use()],
        [_READ, {"name": "use", "x": "{{ r.json | default({}) }}"}],
    ],
)
def test_the_check_passes_a_guarded_use(docs):
    assert unread({"f": [docs]}) == []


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
