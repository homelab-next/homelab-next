# SPDX-License-Identifier: Apache-2.0
"""/etc/homelabnext is one folder that several roles share. Two that set different modes there
make it flip on every run, so a dry run is never clean. It is 0755: what protects a token in it is
the token file's own mode, 0600.

The roles are found by reading every task in the tree, not from a list, so that a new role is held
to the same mode. A path is rendered from the role's own defaults and vars (and the task's); one
built from facts or registered results cannot be read here and is not judged."""

import posixpath
from pathlib import Path

import jinja2
import yaml
from jinja2 import meta

ROOT = Path(__file__).resolve().parents[2]
ROLE_DIRS = sorted([*ROOT.glob("ansible/roles/*"), *ROOT.glob("modules/*/roles/*")])
SHARED = "/etc/homelabnext"
OMIT = "__omit__"
# Only paths and modes are rendered, and none holds a character that escaping changes.
_ENV = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=True)
_ENV.filters["dirname"] = posixpath.dirname


def _render(value, variables, seen=()):
    """``value`` with its variables filled in; None when it cannot be read from the files."""
    if not isinstance(value, str) or "{" not in value:
        return value
    try:
        context = {"omit": OMIT}
        for name in meta.find_undeclared_variables(_ENV.parse(value)):
            if name in variables and name not in seen:
                context[name] = _render(variables[name], variables, (*seen, name))
                if context[name] is None:
                    return None
        return _ENV.from_string(value).render(context)
    except (jinja2.TemplateError, TypeError, ValueError):
        return None


def _walk(tasks, inherited):
    for task in tasks or []:
        variables = {**inherited, **task.get("vars", {})}
        yield task, variables
        for part in ("block", "rescue", "always"):
            yield from _walk(task.get(part), variables)


def _role_tasks(role):
    variables = {}
    for part in ("defaults", "vars"):
        path = role / part / "main.yml"
        if path.is_file():
            variables.update(yaml.safe_load(path.read_text()) or {})
    for path in sorted([*role.glob("tasks/**/*.yml"), *role.glob("handlers/**/*.yml")]):
        yield from _walk(yaml.safe_load(path.read_text()), variables)


def _module(task, name):
    return task.get(f"ansible.builtin.{name}") or task.get(name) or {}


def _items(task, variables):
    """The variables of each round of a task: one round when it does not loop."""
    loop = task.get("loop", task.get("with_items"))
    if loop is None:
        return [variables]
    if isinstance(loop, str):
        name = loop.strip().removeprefix("{{").removesuffix("}}").strip()
        loop = variables.get(name)
    if not isinstance(loop, list):
        return [variables]
    var = task.get("loop_control", {}).get("loop_var", "item")
    rounds = []
    for item in loop:
        if isinstance(item, dict):
            item = {key: _render(value, variables) for key, value in item.items()}
        else:
            item = _render(item, variables)
        rounds.append({**variables, var: item})
    return rounds


def _modes_set_on_the_folder():
    """(role, mode) for every directory task that sets a mode on the folder itself."""
    found = []
    for role in ROLE_DIRS:
        for task, variables in _role_tasks(role):
            args = _module(task, "file")
            if args.get("state") != "directory":
                continue
            for round_ in _items(task, variables):
                path = _render(args.get("path", args.get("dest")), round_)
                if path is None or posixpath.normpath(path) != SHARED:
                    continue
                mode = _render(args.get("mode", OMIT), round_)
                if mode != OMIT:
                    found.append((role.name, mode))
    return found


def _secrets_written_into_the_folder():
    """(role, destination, mode) for every file a task writes there without logging it."""
    found = []
    for role in ROLE_DIRS:
        for task, variables in _role_tasks(role):
            args = _module(task, "copy") or _module(task, "template")
            if not args or task.get("no_log") is not True:
                continue
            for round_ in _items(task, variables):
                # a per-item name keeps its folder even when the item itself cannot be read
                dest = str(args.get("dest", ""))
                head, slash, tail = dest.rpartition("/")
                folder = _render(head, round_) if slash else None
                if folder is None:
                    folder = posixpath.dirname(_render(dest, round_) or "")
                if folder == SHARED:
                    found.append((role.name, tail if slash else dest, args.get("mode")))
    return found


def test_every_role_that_sets_a_mode_on_the_shared_folder_sets_0755():
    found = _modes_set_on_the_folder()
    # the search itself is checked: eight tasks set a mode there today, in roles and in modules
    assert {role for role, _ in found} >= {"hardware_metrics", "lynis", "needrestart", "trivy"}
    assert len(found) >= 8
    assert [(role, mode) for role, mode in found if mode != "0755"] == []


def test_every_token_file_in_the_shared_folder_stays_0600():
    """The folder can be listed and entered by anybody, so each token file in it stays 0600, its
    owner's only (0400, which a role may choose, is stricter still)."""
    found = _secrets_written_into_the_folder()
    assert {role for role, _, _ in found} >= {"lynis", "needrestart", "trivy"}
    assert len(found) >= 9
    assert [(role, dest, mode) for role, dest, mode in found if mode not in ("0600", "0400")] == []
