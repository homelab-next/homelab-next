# SPDX-License-Identifier: Apache-2.0
"""A variable whose own template names itself (`x: "{{ target | default(x) }}"` in include vars,
role vars or defaults) is a recursive loop when it is used. Seven modules' upgrade playbooks did
that: each exported, then failed before the converge, and no run had ever reached that task.
(``set_fact`` may name its own key: it reads the value already there.)"""

from pathlib import Path

import jinja2
import pytest
import yaml
from jinja2 import nodes

ROOT = Path(__file__).resolve().parents[2]
_ENV = jinja2.Environment(autoescape=True)  # parse only: nothing is ever rendered


def _names(value) -> set[str]:
    """The variable names the templates in ``value`` read."""
    if isinstance(value, dict):
        return set().union(set(), *(_names(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(set(), *(_names(v) for v in value))
    if not isinstance(value, str) or ("{{" not in value and "{%" not in value):
        return set()
    return {n.name for n in _ENV.parse(value).find_all(nodes.Name) if n.ctx == "load"}


def _vars_mappings(node):
    """Every ``vars:`` mapping of a playbook or task file, however deep."""
    if isinstance(node, list):
        for item in node:
            yield from _vars_mappings(item)
    elif isinstance(node, dict):
        if isinstance(node.get("vars"), dict):
            yield node["vars"]
        for value in node.values():
            yield from _vars_mappings(value)


def self_references(doc, whole_file_is_vars: bool = False) -> list[str]:
    mappings = [doc] if whole_file_is_vars and isinstance(doc, dict) else _vars_mappings(doc)
    return [key for m in mappings for key, value in m.items() if key in _names(value)]


@pytest.mark.static
def test_no_variable_of_a_module_names_itself():
    bad, seen = [], 0
    for path in sorted((ROOT / "modules").rglob("*.yml")):
        parts = path.relative_to(ROOT / "modules").parts
        if "playbooks" not in parts and "roles" not in parts:
            continue
        if "meta" in parts or "molecule" in parts:
            continue
        seen += 1
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        flat = "defaults" in parts or "vars" in parts
        bad += [f"{path.relative_to(ROOT)}: {k}" for k in self_references(doc, flat)]
    assert seen > 100, "the walk found too few files to mean anything"
    assert bad == []


@pytest.mark.static
def test_the_check_catches_the_form_and_passes_the_fix():
    play = [{"tasks": [{"include_role": {"name": "r"}, "vars": {"img": "{{ t | default(img) }}"}}]}]
    assert self_references(play) == ["img"]
    assert self_references({"img": "{{ img }}"}, whole_file_is_vars=True) == ["img"]
    ok = [{"tasks": [{"vars": {"img": "{{ t }}", "a": "{{ b.a }}", "c": "c"}}]},
          {"tasks": [{"set_fact": {"img": "{{ img | default('') }}"}}]}]  # fmt: skip
    assert self_references(ok) == []
