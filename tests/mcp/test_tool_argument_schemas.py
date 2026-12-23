# SPDX-License-Identifier: Apache-2.0
"""A free-form object argument of a hand-written MCP tool says that it is free-form.

``{"type": "object"}`` alone means "any object" in JSON Schema, but the schema does not reach the
model unchanged: an agent runtime may add ``"properties": {}`` to it (strict providers want the
key), and a model server that turns the schema into a grammar (llama.cpp does) reads an object
with listed, here no, properties and no ``additionalProperties`` as closed. The model can then
write ``{}`` and nothing else, every call of the tool that needs a value is refused, and nothing
on the server side shows why. ``additionalProperties`` keeps the object open through both steps.

The check reads the source, so it also sees a server that builds its tool list in a function.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def closed_by_rewrite(source: str) -> list[int]:
    """The lines of the object schemas in ``source`` that end up accepting only ``{}`` once a
    client has added ``"properties": {}``: an object type, no property listed, and nothing that
    says other keys are allowed. An explicit ``"properties": {}`` with ``additionalProperties``
    false is a tool that takes no argument, and is meant."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Dict):
            continue
        items = {
            k.value: v
            for k, v in zip(node.keys, node.values, strict=True)
            if isinstance(k, ast.Constant)
        }
        kind = items.get("type")
        if not (isinstance(kind, ast.Constant) and kind.value == "object"):
            continue
        properties = items.get("properties")
        listed = properties is not None and not (
            isinstance(properties, ast.Dict) and not properties.keys
        )
        if listed or "additionalProperties" in items:
            continue
        found.append(node.lineno)
    return found


def _servers() -> list[Path]:
    files = [*ROOT.glob("homelabnext/**/*.py"), *ROOT.glob("modules/**/*.py")]
    return sorted(f for f in files if '"inputSchema"' in f.read_text(encoding="utf-8"))


def test_the_check_finds_a_bare_object_and_passes_an_open_one():
    bare = '{"inputSchema": {"params": {"type": "object"}}}'
    empty = '{"inputSchema": {"params": {"type": "object", "properties": {}}}}'
    assert closed_by_rewrite(bare) and closed_by_rewrite(empty)
    assert not closed_by_rewrite('{"type": "object", "additionalProperties": True}')
    assert not closed_by_rewrite(
        '{"type": "object", "properties": {}, "additionalProperties": False}'
    )


def test_the_servers_are_found():
    assert ROOT / "homelabnext" / "lake" / "mcp_http.py" in _servers()


@pytest.mark.parametrize("path", _servers(), ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_object_argument_is_open_or_lists_its_keys(path):
    lines = closed_by_rewrite(path.read_text(encoding="utf-8"))
    assert not lines, (
        f"{path.relative_to(ROOT)} line(s) {lines}: an object schema with no properties and no "
        "additionalProperties; say additionalProperties (True for free-form values)"
    )
