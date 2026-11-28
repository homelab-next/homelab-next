# SPDX-License-Identifier: Apache-2.0
r"""Every regex literal a role task passes to the match/search/regex tests compiles once the template
engine has processed its string escapes, and the prowler mutelist patterns accept a real entry.

2026-11-28: prowler's validate.yml wrote '"\\]' meaning "a quote or a backslash"; the template engine turns
'\\' into one backslash, so the regex saw '\]', the character class swallowed '{1,256}\Z' and Python refused
the pattern ("bad escape \Z"), failing every deploy that carried a mutelist entry."""

import re
from pathlib import Path

import jinja2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LITERAL = re.compile(
    r"""(?:is\s+|reject\(\s*|select\(\s*)'?(?:match|search|regex)'?\s*[(,]\s*'((?:[^'\\]|\\.)*)'(?!\s*~)"""
)


def _rendered(lit: str) -> str:
    # the literal's value as the engine parses it (compile_expression returns the Python value: no output escaping)
    return jinja2.Environment(autoescape=True).compile_expression("'" + lit + "'")()


def _task_files():
    for base in ("ansible/roles", "modules"):
        yield from (p for p in (ROOT / base).rglob("*.yml") if "/tasks/" in p.as_posix())


@pytest.mark.static
def test_every_task_regex_literal_compiles():
    bad = []
    for path in _task_files():
        for lit in LITERAL.findall(path.read_text(encoding="utf-8")):
            try:
                re.compile(_rendered(lit))
            except (re.error, jinja2.TemplateError) as exc:
                bad.append(f"{path.relative_to(ROOT)}: {lit!r}: {exc}")
    assert not bad, "\n".join(bad)


@pytest.mark.static
def test_prowler_mutelist_patterns_accept_a_real_entry_and_refuse_a_backslash():
    tasks = yaml.safe_load((ROOT / "modules/prowler/roles/prowler/tasks/validate.yml").read_text())
    text = yaml.safe_dump(tasks)
    lits = [lit for lit in LITERAL.findall(text) if "{1,256}" in lit or "{10,300}" in lit]
    assert len(lits) == 2, lits
    for lit in lits:
        rx = re.compile(_rendered(lit))
        assert rx.match("gluck-honeypot: exposed by design as attacker bait")
        assert not rx.match('a description with a " quote')
        assert not rx.match("a description with a \\ backslash")
