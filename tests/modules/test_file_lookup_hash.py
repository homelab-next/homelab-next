# SPDX-License-Identifier: Apache-2.0
"""A hash of a controller file must be the hash of the whole file.

The ``file`` lookup drops trailing line breaks unless told ``rstrip=false``, so its hash never equals
the ``stat.checksum`` of the same file once installed: a health check written that way can never pass.
Every hashed file lookup in the modules and roles therefore says ``rstrip=false``. Where the hash is
only an identifier the controller computes (it names a build, and no file's checksum ever meets it),
the file says how many such lookups it holds in a comment: ``# hashed-lookup-identifiers: N``.

Not seen: a lookup put into a variable in one string and hashed in another.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LOOKUP = re.compile(r"(?:lookup|query)\(\s*['\"](?:ansible\.builtin\.)?file['\"]")
HASHED = re.compile(r"\|\s*(?:ansible\.builtin\.)?(?:hash|checksum|sha1|md5)\b")
MARKER = re.compile(r"^\s*# hashed-lookup-identifiers: (\d+)\b", re.MULTILINE)


def _call(text: str, start: int) -> str:
    """The lookup call that begins at ``start``, up to its closing parenthesis."""
    depth = 0
    for i in range(text.index("(", start), len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return text[start : i + 1]
    return text[start:]


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


class _Loader(yaml.SafeLoader):
    pass


# !vault, !unsafe and the like: the value itself is of no interest here
_Loader.add_multi_constructor("!", lambda loader, suffix, node: None)


def stripped_hashed_lookups(text: str, *, is_yaml: bool) -> int:
    """How many file lookups without rstrip=false stand in a string that also hashes."""
    docs = list(yaml.load_all(text, Loader=_Loader)) if is_yaml else [text]
    count = 0
    for s in _strings(docs):
        if not HASHED.search(s):
            continue
        for m in LOOKUP.finditer(s):
            if not re.search(r"rstrip\s*=\s*[Ff]alse", _call(s, m.start())):
                count += 1
    return count


def _sources():
    for top in (ROOT / "modules", ROOT / "ansible"):
        for path in sorted(top.rglob("*")):
            if path.suffix in {".yml", ".yaml", ".j2"} and path.is_file():
                yield path


@pytest.mark.static
def test_every_hashed_file_lookup_keeps_the_line_break():
    wrong = []
    for path in _sources():
        text = path.read_text()
        if not LOOKUP.search(text):
            continue
        n = stripped_hashed_lookups(text, is_yaml=path.suffix != ".j2")
        declared = sum(int(x) for x in MARKER.findall(text))
        if n != declared:
            wrong.append(f"{path.relative_to(ROOT)}: {n} without rstrip=false, {declared} declared")
    assert not wrong, (
        "a hash of lookup('file', ...) without rstrip=false is not the file's checksum: add "
        "rstrip=false, or declare it if it only names a build and is compared with no file: "
        + "; ".join(wrong)
    )


@pytest.mark.static
@pytest.mark.parametrize(
    ("expr", "count"),
    [
        ("a.stat.checksum == (lookup('ansible.builtin.file', 'x.py') | hash('sha256'))", 1),
        ("a.stat.checksum == (lookup('file', d ~ '/x', rstrip=false) | hash('sha256'))", 0),
        ("(lookup('file', (d ~ '/x')) ~ v) | hash('sha1')", 1),
        ("query('file', 'x') | first | checksum", 1),
        ("lookup('ansible.builtin.file', 'x.yml') | from_yaml", 0),
        ("lookup('ansible.builtin.template', 'x.j2') | hash('sha256')", 0),
    ],
)
def test_the_source_check_can_fail(expr, count):
    task = yaml.safe_dump([{"that": [expr]}])
    assert stripped_hashed_lookups(task, is_yaml=True) == count
