# SPDX-License-Identifier: Apache-2.0
"""Ansible renders templates with ``trim_blocks``, which eats the newline after a ``{% ... %}`` tag.
A unit directive that ends in ``{% endif %}`` or ``{% endfor %}`` therefore needs an empty line after
it, or the next line becomes part of its value (the lab-checks runner got a comment as an argument).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
_ENDS_IN_TAG = re.compile(r"{%-?\s*end(?:if|for)\s*-?%}[ \t]*$")


def test_a_directive_ending_in_a_block_tag_is_followed_by_an_empty_line():
    templates = [
        p
        for top in ("ansible", "modules")
        for kind in ("service", "timer")
        for p in (ROOT / top).rglob(f"*.{kind}.j2")
    ]
    assert templates
    bad = []
    for path in templates:
        lines = path.read_text(encoding="utf-8").split("\n")
        for n, line in enumerate(lines[:-1], 1):
            directive = not line.lstrip().startswith(("{%", "{#", "#"))
            if directive and _ENDS_IN_TAG.search(line) and lines[n].strip():
                bad.append(f"{path.relative_to(ROOT)}:{n}")
    assert not bad, f"the next line joins this one when rendered: {bad}"
