# SPDX-License-Identifier: Apache-2.0
"""No test module sits directly under ``tests/``.

Pytest (``prepend`` import mode, no ``__init__.py``) puts the directory of each test module on
``sys.path``.  A module directly under ``tests/`` therefore puts ``tests/`` there, and every suite
directory becomes an importable namespace package: ``tests/mcp`` answers ``import mcp``, so
``pytest.importorskip("mcp")`` stops skipping where the optional ``mcp`` extra is absent and the
test fails on the extra's own dependencies (``anyio``) instead.  Put the module in a suite
directory (``tests/<suite>/``).

A suite directory with an ``__init__.py`` does the same: pytest then puts the first directory
upwards without one, ``tests/``, on ``sys.path``.

The repository's ``ansible/`` directory likewise answers ``import ansible`` without the ``ansible``
extra, so a test asks for one of the package's own modules (``ansible.errors``)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parents[1]


@pytest.mark.static
def test_no_test_module_directly_under_tests():
    stray = sorted(p.name for p in TESTS.glob("test_*.py")) + sorted(
        p.name for p in TESTS.glob("*_test.py")
    )
    assert not stray, f"move into a suite directory (tests/<suite>/): {stray}"


@pytest.mark.static
def test_no_suite_directory_is_a_package():
    stray = sorted(p.parent.name for p in TESTS.glob("*/__init__.py"))
    assert not stray, (
        f"remove tests/<suite>/__init__.py and give helpers a unique module name: {stray}"
    )


@pytest.mark.static
def test_no_importorskip_of_bare_ansible():
    bare = re.compile(r"""importorskip\(\s*["']ansible["']""")
    stray = sorted(
        str(p.relative_to(TESTS))
        for p in TESTS.rglob("*.py")
        if p != Path(__file__).resolve() and bare.search(p.read_text(encoding="utf-8"))
    )
    assert not stray, f'use pytest.importorskip("ansible.errors"): {stray}'
