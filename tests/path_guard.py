# SPDX-License-Identifier: Apache-2.0
"""A test leaves no other copy of this repository's packages on the import path.

The conformance registry and other product code put the repository they are given first on
``sys.path``.  A test that gives them a copy in a temporary folder leaves that copy to every later
test of the same worker, and to each process such a test starts: what they import then depends on
what ran before them (#1522, three times out of the merge queue).  New entries of the path are
looked at after a test's teardown; one that holds a package of this repository is an error of that
test.  The old path is put back, so the next leaking test is reported too, whatever the order."""

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_PACKAGES = ("homelabnext", "conformance")
_before = pytest.StashKey[list]()


def _copies(entries: list[str]) -> list[str]:
    return sorted(
        e
        for e in entries
        if e and Path(e).resolve() != _ROOT and any((Path(e) / p).is_dir() for p in _PACKAGES)
    )


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_setup(item: pytest.Item):
    item.stash[_before] = list(sys.path)
    return (yield)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown(item: pytest.Item):
    try:
        return (yield)
    finally:
        old = item.stash[_before]
        left = _copies([p for p in sys.path if p not in old]) if sys.path != old else []
        if left:
            sys.path[:] = old
            pytest.fail(
                f"left on the import path: {', '.join(left)}. Use "
                'monkeypatch.setattr(sys, "path", list(sys.path)) before the code that adds it '
                "(tests/path_guard.py).",
                pytrace=False,
            )
