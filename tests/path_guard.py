# SPDX-License-Identifier: Apache-2.0
"""A test leaves no other copy of this repository's packages on the import path.

The conformance registry and other product code put the repository they are given first on
``sys.path``: right for a command, which ends, and wrong for a test that gives them a copy in a
temporary folder.  That copy stayed for every later test of the same worker, and for each process
such a test starts, so what they import depended on what ran before them (#1522 left the merge
queue three times).  Entries a test added that hold one of the packages are taken off after its
teardown; every other entry stays."""

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_PACKAGES = ("homelabnext", "conformance")
_before = pytest.StashKey[frozenset]()


def _is_copy(entry: str) -> bool:
    folder = Path(entry)
    return folder.resolve() != _ROOT and any((folder / p).is_dir() for p in _PACKAGES)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_setup(item: pytest.Item):
    item.stash[_before] = frozenset(sys.path)
    return (yield)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown(item: pytest.Item):
    try:
        return (yield)
    finally:
        added = {p for p in sys.path if p not in item.stash[_before]}
        if copies := {p for p in added if p and _is_copy(p)}:
            sys.path[:] = [p for p in sys.path if p not in copies]
