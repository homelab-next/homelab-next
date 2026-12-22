# SPDX-License-Identifier: Apache-2.0
"""Pytest plugin: mark the tests that read a docs-lane file ``docs``.

A change the docs lane takes (tools/docs_lane.py: documentation, or video links added to a README)
skips the test shards and runs ``pytest -m "not live and not experimental and not static and not
perf and docs"`` instead (CI's ``docs-tests`` job), so every test that reads an eligible path or a
module's README must be in that selection.
``tests/docs_readers.txt`` is the one list of those test files, one repository path a line;
tools/tests/test_docs_lane.py finds the readers from the tests' own source and fails when one is
missing from the list or the list names a file that is gone.  The marker is never written by hand
on a test; it comes from the list only, as ``experimental`` comes from tools/experimental.yml.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LIST = Path(__file__).resolve().parent / "docs_readers.txt"
MARKER = "docs"


def readers() -> set[str]:
    """The test files of the list (blank lines and ``#`` comments aside)."""
    return {
        ln.strip()
        for ln in LIST.read_text().splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        f"{MARKER}: a test that reads a documentation-lane file; set by tests/docs_marker.py "
        "from tests/docs_readers.txt, never by hand",
    )


@pytest.hookimpl(tryfirst=True)  # before -m selects
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    paths = readers()
    for item in items:
        try:
            rel = Path(item.path).resolve().relative_to(ROOT).as_posix()
        except ValueError:
            continue
        if rel in paths:
            item.add_marker(pytest.mark.docs)
