# SPDX-License-Identifier: Apache-2.0
"""A test leaves the ``HNX_SECRET_*`` variables as it found them.

Product code puts a password it has read into its own process's environment, so a test that calls
it leaves the variable to every later test of the same worker, and one that expects no secret then
passes or fails by what ran before it.  The variables are compared from before a test's setup to
after its teardown (every fixture, ``monkeypatch`` included, is undone by then); a difference is an
error of that test, naming the variable and never its value.  The old state is put back, so the next
leaking test is reported too, whatever the order."""

import os

import pytest

_PREFIX = "HNX_SECRET_"
_before = pytest.StashKey[dict]()


def _secrets() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.startswith(_PREFIX)}


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_setup(item: pytest.Item):
    item.stash[_before] = _secrets()
    return (yield)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown(item: pytest.Item):
    try:
        return (yield)
    finally:
        old, new = item.stash[_before], _secrets()
        changed = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
        for name in changed:
            if name in old:
                os.environ[name] = old[name]
            else:
                del os.environ[name]
        if changed:
            pytest.fail(
                f"left set, changed or removed: {', '.join(changed)}. Use monkeypatch.setenv / "
                "delenv for it, also where the code under test sets it (tests/env_guard.py).",
                pytrace=False,
            )
