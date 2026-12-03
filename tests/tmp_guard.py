# SPDX-License-Identifier: Apache-2.0
"""A test session leaves no temporary directory behind.

Every pytest process (each xdist worker too) gets a temporary directory of its own, and ``TMPDIR``
and ``tempfile.tempdir`` point there for its life, so whatever it and its subprocesses create with
the default location is told apart from other processes' without comparing listings of a shared
directory.  A ``tmp*`` directory (``mkdtemp``'s default name) still there when the session ends
fails the run; the whole private directory is removed either way.  ``tmp_path`` stays where it was.
A session that is killed outright leaves its ``hnx-s-*`` directory."""

import os
import shutil
import tempfile
from pathlib import Path

import pytest

_PARENT = "HNX_TMP_GUARD_PARENT"  # the system's directory, for xdist workers and nested sessions
_SAVED = ("TMPDIR", "PYTEST_DEBUG_TEMPROOT", _PARENT)
_state = pytest.StashKey[dict]()
_current: dict | None = None  # the running session's state, for the hooks that get no config


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    saved = {k: os.environ.get(k) for k in _SAVED}
    parent = os.environ.get(_PARENT) or tempfile.gettempdir()
    own = Path(tempfile.mkdtemp(prefix="hnx-s-", dir=parent))  # short: unix socket paths
    own.chmod(0o711)  # tests that act as another user pass through it
    config.stash[_state] = {
        "own": own,
        "env": saved,
        "tempdir": tempfile.tempdir,
        "seen": {},  # directory name -> the test after which it first appeared
        "leaks": [],
    }
    os.environ[_PARENT] = parent
    os.environ.setdefault("PYTEST_DEBUG_TEMPROOT", parent)  # where tmp_path goes
    os.environ["TMPDIR"] = tempfile.tempdir = str(own)


def _present(own: Path) -> list[str]:
    with os.scandir(own) as entries:
        return sorted(e.name for e in entries if e.name.startswith("tmp") and e.is_dir())


def pytest_collection_finish(session: pytest.Session) -> None:
    st = session.config.stash[_state]
    for name in _present(st["own"]):
        st["seen"].setdefault(name, "collection (module level code)")


def pytest_runtest_logfinish(nodeid: str, location) -> None:
    if _current is not None:
        for name in _present(_current["own"]):
            _current["seen"].setdefault(name, nodeid)


def pytest_sessionstart(session: pytest.Session) -> None:
    global _current
    _current = session.config.stash[_state]


@pytest.hookimpl(optionalhook=True)  # the hook exists only where pytest-xdist is installed
def pytest_testnodedown(node, error) -> None:
    out = (getattr(node, "workeroutput", None) or {}).get("hnx_tmp_leaks")
    if out:
        node.config.stash[_state]["leaks"].extend(out)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus) -> None:
    st = session.config.stash[_state]
    for name in _present(st["own"]):
        # a module's or session's fixture may create after the last test's report
        inside = ", ".join(sorted(os.listdir(st["own"] / name))[:5])
        after = st["seen"].get(name, "the last test")
        st["leaks"].append(f"{name} (holds: {inside or 'nothing'}), first seen after {after}")
    if hasattr(session.config, "workerinput"):
        session.config.workeroutput["hnx_tmp_leaks"] = st["leaks"]
    if st["leaks"] and session.exitstatus == 0:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, exitstatus, config: pytest.Config) -> None:
    leaks = config.stash[_state]["leaks"]
    if not leaks:
        return
    terminalreporter.section("temporary directories left behind", red=True)
    for leak in leaks:
        terminalreporter.line(leak)
    terminalreporter.line(
        f"{len(leaks)} left behind: the run fails.  Use tmp_path / tmp_path_factory, or "
        "tempfile.TemporaryDirectory (tests/tmp_guard.py)."
    )


def pytest_unconfigure(config: pytest.Config) -> None:
    global _current
    st = config.stash.get(_state, None)
    if st is None:
        return
    _current = None
    for key, value in st["env"].items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    tempfile.tempdir = st["tempdir"]
    shutil.rmtree(st["own"], ignore_errors=True)
