# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-local-report
#   kind: tool
#   purpose: "A pytest plugin the pre-push check loads into the runs it starts: which tests failed and why, in a JSON file, and the suite-time table in the log."
#   owner: maintainers
#   trigger: [script:ci-local]
#   inputs: HNX_CI_LOCAL_REPORT (a directory)
#   outputs: one <pid>-<n>.json in that directory per pytest session
#   exit:
#     "0": "a library; it is loaded into a pytest run and never started itself"
"""What a pytest session the pre-push check starts failed on, for the comparison with BASE.

Loaded with ``-p ci_local_report`` from a directory that holds only a copy of this file, so it works
for a BASE checkout that does not have it.  Standard library and pytest only.  Once loaded it takes itself out
of the environment again, so an xdist worker or a pytest that a test starts neither loads nor
records anything.  The whole assertion explanations stay asked for in the environment: under xdist
the messages are written by the workers, and a short one can read the same for two different failures.
"""

from __future__ import annotations

import json
import linecache
import os
import time
from pathlib import Path

import pytest

REPORT = "HNX_CI_LOCAL_REPORT"
#: what tools/ci_local.py adds to PYTEST_ADDOPTS; whole assertion explanations, not the short ones of -q
PLUGIN = "-p ci_local_report"
OPTION = f"-o verbosity_assertions=2 {PLUGIN}"
MESSAGE_CHARS = 1_000_000


def message_of(report) -> str:
    """Why a report failed, the whole message: the first line alone is often only the exception's
    name (a failed playbook) or "while importing" (a collection error)."""
    longrepr = report.longrepr
    crash = getattr(longrepr, "reprcrash", None)
    if crash is not None:
        text = str(crash.message)
    elif isinstance(longrepr, tuple) and len(longrepr) == 3:
        text = str(longrepr[2])
    else:
        text = str(longrepr)
    text = text.strip()
    if len(text) <= MESSAGE_CHARS:
        return text
    half = MESSAGE_CHARS // 2  # both ends: a playbook's fatal line is at the end
    return text[:half] + text[-half:]


def places_of(report, root: str) -> list[list]:
    """``[file, line, source line]`` of each frame of a failure's traceback that is in the
    checkout (its venv left out): where it happened, for a message that does not say what."""
    longrepr = report.longrepr
    single = (getattr(longrepr, "reprtraceback", None), getattr(longrepr, "reprcrash", None), None)
    out: list[list] = []
    for traceback, crash, _ in getattr(longrepr, "chain", None) or [single]:
        frames = [getattr(e, "reprfileloc", None) for e in getattr(traceback, "reprentries", ())]
        for frame in (*frames, crash):
            if frame is None:
                continue
            full = os.path.join(root, str(frame.path))
            name = os.path.relpath(full, root)
            if name.split(os.sep)[0] == ".." or name.startswith(".venv"):
                continue
            item = [name, frame.lineno, linecache.getline(full, frame.lineno or 0).strip()]
            if item not in out:
                out.append(item)
    return out


class Recorder:
    def __init__(self, directory: str) -> None:
        self.path = Path(directory) / f"{os.getpid()}-{time.monotonic_ns()}.json"
        self.failed: dict[str, str] = {}
        self.where: dict[str, list] = {}
        self.root = os.getcwd()

    def _add(self, report) -> None:
        if report.failed:  # a call and a teardown can both fail: keep every reason
            message = message_of(report)
            seen = self.failed.get(report.nodeid)
            self.failed[report.nodeid] = message if seen is None else f"{seen}\n{message}"
            self.where.setdefault(report.nodeid, []).extend(places_of(report, self.root))

    def pytest_runtest_logreport(self, report) -> None:
        self._add(report)

    def pytest_collectreport(self, report) -> None:
        self._add(report)

    @pytest.hookimpl(trylast=True)  # after the hooks that fail the run for the session itself
    def pytest_sessionfinish(self, session, exitstatus) -> None:
        data = {"exit": int(session.exitstatus), "failed": self.failed, "where": self.where}
        self.path.write_text(json.dumps(data))


def leave_the_environment() -> None:
    """Undo what the caller set to load this file; the assertion verbosity stays for the workers."""
    here = str(Path(__file__).resolve().parent)
    for name, sep, ours in (
        ("PYTHONPATH", os.pathsep, here),
        ("PYTEST_ADDOPTS", " ", f" {PLUGIN}"),
    ):
        rest = os.environ.get(name, "").replace(ours, "").strip(sep)
        if rest:
            os.environ[name] = rest
        else:
            os.environ.pop(name, None)


def pytest_configure(config) -> None:
    directory = os.environ.pop(REPORT, None)
    if not directory:
        return
    leave_the_environment()
    if hasattr(config.option, "suite_times"):  # tests/suite_policy.py's table
        config.option.suite_times = True
    config.pluginmanager.register(Recorder(directory), "hnx-failure-recorder")
