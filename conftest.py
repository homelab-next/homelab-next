# SPDX-License-Identifier: Apache-2.0
"""Suite-wide test plugins.  ``tests/network_guard.py``: no network beyond loopback unless a test
is marked ``live`` (checklist Q-03, Q-11).  ``tests/suite_policy.py``: per-suite time budgets, no
silent skips, quarantine with owner and expiry (checklist Q-02).  ``tests/experimental_marker.py``:
the tests of the components in ``tools/experimental.yml`` are marked ``experimental``.
``tests/docs_marker.py``: the test files listed in ``tests/docs_readers.txt`` (they read a docs-lane
file) are marked ``docs``.  ``tests/tmp_guard.py``: a session that leaves a temporary directory behind fails.
``tests/env_guard.py``: a test that leaves an ``HNX_SECRET_*``
variable behind is in error.  ``tests/path_guard.py``: another copy of the repository that
a test put on the import path is taken off after it.
``tests/short_sock.py``: the ``short_sock_dir`` fixture, a folder short enough for a Unix socket.

A git hook hands ``GIT_DIR``, ``GIT_INDEX_FILE`` and friends to what it starts, and then ``git init`` or
``git add`` in a test's temporary folder works on the hook's repository.  They are dropped at import."""

import os
import subprocess

for _name in subprocess.run(
    ["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True, check=False
).stdout.split():
    os.environ.pop(_name, None)

pytest_plugins = [
    "tests.network_guard",
    "tests.suite_policy",
    "tests.experimental_marker",
    "tests.docs_marker",
    "tests.tmp_guard",
    "tests.env_guard",
    "tests.path_guard",
    "tests.short_sock",
]
