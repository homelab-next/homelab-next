# SPDX-License-Identifier: Apache-2.0
"""Suite-wide test plugins.  ``tests/network_guard.py``: no network beyond loopback unless a test
is marked ``live`` (checklist Q-03, Q-11).  ``tests/suite_policy.py``: per-suite time budgets, no
silent skips, quarantine with owner and expiry (checklist Q-02).  ``tests/experimental_marker.py``:
the tests of the components in ``tools/experimental.yml`` are marked ``experimental``.
``tests/docs_marker.py``: the test files listed in ``tests/docs_readers.txt`` (they read a docs-lane
file) are marked ``docs``.  ``tests/tmp_guard.py``: a session that leaves a temporary directory behind fails."""

pytest_plugins = [
    "tests.network_guard",
    "tests.suite_policy",
    "tests.experimental_marker",
    "tests.docs_marker",
    "tests.tmp_guard",
]
