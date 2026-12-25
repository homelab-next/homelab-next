# SPDX-License-Identifier: Apache-2.0
"""``short_sock_dir``: where a test puts its Unix sockets (a plugin of the root ``conftest.py``)."""

import errno
import os
import shutil
import tempfile
import time
from pathlib import Path

import pytest

REMOVE_FOR_S = 5.0


def remove_tree(path: Path, *, within_s: float = REMOVE_FOR_S) -> None:
    """``rmtree``, tried again for ``within_s`` while something appears or vanishes under ``path``:
    a test server's handler thread may still write its last audit line after ``close``.  Any other
    error, and one that outlasts the time, is raised."""
    deadline = time.monotonic() + within_s
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError as err:
            meanwhile = err.errno == errno.ENOTEMPTY or (
                err.errno == errno.ENOENT and os.path.lexists(path)
            )
            if not meanwhile or time.monotonic() >= deadline:
                raise
        time.sleep(0.05)


@pytest.fixture
def short_sock_dir():
    """A private (0700) folder for a test's Unix sockets.  ``sun_path`` holds 108 bytes, and
    ``tmp_path`` and ``TMPDIR`` may be longer than that, so it is made in ``/tmp`` itself."""
    path = Path(tempfile.mkdtemp(prefix="hs-", dir="/tmp"))
    yield path
    remove_tree(path)
