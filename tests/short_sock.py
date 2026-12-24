# SPDX-License-Identifier: Apache-2.0
"""``short_sock_dir``: where a test puts its Unix sockets (a plugin of the root ``conftest.py``)."""

import shutil
import tempfile
from pathlib import Path

import pytest


@pytest.fixture
def short_sock_dir():
    """A private (0700) folder for a test's Unix sockets.  ``sun_path`` holds 108 bytes, and
    ``tmp_path`` and ``TMPDIR`` may be longer than that, so it is made in ``/tmp`` itself."""
    path = Path(tempfile.mkdtemp(prefix="hs-", dir="/tmp"))
    yield path
    shutil.rmtree(path)
