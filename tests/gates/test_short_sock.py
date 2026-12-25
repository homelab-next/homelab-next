# SPDX-License-Identifier: Apache-2.0
"""``short_sock_dir``'s removal (``tests/short_sock.py``): a late write is waited out, a lasting one
is not."""

import errno
import os

import pytest

from tests import short_sock


def _write_before_rmdir(monkeypatch, folder_name: str, *, times: float) -> list[str]:
    """Put a new file into the folder ``folder_name`` just before it is removed, ``times`` times:
    what a server's thread does with its last audit line, without a race."""
    real, written = os.rmdir, []

    def rmdir(path, *, dir_fd=None):
        if os.path.basename(path) == folder_name and len(written) < times:
            written.append(f"late-{len(written)}")
            late = os.path.join(path, written[-1])
            os.close(os.open(late, os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=dir_fd))
        real(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "rmdir", rmdir)
    return written


@pytest.fixture
def removed_after():
    """Set up before ``short_sock_dir``, so torn down after it: the folder is gone by then."""
    seen = []
    yield seen
    assert seen and not seen[0].exists()


def test_a_write_during_the_removal_does_not_fail_the_teardown(
    removed_after, monkeypatch, short_sock_dir
):
    (short_sock_dir / "state" / "audit").mkdir(parents=True)
    removed_after.append(short_sock_dir)
    _write_before_rmdir(monkeypatch, "audit", times=1)


def test_a_folder_that_never_empties_still_fails(tmp_path, monkeypatch):
    (tmp_path / "top" / "audit").mkdir(parents=True)
    with monkeypatch.context() as patch:
        written = _write_before_rmdir(patch, "audit", times=float("inf"))
        with pytest.raises(OSError) as caught:
            short_sock.remove_tree(tmp_path / "top", within_s=0.2)
    assert caught.value.errno == errno.ENOTEMPTY
    assert len(written) > 1, "it was not tried again"
