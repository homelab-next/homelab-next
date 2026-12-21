# SPDX-License-Identifier: Apache-2.0
"""The one temporary-file writer behind every exclusive or atomic create relative to a directory
file descriptor: the broker's state and lane files (:mod:`homelabnext.broker.state`) and the
records inbox (:mod:`homelabnext.records.inbox`), and the atomic replace of the broker's tokens and
the Code Mode journal (:func:`replace_temp`).  Standard library only."""

from __future__ import annotations

import contextlib
import os
import secrets

__all__ = ["replace_temp", "write_temp"]


def write_temp(name: str, data: bytes, *, dir_fd: int, mode: int = 0o600) -> str:
    """Write ``data`` to a new temporary file beside ``name`` in the directory ``dir_fd`` and
    fsync it; returns the temporary name.  Callers then link (exclusive) or rename (replace) it
    into place and unlink the temporary name.  If the write or fsync fails the temporary file is
    removed before the error propagates.  ``mode`` is the new file's exact mode (set with fchmod, so the umask does not reduce it)."""
    tmp = f".{name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dir_fd)
    try:
        try:
            os.fchmod(fd, mode)  # exactly ``mode``: os.open's mode is reduced by the umask
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        # a failed write (ENOSPC) leaves no dot-temp behind: no quota counts it, nothing sweeps it
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    return tmp


def replace_temp(name: str, data: bytes, *, dir_fd: int, mode: int = 0o600) -> None:
    """Atomically replace ``name`` in the directory ``dir_fd`` with ``data``: :func:`write_temp`,
    then rename over ``name``.  If the rename fails the temporary file is removed before the error
    propagates; the directory is then fsynced (best effort, so the rename survives a crash)."""
    tmp = write_temp(name, data, dir_fd=dir_fd, mode=mode)
    try:
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    with contextlib.suppress(OSError):
        os.fsync(dir_fd)
