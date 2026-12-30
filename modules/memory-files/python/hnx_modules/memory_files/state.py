# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-state
#   kind: tool
#   purpose: Keep the memory-files state folder private and make the site's key.
#   owner: platform
#   trigger: [manual]
#   inputs: the state folder and key file paths
#   outputs: a 0700 folder and a 0600 key
#   exit:
#     "0": imported
"""The state folder (0700) and its files (0600), and the site's key that every hash leaving the
index is made with. A plain hash of a short block can be guessed."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import stat
import tempfile
from pathlib import Path

from homelabnext._secretfile import SecretFileError, read_secret_file


class StateError(RuntimeError):
    pass


def keyed(key: bytes, domain: str, value: bytes) -> str:
    return hmac.new(key, domain.encode() + b"\0" + value, hashlib.sha256).hexdigest()


def check_private(path: Path, label: str, *, directory: bool = False) -> None:
    """``path`` is ours, is no link, and nobody else may read or write it."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise StateError(f"{label}: cannot read {path}: {exc.strerror}") from None
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode):
        # a state folder may be reached by a link; a state file may not
        if not (directory and stat.S_ISLNK(st.st_mode) and path.is_dir()):
            raise StateError(f"{label}: {path} is not a {'folder' if directory else 'file'}")
        st = path.stat()
    if st.st_uid != os.geteuid():
        raise StateError(f"{label}: {path} belongs to another user")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise StateError(
            f"{label}: {path} has mode {stat.S_IMODE(st.st_mode):04o}; group and others get nothing"
        )


def make_private_dir(path: Path, label: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            path.chmod(0o700)
    except OSError as exc:
        raise StateError(f"{label}: cannot make {path}: {exc.strerror}") from None
    check_private(path, label, directory=True)


def load_key(path: Path, *, make: bool = False) -> bytes:
    """The key in ``path``; ``make`` writes a new one on first use."""
    if make and not os.path.lexists(path):
        _make_key(path)
    check_private(path, "key_file")
    try:
        text = read_secret_file(path, "key_file", one_token=True)
    except (SecretFileError, UnicodeDecodeError):
        raise StateError(f"key_file: {path} cannot be used") from None
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise StateError(f"key_file: {path} does not hold a key of this module")
    return bytes.fromhex(text)


def _make_key(path: Path) -> None:
    """Whole or not at all, and never over an existing one (two first runs)."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".key-")  # 0600
        try:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(secrets.token_hex(32) + "\n")
            with contextlib.suppress(FileExistsError):
                os.link(tmp, path)
        finally:
            os.unlink(tmp)
    except OSError as exc:
        raise StateError(f"key_file: cannot make {path}: {exc.strerror}") from None
