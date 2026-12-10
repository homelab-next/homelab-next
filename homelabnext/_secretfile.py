# SPDX-License-Identifier: Apache-2.0
"""Read one credential from a file only its owner may read (never from an argument or the settings)."""

from __future__ import annotations

import stat
from pathlib import Path

__all__ = ["SecretFileError", "read_secret_file"]


class SecretFileError(ValueError):
    """The file cannot be read, is readable by others, or is empty (or not one token)."""


def read_secret_file(path: str | Path, what: str, *, one_token: bool = False) -> str:
    """The file's text, stripped. ``what`` names the setting in a message (the value is never in one).
    A group- or world-accessible file is refused; ``one_token`` also refuses whitespace or control
    characters inside the value."""
    p = Path(path)
    try:
        mode = p.stat().st_mode
        text = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SecretFileError(f"{what}: cannot read {p}: {exc.strerror or exc}") from exc
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SecretFileError(
            f"{what}: {p} is readable by group or others (mode {stat.S_IMODE(mode):04o}); it must be 0600"
        )
    if not text:
        raise SecretFileError(f"{what}: {p} is empty")
    if one_token and any(c.isspace() or ord(c) < 33 for c in text):
        raise SecretFileError(f"{what}: {p} is not one token")
    return text
