# SPDX-License-Identifier: Apache-2.0
"""Encrypt an export for a named recipient with ``age`` (ADR-0040 decision 6).

The same program and key form as the sealed export job of ``compose_app``: the exporter holds only
the recipient's public key, and the private half stays with whoever imports.  Clear bytes go to
``age`` on its standard input and never to a file or a command line.  No error here quotes a key,
a recipient or what ``age`` printed.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

__all__ = ["AgeSealer", "SealError", "recipient_problem"]

_VERSION_LINE = b"age-encryption.org/v1\n"
_RECIPIENT = re.compile(r"age1[02-9ac-hj-np-z]{58}\Z")


class SealError(Exception):
    """Nothing was sealed or opened."""


def recipient_problem(text: object) -> str | None:
    """Why ``text`` is not an age public key, or None.  Never quotes it: it may be a private one.
    The checksum is left to ``age``, which refuses a mistyped key."""
    if not isinstance(text, str) or not text:
        return "no recipient is named"
    if text.upper().startswith("AGE-SECRET-KEY"):
        return "that is a PRIVATE key: treat it as known to others and make a new one"
    return None if _RECIPIENT.match(text) else "that is not an age public key"


class AgeSealer:
    """Seals for any age public key; opens what was sealed for the key in ``identity_file``."""

    def __init__(self, identity_file: str | Path | None = None, *, timeout: float = 60.0):
        self._identity = None if identity_file is None else str(identity_file)
        self._timeout = timeout

    def __repr__(self) -> str:
        return "AgeSealer()"

    def recipient(self) -> str:
        """The public half of this sealer's own key."""
        out = self._run("age-keygen", ["-y", self._own_key()], None).decode("ascii", "replace")
        if recipient_problem(out.strip()):
            raise SealError("age-keygen did not name one public key")
        return out.strip()

    def seal(self, data: bytes, recipient: str) -> bytes:
        problem = recipient_problem(recipient)
        if problem:
            raise ValueError(problem)
        out = self._run("age", ["-r", recipient], data)
        if not out.startswith(_VERSION_LINE):
            raise SealError("what age wrote is not an age file")
        return out

    def open(self, sealed: bytes) -> bytes:
        return self._run("age", ["-d", "-i", self._own_key()], sealed)

    def _own_key(self) -> str:
        if self._identity is None:
            raise SealError("this sealer has no key of its own")
        return self._identity

    def _run(self, name: str, args: list[str], data: bytes | None) -> bytes:
        program = shutil.which(name)
        if not program:
            raise SealError(f"the program {name} is not installed")
        try:
            proc = subprocess.run(
                [program, *args],
                input=data,
                capture_output=True,
                env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"},
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            failure = type(exc).__name__  # not chained: it can carry the input
        else:
            if proc.returncode == 0:
                return proc.stdout
            failure = f"exit {proc.returncode}"
        raise SealError(f"{name} failed ({failure})")
