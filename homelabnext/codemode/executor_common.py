# SPDX-License-Identifier: Apache-2.0
"""What every ``codemode-executor`` does the same way (the contract's rules c and f), used by
the bubblewrap executor and by the test fake.  Stdlib and the contract only."""

from __future__ import annotations

import json
import re
from collections.abc import Collection

from conformance.protocols.codemode_executor import (
    ERROR_KINDS,
    MAX_PROGRAM_CHARS,
    MESSAGE_MAX,
    MESSAGE_UNSAFE,
    ExecutionError,
    ExecutionResult,
    ProgramTooLarge,
    UnencodableProgram,
    UnsupportedLanguage,
)

__all__ = ["check_program", "clean_message", "cut_text", "ok_result", "reported_error"]

_UNSAFE = re.compile(MESSAGE_UNSAFE)


def check_program(languages: Collection[str], language: str, program: str, prelude: str) -> None:
    """Raise for the caller's own mistakes, before anything runs."""
    if language not in languages:
        raise UnsupportedLanguage(f"this executor runs {sorted(languages)}, not {language!r}")
    for what, text in (("program", program), ("prelude", prelude)):
        if len(text) > MAX_PROGRAM_CHARS:
            raise ProgramTooLarge(f"{what}: {len(text)} characters, over {MAX_PROGRAM_CHARS}")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise UnencodableProgram(f"{what}: not UTF-8 text at character {exc.start}") from None


def _boundary(data: bytes) -> bytes:
    """``data`` without a UTF-8 sequence cut short at its end."""
    for back in range(1, min(4, len(data)) + 1):
        b = data[-back]
        if b & 0xC0 != 0x80:  # the last lead byte (or ASCII)
            need = 1 if b < 0x80 else 2 if b >> 5 == 0b110 else 3 if b >> 4 == 0b1110 else 4
            return data[:-back] if need > back and b >= 0xC0 else data
    return data


def cut_text(data: bytes, limit: int) -> str:
    """``data`` as text of at most ``limit`` UTF-8 bytes.  The bytes are cut, then cut back to a
    character boundary, so a character split by the cap is dropped, not turned into U+FFFD;
    invalid bytes elsewhere become U+FFFD, which can be longer than the byte it replaces, so the
    text is cut again, on a boundary, when that pushes it over."""
    text = _boundary(data[:limit]).decode("utf-8", "replace")
    raw = text.encode()
    return text if len(raw) <= limit else _boundary(raw[:limit]).decode("utf-8")


def clean_message(text: str) -> str:
    """One line of at most MESSAGE_MAX characters, unsafe characters as spaces."""
    return _UNSAFE.sub(" ", text)[:MESSAGE_MAX]


def reported_error(err: object) -> ExecutionError | None:
    """The error a sandbox reported, checked: an unknown kind is ``sandbox``; None when it is
    not an object at all."""
    if not isinstance(err, dict):
        return None
    kind = err.get("kind") if err.get("kind") in ERROR_KINDS else "sandbox"
    message = err.get("message", "")
    return ExecutionError(kind, clean_message(message if isinstance(message, str) else ""))


def ok_result(body: bytes, truncated: bool, output: str) -> ExecutionResult | None:
    """The ``ok`` result of the value's serialization; None when it is not JSON."""
    if truncated:
        value = body.decode("utf-8", "ignore")  # drops a character cut in half
        return ExecutionResult("ok", value=value, truncated=True, output=output)
    try:
        value = json.loads(body or b"null")
    except (ValueError, RecursionError):
        return None
    return ExecutionResult("ok", value=value, output=output)
