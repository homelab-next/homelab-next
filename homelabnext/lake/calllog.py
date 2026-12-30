# SPDX-License-Identifier: Apache-2.0
"""One journal line per tool call of the lake MCP server: who, which tool, how it ended, why.

The line is one JSON object with the keys ``event``, ``caller``, ``tool``, ``outcome``,
``reason``, ``ms``, ``rows`` and ``wait_ms`` (the part of ``ms`` the call waited for its place
among the reads that run at once); a ``run_lookup`` of a configured lookup adds ``lookup``, its id
in the settings' folder. It never holds anything a caller or the engine wrote: no
statement, parameter, value, table or column name and no message text, because a query holds
addresses, accounts and search terms. ``reason`` is the engine's own error name, one of the fixed
words of :data:`homelabnext.lake.readonly.QueryRefused.kind`, ``timeout``, ``connection``,
``other``, or the class name of an unexpected exception.
"""

from __future__ import annotations

import json
import re
import sys
import threading

from .client_errors import EngineUnreachable, QueryTimeout
from .errors import LakeError
from .readonly import QueryRefused

__all__ = ["EVENT", "classify", "emit", "tagged"]

EVENT = "lake_tool_call"
_ENGINE_NAME = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
_CLASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_WRITING = threading.Lock()  # calls end in different threads: one whole line at a time


def classify(exc: BaseException) -> tuple[str, str]:
    """``(outcome, reason)`` of a tool call that ended in ``exc``."""
    if isinstance(exc, QueryRefused):
        return "refused", exc.kind
    if isinstance(exc, UnicodeEncodeError):  # a lone surrogate in the statement or a value
        return "refused", "bad_text"
    if not isinstance(exc, LakeError):
        name = type(exc).__name__
        return "failed", name if _CLASS_NAME.fullmatch(name) else "other"
    said = getattr(exc, "log_outcome", None)
    if said is not None:
        return said
    name = getattr(exc, "error_name", "")
    if isinstance(name, str) and _ENGINE_NAME.fullmatch(name):
        return "lake_error", name
    if isinstance(exc, QueryTimeout):
        return "lake_error", "timeout"
    if isinstance(exc, EngineUnreachable):
        return "lake_error", "connection"
    return "lake_error", "other"


def tagged(error: LakeError, cause: LakeError | tuple[str, str]) -> LakeError:
    """``error``, to be logged as ``cause`` would be: for an error whose text is rewritten for the
    agent, or one of the caller's own mistakes that is not a :class:`~.readonly.QueryRefused`."""
    error.log_outcome = cause if isinstance(cause, tuple) else classify(cause)  # type: ignore[attr-defined]
    return error


def emit(
    caller: str | None,
    tool: str | None,
    outcome: str,
    reason: str | None,
    ms: int,
    rows: int | None = None,
    wait_ms: int = 0,
    lookup: str | None = None,
) -> None:
    """Write the line to stderr. It never raises: a log that cannot be written costs the line,
    not the call."""
    try:
        line = {
            "event": EVENT,
            "caller": caller,
            "tool": tool,
            "outcome": outcome,
            "reason": reason,
            "ms": ms,
            "rows": rows,
            "wait_ms": wait_ms,
        }
        if lookup is not None:
            line["lookup"] = lookup
        with _WRITING:
            sys.stderr.write(json.dumps(line, separators=(",", ":")) + "\n")  # ASCII: one line
            sys.stderr.flush()
    except Exception:
        pass
