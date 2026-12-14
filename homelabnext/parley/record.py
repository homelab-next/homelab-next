# SPDX-License-Identifier: Apache-2.0
"""The tool-call record (ADR-0059 decision 13): one closed record per tool call, names and numbers.

Fields: ``time``, ``session_id``, ``turn``, ``user``, ``initiator`` (``model`` or ``code``),
``server``, ``tool``, ``arguments``, ``result_bytes``, ``duration_ms``, ``status`` (``ok``,
``error``, ``timeout``, ``refused``), ``trace_id`` and ``span_id``. ``arguments`` holds only what a
granted tool's schema admits: a bounded whole number, a boolean or a word of an enumeration; the
:func:`closed_arguments` filter drops anything else (a hostile call's free text included), so no
text a model or a tool wrote is ever in a record. No result, transcript or model text is in it,
and a credential cannot be: nothing but these fields is written.

A turn also writes one timing line (``record: turn_timing``, :meth:`RecordWriter.write_timing`):
``time``, ``session_id``, ``turn``, ``user``, ``trace_id`` and the whole numbers ``stt_ms`` (absent
for a typed turn), ``model_ms``, ``tools_ms``, ``tool_calls``, ``first_audio_ms`` (absent when
nothing was said), ``synth_ms`` and ``total_ms``; no text of the question or the answer.

The record is one JSON line (:class:`RecordWriter`, to the service's standard output by default,
the journal). The event leg (``homelabnext.agent.tool.call`` through the events forwarder) and the
record's JSON Schema are drafts of a later step.
"""

from __future__ import annotations

import json
import re
import secrets
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

__all__ = [
    "INITIATORS",
    "STATUSES",
    "RecordError",
    "RecordWriter",
    "ToolCallRecord",
    "closed_arguments",
    "validate_record",
]

INITIATORS = ("model", "code")
STATUSES = ("ok", "error", "timeout", "refused")
_NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX = {"trace_id": re.compile(r"[0-9a-f]{32}"), "span_id": re.compile(r"[0-9a-f]{16}")}
_SESSION = re.compile(r"[0-9a-f]{8,32}")
_WORD = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_ARGS_MAX = 8
_INT_MAX = 10**9
NOT_A_TOOL = "(invalid)"


class RecordError(ValueError):
    """A record that is not the closed shape: never written."""


def _arg_ok(key: Any, value: Any) -> bool:
    if not (isinstance(key, str) and _NAME.fullmatch(key)):
        return False
    if type(value) is bool:
        return True
    if type(value) is int:
        return -_INT_MAX <= value <= _INT_MAX
    return isinstance(value, str) and bool(_WORD.fullmatch(value))


def closed_arguments(schema: Mapping[str, Any] | None, args: Any) -> dict[str, Any]:
    """The arguments of a call that the tool's schema admits as a bounded value, and nothing else.

    A key the schema does not declare, a value of another type, an integer outside the declared
    bounds and a word outside the enumeration are dropped, never copied; with no schema (a tool
    that is not granted) the result is empty."""
    props = schema.get("properties") if isinstance(schema, Mapping) else None
    if not isinstance(props, Mapping) or not isinstance(args, Mapping):
        return {}
    out: dict[str, Any] = {}
    for key, spec in props.items():
        if key not in args or not isinstance(spec, Mapping) or not _arg_ok(key, args[key]):
            continue
        value, kind = args[key], spec.get("type")
        if kind == "integer" and type(value) is int:
            if spec.get("minimum", -_INT_MAX) <= value <= spec.get("maximum", _INT_MAX):
                out[key] = value
        elif (kind == "boolean" and type(value) is bool) or (
            kind == "string" and isinstance(value, str) and value in (spec.get("enum") or ())
        ):
            out[key] = value
        if len(out) >= _ARGS_MAX:
            break
    return out


@dataclass(frozen=True)
class ToolCallRecord:
    time: str
    session_id: str
    turn: int
    user: str
    initiator: str
    server: str
    tool: str
    arguments: dict[str, Any]
    result_bytes: int
    duration_ms: int
    status: str
    trace_id: str
    span_id: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_record(doc: Mapping[str, Any]) -> None:
    """Raise :class:`RecordError` unless ``doc`` is exactly the closed record."""
    fields = set(ToolCallRecord.__dataclass_fields__)
    if set(doc) != fields:
        raise RecordError("a record has exactly the closed fields")
    checks = (
        isinstance(doc["time"], str) and _RFC3339.fullmatch(doc["time"]),
        isinstance(doc["session_id"], str) and _SESSION.fullmatch(doc["session_id"]),
        type(doc["turn"]) is int and 0 < doc["turn"] < 10**6,
        isinstance(doc["user"], str) and _USER.fullmatch(doc["user"]),
        doc["initiator"] in INITIATORS,
        isinstance(doc["server"], str) and (_NAME.fullmatch(doc["server"]) or doc["server"] == "-"),
        isinstance(doc["tool"], str)
        and (_NAME.fullmatch(doc["tool"]) or doc["tool"] == NOT_A_TOOL),
        type(doc["result_bytes"]) is int and 0 <= doc["result_bytes"] <= 1 << 40,
        type(doc["duration_ms"]) is int and 0 <= doc["duration_ms"] <= 1 << 31,
        doc["status"] in STATUSES,
        isinstance(doc["trace_id"], str) and _HEX["trace_id"].fullmatch(doc["trace_id"]),
        isinstance(doc["span_id"], str) and _HEX["span_id"].fullmatch(doc["span_id"]),
        isinstance(doc["arguments"], dict)
        and len(doc["arguments"]) <= _ARGS_MAX
        and all(_arg_ok(k, v) for k, v in doc["arguments"].items()),
    )
    if not all(checks):
        raise RecordError("a record field is not its closed shape")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _stdout_line(line: str) -> None:
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except OSError:  # a journal that is gone must not stop a read
        pass


class RecordWriter:
    """Builds and writes the records of one process: one JSON line per call to ``sink``.
    ``now`` is the clock and ``token_hex`` the identifier source (a test's seams). The timing line
    goes to ``timing_sink``, which is the service's standard output too, so a ``sink`` that
    collects tool-call records collects only those."""

    def __init__(
        self,
        sink: Callable[[str], None] = _stdout_line,
        now: Callable[[], datetime] | None = None,
        token_hex: Callable[[int], str] = secrets.token_hex,
        timing_sink: Callable[[str], None] = _stdout_line,
    ) -> None:
        self._sink = sink
        self._timing_sink = timing_sink
        self._now = now or _utcnow
        self._hex = token_hex

    def new_id(self, nbytes: int) -> str:
        return self._hex(nbytes)

    def write(
        self,
        *,
        session_id: str,
        turn: int,
        user: str,
        initiator: str,
        server: str,
        tool: str,
        arguments: dict[str, Any],
        result_bytes: int,
        duration_ms: int,
        status: str,
        trace_id: str,
    ) -> ToolCallRecord:
        rec = ToolCallRecord(
            time=self._now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            session_id=session_id,
            turn=turn,
            user=user,
            initiator=initiator,
            server=server,
            tool=tool,
            arguments=arguments,
            result_bytes=result_bytes,
            duration_ms=duration_ms,
            status=status,
            trace_id=trace_id,
            span_id=self._hex(8),
        )
        doc = rec.as_dict()
        validate_record(doc)
        self._sink(json.dumps(doc, separators=(",", ":"), sort_keys=True))
        return rec

    def write_timing(
        self, *, session_id: str, turn: int, user: str, trace_id: str, timings: Mapping[str, int]
    ) -> None:
        """The turn's one timing line: identifiers and whole numbers, nothing a person said."""
        doc: dict[str, Any] = {
            "record": "turn_timing",
            "time": self._now().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_id": session_id,
            "turn": turn,
            "user": user,
            "trace_id": trace_id,
            **{k: int(v) for k, v in timings.items()},
        }
        self._timing_sink(json.dumps(doc, separators=(",", ":"), sort_keys=True))
