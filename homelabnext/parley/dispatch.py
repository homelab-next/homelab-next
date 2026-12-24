# SPDX-License-Identifier: Apache-2.0
"""``Dispatcher.dispatch``: the one place a tool call of the model goes through (ADR-0059 decision 7).

In order, and each step ends the call with one record when it fails:

1. the turn's call limit (``max_tool_calls``);
2. the allowlist: a tool is granted by name in the settings, verified at start, and the model
   cannot add one (a tool it names that is not on the list, a write-looking name included, is
   refused);
3. the arguments: JSON text that parses to an object, then checked against the tool's own schema
   (no undeclared argument, every one a bounded whole number, boolean or enumerated word, none
   missing) before any request is made;
4. the call, with a time limit; a tool or server that fails, times out or answers too much is a
   fixed sentence for the model, never its words;
5. the reducer: the answer is parsed and reduced to at most 4 KiB; an answer a reducer cannot read
   reaches the model as "the tool's answer could not be read", never raw.

Everything a tool returns, and every word of the model, is untrusted text. ``start`` refuses (a
:class:`StartError` naming every problem) when a granted tool is missing from its server, is not
class ``read`` (the server's ``readOnlyHint``), has no reducer, or has an argument that is not a
bounded integer (a minimum, and a maximum or the record's bound of 10**9), a boolean or an
enumeration (free text cannot be recorded, so it cannot be granted).
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from homelabnext.parley import timing
from homelabnext.parley.cancel import Cancel
from homelabnext.parley.llm import ModelTool, RawToolCall
from homelabnext.parley.mcp_client import McpClient, McpError, McpTimeout, RemoteTool
from homelabnext.parley.record import NOT_A_TOOL, RecordWriter, closed_arguments
from homelabnext.parley.reducers import Reducer
from homelabnext.parley.settings import Limits, ServerGrant

__all__ = [
    "CASE_LIST",
    "MODEL_RESULT_CAP",
    "Dispatcher",
    "Outcome",
    "StartError",
    "Turn",
    "schema_problem",
    "validate_arguments",
]

MODEL_RESULT_CAP = 4096
CASE_LIST = "iris_list_cases"  # the read-back's source of a case's name (decision 12)
CASE_LIST_LIMIT = 200  # the most the case server lists
CASE_INDICATORS = "iris_list_case_iocs"  # what belongs on the screen, whatever the model read
INT_MAX = 10**9  # an integer with a minimum and no maximum is bounded here (the record's bound)
_NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_WORD = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_MAX_ENUM = 32

REFUSED = "That tool call was refused. Answer without it."
FAILED = "The tool failed."
TIMED_OUT = "The tool did not answer in time."
UNREADABLE = "The tool's answer could not be read."


class StartError(Exception):
    """PARLEY refuses to run: the message names each problem (tool and server names only)."""


@dataclass
class Turn:
    """One question's bookkeeping: who asked, which turn, how many calls so far."""

    session_id: str
    user: str
    number: int
    trace_id: str
    calls: int = 0
    #: the untouched answers of this turn's ok calls made by the model, and the indicators of its
    #: cases, which code adds (the session's detail store)
    details: list[Detail] = field(default_factory=list)
    cases: dict[int, str] | None = None  # id -> name, from the list, when the turn needed it
    read_back: list[int] = field(default_factory=list)  # the case ids this turn read, in order
    indicators_of: set[int] = field(default_factory=set)  # cases whose indicators the model read
    early: threading.Thread | None = None  # says the first of them while the model is at work
    said: int = 0  # how many of them it has said
    speech_down: bool = False  # it could not: nothing else of this turn is tried
    no_case: int | None = None  # a case id that is not in the list: the turn ends on it
    unreachable: list[str] = field(default_factory=list)  # servers that failed, once each
    cancel: Cancel | None = None  # set by a barge-in: no further call is made


@dataclass(frozen=True)
class Detail:
    server: str
    tool: str
    text: str


@dataclass(frozen=True)
class Outcome:
    text: str  # what the model is told
    status: str  # ok | error | timeout | refused
    server: str = "-"
    tool: str = NOT_A_TOOL
    raw: str = ""  # the untouched answer of an ok call: for code, never for the model


def schema_problem(schema: Any) -> str | None:
    """Why a tool's ``inputSchema`` is not the closed shape, or None. Closed: an object that admits
    no undeclared argument, each declared one a bounded integer, a boolean or an enumeration."""
    if not isinstance(schema, Mapping) or schema.get("type") != "object":
        return "its arguments are not an object"
    if schema.get("additionalProperties") is not False:
        return "its arguments are open"
    props = schema.get("properties")
    if not isinstance(props, Mapping) or len(props) > 8:
        return "its arguments are not a short list"
    required = schema.get("required", [])
    if not isinstance(required, list) or not set(required) <= set(props):
        return "its required arguments are not declared"
    for key, spec in props.items():
        if not (isinstance(key, str) and _NAME.fullmatch(key) and isinstance(spec, Mapping)):
            return "an argument is not a plain name"
        kind = spec.get("type")
        if kind == "boolean":
            continue
        if kind == "integer":
            lo, hi = spec.get("minimum"), spec.get("maximum", INT_MAX)
            if type(lo) is not int or type(hi) is not int or not -INT_MAX <= lo <= hi <= INT_MAX:
                return "an integer argument is not bounded"
            continue
        enum = spec.get("enum")
        ok = isinstance(enum, list) and 0 < len(enum) <= _MAX_ENUM
        if kind == "string" and ok and all(isinstance(e, str) and _WORD.fullmatch(e) for e in enum):
            continue
        return "an argument is free text"
    return None


def validate_arguments(schema: Mapping[str, Any], args: Any) -> dict[str, Any] | None:
    """The arguments as the schema admits them, or None. Nothing is coerced and nothing echoed."""
    if not isinstance(args, dict):
        return None
    props = schema.get("properties") or {}
    if set(args) - set(props) or not set(schema.get("required") or ()) <= set(args):
        return None
    for key, value in args.items():
        spec = props[key]
        kind = spec["type"]
        if kind == "boolean":
            ok = type(value) is bool
        elif kind == "integer":
            ok = type(value) is int and spec["minimum"] <= value <= spec.get("maximum", INT_MAX)
        else:
            ok = isinstance(value, str) and value in spec["enum"]
        if not ok:
            return None
    return dict(args)


def _bounded(text: str) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= MODEL_RESULT_CAP:
        return text
    return raw[:MODEL_RESULT_CAP].decode("utf-8", "ignore") + " [cut]"


class Dispatcher:
    def __init__(
        self,
        servers: Mapping[str, McpClient],
        grants: Mapping[str, ServerGrant],
        reducers: Mapping[str, Reducer],
        writer: RecordWriter,
        limits: Limits,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._servers = dict(servers)
        self._grants = dict(grants)
        self._reducers = dict(reducers)
        self._writer = writer
        self._limits = limits
        self._clock = clock
        self._tools: dict[str, tuple[str, RemoteTool]] = {}

    # ------------------------------------------------------------------ start-up refusals
    def start(self) -> list[ModelTool]:
        """Verify every grant against its server; the tools the model may be offered."""
        problems: list[str] = []
        self._tools = {}
        for sname, grant in self._grants.items():
            client = self._servers.get(sname)
            try:
                listed = {t.name: t for t in client.list_tools()} if client else {}
            except McpError:
                problems.append(f"server {sname} cannot be read")
                continue
            for name in grant.tools:
                tool = listed.get(name)
                if tool is None:
                    problems.append(f"granted tool {name} is missing from server {sname}")
                    continue
                if not tool.read_only:
                    problems.append(f"granted tool {name} is not class read")
                if name not in self._reducers:
                    problems.append(f"granted tool {name} has no reducer")
                if (why := schema_problem(tool.schema)) is not None:
                    problems.append(f"granted tool {name}: {why}")
                self._tools[name] = (sname, tool)
        needs_name = [n for n, (_, t) in self._tools.items() if self._by_case(t.schema)]
        if needs_name and CASE_LIST not in self._tools:
            problems.append(f"granted tool {needs_name[0]} needs {CASE_LIST} for the read-back")
        if problems:
            self._tools = {}
            raise StartError("; ".join(problems[:12]))
        return [ModelTool(n, t.description, t.schema) for n, (_, t) in self._tools.items()]

    @staticmethod
    def _by_case(schema: Mapping[str, Any]) -> bool:
        return "case_id" in (schema.get("properties") or {})

    def label(self, server: str) -> str:
        """How a failed server is named aloud."""
        grant = self._grants.get(server)
        if grant is not None and "list_proposals_waiting" in grant.tools:
            return "the note vault"
        if grant is not None and "list_approvals_waiting" in grant.tools:
            return "the broker"
        return "the case manager" if grant is not None and grant.case_text else "the orchestrator"

    def _case_names(self, turn: Turn) -> dict[int, str] | None:
        """The case list, read once per turn by code (``initiator: code``); None when it failed."""
        if turn.cases is None:
            out = self.dispatch(
                turn, RawToolCall("code", CASE_LIST, json.dumps({"limit": CASE_LIST_LIMIT})),
                initiator="code",
            )  # fmt: skip
            rows = None
            if out.status == "ok":
                try:
                    rows = json.loads(out.raw).get("cases")
                except (ValueError, AttributeError, RecursionError):
                    rows = None
            if not isinstance(rows, list):
                return None
            turn.cases = {
                r["id"]: str(r.get("name") or "")
                for r in rows
                if isinstance(r, dict) and type(r.get("id")) is int
            }
        return turn.cases

    def add_indicators(self, turn: Turn, case_ids: list[int]) -> None:
        """Code reads the indicators of these confirmed cases where the model did not: its answer
        says they are on the screen. The model never sees this read."""
        server = self._tools.get(CASE_INDICATORS, ("", None))[0]
        for case_id in case_ids:
            if not server or server in turn.unreachable:
                return
            if case_id in turn.indicators_of:
                continue
            call = RawToolCall("code", CASE_INDICATORS, json.dumps({"case_id": case_id}))
            timings = timing.current() or timing.TurnTimings()
            called = timings.clock()
            out = self.dispatch(turn, call, initiator="code")
            timings.add_tool(timings.clock() - called)
            if out.status == "ok":
                turn.details.append(Detail(out.server, out.tool, out.raw))

    # ------------------------------------------------------------------ the one place
    def dispatch(
        self, turn: Turn, call: RawToolCall, *, initiator: str = "model", closed: bool = False
    ) -> Outcome:
        """``closed``: the question has no more reads; the call is refused and recorded."""
        started = self._clock()
        name = call.name if _NAME.fullmatch(call.name) else NOT_A_TOOL
        entry = self._tools.get(name)
        server, schema = (entry[0], entry[1].schema) if entry else ("-", None)
        parsed: Any = None
        size = 0

        def finish(status: str, text: str, raw: str = "") -> Outcome:
            args = closed_arguments(schema, parsed) if schema is not None else {}
            self._writer.write(
                session_id=turn.session_id, turn=turn.number, user=turn.user, initiator=initiator,
                server=server, tool=name, arguments=args, result_bytes=size,
                duration_ms=max(0, int((self._clock() - started) * 1000)), status=status,
                trace_id=turn.trace_id,
            )  # fmt: skip
            if status in ("error", "timeout") and server not in turn.unreachable and server != "-":
                turn.unreachable.append(server)
            return Outcome(text, status, server, name, raw)

        if initiator == "model":  # a call the code makes itself is not the model's to count
            turn.calls += 1
        over = initiator == "model" and turn.calls > self._limits.max_tool_calls
        stopped = turn.cancel is not None and turn.cancel.is_set()
        ended = closed or stopped or turn.no_case is not None
        if over or ended or entry is None or call.oversize:
            return finish("refused", REFUSED)
        try:
            parsed = json.loads(call.arguments or "{}")
        except (ValueError, RecursionError):
            return finish("refused", REFUSED)
        args = validate_arguments(schema, parsed)
        if args is None:
            return finish("refused", REFUSED)
        if initiator == "model" and self._by_case(schema):
            case_id = args.get("case_id")
            names = self._case_names(turn)
            if names is None:
                return finish("error", FAILED)
            if case_id not in names:  # no such case: the turn ends on the fixed sentence
                turn.no_case = case_id
                return finish("refused", REFUSED)
            if case_id not in turn.read_back:
                turn.read_back.append(case_id)
        try:
            answer = self._servers[server].call_tool(name, args, self._limits.tool_timeout_s)
        except McpTimeout:
            return finish("timeout", TIMED_OUT)
        except McpError:
            return finish("error", FAILED)
        size = answer.size
        if answer.is_error:
            return finish("error", FAILED)
        try:
            reduced = self._reducers[name](answer.text)
        except Exception:  # a reducer that cannot read the answer: the model gets nothing raw
            return finish("error", UNREADABLE)
        if not isinstance(reduced, str):
            return finish("error", UNREADABLE)
        if initiator == "model":
            turn.details.append(Detail(server, name, answer.text))
            if name == CASE_INDICATORS:
                turn.indicators_of.add(args.get("case_id"))
        return finish("ok", _bounded(reduced), answer.text)
