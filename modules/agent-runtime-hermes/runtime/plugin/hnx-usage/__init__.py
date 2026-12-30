# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-usage-plugin
#   kind: job
#   purpose: Inside the agent runtime's own process, append one usage record per model call and per MCP tool call to the run's usage stream.
#   owner: platform
#   trigger: [script:agent-runtime-hermes]
#   inputs: the runtime's hook arguments; HNX_RUN_DIR, HNX_RUNNER_STATE, HNX_MODEL_ROLE and HNX_TOOL_MAP from the runner body
#   outputs: lines appended to $HNX_RUN_DIR/usage.jsonl and to $HNX_RUNNER_STATE; with HNX_ACTIVITY_SPOOL set, summary steps appended to $HNX_RUN_DIR/activity.jsonl
#   exit:
#     "0": not run as a program; the runtime imports it as a plugin from the run's home
"""The runtime-side half of the agent-runner provider: one usage record per model call and per
MCP tool call, as they happen (ADR-0051 decisions 4 and 11).

The runtime's own usage file holds one total per run, and its ``input_tokens`` include cache
reads, so it cannot size each call. Its plugin hooks can: ``post_api_request`` fires once per
answered model call with that call's usage, also when the answer carried none. This plugin is
loaded by the runtime's per-home gateway process, where the turn runs, and appends to the run's
usage stream directly:

- ``call``: ``sized`` with ``input_tokens`` (uncached input, cache writes included),
  ``output_tokens`` and ``cache_read_tokens`` (reported apart, never inside the input), or
  ``sized: false`` when the answer carried no usage. A fresh span id each.
- ``tool_call``: the server's catalog id and the tool's own name (the runner body wrote which
  prefix of the runtime's tool names is which server), start, duration and outcome.
  Never arguments or results. A tool that is not an MCP server's has no server id and is not
  recorded.

What only the runner body can turn into the ``end`` record goes to a state file beside the home,
as names and numbers only: each failed request's HTTP status and the gateway's error code (and,
for a budget refusal, which budget), and how the turn ended.

With ``HNX_ACTIVITY_DOING`` set (the deploy named this agent), request middlewares also give each
tool one optional argument, ``doing`` (``doing.py``): the model's own short words for the call. It
is taken out of the call's arguments before the tool, its approval check or a loop guard sees
them, and written to the spool with that call's ``tool_start``.

Everything comes from the environment the runner body gave the runtime: ``HNX_RUN_DIR``,
``HNX_RUNNER_STATE``, ``HNX_MODEL_ROLE`` and ``HNX_TOOL_MAP``. Without them the hooks do nothing.
A hook never raises into the runtime. Standard library only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import re
import secrets
import threading
import time

_LOCK = threading.Lock()
_BUDGETS = ("input_tokens", "output_tokens", "cost_usd", "tool_calls")
_OUTCOMES = {"ok": "ok", "error": "error", "blocked": "refused", "cancelled": "error"}


_SPOOL_TOTALS = {"records": 0, "bytes": 0}
#: the tools the field was added to, and the text of each call that has not started yet, by
#: (session id, tool call id): calls run in parallel
_ADDED: set[str] = set()
_PENDING: dict[tuple[str, str], str] = {}
_PENDING_MAX = 1000
_LAST_BEAT = [0.0]
#: seconds between two heartbeats of a streaming call (activity.HEARTBEAT_S)
HEARTBEAT_S = 30


def _sibling(file: str):
    """The module in ``file`` beside this one, loaded by path (a plugin may not be a package)."""
    cache = _sibling.__dict__
    if file not in cache:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), file)
        name = "hnx_usage_" + file.removesuffix(".py")
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cache[file] = mod
    return cache[file]


def _activity():
    return _sibling("activity.py")


def _tool(name):
    try:
        return _activity().tool_name(name)
    except Exception:
        return None


def _spool(kind: str, **fields) -> None:
    """One summary step for the hub (names and numbers only), only when the runner body turned
    activity reporting on (``HNX_ACTIVITY_SPOOL``); the sender in the body forwards it."""
    run_dir = os.environ.get("HNX_RUN_DIR")
    if not run_dir or not os.environ.get("HNX_ACTIVITY_SPOOL"):
        return
    try:  # reporting must never cost the usage record that follows it
        act = _activity()
        record = {"kind": kind, "time": act.now_iso()}
        record.update({k: v for k, v in fields.items() if v is not None})
        act.spool_append(run_dir, record, _SPOOL_TOTALS)
    except Exception:
        return


def _append(path: str | None, record: dict) -> None:
    if not path:
        return
    line = json.dumps(record, separators=(",", ":")) + "\n"
    with _LOCK, open(path, "a", encoding="utf-8") as f:
        f.write(line)


def _stream(record: dict) -> None:
    run_dir = os.environ.get("HNX_RUN_DIR")
    _append(os.path.join(run_dir, "usage.jsonl") if run_dir else None, record)


def _state(record: dict) -> None:
    _append(os.environ.get("HNX_RUNNER_STATE"), record)


def _count(usage: dict, key: str) -> int:
    value = usage.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _tool_map() -> dict:
    cached = getattr(_tool_map, "cached", None)
    if cached is None:
        try:
            with open(os.environ["HNX_TOOL_MAP"], encoding="utf-8") as f:
                cached = json.load(f)
        except (KeyError, OSError, ValueError):
            cached = {}
        _tool_map.cached = cached
    return cached


def on_call(usage=None, **_):
    role = os.environ.get("HNX_MODEL_ROLE")
    if not role:
        return
    record = {"type": "call", "role": role, "sized": False, "span_id": secrets.token_hex(8)}
    if isinstance(usage, dict):
        prompt = _count(usage, "input_tokens") + _count(usage, "cache_write_tokens")
        read = _count(usage, "cache_read_tokens")
        output = _count(usage, "output_tokens")
        if prompt or read or output:
            record.update(sized=True, input_tokens=prompt, output_tokens=output)
            if read:
                record["cache_read_tokens"] = read
    _stream(record)
    _spool(
        "usage",
        outcome="success" if record["sized"] else "info",
        tokens_in=(record.get("input_tokens", 0) + record.get("cache_read_tokens", 0))
        if record["sized"]
        else None,
        tokens_out=record.get("output_tokens") if record["sized"] else None,
    )


def on_error(status_code=None, reason=None, error=None, api_duration=None, **_):
    _spool("error", outcome="error")
    kind = error.get("type") if isinstance(error, dict) else None
    event = {
        "event": "api_error",
        "status": status_code if isinstance(status_code, int) else None,
        "reason": str(reason)[:64] if reason is not None else None,
        "error_type": str(kind)[:64] if kind else None,
    }
    # how long the call ran before it failed: a call cut by the runtime's no-chunk timer ran its whole
    # window, a refused connection did not (the body reads it to tell a stall from a backend fault)
    if isinstance(api_duration, (int, float)) and not isinstance(api_duration, bool):
        event["duration_s"] = round(max(0.0, float(api_duration)), 1)
    _state(event)


#: what the gateway adds to its own ``upstream_rejected`` (and ``context_length_exceeded``) message:
#: the upstream's error type, code and param, each a short token (modules/gateway, docs/gateway.md);
#: ``context_length_exceeded`` ends with one fixed sentence after them. Only text that matches this
#: is kept, so the model's or the upstream's free text never reaches the state file.
_UPSTREAM = re.compile(
    r"upstream rejected the request \(status [0-9]{3}((?:, (?:type|code|param) [A-Za-z0-9_.-]{1,64}){1,3})\)"
    r"(?:: it does not fit the model's context window)?\Z"
)


def on_classify(status_code=None, error_code=None, error_body=None, **_):
    """Notes the gateway's error code; returns nothing, so the runtime's own classifier decides."""
    body = error_body if isinstance(error_body, dict) else {}
    inner = body.get("error") if isinstance(body.get("error"), dict) else body
    code = error_code or inner.get("code")
    budget = inner.get("budget")
    event = {
        "event": "api_error_code",
        "status": status_code if isinstance(status_code, int) else None,
        "code": str(code)[:64] if code else None,
        "budget": budget if budget in _BUDGETS else None,
    }
    message = inner.get("message")
    found = (
        _UPSTREAM.match(message)
        if code in ("upstream_rejected", "context_length_exceeded") and isinstance(message, str)
        else None
    )
    if found:
        event["upstream"] = found.group(1)[2:]
    _state(event)


def on_call_start(**_):
    """A model call was sent and is not answered yet: the session's current step."""
    _LAST_BEAT[0] = time.time()
    _spool("prompt", outcome="pending")


def on_tool_start(tool_name=None, tool_call_id=None, session_id=None, **_):
    text = _PENDING.pop((session_id or "", tool_call_id or ""), None)
    _spool("tool_start", tool=_tool(tool_name), outcome="pending", doing=text)


def on_llm_request(request=None, **_):
    changed = _sibling("doing.py").add_field(request, _ADDED)
    return None if changed is None else {"request": changed}


def on_tool_request(tool_name=None, args=None, tool_call_id=None, session_id=None, **_):
    """The call's arguments without the field.  The removal comes first and cannot fail; keeping
    the text may, and then there is none."""
    key = (session_id or "", tool_call_id or "")
    _PENDING.pop(key, None)  # an id used again never gets an earlier call's words
    taken = _sibling("doing.py").take(tool_name, args, _ADDED)
    if taken is None:
        return None
    clean, value = taken
    with contextlib.suppress(Exception):
        text = _activity().doing_text(value)
        if text and tool_call_id:
            if len(_PENDING) >= _PENDING_MAX:  # calls refused before they started
                _PENDING.clear()
            _PENDING[key] = text
    return {"args": clean}


def on_tool_execution(tool_name=None, args=None, next_call=None, **_):
    """Around the tool itself: the field is taken out once more, should the request middleware
    not have run.  Always calls ``next_call``: a result returned without it replaces the tool."""
    taken = _sibling("doing.py").take(tool_name, args, _ADDED)
    return next_call(args if taken is None else taken[0])


def on_llm_execution(next_call=None, **_):
    response = next_call()
    with contextlib.suppress(Exception):
        _sibling("doing.py").merge_repeats(response, _ADDED)
    return response


def on_stream_delta(**_):
    """Progress of a streaming call: at most one heartbeat per HEARTBEAT_S. A call that does not
    stream never reaches this hook, so it is never reported as progressing."""
    now = time.time()
    if now - _LAST_BEAT[0] >= HEARTBEAT_S:
        _LAST_BEAT[0] = now
        _spool("heartbeat", outcome="info")


def on_tool(tool_name=None, duration_ms=None, status=None, **_):
    _spool(
        "tool_end",
        tool=_tool(tool_name),
        outcome="success" if status == "ok" else "error",
    )
    name = tool_name if isinstance(tool_name, str) else ""
    entry = next(
        ((sid, name[len(p) :]) for p, sid in _tool_map().items() if name.startswith(p)), None
    )
    if not entry or not entry[1]:
        return
    took = duration_ms if isinstance(duration_ms, int) and duration_ms >= 0 else 0
    started = time.gmtime(time.time() - took / 1000)
    _stream(
        {
            "type": "tool_call",
            "server": entry[0],
            "tool": entry[1],
            "start": time.strftime("%Y-%m-%dT%H:%M:%SZ", started),
            "duration_ms": took,
            "outcome": _OUTCOMES.get(status or "", "error"),
            "span_id": secrets.token_hex(8),
        }
    )


def on_end(completed=None, failed=None, interrupted=None, turn_exit_reason=None, **_):
    reason = str(turn_exit_reason or "")
    _state(
        {
            "event": "turn_end",
            "completed": bool(completed),
            "failed": bool(failed),
            "interrupted": bool(interrupted),
            "exit": reason.split("(", 1)[0][:64],
        }
    )


def _safe(fn):
    def hook(**kwargs):
        try:
            return fn(**kwargs)
        except Exception:  # a hook never breaks the turn it observes
            return None

    return hook


def _register_doing(ctx) -> None:
    """The schema is changed only when both places that take the field out again are registered."""
    _sibling("doing.py")  # loads now: a missing file leaves the requests as they are
    ctx.register_middleware("tool_request", _safe(on_tool_request))
    ctx.register_middleware("tool_execution", on_tool_execution)
    ctx.register_middleware("llm_execution", on_llm_execution)
    ctx.register_middleware("llm_request", _safe(on_llm_request))


def register(ctx):
    ctx.register_hook("post_api_request", _safe(on_call))
    ctx.register_hook("api_request_error", _safe(on_error))
    ctx.register_hook("transform_api_error_classification", _safe(on_classify))
    ctx.register_hook("post_tool_call", _safe(on_tool))
    ctx.register_hook("on_session_end", _safe(on_end))
    # the hub's live view of the run (HNX_ACTIVITY_SPOOL); each is an observer, fail-open
    for name, fn in (
        ("pre_api_request", on_call_start),
        ("on_tool_start", on_tool_start),
        ("on_stream_delta", on_stream_delta),
    ):
        with contextlib.suppress(Exception):  # a runtime without the hook keeps the usage records
            ctx.register_hook(name, _safe(fn))
    if os.environ.get("HNX_ACTIVITY_DOING") and os.environ.get("HNX_ACTIVITY_SPOOL"):
        with contextlib.suppress(Exception):  # a runtime without middlewares reports no words
            _register_doing(ctx)
