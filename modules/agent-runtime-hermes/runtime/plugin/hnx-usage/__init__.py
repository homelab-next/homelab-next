# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-usage-plugin
#   kind: job
#   purpose: Inside the agent runtime's own process, append one usage record per model call and per MCP tool call to the run's usage stream.
#   owner: platform
#   trigger: [script:agent-runtime-hermes]
#   inputs: the runtime's hook arguments; HNX_RUN_DIR, HNX_RUNNER_STATE, HNX_MODEL_ROLE and HNX_TOOL_MAP from the runner body
#   outputs: lines appended to $HNX_RUN_DIR/usage.jsonl and to $HNX_RUNNER_STATE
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

Everything comes from the environment the runner body gave the runtime: ``HNX_RUN_DIR``,
``HNX_RUNNER_STATE``, ``HNX_MODEL_ROLE`` and ``HNX_TOOL_MAP``. Without them the hooks do nothing.
A hook never raises into the runtime. Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time

_LOCK = threading.Lock()
_BUDGETS = ("input_tokens", "output_tokens", "cost_usd", "tool_calls")
_OUTCOMES = {"ok": "ok", "error": "error", "blocked": "refused", "cancelled": "error"}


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


def on_error(status_code=None, reason=None, error=None, api_duration=None, **_):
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


#: what the gateway adds to its own ``upstream_rejected`` message: the upstream's error type, code
#: and param, each a short token (modules/gateway, docs/gateway.md). Only text that matches this
#: is kept, so the model's or the upstream's free text never reaches the state file.
_UPSTREAM = re.compile(
    r"upstream rejected the request \(status [0-9]{3}((?:, (?:type|code|param) [A-Za-z0-9_.-]{1,64}){1,3})\)\Z"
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
        if code == "upstream_rejected" and isinstance(message, str)
        else None
    )
    if found:
        event["upstream"] = found.group(1)[2:]
    _state(event)


def on_tool(tool_name=None, duration_ms=None, status=None, **_):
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


def register(ctx):
    ctx.register_hook("post_api_request", _safe(on_call))
    ctx.register_hook("api_request_error", _safe(on_error))
    ctx.register_hook("transform_api_error_classification", _safe(on_classify))
    ctx.register_hook("post_tool_call", _safe(on_tool))
    ctx.register_hook("on_session_end", _safe(on_end))
