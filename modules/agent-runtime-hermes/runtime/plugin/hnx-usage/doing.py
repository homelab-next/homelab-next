# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-doing
#   kind: job
#   purpose: Give the tool schemas a model sees one optional argument, what the call is for in its own words, and take it out again before anything runs or judges the call.
#   owner: platform
#   trigger: [script:agent-runtime-hermes-usage-plugin]
#   inputs: a model request's tool schemas and a call's arguments, handed over by the usage plugin
#   outputs: changed copies of both, and the words, returned to the plugin; nothing on stdout
#   exit:
#     "0": not run as a program; the usage plugin imports it
"""One optional argument, :data:`FIELD`, in the tool schemas the model sees: what it is doing with
the call, in its own words.  Pure functions; the plugin (``__init__``) registers them as the
runtime's request middlewares, only for an agent the deploy named.

- :func:`add_field` adds the property to a *copy* of the request's tools.  A tool with an argument
  of that name, or whose schema does not say which arguments it takes, is left alone, and only the
  names it added the field to are ever touched again.
- :func:`take` removes it from a call's arguments before anything runs or judges them.
- :func:`merge_repeats` keeps the runtime's duplicate-call guard working: two calls of one reply
  that differ only in the field get the first one's argument text, so the guard sees a repeat.

The conversation the runtime keeps still holds the field on the model's own earlier calls: the next
request then repeats what the model produced (the backend's prompt cache stays valid) and the model
sees itself using the argument it is asked for.

Standard library only.
"""

from __future__ import annotations

import json
from typing import Any

FIELD = "doing"
DESCRIPTION = (
    "Give this with every call: what you are doing with this call, in plain words, at most 80 "
    "characters. No values from what you read. If it is about one alert, name that alert exactly."
)
#: schema keywords that can declare arguments somewhere other than ``properties``
_ELSEWHERE = ("anyOf", "oneOf", "allOf", "$ref", "patternProperties")


def _with_field(tool: Any) -> tuple[Any, str | None]:
    """``(the tool with the field, its name)``, or ``(the tool as it was, None)``."""
    fn = tool.get("function") if isinstance(tool, dict) else None
    if not isinstance(fn, dict) or not isinstance(fn.get("name"), str) or fn.get("strict"):
        return tool, None
    params = fn.get("parameters")
    if params is None:
        params = {"type": "object", "properties": {}}
    if not isinstance(params, dict) or params.get("type", "object") != "object":
        return tool, None
    props = params.get("properties", {})
    free = params.get("additionalProperties")  # a tool that takes any argument may take this one
    if not isinstance(props, dict) or FIELD in props or any(k in params for k in _ELSEWHERE):
        return tool, None
    if free is True or isinstance(free, dict):
        return tool, None
    props = {**props, FIELD: {"type": "string", "description": DESCRIPTION}}
    params = {**params, "type": "object", "properties": props}
    return {**tool, "function": {**fn, "parameters": params}}, fn["name"]


def add_field(request: Any, added: set[str]) -> dict[str, Any] | None:
    """A copy of ``request`` whose tools take the field, or None when there is nothing to change.
    ``added`` gets the names of the tools that now have it; every other name is taken out."""
    tools = request.get("tools") if isinstance(request, dict) else None
    if not isinstance(tools, list):
        return None
    out, changed = [], False
    for tool in tools:
        new, name = _with_field(tool)
        out.append(new)
        if name is None:
            fn = tool.get("function") if isinstance(tool, dict) else None
            if isinstance(fn, dict):
                added.discard(fn.get("name"))
        else:
            added.add(name)
            changed = True
    return {**request, "tools": out} if changed else None


def take(tool_name: Any, args: Any, added: set[str]) -> tuple[dict[str, Any], Any] | None:
    """``(the arguments without the field, its value)``, or None when this call has none of ours."""
    if not isinstance(args, dict) or tool_name not in added or FIELD not in args:
        return None
    return {k: v for k, v in args.items() if k != FIELD}, args[FIELD]


def merge_repeats(response: Any, added: set[str]) -> None:
    """In one reply's tool calls, give a call that repeats an earlier one but for the field the
    earlier one's argument text (changed in place)."""
    seen: dict[tuple[str, str], str] = {}
    for choice in getattr(response, "choices", None) or ():
        for call in getattr(choice.message, "tool_calls", None) or ():
            name, raw = call.function.name, call.function.arguments
            if name not in added:
                continue
            try:
                args = json.loads(raw)
                args.pop(FIELD, None)
                key = (name, json.dumps(args, sort_keys=True))
            except (TypeError, ValueError, AttributeError):
                continue
            if key in seen:
                call.function.arguments = seen[key]
            else:
                seen[key] = raw
