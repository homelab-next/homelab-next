# SPDX-License-Identifier: Apache-2.0
"""The one optional ``doing`` argument of an agent's tool calls, without the runtime: what the
usage plugin adds to a request, takes out of a call and spools, what the runner body switches on
and what its sender lets leave the host."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "modules/agent-runtime-hermes/runtime"
PLUGIN = RUNTIME / "plugin" / "hnx-usage"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


activity = _load("hnx_doing_test_activity", PLUGIN / "activity.py")
doing = _load("hnx_doing_test_doing", PLUGIN / "doing.py")
body = _load("hnx_doing_test_body", RUNTIME / "runner_body.py")


def tool(name, props=None, **params):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": "d",
            "parameters": {"type": "object", "properties": props or {}, **params},
        },
    }


class Ctx:
    def __init__(self):
        self.hooks, self.middleware = {}, {}

    def register_hook(self, name, fn):
        self.hooks[name] = fn

    def register_middleware(self, kind, fn):
        self.middleware[kind] = fn


def _plugin(tmp_path, monkeypatch, *, on=True, ctx=None):
    mod = _load("hnx_doing_test_plugin", PLUGIN / "__init__.py")
    monkeypatch.setenv("HNX_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("HNX_ACTIVITY_SPOOL", "1")
    monkeypatch.delenv("HNX_ACTIVITY_DOING", raising=False)
    if on:
        monkeypatch.setenv("HNX_ACTIVITY_DOING", "1")
    ctx = ctx or Ctx()
    mod.register(ctx)
    return mod, ctx


def _ask(ctx, request):
    out = ctx.middleware["llm_request"](request=copy.deepcopy(request))
    return request if out is None else out["request"]


def _call(ctx, name, args, call_id, run=None):
    """One call through the middlewares the way the runtime chains them; returns what the tool got."""
    ids = {"tool_call_id": call_id, "session_id": "s"}
    out = ctx.middleware["tool_request"](tool_name=name, args=copy.deepcopy(args), **ids)
    args = args if out is None else out["args"]
    ctx.hooks["on_tool_start"](tool_name=name, args=args, **ids)
    return ctx.middleware["tool_execution"](
        tool_name=name, args=args, next_call=run or (lambda a: a), **ids
    )


def _spool(tmp_path):
    return [json.loads(x) for x in (tmp_path / activity.SPOOL_FILE).read_text().splitlines()]


REQUEST = {
    "model": "main",
    "messages": [{"role": "user", "content": "hi"}],
    "tools": [
        tool("mcp__lake__query", {"sql": {"type": "string"}}, required=["sql"]),
        tool("mcp__ops__note", {"doing": {"type": "integer"}}),
        tool("mcp__ops__either", anyOf=[{"required": ["a"]}]),
        tool("mcp__ops__free", additionalProperties=True),
        {
            "type": "function",
            "function": {"name": "strict", "strict": True, "parameters": {"type": "object"}},
        },
        {"type": "function", "function": {"name": "bare"}},
    ],
}


def test_an_agent_not_named_has_no_middleware_so_its_requests_are_byte_identical(
    tmp_path, monkeypatch
):
    _, ctx = _plugin(tmp_path, monkeypatch, on=False)
    assert ctx.middleware == {}


def test_the_field_is_added_to_a_copy_and_only_where_the_tool_has_none(tmp_path, monkeypatch):
    mod, ctx = _plugin(tmp_path, monkeypatch)
    before = json.dumps(REQUEST)
    out = _ask(ctx, REQUEST)
    assert json.dumps(REQUEST) == before  # the runtime's own tools are not changed in place
    fns = {t["function"]["name"]: t["function"] for t in out["tools"]}
    assert {"mcp__lake__query", "bare"} == mod._ADDED
    added = fns["mcp__lake__query"]["parameters"]
    assert list(added["properties"]) == ["sql", "doing"] and added["required"] == ["sql"]
    assert added["properties"]["doing"] == {"type": "string", "description": doing.DESCRIPTION}
    for name in ("mcp__ops__note", "mcp__ops__either", "mcp__ops__free", "strict"):
        assert fns[name] == next(
            t["function"] for t in REQUEST["tools"] if t["function"]["name"] == name
        )
    # the same request again is the same bytes (the backend's prompt cache)
    assert json.dumps(_ask(ctx, REQUEST)) == json.dumps(out)
    assert {k: v for k, v in out.items() if k != "tools"} == {
        k: v for k, v in REQUEST.items() if k != "tools"
    }


@pytest.mark.parametrize(
    "args",
    [{"sql": "select 1", "n": [1]}, {}, {"nested": {"doing": "keep"}}],
)
def test_the_tool_gets_the_arguments_it_would_have_had(tmp_path, monkeypatch, args):
    _, ctx = _plugin(tmp_path, monkeypatch)
    _ask(ctx, REQUEST)
    for i, given in enumerate((args, {**args, "doing": "Reading the alerts"})):
        assert _call(ctx, "mcp__lake__query", given, f"c{i}") == args
    assert [r.get("doing") for r in _spool(tmp_path)] == [None, "Reading the alerts"]


def test_a_tools_own_doing_and_arguments_that_are_no_dict_are_left_alone(tmp_path, monkeypatch):
    _, ctx = _plugin(tmp_path, monkeypatch)
    _ask(ctx, REQUEST)
    assert _call(ctx, "mcp__ops__note", {"doing": 7}, "c1") == {"doing": 7}
    for i, odd in enumerate(([1, 2], "text", None)):
        assert ctx.middleware["tool_request"](tool_name="bare", args=odd, tool_call_id="x") is None
        assert ctx.middleware["tool_execution"](tool_name="bare", args=odd, next_call=repr) == repr(
            odd
        ), i


def test_the_field_is_out_even_when_keeping_the_text_or_the_request_middleware_fails(
    tmp_path, monkeypatch
):
    mod, ctx = _plugin(tmp_path, monkeypatch)
    _ask(ctx, REQUEST)

    def boom(_value):
        raise RuntimeError("no")

    monkeypatch.setattr(mod._activity(), "doing_text", boom)
    assert _call(ctx, "mcp__lake__query", {"sql": "x", "doing": "y"}, "c1") == {"sql": "x"}
    monkeypatch.setattr(mod._sibling("doing.py"), "take", lambda *a: boom(a) if not ran else None)
    ran: list = []
    assert ctx.middleware["tool_request"](tool_name="mcp__lake__query", args={"sql": "x"}) is None
    monkeypatch.undo()
    # the request middleware did not run at all: the execution middleware still takes it out
    assert ctx.middleware["tool_execution"](
        tool_name="mcp__lake__query", args={"sql": "x", "doing": "y"}, next_call=lambda a: a
    ) == {"sql": "x"}


def test_a_runtime_that_cannot_take_the_field_out_is_never_given_it(tmp_path, monkeypatch):
    class Older(Ctx):
        def register_middleware(self, kind, fn):
            if kind == "tool_execution":
                raise ValueError("unknown middleware")
            super().register_middleware(kind, fn)

    _, ctx = _plugin(tmp_path, monkeypatch, ctx=Older())
    assert "llm_request" not in ctx.middleware


def test_parallel_calls_keep_their_own_words(tmp_path, monkeypatch):
    mod, ctx = _plugin(tmp_path, monkeypatch)
    _ask(ctx, REQUEST)
    ids = [("s", f"c{i}") for i in range(4)]
    for sid, cid in ids:  # every request middleware first, then the starts in another order
        ctx.middleware["tool_request"](
            tool_name="bare", args={"doing": f"words {cid}"}, tool_call_id=cid, session_id=sid
        )
    for sid, cid in reversed(ids):
        ctx.hooks["on_tool_start"](tool_name=f"tool_{cid}", tool_call_id=cid, session_id=sid)
    assert [(r["tool"], r["doing"]) for r in _spool(tmp_path)] == [
        (f"tool_{c}", f"words {c}") for _, c in reversed(ids)
    ]
    assert mod._PENDING == {}
    # an id used again, by a call that says nothing, gets nothing
    ctx.middleware["tool_request"](tool_name="bare", args={"doing": "old"}, tool_call_id="z")
    ctx.middleware["tool_request"](tool_name="bare", args={}, tool_call_id="z")
    ctx.hooks["on_tool_start"](tool_name="bare", tool_call_id="z")
    assert "doing" not in _spool(tmp_path)[-1]


def test_two_calls_that_differ_only_in_the_words_are_still_a_repeat(tmp_path, monkeypatch):
    _, ctx = _plugin(tmp_path, monkeypatch)
    _ask(ctx, REQUEST)

    def call(name, **args):
        return SimpleNamespace(function=SimpleNamespace(name=name, arguments=json.dumps(args)))

    calls = [
        call("mcp__lake__query", sql="a", doing="one"),
        call("mcp__lake__query", doing="two", sql="a"),
        call("mcp__lake__query", sql="b", doing="three"),
        call("mcp__ops__note", doing=1),
        call("mcp__ops__note", doing=2),
    ]
    reply = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(tool_calls=calls))])
    assert ctx.middleware["llm_execution"](request={}, next_call=lambda: reply) is reply
    raw = [c.function.arguments for c in calls]
    assert raw[1] == raw[0] and len(set(raw)) == 4


@pytest.mark.parametrize(
    ("given", "want"),
    [
        ("  Reading\n the\talerts\x00\x1b[2J ", "Reading the alerts [2J"),
        ("a\u200bb\u202ec\u2028d", "abc d"),
        ("x" * 81, None),  # one blob that cannot be cut at a word
        ("word " * 30, ("word " * 16).strip()),
        ("", None),
        ("   ", None),
        (7, None),
        (None, None),
    ],
)
def test_the_words_are_one_short_line(given, want):
    assert activity.doing_text(given) == want


def test_a_cut_never_leaves_part_of_a_word():
    secret = "ghp_" + "a1B2" * 10
    text = activity.doing_text("Checking the repository with the token that is " + secret)
    assert text == "Checking the repository with the token that is"


def _sender(tmp_path, url, posted):
    return activity.Sender(
        url,
        "tok-" + "d" * 12,
        str(tmp_path),
        {"session_id": "run-1"},
        allow_plain_http=True,
        post=lambda _u, _t, doc, _s: posted.append(doc) or True,
    )


def _two_calls(tmp_path):
    (tmp_path / activity.SPOOL_FILE).write_text(
        "".join(
            json.dumps(r) + "\n"
            for r in (
                {"kind": "tool_start", "tool": "t1", "doing": "first words"},
                {"kind": "tool_start", "tool": "t2"},
                {"kind": "tool_end", "tool": "t1", "doing": "not from a start"},
                {"kind": "tool_start", "tool": "t3", "doing": "third words", "prompt": "p"},
            )
        )
    )


def test_over_https_the_words_are_a_detail_record_of_their_own_call(tmp_path):
    _two_calls(tmp_path)
    posted: list = []
    s = _sender(tmp_path, "https://hub.example.invalid/ingest/agent-activity", posted)
    s.close()
    (doc,) = posted
    by_id = {e["event_id"]: e["tool"] for e in doc["summary"]}
    assert [(by_id[d["event_id"]], d["doing"]) for d in doc["detail"]] == [
        ("t1", "first words"),
        ("t3", "third words"),
    ]
    assert all(set(d) == {"event_id", "session_id", "time", "doing"} for d in doc["detail"])
    assert "words" not in json.dumps(doc["summary"]) and s.doing_withheld == 0


def test_over_plain_http_the_words_never_leave_and_are_counted(tmp_path):
    _two_calls(tmp_path)
    posted: list = []
    s = _sender(tmp_path, "http://hub.example.invalid/ingest/agent-activity", posted)
    s.close()
    (doc,) = posted
    assert set(doc) == {"summary"} and "words" not in json.dumps(doc)
    assert s.doing_withheld == 2 and s.sent == 4


def test_a_run_without_words_sends_no_detail(tmp_path):
    (tmp_path / activity.SPOOL_FILE).write_text(json.dumps({"kind": "tool_start"}) + "\n")
    posted: list = []
    _sender(tmp_path, "https://hub.example.invalid/ingest/agent-activity", posted).close()
    assert set(posted[0]) == {"summary"}


@pytest.mark.parametrize(
    ("agents", "on"),
    [
        (None, False),
        ("", False),
        ("other", False),
        ("triage-two", False),
        ("other, triage", True),
    ],
)
def test_the_body_switches_it_on_by_the_agents_key(agents, on):
    assert body.doing_on(agents, {"agent_key": "triage"}) is on
    assert body.doing_on(agents, {}) is False
