# SPDX-License-Identifier: Apache-2.0
"""Agent activity collectors: the Claude Code hook, the spool, the Agentmetry trail, and the
agent-activity source on the hub's main page."""

from __future__ import annotations

import builtins
import http.server
import json
import threading

import pytest
from agent_helpers import FAKE_BEARER, load_hook, summary
from status_helpers import T0

from homelabnext.status import CollectContext, Scheduler, SourceSpec
from homelabnext.status.agents import ActivityStore, map_agentmetry, summary_problems
from homelabnext.status.agents.model import detail_problems
from homelabnext.status.agents.sources import drain_agentmetry, drain_spool
from homelabnext.status.serve import LOOPBACK

hook = load_hook()
BASE = {"session_id": "6b1f0c2e-4d7a", "cwd": "/home/someone/work/homelab-next"}


def _map(event: str, **kw):
    return hook.map_event({**BASE, "hook_event_name": event, **kw}, host="devbox.lab", now=T0)


# ---------------------------------------------------------------- the Claude Code hook
@pytest.mark.parametrize(
    "event, extra, kind, outcome, detail_keys",
    [
        ("SessionStart", {"source": "startup", "model": "example-model-large"}, "session_start", "info", None),
        ("SessionEnd", {"reason": "exit"}, "session_end", "info", None),
        ("UserPromptSubmit", {"prompt": "fix the tests"}, "prompt", "info", {"prompt"}),
        ("PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "make check"}}, "tool_start", None, {"tool_input", "command"}),
        ("PostToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": {"stdout": "a b", "exit_code": 0}}, "tool_end", "success", {"tool_input", "command", "tool_output"}),
        ("PostToolUse", {"tool_name": "Bash", "tool_input": {"command": "false"}, "tool_response": {"stderr": "boom", "exit_code": 1}}, "tool_end", "error", {"tool_input", "command", "error"}),
        ("PermissionRequest", {"tool_name": "Bash", "tool_input": {"command": "rm -r build"}}, "approval_request", "pending", {"approval"}),
        ("Notification", {"message": "Claude needs your permission to use Bash"}, "approval_request", "pending", {"approval"}),
        ("Notification", {"message": "Claude is waiting for your input"}, "notification", "info", None),
        ("Stop", {"stop_hook_active": False}, "stop", None, None),
        ("SubagentStop", {"stop_hook_active": False}, "subagent_stop", None, None),
    ],
)  # fmt: skip
def test_hook_maps_each_event_type_to_both_tiers(event, extra, kind, outcome, detail_keys):
    summary_doc, detail_doc = _map(event, **extra)
    assert summary_problems(summary_doc) == []
    assert summary_doc["kind"] == kind and summary_doc.get("outcome") == outcome
    assert (summary_doc["host"], summary_doc["project"]) == ("devbox", "homelab-next")
    if detail_keys is None:
        assert detail_doc is None and "has_detail" not in summary_doc
    else:
        assert detail_problems(detail_doc) == []
        assert set(detail_doc) - {"event_id", "session_id", "time"} == detail_keys
        assert detail_doc["event_id"] == summary_doc["event_id"] and summary_doc["has_detail"]
    if event == "SessionStart":
        assert summary_doc["model"] == "example-model-large"


def test_hook_ignores_what_it_does_not_know():
    assert _map("SomethingNew") is None
    assert hook.map_event({"hook_event_name": "Stop"}, now=T0) is None  # no session
    assert hook.decode_stdin(b"not json") == {}
    assert hook.decode_stdin('{"a": 1}'.encode("utf-16")) == {"a": 1}
    assert hook.decode_stdin(b'\xef\xbb\xbf{"a": 2}') == {"a": 2}


def test_hook_spools_redacted_and_prints_nothing(tmp_path, capsys):
    spool = tmp_path / "spool"
    raw = json.dumps(
        {**BASE, "hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": f"curl -H 'Authorization: Bearer {FAKE_BEARER}' x"}}
    ).encode()  # fmt: skip
    assert hook.main(["--spool", str(spool)], stdin=raw, env={}, clock=lambda: T0) == 0
    (f,) = spool.glob("*.json")
    assert FAKE_BEARER not in f.read_text() and "[REDACTED:token:1]" in f.read_text()
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    assert capsys.readouterr().out == ""  # nothing fed back into the agent's context


def test_hook_spools_no_detail_when_the_screener_is_missing(tmp_path, monkeypatch):
    real = builtins.__import__

    def no_screen(name, *a, **kw):
        if name == "homelabnext.agent.screen":
            raise ImportError(name)
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_screen)
    raw = json.dumps({**BASE, "hook_event_name": "UserPromptSubmit", "prompt": "p"}).encode()
    hook.main(["--spool", str(tmp_path)], stdin=raw, env={}, clock=lambda: T0)
    rec = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert rec["detail"] is None and "has_detail" not in rec["summary"]


def test_hook_posts_with_the_token_from_the_environment(monkeypatch):
    sent = []
    monkeypatch.setattr(hook, "post", lambda url, token, rec, **kw: sent.append((url, token, rec)))
    raw = json.dumps({**BASE, "hook_event_name": "UserPromptSubmit", "prompt": "p"}).encode()
    url = "https://status.example.invalid/ingest/agent-activity"
    env = {"HNX_STATUS_INGEST_TOKEN": "fake-token", "CLAUDE_CODE_REMOTE": "true"}
    assert hook.main(["--post", url], stdin=raw, env=env, clock=lambda: T0) == 0
    ((u, tok, rec),) = sent
    assert (u, tok) == (url, "fake-token") and rec["summary"]["surface"] == "cloud"
    assert rec["detail"]["prompt"] == "p"
    sent.clear()
    hook.main(["--post", url, "--no-detail"], stdin=raw, env=env, clock=lambda: T0)
    assert sent[0][2]["detail"] is None
    assert "has_detail" not in sent[0][2]["summary"]  # regression: it said True with no detail
    sent.clear()
    hook.main(["--post", url], stdin=raw, env={}, clock=lambda: T0)  # no token: nothing sent
    assert sent == []


def _servers():
    """A hub that answers every POST with a 302 to a second loopback origin, which records what
    it is sent."""
    seen: list[tuple[str, str | None]] = []

    class Other(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append((self.command, self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET

    other = http.server.HTTPServer((LOOPBACK, 0), Other)

    class Hub(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(("hub", self.headers.get("Authorization")))
            self.send_response(302)
            self.send_header("Location", f"http://{LOOPBACK}:{other.server_port}/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

    hub = http.server.HTTPServer((LOOPBACK, 0), Hub)
    for srv in (hub, other):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return hub, other, seen


def test_hook_never_follows_a_redirect_with_its_token():
    """urllib follows a 302 on a POST and copies Authorization to the new host; the hook refuses
    every redirect, so the token reaches the hub it was given and nothing else."""
    hub, other, seen = _servers()
    try:
        raw = json.dumps({**BASE, "hook_event_name": "SessionStart"}).encode()
        url = f"http://{LOOPBACK}:{hub.server_port}/ingest/agent-activity"
        env = {"HNX_STATUS_INGEST_TOKEN": FAKE_BEARER}
        assert (
            hook.main(
                ["--post", url, "--allow-loopback-http"], stdin=raw, env=env, clock=lambda: T0
            )
            == 0
        )
        assert seen == [("hub", f"Bearer {FAKE_BEARER}")]
    finally:
        for srv in (hub, other):
            srv.shutdown()
            srv.server_close()


def test_hook_never_sends_plain_http_through_an_environment_proxy(monkeypatch):
    """With http_proxy set and no no_proxy, urllib would hand a loopback POST, bearer token and
    all, to the proxy in cleartext; the hook goes direct."""
    seen: list[tuple[str, str | None]] = []

    def server(name):
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                seen.append((name, self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        return http.server.HTTPServer((LOOPBACK, 0), H)

    hub, proxy = server("hub"), server("proxy")
    for srv in (hub, proxy):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for k in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.delenv(k, raising=False)
        for k in ("http_proxy", "HTTP_PROXY"):
            monkeypatch.setenv(k, f"http://{LOOPBACK}:{proxy.server_port}")
        raw = json.dumps({**BASE, "hook_event_name": "SessionStart"}).encode()
        url = f"http://{LOOPBACK}:{hub.server_port}/ingest/agent-activity"
        env = {"HNX_STATUS_INGEST_TOKEN": FAKE_BEARER}
        assert (
            hook.main(
                ["--post", url, "--allow-loopback-http"], stdin=raw, env=env, clock=lambda: T0
            )
            == 0
        )
        assert seen == [("hub", f"Bearer {FAKE_BEARER}")]
    finally:
        for srv in (hub, proxy):
            srv.shutdown()
            srv.server_close()


@pytest.mark.parametrize(
    "url, ok, ok_with_flag",
    [
        ("https://status.example.invalid/ingest/agent-activity", True, True),
        # plain http is off unless asked for, and then only to a literal loopback address
        ("http://127.0.0.1:8080/ingest/agent-activity", False, True),  # no-raw-endpoint: allow loopback form under test
        ("http://[::1]:8080/ingest/agent-activity", False, True),  # no-raw-endpoint: allow loopback form under test
        ("http://localhost:8080/ingest/agent-activity", False, False),  # no-raw-endpoint: allow loopback name under test
        ("http://status.example.invalid/ingest/agent-activity", False, False),
        ("http://192.0.2.10/ingest/agent-activity", False, False),  # no-raw-endpoint: allow RFC 5737 address, never contacted
        ("ftp://status.example.invalid/ingest", False, False),
        ("https://user@status.example.invalid/ingest/agent-activity", False, False),
    ],
)  # fmt: skip
def test_hook_sends_its_token_only_over_https_or_to_loopback_when_asked(url, ok, ok_with_flag):
    """B-F17: plain http is refused by default (a local user can squat a loopback port, and
    ``localhost`` may resolve to ``::1``); ``--allow-loopback-http`` allows a literal loopback IP."""
    assert (hook.post_url_problem(url) is None) is ok
    assert (hook.post_url_problem(url, allow_loopback_http=True) is None) is ok_with_flag
    if not ok:
        with pytest.raises(ValueError):  # refused before any connection is made
            hook.post(url, FAKE_BEARER, {"summary": {"kind": "stop"}})


def test_hook_refuses_plain_http_without_the_flag_and_sends_nothing():
    hub, other, seen = _servers()
    try:
        raw = json.dumps({**BASE, "hook_event_name": "SessionStart"}).encode()
        url = f"http://{LOOPBACK}:{hub.server_port}/ingest/agent-activity"
        env = {"HNX_STATUS_INGEST_TOKEN": FAKE_BEARER}
        assert hook.main(["--post", url], stdin=raw, env=env, clock=lambda: T0) == 0
        assert seen == []  # the squatter on the port got neither the token nor the record
    finally:
        for srv in (hub, other):
            srv.shutdown()
            srv.server_close()


def test_hook_redacts_the_detail_before_posting_it(monkeypatch):
    """B-F17: --post used to send the detail raw (the hub screens, the client did not)."""
    sent = []
    monkeypatch.setattr(hook, "post", lambda url, token, rec, **kw: sent.append(rec))
    raw = json.dumps({**BASE, "hook_event_name": "PreToolUse", "tool_name": "Bash",
                      "tool_input": {"command": f"curl -H 'Authorization: Bearer {FAKE_BEARER}' x"}}).encode()  # fmt: skip
    env = {"HNX_STATUS_INGEST_TOKEN": "t"}
    hook.main(["--post", "https://status.example.invalid/i"], stdin=raw, env=env, clock=lambda: T0)
    assert FAKE_BEARER not in json.dumps(sent) and "[REDACTED:token:1]" in json.dumps(sent)


def _screened(event, **kw):
    sc = hook._screener()
    return hook.map_event(
        {**BASE, "hook_event_name": event, **kw}, host="devbox.lab", now=T0, screen=sc
    )[1]


PW = "pass" + "word"  # built here so the leak scan does not read the test values as real


@pytest.mark.parametrize(
    "tool_input, secret",
    [
        ({"command": 'export DB_PASSWORD="hunter2hunter2" && run'}, "hunter2hunter2"),
        ({"content": 'API_SECRET="correct horse battery"'}, "correct horse battery"),
        ({"content": PW + ': "s3cr3t-value-here"'}, "s3cr3t-value-here"),
        ({"content": '{"' + PW + '": "jsonjsonjson1"}'}, "jsonjsonjson1"),
    ],
)  # fmt: skip
def test_hook_screens_a_quoted_secret_inside_json_encoded_tool_input(tool_input, secret):
    """B-F4: tool_input was JSON-encoded before screening, so every ``"`` became ``\\"`` and the
    quoted-value rule missed it; the raw ``command`` field was redacted but ``tool_input`` was not."""
    d = _screened("PreToolUse", tool_name="Bash", tool_input=tool_input)
    assert secret not in json.dumps(d), d
    d = _screened(
        "PostToolUse", tool_name="Read", tool_input={}, tool_response={"file": tool_input}
    )
    assert secret not in json.dumps(d), d


def test_the_screener_reads_an_escaped_quote():
    """B-F4: text that is already JSON-encoded (a string inside a string) is still redacted."""
    from homelabnext.agent.screen import Screener

    sc = Screener(types=("secret",))
    for text in (
        r"DB_PASSWORD=\"hunter2hunter2\"",
        r"{\"" + PW + r"\": \"hunter2hunter2\"}",
        PW + r": \"hunter2hunter2\"",
    ):
        out = sc.screen(text)[0]
        assert "hunter2hunter2" not in out, (text, out)
    assert sc.screen("DB_" + PW.upper() + '="plainquoted1"')[0].count("REDACTED") == 1


def test_hook_screens_the_whole_field_before_cutting_it():
    """B-F20: a token that starts just before MAX_FIELD was cut in half first, so no rule matched."""
    token = "ghp_" + "A1b2C3d4" * 5  # 44 characters
    pad = "x" * (hook.MAX_FIELD - 30)
    d = _screened("UserPromptSubmit", prompt=f"{pad} {token} tail")
    assert d["prompt"].count("ghp_") == 0 and "REDACTED" in d["prompt"], d["prompt"][-80:]
    assert len(d["prompt"]) <= hook.MAX_FIELD


def test_hook_never_fails_the_agent(monkeypatch):
    def boom(*a, **kw):
        raise OSError("hub unreachable")

    monkeypatch.setattr(hook, "post", boom)
    raw = json.dumps({**BASE, "hook_event_name": "Stop"}).encode()
    env = {"HNX_STATUS_INGEST_TOKEN": "fake-token"}
    assert hook.main(["--post", "https://x.invalid/"], stdin=raw, env=env, clock=lambda: T0) == 0
    assert hook.main([], stdin=raw, env=env, clock=lambda: T0) == 0  # usage error, still 0


# ---------------------------------------------------------------- the spool and the hub
def test_spool_drains_and_rejects(tmp_path, clock):
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    spool = tmp_path / "spool"
    raw = json.dumps({**BASE, "hook_event_name": "UserPromptSubmit", "prompt": "hello"}).encode()
    hook.main(["--spool", str(spool)], stdin=raw, env={}, clock=clock)
    (spool / "bad.json").write_text('{"summary": {"event_id": "x"}}')
    assert drain_spool(store, spool, "agent-spool") == (1, 1)
    assert list(spool.glob("*.json")) == [] and (spool / "rejected" / "bad.json").exists()
    (ev,) = store.events()
    assert store.detail(ev["event_id"])["prompt"] == "hello"


def _spec(builtin: str, file: str | None = None) -> SourceSpec:
    return SourceSpec(
        id=f"src-{builtin}", kind="agent-activity", service="status-hub",
        capability="status-hub", interval_s=30, what="agent activity", file=file,
        timeout_s=5, mapping={"builtin": builtin, "module": "agents"},
    )  # fmt: skip


def test_agent_source_puts_stuck_and_errored_sessions_on_the_main_page(
    tmp_path, clock, make_hub, registry
):
    from status_helpers import VIEWS

    from homelabnext.status import build_status, load_views

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    spec = _spec("agent-push")
    store.add(
        [
            summary(1, session="ok", kind="tool_start", outcome=None),
            summary(1, session="bad", outcome="error"),
            summary(1, session="slow", kind="tool_start", outcome=None, t=T0 - 3600),
            summary(1, session="human", kind="stop", outcome=None, t=T0 - 3600),
        ],
        via="push:cloud",
    )
    store.add([summary(1, session="local", outcome="error")], via="agent-spool")  # not pushed
    hub = make_hub([spec])
    ctx = CollectContext(clock=clock, root=tmp_path, activity=store)
    for r in Scheduler().run([spec], ctx):
        hub.record(r)
    items = {o["item"]: o for o in hub.observations()}
    assert items["session:bad"]["state"] == "fail" and items["session:slow"]["state"] == "warn"
    assert "stuck: no event for 1h" in items["session:slow"]["summary"]
    assert "session:ok" not in items and "session:human" not in items
    assert "session:local" not in items  # each source reports the sessions it fed
    assert (items["working"]["value"], items["waiting"]["value"]) == (1, 1)
    doc = build_status(hub.snapshot(), load_views(VIEWS), registry, [spec])
    attention = [r["item"] for r in doc["views"]["overview"]["attention"]]
    assert attention == ["session:bad", "session:slow"]  # fail first
    live = {r["item"] for r in doc["views"]["overview"]["live"]}
    assert live == {"working", "waiting"}


def test_agent_source_without_a_store_is_an_error_for_itself(tmp_path, clock):
    (res,) = Scheduler().run([_spec("agent-push")], CollectContext(clock=clock, root=tmp_path))
    assert not res.ok and "no activity store" in res.error


# ---------------------------------------------------------------- Agentmetry
map_trail_event = map_agentmetry  # the slot: whichever trail feeds the hub
drain_trail = drain_agentmetry
AM_TOOL = {
    "schema_version": "1.1.0",
    "event_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
    "session_id": "sess-abc",
    "correlation_id": "thread-8892",
    "timestamp_utc": "2026-07-12T09:14:22.041+00:00",
    "host_id": "dev-laptop",
    "action": {"type": "tool_called", "outcome": "denied", "reason": "dlp:rule-1"},
    "agent": {"name": "agentmetry", "skill_id": "customer_reply"},
    "tool": {"name": "read_file", "qualified": "files.read_file", "input_hash": "e3b0"},
    "model": {"id": "example-model-small", "provider": "example"},
    "source": {"tier": "external", "app": "cursor", "adapter": "cursor_hook"},
}


@pytest.mark.parametrize(
    "atype, outcome, kind, ours",
    [
        ("session_start", "success", "session_start", "success"),
        ("session_end", "error", "session_end", "error"),
        ("approval_request", "pending", "approval_request", "pending"),
        ("approval_response", "success", "approval_response", "approved"),
        ("approval_response", "denied", "approval_response", "denied"),
        ("tool_called", "denied", "tool_end", "denied"),
        ("tool_failed", "error", "tool_end", "error"),
        ("detection", "critical", "notification", "info"),
    ],
)
def test_agentmetry_canonical_events_map_to_ours(atype, outcome, kind, ours):
    ev = {**AM_TOOL, "action": {"type": atype, "outcome": outcome}}
    out = map_trail_event(ev)
    assert summary_problems(out) == [] and (out["kind"], out["outcome"]) == (kind, ours)


def test_agentmetry_fields_and_what_is_skipped():
    out = map_agentmetry(AM_TOOL)
    assert out == {
        "event_id": "am-f47ac10b-58cc-4372-a567-0e02b2c3d479",
        "session_id": "sess-abc",
        "parent_session_id": "thread-8892",
        "runtime": "cursor",
        "surface": "local",
        "time": "2026-07-12T09:14:22Z",
        "kind": "tool_end",
        "outcome": "denied",
        "host": "dev-laptop",
        "model": "example-model-small",
        "agent": "customer_reply",
        "tool": "files.read_file",
    }
    assert map_agentmetry({**AM_TOOL, "action": {"type": "config_change"}}) is None
    assert map_agentmetry({**AM_TOOL, "timestamp_utc": "yesterday"}) is None
    native = {k: v for k, v in AM_TOOL.items() if k != "source"}
    assert map_agentmetry(native)["runtime"] == "agentmetry"


def test_agentmetry_trail_is_read_from_its_offset(tmp_path, clock):
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    trail = tmp_path / "audit-forward.jsonl"
    lines = [
        json.dumps({**AM_TOOL, "event_id": f"e-{i}", "timestamp_utc": "2026-09-21T13:00:00Z"})
        for i in range(3)
    ]
    trail.write_text("\n".join(lines[:2]) + "\n" + lines[2][:20])  # a half-written last line
    assert drain_agentmetry(store, trail, "am") == (2, 0)
    trail.write_text("\n".join(lines) + "\n" + "garbage\n")
    assert drain_agentmetry(store, trail, "am") == (1, 1)
    assert len(store.events()) == 3
    trail.write_text(lines[0] + "\n")  # rotated: shorter than the offset, read from the start
    assert drain_agentmetry(store, trail, "am") == (1, 0)  # a duplicate, counted as read
    assert len(store.events()) == 3


def _am_lines(prefix: str, n: int) -> list[str]:
    return [
        json.dumps(
            {**AM_TOOL, "event_id": f"{prefix}-{i}", "timestamp_utc": "2026-09-21T13:00:00Z"}
        )
        for i in range(n)
    ]


def test_a_rotated_trail_that_grew_past_the_offset_is_read_from_the_start(tmp_path, clock):
    """Regression: rotation was detected only when the new file was shorter than the old offset;
    one that had already grown past it was read from the middle (a torn line, lost events)."""
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    trail = tmp_path / "audit-forward.jsonl"
    trail.write_text("\n".join(_am_lines("old", 2)) + "\n")
    assert drain_agentmetry(store, trail, "am") == (2, 0)
    rotated = tmp_path / "next.jsonl"  # a new file (new inode) renamed into place
    rotated.write_text("\n".join(_am_lines("new", 6)) + "\n")
    rotated.replace(trail)
    assert drain_agentmetry(store, trail, "am") == (6, 0)
    trail.write_text("\n".join(_am_lines("cut", 8)) + "\n")  # truncated in place, then regrown
    assert drain_agentmetry(store, trail, "am") == (8, 0)
    assert len(store.events()) == 16
    assert drain_agentmetry(store, trail, "am") == (0, 0)


def test_a_line_longer_than_one_read_is_skipped_once(tmp_path, clock, monkeypatch):
    """Regression: a line longer than MAX_TRAIL_READ never advanced the offset (stuck forever)."""
    from homelabnext.status.agents import sources

    monkeypatch.setattr(sources, "MAX_TRAIL_READ", 1024)
    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    trail = tmp_path / "audit-forward.jsonl"
    good = _am_lines("ok", 1)[0]
    assert len(good) < 1024
    trail.write_text("x" * 2500 + "\n" + good + "\n")
    got = [drain_agentmetry(store, trail, "am") for _ in range(5)]
    assert sum(b for _, b in got) == 1  # reported once, not every poll
    assert sum(o for o, _ in got) == 1 and len(store.events()) == 1


@pytest.mark.perf
def test_a_large_trail_drains_in_one_batch(tmp_path, clock):
    """Regression: one store.add (two connections, a commit, a purge) per event; 2,000 events
    must drain in one quick pass and advance the offset to the end."""
    import time as _time

    store = ActivityStore(tmp_path / "activity.db", clock=clock)
    trail = tmp_path / "audit-forward.jsonl"
    trail.write_text("\n".join(_am_lines("bulk", 2000)) + "\n")
    t0 = _time.perf_counter()
    assert drain_trail(store, trail, "am") == (2000, 0)
    assert _time.perf_counter() - t0 < 5
    assert len(store.events(limit=None)) == 2000
    assert drain_agentmetry(store, trail, "am") == (0, 0)  # the offset is at the end


@pytest.mark.parametrize("bad", [None, "", " e-1", "e-1\n", "e 1", "-e", "x" * 126, 42, "e\ud800"])
def test_a_trail_event_with_a_missing_or_malformed_id_is_kept_under_a_made_one(bad, caplog):
    out = map_trail_event({**AM_TOOL, "event_id": bad})
    assert out["event_id"].startswith("am-x-") and summary_problems(out) == []
    assert "made" in caplog.text
    assert map_trail_event({**AM_TOOL, "event_id": bad}) == out
    other = map_trail_event({**AM_TOOL, "event_id": bad, "host_id": "another-host"})
    assert other["event_id"] != out["event_id"]


@pytest.mark.parametrize("bad", [None, "", "a b", " s ", "s" * 129, "s\udcff", 7])
def test_a_denial_without_a_usable_session_is_kept(bad):
    ev = {
        **AM_TOOL,
        "session_id": bad,
        "correlation_id": None,
        "action": {"type": "tool_called", "outcome": "denied"},
    }
    out = map_trail_event(ev)
    assert out["outcome"] == "denied" and out["session_id"].startswith("x-")
    assert summary_problems(out) == []


def test_a_trail_line_with_a_byte_that_is_not_utf8_is_read(tmp_path, clock):
    trail = tmp_path / "trail.jsonl"
    line = json.dumps({**AM_TOOL, "note": "MARK"}).encode().replace(b"MARK", b"\xff")
    trail.write_bytes(line + b"\n")
    store = ActivityStore(tmp_path / "a.db", clock=clock)
    assert drain_trail(store, trail, "am") == (1, 0)


def test_the_longest_trail_event_id_is_kept_whole():
    assert map_trail_event({**AM_TOOL, "event_id": "x" * 125})["event_id"] == "am-" + "x" * 125
