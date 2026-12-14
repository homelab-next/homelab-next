# SPDX-License-Identifier: Apache-2.0
"""The Hermes Agent provider of the agent-runtime slot (ADR-0051 decision 11), without the
runtime: what the runner body renders and refuses, how it turns typed signals into the ``end``
record, what the usage plugin writes, and that the manifest, the pin, the target and the code
agree. The runtime itself is held to the contract by tools/agent_runtime_hermes.py (CI's
agent-runtime-hermes job), which fetches it by hash."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.schema_registry import validator

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "agent-runtime-hermes"
RUNTIME = MODULE / "runtime"
TRACE = "00-" + "ab" * 16 + "-" + "cd" * 8 + "-01"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


body = _load("hnx_provider_runner_body", RUNTIME / "runner_body.py")
adapter = _load(
    "hnx_provider_adapter",
    MODULE / "python" / "hnx_modules" / "agent_runtime_hermes" / "agent_runtime.py",
)


def spec(servers=(), **extra):
    return {
        "spec_version": "1.0",
        "run_id": "0" * 31 + "1",
        "agent_key": "triage",
        "lane": "real",
        "prompt": {"credential": "prompt"},
        "toolsets": [],
        "servers": list(servers),
        "target": {
            "gateway_url": "http://gateway.example.internal",
            "model_role": "main",
            "cloud": False,
        },
        "limits": {"timeout_s": 60, "stall_timeout_s": 0, "max_turns": 7, "liveness": "progress"},
        "gateway_tag": "hnx:t1",
        "trace": TRACE,
        "credentials": {"gateway_key": "gateway-key"},
        **extra,
    }


GRANTS = {
    "lake": {
        "kind": "lake",
        "transport": "http",
        "locality": "local",
        "url": "http://lake.example.internal/",
    },
    "web": {
        "kind": "web",
        "transport": "http",
        "locality": "remote",
        "url": "http://web.example.internal/",
    },
    "notes": {
        "kind": "notes",
        "transport": "stdio",
        "locality": "local",
        "command": "/usr/bin/notes",
        "args": ["--serve"],
    },
}


def render(servers=("lake", "web", "notes"), **kw):
    kw.setdefault("plugin", True)
    kw.setdefault("run_token", True)
    return body.render_config(spec(servers), GRANTS, "http://gateway.example.internal", **kw)


# ------------------------------------------------------------------------------ the config
def test_the_only_model_endpoint_is_the_pinned_gateway_and_the_config_holds_no_secret():
    cfg = render()
    assert cfg["model"]["provider"] == "custom"
    assert cfg["model"]["base_url"] == "http://gateway.example.internal/v1"
    assert cfg["model"]["default"] == "main"
    assert cfg["model"]["key_env"] == "HNX_GATEWAY_KEY"
    assert cfg["fallback_providers"] == []
    headers = cfg["model"]["extra_headers"]
    assert headers == {
        "X-HNX-Tag": "hnx:t1",
        "traceparent": TRACE,
        "X-HNX-Run-Token": "${HNX_RUN_TOKEN}",
    }
    assert "X-HNX-Run-Token" not in render(run_token=False)["model"]["extra_headers"]


def test_the_model_call_is_streamed_and_stalls_on_no_chunk_not_on_a_wall_clock():
    # the gateway's dotted name made the runtime treat it as a cloud endpoint (150s); explicit wins.
    # A non-streamed call can only be guarded by a wall clock, which cancelled 49 long reasoner turns.
    cfg = render()
    assert cfg["model"]["streaming"] is True
    custom = cfg["providers"]["custom"]
    assert custom["stale_timeout_seconds"] == body.STALL_S == 180  # no chunk for this long
    assert custom["request_timeout_seconds"] >= 2 * custom["stale_timeout_seconds"]
    assert custom["request_timeout_seconds"] >= body.GATEWAY_TIMEOUT_S >= 900
    assert cfg["model"]["provider"] == "custom"
    # the window is the deploy's, and the socket bound stays behind it
    slow = render(stall_s=600)["providers"]["custom"]
    assert slow["stale_timeout_seconds"] == 600
    assert slow["request_timeout_seconds"] >= 1200
    # no wall-clock cap on a streaming reply is switched on
    assert "stream_max_lifetime" not in cfg["agent"]


def test_the_context_length_is_always_set_so_the_runtime_never_probes_the_gateway():
    assert render()["model"]["context_length"] == body.CONTEXT_LENGTH
    assert render(context_length=8192)["model"]["context_length"] == 8192


def test_only_the_specs_servers_and_the_trace_only_to_a_local_one():
    servers = render()["mcp_servers"]
    assert set(servers) == {"lake", "web", "notes"}
    assert servers["lake"]["call_meta"] == {"traceparent": TRACE}
    assert servers["notes"]["call_meta"] == {"traceparent": TRACE}
    assert "call_meta" not in servers["web"]
    assert servers["notes"]["command"] == "/usr/bin/notes"
    assert servers["notes"]["args"] == ["--serve"]
    for cfg in servers.values():
        assert cfg["sampling"] == {"enabled": False}
        assert cfg["elicitation"] == {"enabled": False}
    assert set(render(servers=("lake",))["mcp_servers"]) == {"lake"}
    assert render(servers=())["mcp_servers"] == {}
    assert render(servers=())["platform_toolsets"] == {"cli": ["no_mcp"]}


def test_reasoning_effort_is_the_deploys_and_left_out_when_not_named():
    assert "reasoning_effort" not in render()["agent"]
    assert render(reasoning_effort="low")["agent"]["reasoning_effort"] == "low"
    assert set(body.REASONING_EFFORTS) >= {"low", "high", "xhigh"}


def test_an_unknown_reasoning_effort_is_refused_before_anything_runs(capsys):
    argv = ["--python", "/p", "--tree", "/t", "--reasoning-effort", "medum"]
    assert body.main(argv) == body.EXIT_REFUSED
    assert "--reasoning-effort" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("telemetry.shared_metrics.enabled", False),
        ("telemetry.shared_metrics.send", False),
        ("updates.check", False),
        ("model_catalog.enabled", False),
        ("nous.guest", False),
        ("nous.keepalive_interval_seconds", 0),
        ("plugins.auto_update_check_hours", 0),
        ("plugins.auto_apply", False),
        ("security.allow_lazy_installs", False),
        ("platforms", {}),
        ("cli.expose_on_path", False),
        ("webapp.enabled", False),
        ("auth.adopt_external_logins", False),
        ("kanban.dispatch_in_gateway", False),
        ("memory.memory_enabled", False),
        ("curator.enabled", False),
        ("compression.enabled", False),
        ("tools.tool_search.enabled", "off"),
        ("agent.api_max_retries", 1),
        ("agent.auto_recovery_cycles", 0),
        ("agent.max_turns", 7),
        ("gateway.unmanaged_idle_exit_seconds", body.IDLE_EXIT_S),
    ],
)
def test_what_is_not_the_turn_is_off(path, value):
    node = render()
    for part in path.split("."):
        node = node[part]
    assert node == value


def test_the_only_plugin_is_the_modules_own_and_upstream_as_shipped_has_none():
    assert render()["plugins"]["enabled"] == ["hnx-usage"]
    assert render(plugin=False)["plugins"]["enabled"] == []
    assert body.IDLE_EXIT_S <= 10


def test_tool_prefixes_do_not_collide():
    assert body.tool_prefix("lake") == "mcp__lake__"
    assert body.tool_prefix("hnx-lake") == "mcp__hnx_lake__"


# ------------------------------------------------------------------------------ the end record
def _turn(exit_="text_response", completed=True):
    return {"event": "turn_end", "completed": completed, "exit": exit_}


def _code(code, status, budget=None):
    return {"event": "api_error_code", "status": status, "code": code, "budget": budget}


def _err(status):
    return {"event": "api_error", "status": status}


@pytest.mark.parametrize(
    ("rc", "events", "answered", "want_end", "want_status"),
    [
        (0, [_turn()], True, {}, 0),
        (0, [_turn("max_iterations_reached", False)], True, {"class": "TurnCap"}, 1),
        (
            2,
            [_err(400), _code("upstream_rejected", 400), _turn("error", False)],
            False,
            {"class": "ContextExceeded"},
            1,
        ),
        (
            2,
            [_err(403), _code("run_budget_exhausted", 403, "output_tokens"), _turn("error", False)],
            False,
            {"budget_exhausted": "output_tokens"},
            1,
        ),
        (
            2,
            [_err(429), _code("concurrency_limited", 429), _turn("error", False)],
            False,
            {"class": "ConcurrencyLimited"},
            75,
        ),
        (2, [_err(None), _turn("error", False)], False, None, 69),
        (  # the runtime's no-chunk timer cut the call: a stall, however it surfaced
            2,
            [{**_err(None), "reason": "timeout", "duration_s": 180.1}, _turn("error", False)],
            False,
            {"class": "Stalled"},
            1,
        ),
        (  # a transport error that ran the whole window (the reason is the runtime's to word)
            2,
            [{**_err(None), "reason": "unknown", "duration_s": 179.5}, _turn("error", False)],
            False,
            {"class": "Stalled"},
            1,
        ),
        (  # the runtime words a refused connection "timeout" too: only the time the call ran counts
            2,
            [{**_err(None), "reason": "timeout", "duration_s": 0.1}, _turn("error", False)],
            False,
            None,
            69,
        ),
        (  # a refusal at once is no stall: the backend is the fault
            2,
            [{**_err(None), "reason": "unknown", "duration_s": 0.2}, _turn("error", False)],
            False,
            None,
            69,
        ),
        (  # an HTTP answer is never a stall, whatever the reason says
            2,
            [{**_err(504), "reason": "timeout", "duration_s": 300.0}, _turn("error", False)],
            False,
            {},
            1,
        ),
        (1, [], False, None, 70),
        (2, [_err(500), _code("upstream_error", 500), _turn("error", False)], False, {}, 1),
        (0, [_turn()], False, {}, 1),
    ],
)
def test_the_end_record_comes_from_typed_signals(rc, events, answered, want_end, want_status):
    end, status = body.conclude(rc, events, 3, "local-abc", answered)
    assert status == want_status
    if want_end is None:
        assert end is None
        return
    assert end == {"type": "end", "turns": 3, "session_id": "local-abc", **want_end}
    assert not list(validator("runner", "usage_record.schema.json").iter_errors(end))


def test_a_session_id_the_schema_would_refuse_is_left_out():
    end, _ = body.conclude(0, [_turn()], 1, "has space", True)
    assert "session_id" not in end


def test_backend_absent_is_the_gateways_typed_answer_and_nothing_else():
    assert body.backend_absent([_err(503), _code("upstream_unavailable", 503)])
    assert not body.backend_absent([_err(503), _code("overloaded", 503)])
    assert not body.backend_absent([_err(None), _turn("error", False)])
    signal = {"type": "signal", "signal": "backend_absent"}
    assert not list(validator("runner", "usage_record.schema.json").iter_errors(signal))


# ------------------------------------------------------------------------------ the refusals
def _run_body(
    tmp_path,
    *,
    gateway="http://gateway.example.internal",
    pin=None,
    servers=(),
    runtime="touch {ran}\nexit 1\n",
    key="key",
):
    creds, out = tmp_path / "creds", tmp_path / "out"
    creds.mkdir()
    out.mkdir()
    (creds / "spec").write_text(json.dumps(spec(servers)))
    (creds / "prompt").write_text("hello")
    (creds / "gateway-key").write_text(key)
    grants = json.dumps({"servers": GRANTS}).encode()
    (tmp_path / "grants.json").write_bytes(grants)
    env = {
        "PATH": os.environ["PATH"],
        "CREDENTIALS_DIRECTORY": str(creds),
        "HNX_RUN_DIR": str(out),
        "HNX_GRANTS_FILE": str(tmp_path / "grants.json"),
        "HNX_GRANTS_SHA256": pin or "sha256:" + hashlib.sha256(grants).hexdigest(),
        "HNX_GATEWAY_URL": gateway,
        "TMPDIR": str(tmp_path),
    }
    # a runtime that would say so if it ever ran: every refusal must come before it
    ran = tmp_path / "ran"
    fake = tmp_path / "python"
    fake.write_text("#!/bin/sh\n" + runtime.format(ran=ran))
    fake.chmod(0o755)
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            str(RUNTIME / "runner_body.py"),
            "--python",
            str(fake),
            "--tree",
            str(tmp_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return p, ran, out


def test_a_spec_naming_another_gateway_is_refused_before_the_runtime(tmp_path):
    p, ran, out = _run_body(tmp_path, gateway="http://other.example.internal")
    assert p.returncode == body.EXIT_REFUSED
    assert "pinned" in p.stderr
    assert not ran.exists()
    assert not list(out.iterdir())


def test_a_grants_file_off_its_pin_is_refused_before_the_runtime(tmp_path):
    p, ran, _ = _run_body(tmp_path, pin="sha256:" + "0" * 64)
    assert p.returncode == body.EXIT_REFUSED
    assert not ran.exists()


def test_a_server_the_grants_file_lacks_is_refused_before_the_runtime(tmp_path):
    p, ran, _ = _run_body(tmp_path, servers=["lake", "elsewhere"])
    assert p.returncode == body.EXIT_REFUSED
    assert not ran.exists()


def test_a_runtime_that_never_ran_a_turn_is_no_class_and_the_home_is_removed(tmp_path):
    p, ran, out = _run_body(tmp_path, servers=["lake"])
    assert ran.exists()
    assert p.returncode == body.EXIT_REFUSED
    assert body.EXIT_REFUSED not in body.EXIT_CLASSES
    assert not (out / "answer").exists()
    assert not [d for d in tmp_path.iterdir() if d.name.startswith("hnx-")]


FAKE_CREDENTIAL = "dummy-" + "z" * 16  # obviously not a key


def test_a_failed_turn_says_why_on_stderr_and_in_body_log_without_a_secret(tmp_path):
    """LL-703: the runtime's output used to be dropped, so a run failed as 'exit status 70' with
    no message. The tails come out bounded and scrubbed, to the body's stderr and to body.log."""
    runtime = (
        "touch {ran}\n"
        f"echo 'stdout: leading noise' ; echo 'the key was {FAKE_CREDENTIAL} here'\n"
        "head -c 5000 /dev/zero | tr '\\0' 'x' >&2 ; printf '\\033[31m Traceback: boom\\n' >&2\n"
        "exit 3\n"
    )
    p, _, out = _run_body(tmp_path, servers=["lake"], runtime=runtime, key=FAKE_CREDENTIAL)
    assert p.returncode == body.EXIT_REFUSED
    log = (out / body.DIAG_FILE).read_text()
    for text in (p.stderr, log):
        assert "the turn did not complete (runtime exit status 3, answer: True)" in text
        assert "Traceback: boom" in text
        assert "runtime stdout" in text and "runtime stderr" in text
        assert FAKE_CREDENTIAL not in text and "[redacted]" in text
        assert "\x1b" not in text
    assert len(log) < 3 * body.DIAG_TAIL


def test_a_stalled_call_ends_the_run_with_the_stalled_class_in_its_end_record(tmp_path):
    # the runtime's no-chunk timer cut the call and the turn failed: the run is Stalled, not TurnFailed
    runtime = (
        'echo \'{{"event":"api_error","status":null,"reason":"timeout",'
        '"duration_s":181.2}}\' >> "$HNX_RUNNER_STATE"\n'
        'echo \'{{"event":"turn_end","completed":false,"exit":"error"}}\' '
        '>> "$HNX_RUNNER_STATE"\n'
        "exit 2\n"
    )
    p, _, out = _run_body(tmp_path, servers=["lake"], runtime=runtime)
    assert p.returncode == body.EXIT_REPORTED
    recs = _lines(out / "usage.jsonl")
    assert recs[-1] == {"type": "end", "turns": 0, "class": "Stalled"}
    assert not list(validator("runner", "usage_record.schema.json").iter_errors(recs[-1]))


def test_the_stall_window_is_the_deploys_and_an_absurd_one_is_refused(capsys):
    base = ["--python", "/p", "--tree", "/t", "--stall-seconds"]
    assert body.main([*base, "5"]) == body.EXIT_REFUSED
    assert body.main([*base, "soon"]) == body.EXIT_REFUSED
    assert "--stall-seconds" in capsys.readouterr().err


def test_a_turn_that_completes_writes_no_body_log(tmp_path):
    p, _, out = _run_body(tmp_path, servers=["lake"], runtime="echo fine\nexit 0\n")
    assert not (out / body.DIAG_FILE).exists()
    assert "did not complete" not in p.stderr


def test_the_diagnostic_names_the_gateways_last_error_and_what_the_upstream_said():
    events = [
        {"event": "api_error", "status": 400, "reason": "bad", "error_type": "x"},
        {
            "event": "api_error_code",
            "status": 400,
            "code": "upstream_rejected",
            "upstream": "code 400, param reasoning_effort",
        },
    ]
    text = body.diagnostics(1, events, False, b"", b"", [])
    assert "the gateway's last error: status 400, code upstream_rejected" in text
    assert "the upstream said: code 400, param reasoning_effort" in text
    alone = body.diagnostics(1, events[:1], False, b"", b"", [])
    assert "status 400, reason bad, type x" in alone


def test_the_diagnostic_keeps_the_end_of_each_stream_and_drops_control_characters():
    out = b"A" * 5000 + b"\x00\x07tail-of-stdout"
    text = body.diagnostics(2, [], True, out, b"err\x1b[0m", [])
    assert "tail-of-stdout" in text and "\x00" not in text and "\x07" not in text
    assert text.count("A") <= body.DIAG_TAIL


# ------------------------------------------------------------------------------ the plugin
@pytest.fixture
def plugin(tmp_path, monkeypatch):
    mod = _load("hnx_provider_usage_plugin", RUNTIME / "plugin" / "hnx-usage" / "__init__.py")
    (tmp_path / "tool-map.json").write_text(json.dumps({"mcp__lake__": "lake"}))
    monkeypatch.setenv("HNX_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("HNX_RUNNER_STATE", str(tmp_path / "state.jsonl"))
    monkeypatch.setenv("HNX_MODEL_ROLE", "main")
    monkeypatch.setenv("HNX_TOOL_MAP", str(tmp_path / "tool-map.json"))
    hooks = {}

    class Ctx:
        def register_hook(self, name, fn):
            hooks[name] = fn

    mod.register(Ctx())
    return hooks, tmp_path


def _lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


def test_the_plugin_sizes_each_call_and_reports_cache_reads_apart(plugin):
    hooks, d = plugin
    hooks["post_api_request"](
        usage={
            "input_tokens": 100,
            "cache_write_tokens": 20,
            "cache_read_tokens": 900,
            "output_tokens": 7,
        },
        model="x",
    )
    hooks["post_api_request"](usage=None)
    hooks["post_api_request"](usage={"input_tokens": 5, "output_tokens": 1})
    recs = _lines(d / "usage.jsonl")
    assert [r["sized"] for r in recs] == [True, False, True]
    assert recs[0]["input_tokens"] == 120
    assert recs[0]["cache_read_tokens"] == 900
    assert recs[0]["output_tokens"] == 7
    assert "input_tokens" not in recs[1]
    assert "cache_read_tokens" not in recs[2]
    assert len({r["span_id"] for r in recs}) == 3
    check = validator("runner", "usage_record.schema.json")
    assert not [e for r in recs for e in check.iter_errors(r)]


def test_the_plugin_records_an_mcp_tool_call_by_server_id_and_never_its_arguments(plugin):
    hooks, d = plugin
    hooks["post_tool_call"](
        tool_name="mcp__lake__query",
        duration_ms=12,
        status="ok",
        args={"sql": "secret"},
        result="rows",
    )
    hooks["post_tool_call"](tool_name="mcp__lake__query", duration_ms=3, status="blocked")
    hooks["post_tool_call"](tool_name="terminal", duration_ms=3, status="ok")
    hooks["post_tool_call"](tool_name="mcp__other__x", duration_ms=3, status="ok")
    recs = _lines(d / "usage.jsonl")
    assert [(r["server"], r["tool"], r["outcome"]) for r in recs] == [
        ("lake", "query", "ok"),
        ("lake", "query", "refused"),
    ]
    assert "secret" not in (d / "usage.jsonl").read_text()
    check = validator("runner", "usage_record.schema.json")
    assert not [e for r in recs for e in check.iter_errors(r)]


def test_the_plugin_notes_how_long_a_failed_call_ran_so_a_stall_is_told_from_a_refusal(plugin):
    hooks, d = plugin
    hooks["api_request_error"](
        status_code=None, reason="timeout", error={"type": "ReadTimeout"}, api_duration=181.234
    )
    hooks["api_request_error"](
        status_code=None, reason="x", error={"type": "E"}, api_duration="soon"
    )
    notes = _lines(d / "state.jsonl")
    assert notes[0]["duration_s"] == 181.2
    assert "duration_s" not in notes[1]


def test_the_plugin_notes_errors_as_names_and_numbers_and_never_raises(plugin):
    hooks, d = plugin
    assert (
        hooks["transform_api_error_classification"](
            status_code=403,
            error_body={
                "error": {"code": "run_budget_exhausted", "budget": "tool_calls", "message": "m"}
            },
            error_message="quoted model text",
        )
        is None
    )
    hooks["api_request_error"](status_code=None, reason="connection", error=object())
    hooks["on_session_end"](completed=False, turn_exit_reason="max_iterations_reached(10/10)")
    hooks["post_api_request"](usage="not a mapping")
    hooks["post_tool_call"](tool_name=None)
    events = _lines(d / "state.jsonl")
    assert events[0] == {
        "event": "api_error_code",
        "status": 403,
        "code": "run_budget_exhausted",
        "budget": "tool_calls",
    }
    assert events[1]["status"] is None
    assert events[2]["exit"] == "max_iterations_reached"
    assert "quoted model text" not in (d / "state.jsonl").read_text()


def test_the_plugin_keeps_only_the_identifiers_the_gateway_names_for_an_upstream_refusal(plugin):
    hooks, d = plugin
    named = "upstream rejected the request (status 400, type BadRequestError, code 400, param reasoning_effort)"
    hooks["transform_api_error_classification"](
        status_code=400, error_body={"error": {"code": "upstream_rejected", "message": named}}
    )
    # free text, or a message that is not the gateway's shape, is never kept
    for message in (
        "upstream rejected the request (status 400, code bad value with spaces)",
        "quoted model text (status 400, code x)",
        "upstream rejected the request",
    ):
        hooks["transform_api_error_classification"](
            status_code=400, error_body={"error": {"code": "upstream_rejected", "message": message}}
        )
    events = _lines(d / "state.jsonl")
    assert events[0]["upstream"] == "type BadRequestError, code 400, param reasoning_effort"
    assert all("upstream" not in e for e in events[1:])
    assert "spaces" not in (d / "state.jsonl").read_text()


def test_the_plugin_does_nothing_without_the_bodys_environment(tmp_path, monkeypatch):
    mod = _load("hnx_provider_usage_plugin_bare", RUNTIME / "plugin" / "hnx-usage" / "__init__.py")
    for name in ("HNX_RUN_DIR", "HNX_RUNNER_STATE", "HNX_MODEL_ROLE", "HNX_TOOL_MAP"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    mod.on_call(usage={"input_tokens": 1, "output_tokens": 1})
    mod.on_end(completed=True)
    assert not list(tmp_path.iterdir())


# ------------------------------------------------------------------------------ agreement
def test_the_manifest_the_target_the_adapter_and_the_body_agree():
    manifest = yaml.safe_load((MODULE / "module.yml").read_text())
    target = yaml.safe_load((MODULE / "conformance" / "target.yml").read_text())
    cap = target["capabilities"]["agent-runner"]
    assert cap["adapter"] == "conformance.fakes.agent_runner_launcher:make"
    assert cap["config"]["exit_classes"] == body.EXIT_CLASSES == adapter.EXIT_CLASSES
    assert cap["config"]["body"][:3] == [
        "/usr/bin/python3",
        "-I",
        "modules/agent-runtime-hermes/runtime/runner_body.py",
    ]
    argv = adapter.body_argv("/venv/bin/python", "/tree")
    assert argv == [
        "/usr/bin/python3",
        "-I",
        str(RUNTIME / "runner_body.py"),
        "--python",
        "/venv/bin/python",
        "--tree",
        "/tree",
    ]
    assert adapter.body_argv("/p", "/t", usage_plugin=False)[-1] == "--no-usage-plugin"
    assert adapter.make(python="/p", tree="/t")["exit_classes"] == body.EXIT_CLASSES
    assert manifest["provides"]["slots"]["agent-runtime"]["conformance"] == {
        "target": "conformance/target.yml"
    }
    assert manifest["egress"] == "none"


def test_the_pin_names_a_commit_and_the_patch_applies_to_that_archive():
    pin = yaml.safe_load((RUNTIME / "pin.yml").read_text())
    manifest = yaml.safe_load((MODULE / "module.yml").read_text())
    commit = pin["source"]["commit"]
    assert len(commit) == 40
    assert pin["archive"]["url"].startswith("https://")
    assert pin["archive"]["url"].endswith("/" + commit)
    assert pin["source"]["tag"] not in pin["archive"]["url"]
    (patch,) = manifest["patches"]
    assert patch["applies_to"] == pin["archive"]["sha256"]
    assert patch["upstream"] == "not-offered"
    assert manifest["product"]["version"] == pin["source"]["tag"].lstrip("v")


def test_every_dependency_is_a_hashed_wheel_pin():
    text = (RUNTIME / "requirements.txt").read_text()
    assert "://" not in text.replace("SPDX-License-Identifier", "")
    names = [ln for ln in text.splitlines() if ln and not ln.startswith(("#", " "))]
    assert names
    assert all("==" in ln and ln.rstrip().endswith("\\") for ln in names)
    assert text.count("--hash=sha256:") >= len(names)


def test_the_patch_touches_one_file_and_only_adds():
    patch = (MODULE / "patches" / "0001-mcp-call-meta.patch").read_text()
    assert patch.count("+++ b/") == 1
    assert "+++ b/tools/mcp/handlers.py" in patch
    assert not [ln for ln in patch.splitlines() if ln.startswith("-") and not ln.startswith("---")]
