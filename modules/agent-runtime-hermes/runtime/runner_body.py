#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-body
#   kind: job
#   purpose: Run one agent session's turn on the pinned agent runtime in a home of its own, and write the agent-runner contract's usage stream and answer.
#   owner: platform
#   trigger: [script:agent-runtime-hermes]
#   inputs: $CREDENTIALS_DIRECTORY (spec, prompt, gateway-key, run token), $HNX_GRANTS_FILE and its pin, $HNX_GATEWAY_URL; --python and --tree, the deploy's
#   outputs: $HNX_RUN_DIR/usage.jsonl and $HNX_RUN_DIR/answer
#   exit:
#     "0": the turn answered
#     "1": the turn failed; the end record says how when a typed signal did (class Stalled when no chunk of a model reply came within the stall window)
#     "69": a model call got no HTTP answer from the gateway
#     "70": refused before the runtime ran (another gateway, a grants file off its pin, an unlisted server), or the runtime never ran the turn
#     "75": the gateway refused for concurrency
"""The agent-runner body of the Hermes Agent provider (ADR-0051 decision 11): a thin adapter that
turns one session spec into one run of the runtime and the runtime's own reports into the
contract's usage stream.

    runner_body.py --python PYTHON --tree DIR [--context-length N]
                   [--plugin DIR | --no-usage-plugin]

``--python`` is the interpreter of the runtime's environment and ``--tree`` its unpacked (and
patched) source tree; both are the deploy's, never the spec's. ``--context-length`` is the
context window the runtime assumes for the model role (default ``CONTEXT_LENGTH``): it is always
set, because a runtime left to find it out probes the model endpoint, and a probe is a call to
the gateway that no usage record accounts for. A prompt that is in fact too long is the
gateway's refusal, which the body reports as ``ContextExceeded``. What the body does, in order:

1. **Refuses before anything runs** (exit 70, which the manifest maps to nothing: ``Internal``):
   a spec whose gateway is not ``$HNX_GATEWAY_URL``, a grants file whose bytes are not
   ``$HNX_GRANTS_SHA256``, a server id the grants file lacks, and a server that is not an id.
2. **Renders one home for this run**, a new private directory, used by no other run and removed
   when the body ends. Its config file names: the pinned gateway as the only model endpoint; the
   spec's model role; ``X-HNX-Tag``, ``traceparent`` and, when the spec names one, the run token
   header on every model call; only the spec's servers, each from the grants file, with the
   run's ``traceparent`` as ``_meta`` for a server whose locality is ``local`` and for no other;
   the turn cap; and everything that is not this one turn switched off (see ``OFF``).
   The gateway key and the run token are never written there: the config names environment
   variables, set only for the runtime's processes and named to the runtime as credentials, so
   it withholds them from what its tools start.
3. **Runs one turn** (the prompt on stdin, never in argv) and writes the reply to
   ``$HNX_RUN_DIR/answer``. The runtime hands the turn to a detached per-home gateway process of
   its own session; the body ends that process itself before it exits, and the launcher's unit
   is what guarantees it (the body can be killed).
4. **Writes the ``end`` record** from typed signals only, never from text the model may have
   written: the HTTP status and the gateway's error code of a failed request, and the runtime's
   own exit reason for the turn (its plugin noted both, see ``plugin/hnx-usage``). When the
   gateway answered that nothing serves the backend (``upstream_unavailable``), a ``signal``
   record ``backend_absent`` goes before it.

Exit statuses (``exit_classes`` in the module's manifest and conformance target): 69 the gateway
could not be reached, 75 the gateway refused for concurrency, 1 a failure the ``end`` record
classifies or leaves as a failed turn, 70 a refusal or a runtime that did not start.

``--reasoning-effort LEVEL`` (the deploy's, like ``--context-length``) sets the runtime's
``agent.reasoning_effort`` for every run. Left out, the runtime sends its own default, ``medium``,
which a model whose chat template does not take that level rejects with a 400 (Qwen4's takes low,
high and xhigh: the first agent run on the lab's local model, 2026-12-10).

**A failed turn says why.** The runtime's stdout and stderr and the gateway's last typed error used
to be discarded (stdout) or left to the unit's journal (stderr), so a failed run reached the
controller as an exit status with no message: a gateway 400 whose cause was a request field, a
runtime that wrote a traceback and died. When the turn does not complete the body writes a short
diagnostic (the runtime's exit status, the last gateway error's status, code and the upstream's
type, code and param that the gateway names, and the end of the runtime's stdout and of its
stderr, ``DIAG_MAX`` bytes in all, with the gateway key and the run token removed and control
characters dropped) to its own stderr and to ``$HNX_RUN_DIR/body.log``, which the unit launcher
reads into the run's error text. It is advisory: nothing classifies from it (the ``end`` record is
still typed signals only), and a run that completes writes none.

**Live state for the status hub** (optional). With ``--activity-url URL`` and a credential
``activity-token`` the body reports the run's live state to the hub's push ingest, summary tier
only: ``session_start`` before the runtime starts, one step per model call, tool and heartbeat
(the usage plugin writes them to ``$HNX_RUN_DIR/activity.jsonl``; ``plugin/hnx-usage/activity.py``
is the sender, which runs in a thread of this process and holds the token, never the runtime),
then ``session_end`` when the turn completed or an ``error`` event when it did not. The run id is
the session id and the profile's agent key the agent, so a hub session is the controller's job.
A push that fails is dropped and counted (one line on stderr at the end); it never fails, delays
or changes the run. ``--activity-allow-plain-http`` opts in to an ``http://`` URL. Over ``https://``
the hub's certificate and name are always checked, against the machine's trust store or, with
``--activity-ca-file FILE``, against that CA alone.

``--activity-doing-agents NAME[,NAME...]`` (default none) lists the agents (profile keys) whose
model may say in one optional ``doing`` argument what it is doing with a tool call (the usage
plugin, ``plugin/hnx-usage/doing.py``). The text goes to the hub's private detail tier and only
over ``https://``. For every other agent the model's requests are unchanged.

``--no-usage-plugin`` runs the runtime as upstream ships it. Its only usage report is one total
per run, written by a one-shot mode that takes the prompt in argv, which the contract forbids; so
the stream then holds no call record and no typed ending at all. The module's conformance run
uses it to show which checks the plugin and the patch are for. Standard library only: it runs as
``python3 -I``.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any

EXIT_BACKEND = 69
EXIT_CONCURRENCY = 75
EXIT_REPORTED = 1
EXIT_REFUSED = 70
#: the manifest's exit_classes (tests hold the manifest, the target and this equal)
EXIT_CLASSES = {
    EXIT_BACKEND: "BackendFault",
    EXIT_CONCURRENCY: "ConcurrencyLimited",
    EXIT_REPORTED: "TurnFailed",
}
#: homelabnext.orchestration.trace.RUN_TOKEN_HEADER (the body imports nothing of the repository)
RUN_TOKEN_HEADER = "X-HNX-Run-Token"
#: the catalog kinds of the broker's own stdio servers, which present the run's broker token
BROKER_CLIENTS = ("hnx-broker", "hnx-codemode")
TAG_HEADER = "X-HNX-Tag"
PLUGIN = "hnx-usage"
#: the sender's credential in $CREDENTIALS_DIRECTORY (optional: without it nothing is reported)
ACTIVITY_CREDENTIAL = "activity-token"
#: seconds the runtime's own gateway process may idle before it exits by itself (default 600)
IDLE_EXIT_S = 5
STOP_WAIT_S = 10.0
#: the context window assumed when the deploy names none
CONTEXT_LENGTH = 131072
# Model-call patience, set explicitly for the gateway. The runtime classes an endpoint as local only by
# an IP, localhost, an undotted name or *.local; the lab's gateway is a dotted service name, so it fell to
# the cloud default (150s for a context over 50k tokens, capped by the run budget) and a long reasoner
# turn, sent NOT streamed, was cancelled mid-generation every time (j8-lead, 2026-12-13; 49 runs).
#
# The measure is progress, not elapsed time: the model call is streamed, and the runtime's own stream
# watchdog cuts a call only when no chunk arrives for STALL_S seconds (``--stall-seconds``). Any chunk,
# a reasoning or prompt-progress one included, restarts the window; a reply that keeps streaming is
# never cut by a wall clock. The runtime has one window, so it covers the wait for the first chunk
# (prompt processing of a large context) and the gaps between chunks alike. The controller's job limits
# still bound the whole run.
STALL_S = 180
#: the socket read timeout of a call, between two bytes: only the outer bound behind the stall window,
#: so it must stay above it (a reply that streams is never near it)
GATEWAY_TIMEOUT_S = 900
#: bytes of the runtime's stdout and of its stderr a failed turn's diagnostic reads (the last ones)
DIAG_TAIL = 2048
#: bytes of the whole diagnostic. The controller keeps the last 2048 bytes of what the body wrote
#: (maxErrorExcerpt, orchestrator/internal/runner/agent): a longer diagnostic loses its first
#: lines, the ones that say why. The difference is room for a line the body writes after it.
DIAG_MAX = 1792
#: the file in the run directory the launcher reads the diagnostic from
DIAG_FILE = "body.log"
#: the runtime's own levels for ``agent.reasoning_effort`` (``--reasoning-effort``); a model's chat
#: template may take fewer (Qwen4's: low, high, xhigh), which is why the deploy names one
REASONING_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra")
#: the runtime's name for an MCP tool is mcp__<server>__<tool>, each part with every character
#: outside [A-Za-z0-9_] replaced by "_" (a name over 64 characters is cut and hashed, so a very
#: long tool name reaches the stream cut the same way)
_UNSAFE = re.compile(r"[^A-Za-z0-9_]")
MCP_TOOL_PREFIX = "mcp__"

#: everything that is not this one turn, off by config in the rendered home
OFF: dict[str, Any] = {
    "telemetry": {"shared_metrics": {"enabled": False, "send": False}},
    "updates": {"check": False},
    "model_catalog": {"enabled": False},
    "nous": {"guest": False, "keepalive_interval_seconds": 0},
    "security": {"allow_lazy_installs": False},
    "auth": {"adopt_external_logins": False},
    "cli": {"expose_on_path": False},
    "webapp": {"enabled": False},
    "platforms": {},
    "kanban": {"dispatch_in_gateway": False, "notify_in_gateway": False},
    "curator": {"enabled": False},
    "memory": {
        "memory_enabled": False,
        "user_profile_enabled": False,
        "nudge_interval": 0,
    },
    "skills": {"creation_nudge_interval": 0},
    "compression": {"enabled": False},
    "auxiliary": {
        "title_generation": {"enabled": False},
        "background_review": {"enabled": False},
    },
    "mcp": {"auto_reload_on_config_change": False},
    "hooks_auto_accept": False,
}


def load_sender(plugin_dir: str):
    """The activity module of the usage plugin's directory (not a package: loaded by path)."""
    spec = importlib.util.spec_from_file_location(
        "hnx_activity", os.path.join(plugin_dir, "activity.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def start_activity(argv: list[str], plugin_dir: str, spec: dict[str, Any], run_dir: str):
    """The run's activity sender, started, or None when reporting is off or cannot be set up.
    Never raises: the run does not depend on it."""
    try:
        url = argv[argv.index("--activity-url") + 1] if "--activity-url" in argv else ""
        if not url:
            return None
        with open(
            os.path.join(os.environ["CREDENTIALS_DIRECTORY"], ACTIVITY_CREDENTIAL), "rb"
        ) as f:
            token = f.read().decode().strip()
        mod = load_sender(plugin_dir)
        host = socket.gethostname().split(".")[0]
        sender = mod.Sender(
            url,
            token,
            run_dir,
            {
                "session_id": str(spec.get("run_id") or ""),
                "agent": str(spec.get("agent_key") or ""),
                "model": str((spec.get("target") or {}).get("model_role") or ""),
                "host": host,
                "runtime": "hermes",
            },
            allow_plain_http="--activity-allow-plain-http" in argv,
            ca_file=argv[argv.index("--activity-ca-file") + 1]
            if "--activity-ca-file" in argv
            else "",
        )
        if not sender.enabled:
            print("activity: off (no token or run id, or the URL or CA file is unusable)",
                  file=sys.stderr)  # fmt: skip
            return None
        sender.emit("session_start")
        sender.start()
        return sender
    except Exception:
        return None


def doing_on(agents: str | None, spec: dict[str, Any]) -> bool:
    """Whether this run's agent is one of those the deploy named for ``doing``."""
    key = spec.get("agent_key")
    return bool(key) and key in [a.strip() for a in (agents or "").split(",")]


def refuse(why: str) -> int:
    print(f"runner_body: {why}", file=sys.stderr)
    return EXIT_REFUSED


def _cred(name: str) -> bytes:
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], name), "rb") as f:
        return f.read()


def tool_prefix(server: str) -> str:
    """What the runtime's names for the tools of MCP server ``server`` start with. A server id is
    a slug (no underscore), so no two ids share a prefix and none is a prefix of another's."""
    return MCP_TOOL_PREFIX + _UNSAFE.sub("_", server) + "__"


def server_config(
    grant: dict[str, Any], traceparent: str, broker_inputs: str | None = None
) -> dict[str, Any]:
    """One granted server as the runtime's config: its command or URL from the grants file, no
    sampling, no resources or prompts, and the run's trace only when its locality is local.
    ``broker_inputs``, the run's inputs directory when the run has a broker token, is named to
    the broker's own stdio servers and to no other."""
    if grant.get("transport") == "stdio":
        cfg: dict[str, Any] = {"command": grant["command"], "args": list(grant.get("args") or [])}
        env = dict(grant.get("env") or {})
        if broker_inputs and grant.get("kind") in BROKER_CLIENTS:
            env["CREDENTIALS_DIRECTORY"] = broker_inputs
        if env:
            cfg["env"] = env
    else:
        cfg = {"url": grant["url"]}
    cfg["sampling"] = {"enabled": False}
    cfg["elicitation"] = {"enabled": False}
    cfg["tools"] = {"resources": False, "prompts": False}
    if grant.get("locality") == "local":
        cfg["call_meta"] = {"traceparent": traceparent}
    return cfg


def render_config(
    spec: dict[str, Any],
    grants: dict[str, Any],
    gateway: str,
    *,
    plugin: bool,
    run_token: bool,
    context_length: int = CONTEXT_LENGTH,
    reasoning_effort: str | None = None,
    stall_s: int = STALL_S,
    broker_inputs: str | None = None,
) -> dict[str, Any]:
    """The run's config file (JSON, which the runtime reads as YAML): no secret in it."""
    headers = {TAG_HEADER: spec["gateway_tag"], "traceparent": spec["trace"]}
    if run_token:
        headers[RUN_TOKEN_HEADER] = "${HNX_RUN_TOKEN}"
    servers = list(spec.get("servers") or [])
    toolsets = [*(spec.get("toolsets") or []), *servers]
    cfg: dict[str, Any] = json.loads(json.dumps(OFF))
    cfg["model"] = {
        "default": spec["target"]["model_role"],
        "provider": "custom",
        "base_url": gateway.rstrip("/") + "/v1",
        "key_env": "HNX_GATEWAY_KEY",
        "streaming": True,
        "context_length": context_length,
        "extra_headers": headers,
    }
    if run_token:
        # read by nothing but the runtime's scrub of its tools' environment, which withholds the
        # names the config points a credential at by a field such as this one; the header that
        # refers to the token has no such name, so without it a terminal command inherits it
        cfg["model"]["run_token_env"] = "HNX_RUN_TOKEN"
    cfg["agent"] = {
        "max_turns": spec["limits"]["max_turns"] or None,
        # the controller's pool owns retries and fallbacks: one attempt, no recovery cycles
        "api_max_retries": 1,
        "auto_recovery_cycles": 0,
    }
    if reasoning_effort:
        cfg["agent"]["reasoning_effort"] = reasoning_effort
    cfg["fallback_providers"] = []
    cfg["providers"] = {
        "custom": {
            "request_timeout_seconds": max(GATEWAY_TIMEOUT_S, 2 * stall_s),
            "stale_timeout_seconds": stall_s,
        }
    }
    cfg["gateway"] = {"unmanaged_idle_exit_seconds": IDLE_EXIT_S}
    cfg["plugins"] = {
        "enabled": [PLUGIN] if plugin else [],
        "auto_update_check_hours": 0,
        "auto_apply": False,
    }
    # every granted tool is offered by its own name: no search bridge between it and the model
    cfg["tools"] = {"tool_search": {"enabled": "off"}}
    cfg["platform_toolsets"] = {"cli": toolsets or ["no_mcp"]}
    cfg["mcp_servers"] = {
        s: server_config(grants[s], spec["trace"], broker_inputs) for s in servers
    }
    cfg["approvals"] = {"mode": "off"}
    return cfg


def _stop_gateway(home: str) -> None:
    """End the runtime's per-home gateway process: SIGTERM, then SIGKILL after STOP_WAIT_S."""
    try:
        with open(os.path.join(home, "gateway.pid"), encoding="ascii") as f:
            raw = f.read().strip()
        pid = int(json.loads(raw)["pid"]) if raw.startswith("{") else int(raw)
    except (OSError, ValueError, KeyError, TypeError):
        return
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            if b"HERMES_HOME=" + os.fsencode(home) + b"\0" not in f.read() + b"\0":
                return  # the pid is no longer this home's gateway
    except OSError:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + STOP_WAIT_S
        while time.monotonic() < deadline:
            os.kill(pid, 0)
            time.sleep(0.05)
        os.kill(pid, signal.SIGKILL)


def _events(path: str) -> list[dict[str, Any]]:
    out = []
    with contextlib.suppress(OSError), open(path, encoding="utf-8") as f:
        for line in f:
            with contextlib.suppress(ValueError):
                doc = json.loads(line)
                if isinstance(doc, dict):
                    out.append(doc)
    return out


def _records(path: str, kind: str) -> int:
    return sum(1 for r in _events(path) if r.get("type") == kind)


def backend_absent(events: list[dict[str, Any]]) -> bool:
    """The gateway answered a model call that nothing serves the backend."""
    return any(
        e.get("event") == "api_error_code" and e.get("code") == "upstream_unavailable"
        for e in events
    )


def stalled(error: dict[str, Any], stall_s: int) -> bool:
    """A failed model call that got no HTTP answer and ran the whole stall window: the runtime's
    no-chunk timer cut it. The runtime's own reason is no evidence (it words a refused connection
    ``timeout`` too); the time the call ran is, because a refusal or a reset ends at once."""
    if error.get("status") is not None:
        return False
    took = error.get("duration_s")
    return isinstance(took, (int, float)) and not isinstance(took, bool) and took >= stall_s - 1


def conclude(
    rc: int,
    events: list[dict[str, Any]],
    turns: int,
    session_id: str | None,
    answered: bool,
    stall_s: int = STALL_S,
) -> tuple[dict[str, Any] | None, int]:
    """``(the end record or None, the exit status)`` from typed signals: the gateway's error code
    and HTTP status of the last failed request, and the runtime's exit reason for the turn."""
    end: dict[str, Any] = {"type": "end", "turns": turns}
    if session_id and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", session_id):
        end["session_id"] = session_id
    turn = next((e for e in reversed(events) if e.get("event") == "turn_end"), None)
    errors = [e for e in events if e.get("event") == "api_error"]
    codes = [e for e in events if e.get("event") == "api_error_code"]
    code = codes[-1] if codes else {}
    if turn and turn.get("exit") == "max_iterations_reached":
        return {**end, "class": "TurnCap"}, EXIT_REPORTED
    if rc == 0 and answered and (turn is None or turn.get("completed")):
        return end, 0
    # fleet_stopped (ADR-0047 decision 11) is classed with it: the controller neither moves such a
    # run to another backend or the cloud, nor marks the backend down
    if code.get("code") in ("concurrency_limited", "fleet_stopped"):
        return {**end, "class": "ConcurrencyLimited"}, EXIT_CONCURRENCY
    if code.get("code") == "run_budget_exhausted":
        return {**end, "budget_exhausted": code.get("budget") or "tool_calls"}, EXIT_REPORTED
    if (
        code.get("code") in ("context_length_exceeded", "upstream_rejected")
        and code.get("status") == 400
    ):
        return {**end, "class": "ContextExceeded"}, EXIT_REPORTED
    if errors and stalled(errors[-1], stall_s):
        return {**end, "class": "Stalled"}, EXIT_REPORTED
    if errors and errors[-1].get("status") is None:
        return None, EXIT_BACKEND  # no HTTP answer at all: refused, reset or timed out
    if turn is None and not errors:
        return None, EXIT_REFUSED  # the runtime never ran the turn
    return end, EXIT_REPORTED


def _text(raw: bytes, secrets: list[str]) -> str:
    """The last ``DIAG_TAIL`` bytes of ``raw`` as text: each secret removed, control characters
    (but a line break or a tab) dropped."""
    text = raw[-DIAG_TAIL:].decode("utf-8", "replace")
    for secret in secrets:
        if len(secret) >= 8:
            text = text.replace(secret, "[redacted]")
            if len(raw) >= DIAG_TAIL:  # the cut may have left the end of one at the front
                ends = (n for n in range(len(secret) - 1, 0, -1) if text.startswith(secret[-n:]))
                text = text[next(ends, 0) :]
    return "".join(c for c in text if c in "\n\t" or (c >= " " and c != "\x7f")).strip()


def _end(text: str, size: int) -> str:
    """The last ``size`` bytes of ``text``, at a character boundary."""
    return text.encode()[-size:].decode("utf-8", "ignore") if size > 0 else ""


def diagnostics(
    rc: int,
    events: list[dict[str, Any]],
    answered: bool,
    stdout: bytes,
    stderr: bytes,
    secrets: list[str],
) -> str:
    """Why a turn did not complete, for the run's error text: the runtime's exit status, the last
    typed gateway error, and the tails of the runtime's output in what is left of ``DIAG_MAX``
    (each half of it, stdout also what stderr leaves). Advisory, bounded, no secret."""
    lines = [
        f"runner_body: the turn did not complete (runtime exit status {rc}, answer: {answered})"
    ]
    codes = [e for e in events if e.get("event") == "api_error_code"]
    if codes:
        c = codes[-1]
        said = f"status {c.get('status')}, code {c.get('code')}"
        if c.get("upstream"):
            said += f", the upstream said: {c['upstream']}"
        lines.append(f"runner_body: the gateway's last error: {said}")
    elif any(e.get("event") == "api_error" for e in events):
        e = [e for e in events if e.get("event") == "api_error"][-1]
        lines.append(
            f"runner_body: the last model call failed: status {e.get('status')}, "
            f"reason {e.get('reason')}, type {e.get('error_type')}"
        )
    tails = [(n, _text(raw, secrets)) for n, raw in (("stderr", stderr), ("stdout", stdout))]
    tails = [(n, text) for n, text in tails if text]
    # an error's fields come from JSON, which can hold what UTF-8 cannot
    lines = [line.encode("utf-8", "replace").decode() for line in lines]
    room = DIAG_MAX - len("\n".join(lines).encode())
    for left, (name, text) in zip(range(len(tails), 0, -1), tails, strict=True):
        label = f"runner_body: runtime {name} (its end):\n"
        tail = label + _end(text, room // left - len(label) - 1)
        lines.append(tail)
        room -= len(tail.encode()) + 1
    return "\n".join(lines)


def compiled(python: str, tree: str) -> tuple[dict[str, str], str, str]:
    """What to add to the runtime's environment, and the interpreter and the tree to start it
    with. An install compiles a release's Python files into ``pycache/`` beside its tree, by
    their resolved paths, so the runtime must be started by those (never through a ``current``
    link). Without that directory nothing changes."""
    cache = os.path.join(os.path.dirname(os.path.realpath(tree)), "pycache")
    if not os.path.isdir(cache):
        return {}, python, tree
    # the environment's directory is resolved, never bin/python itself: that link is what makes
    # the interpreter find the environment
    venv = os.path.realpath(os.path.dirname(os.path.dirname(python)))
    python = os.path.join(venv, "bin", os.path.basename(python))
    # the environment variable, not -X: the runtime starts further interpreters of its own, which
    # import the tree too
    return {"PYTHONPYCACHEPREFIX": cache}, python, os.path.realpath(tree)


def main(argv: list[str]) -> int:
    def opt(name: str) -> str | None:
        return argv[argv.index(name) + 1] if name in argv else None

    python, tree = opt("--python"), opt("--tree")
    use_plugin = "--no-usage-plugin" not in argv
    plugin_dir = opt("--plugin") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "plugin", PLUGIN
    )
    if not python or not tree:
        return refuse("needs --python and --tree (the deploy's, never the spec's)")
    cached, python, tree = compiled(python, tree)
    context = opt("--context-length") or str(CONTEXT_LENGTH)
    if not context.isdigit() or int(context) < 1:
        return refuse("--context-length is not a positive integer")

    stall = opt("--stall-seconds") or str(STALL_S)
    if not stall.isdigit() or int(stall) < 10:
        return refuse("--stall-seconds is not an integer of at least 10")

    effort = opt("--reasoning-effort")
    if effort is not None and effort not in REASONING_EFFORTS:
        return refuse(f"--reasoning-effort is not one of {', '.join(REASONING_EFFORTS)}")

    spec = json.loads(_cred("spec"))
    gateway = os.environ.get("HNX_GATEWAY_URL") or ""
    if not gateway or spec["target"]["gateway_url"] != gateway:
        return refuse("the spec's gateway is not the pinned one")
    with open(os.environ["HNX_GRANTS_FILE"], "rb") as f:
        raw = f.read()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != os.environ.get("HNX_GRANTS_SHA256"):
        return refuse("the grants file does not match its pin")
    grants = json.loads(raw)["servers"]
    wanted = spec.get("servers") or []
    if any(not isinstance(s, str) for s in wanted):
        return refuse("the spec names a server that is not an id")
    if any(s not in grants for s in wanted):
        return refuse("the spec names a server the grants file lacks")
    if any("CREDENTIALS_DIRECTORY" in (grants[s].get("env") or {}) for s in wanted):
        return refuse("a granted server sets CREDENTIALS_DIRECTORY, which only the body may set")
    prompt = _cred("prompt")
    key = _cred("gateway-key").decode().strip()
    token = None
    if (spec.get("credentials") or {}).get("run_tokens", {}).get("gateway"):
        token = _cred("run-token-gateway").decode().strip()
    broker_inputs = None
    if (spec.get("credentials") or {}).get("run_tokens", {}).get("broker"):
        broker_inputs = os.environ["CREDENTIALS_DIRECTORY"]
    run_dir = os.environ["HNX_RUN_DIR"]
    stream = os.path.join(run_dir, "usage.jsonl")

    # one home per run, never shared and never linked to another's (the runtime keeps its
    # gateway lock, socket and state there); a short path, because its socket lives in it
    home = tempfile.mkdtemp(prefix="hnx-", dir=tempfile.gettempdir())
    sender = None
    reported = False
    try:
        os.mkdir(os.path.join(home, "tmp"), 0o700)
        state = os.path.join(home, "runner-state.jsonl")
        tool_map = os.path.join(home, "tool-map.json")
        cfg = render_config(
            spec,
            grants,
            gateway,
            plugin=use_plugin,
            run_token=bool(token),
            context_length=int(context),
            reasoning_effort=effort,
            stall_s=int(stall),
            broker_inputs=broker_inputs,
        )
        with open(os.path.join(home, "config.yaml"), "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=1)
        with open(os.path.join(home, ".no-bundled-skills"), "w", encoding="ascii"):
            pass
        if use_plugin:
            shutil.copytree(plugin_dir, os.path.join(home, "plugins", PLUGIN))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "HOME": home,
            "HERMES_HOME": home,
            "HERMES_GATEWAY_LOCK_DIR": os.path.join(home, "locks"),
            "HERMES_DISABLE_LAZY_INSTALLS": "1",
            "XDG_RUNTIME_DIR": home,
            "XDG_STATE_HOME": os.path.join(home, "xdg-state"),
            "XDG_CACHE_HOME": os.path.join(home, "xdg-cache"),
            "XDG_CONFIG_HOME": os.path.join(home, "xdg-config"),
            "TMPDIR": os.path.join(home, "tmp"),
            "PYTHONPATH": tree,
            "PYTHONDONTWRITEBYTECODE": "1",  # the tree is the deploy's, read-only to a run
            "HNX_GATEWAY_KEY": key,
            "HNX_RUN_DIR": run_dir,
            "HNX_RUNNER_STATE": state,
            "HNX_MODEL_ROLE": spec["target"]["model_role"],
            "HNX_TOOL_MAP": tool_map,
        }
        env.update(cached)
        if token:
            env["HNX_RUN_TOKEN"] = token
        sender = start_activity(argv, plugin_dir, spec, run_dir)
        if sender is not None and use_plugin:
            env["HNX_ACTIVITY_SPOOL"] = "1"
            if doing_on(opt("--activity-doing-agents"), spec):
                env["HNX_ACTIVITY_DOING"] = "1"
        # how the plugin turns the runtime's name for a tool back into (server id, tool)
        with open(tool_map, "w", encoding="utf-8") as f:
            json.dump({tool_prefix(s): s for s in wanted}, f)
        argv_runtime = [python, "-m", "hermes_cli.main", "chat", "-Q", "--query-file", "-"]
        # the runtime's stderr goes to a file of the run's home (read back, bounded, below): left
        # to inherit it, it would only reach the unit's journal, which the controller never reads
        err_path = os.path.join(home, "runtime.stderr")
        with open(err_path, "wb") as err_file:
            proc = subprocess.run(
                argv_runtime,
                input=prompt,
                stdout=subprocess.PIPE,
                stderr=err_file,
                env=env,
                cwd=tree,
                check=False,
            )
        _stop_gateway(home)
        answer = proc.stdout.decode("utf-8", "replace").strip()
        events = _events(state)
        end, status = conclude(
            proc.returncode,
            events,
            _records(stream, "call"),
            None,
            bool(answer),
            int(stall),
        )
        if status == 0:
            with open(os.path.join(run_dir, "answer"), "w", encoding="utf-8") as f:
                f.write(answer)
        else:
            err_tail = b""
            with contextlib.suppress(OSError), open(err_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - DIAG_TAIL))
                err_tail = f.read()
            why = diagnostics(
                proc.returncode,
                events,
                bool(answer),
                proc.stdout[-DIAG_TAIL:],
                err_tail,
                [key, token or ""],
            )
            print(why, file=sys.stderr)
            with (
                contextlib.suppress(OSError),
                open(os.path.join(run_dir, DIAG_FILE), "w", encoding="utf-8") as f,
            ):
                f.write(why + "\n")
        if sender is not None:
            sender.emit(
                "session_end" if status == 0 else "error",
                outcome="success" if status == 0 else "error",
            )
            reported = True
        if backend_absent(events):
            with open(stream, "a", encoding="utf-8") as f:
                f.write('{"type":"signal","signal":"backend_absent"}\n')
        if end is not None:
            with open(stream, "a", encoding="utf-8") as f:
                f.write(json.dumps(end, separators=(",", ":")) + "\n")
        return status
    finally:
        if sender is not None:
            with contextlib.suppress(Exception):
                if not reported:  # the body itself failed: the hub should not show a live run
                    sender.emit("error", outcome="error")
                sender.close()
                print(
                    f"activity: sent {sender.sent}, dropped {sender.dropped}, "
                    f"failed posts {sender.failed_posts}"
                    + (
                        f", doing withheld (not https) {sender.doing_withheld}"
                        if sender.doing_withheld
                        else ""
                    ),
                    file=sys.stderr,
                )
        _stop_gateway(home)
        shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
