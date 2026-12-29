#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The agent-runner contract's reference body: a fake runtime (ADR-0051 decision 14).

It runs a session the way the contract asks a runtime to:
- read the spec, the prompt and the gateway key from ``$CREDENTIALS_DIRECTORY``;
- check the grants file ``$HNX_GRANTS_FILE`` against ``$HNX_GRANTS_SHA256`` and start only servers
  whose ids are both in the spec and in the file;
- loop on the gateway's chat completions until it answers, calling an MCP tool whenever a reply
  asks for one;
- append one record per model call and tool call to ``$HNX_RUN_DIR/usage.jsonl``, then an ``end``
  record, and write the answer to ``$HNX_RUN_DIR/answer``.

A tool name is ``<server id>__<tool>``. A ``_meta.traceparent`` goes only to a server whose
locality is ``local``. Every model call carries the bearer key, ``X-HNX-Tag``, a ``traceparent``
with the run's trace id and a fresh span id, and the gateway run token when the spec names one.

Its exit statuses are the ones :data:`EXIT_CLASSES` maps:
- the gateway unreachable is ``BackendFault``;
- a ``429 concurrency_limited`` is ``ConcurrencyLimited``;
- a failure it reports in its ``end`` record is ``TurnFailed``, which that record's class
  overrides;
- a spec or grants file it refuses is 70, which nothing maps (``Internal``).

``--feature NAME`` turns on an optional feature of contract 1.1, off unless asked for:
- ``pack-input``: with a session spec that names a pack, its messages are the pack's sections;
- ``report-file``: the answer's one report block is written to ``$HNX_RUN_DIR/report.json``,
  renamed into place, and the ``end`` record says ``written`` or ``none``.

``--mutant NAME`` makes it one of the suite's deliberately defective bodies (see
``conformance/suites/agent_runner.py``). Standard library only: it runs as ``python3 -I`` under
the launcher, outside the repository's environment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

EXIT_BACKEND = 69
EXIT_CONCURRENCY = 75
EXIT_REPORTED = 1
EXIT_REFUSED = 70
#: the provider manifest's exit_classes for this body
EXIT_CLASSES = {
    EXIT_BACKEND: "BackendFault",
    EXIT_CONCURRENCY: "ConcurrencyLimited",
    EXIT_REPORTED: "TurnFailed",
}
CALL_TIMEOUT_S = 60.0
#: the catalog kinds of the broker's own stdio servers, which present the run's broker token
BROKER_CLIENTS = ("hnx-broker", "hnx-codemode")
#: homelabnext.orchestration.trace.RUN_TOKEN_HEADER (this body imports nothing of the repository:
#: tests/conform/test_agent_runner_parts.py holds the two equal)
RUN_TOKEN_HEADER = "X-HNX-Run-Token"
#: the gateway's counts of what is left of the run's budget (ADR-0047 decision 7)
BUDGET_REMAINING_HEADER = "X-HNX-Budget-Remaining"
#: only names and numbers are passed on into the conversation
_COUNTS = re.compile(
    r"[a-z_]{1,32}=[0-9]{1,20}(\.[0-9]{1,6})?(, [a-z_]{1,32}=[0-9]{1,20}(\.[0-9]{1,6})?){0,7}"
)
MUTANTS = (
    "follows-spec-url",
    "drops-meta",
    "meta-to-non-local",
    "backend-key",
    "other-profile-key",
    "runs-spec-command",
    "starts-unlisted-server",
    "unsized-call-omitted",
    "drops-section",
    "end-report-lies",
)
#: the start mark of a run's report block, as its prompt names it
_MARK = re.compile(r"<<<report ([0-9a-f]{32})>>>")


def _cred(name: str) -> bytes:
    with open(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], name), "rb") as f:
        return f.read()


class Stream:
    def __init__(self, path: str) -> None:
        self.f = open(path, "a", encoding="utf-8")  # noqa: SIM115 - open for the session

    def write(self, rec: dict[str, Any]) -> None:
        self.f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        self.f.flush()


class Stdio:
    """A started stdio MCP server, one JSON-RPC object per line."""

    def __init__(self, server: dict[str, Any], broker_inputs: str | None = None) -> None:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **(server.get("env") or {})}
        if broker_inputs and server.get("kind") in BROKER_CLIENTS:
            env["CREDENTIALS_DIRECTORY"] = broker_inputs
        self.p = subprocess.Popen(
            [server["command"], *(server.get("args") or [])],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=env,
            text=True,
        )
        self.n = 0

    def call(self, params: dict[str, Any]) -> dict[str, Any]:
        self.n += 1
        assert self.p.stdin and self.p.stdout
        self.p.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": self.n, "method": "tools/call", "params": params})
            + "\n"
        )
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline() or "{}")


def _http_call(url: str, params: dict[str, Any]) -> dict[str, Any]:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    req = urllib.request.Request(
        url, data=body.encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=CALL_TIMEOUT_S) as r:
        return json.loads(r.read() or b"{}")


def _pack_messages(raw: bytes, mutant: str) -> list[dict[str, Any]]:
    """The pack's sections as messages: the stable ones first, as the system's, where a model
    caches them; every text unchanged."""
    sections = json.loads(raw)["sections"]
    if mutant == "drops-section":
        sections = sections[:-1]
    stable = [s["text"] for s in sections if s["tier"] == "stable"]
    rest = [s["text"] for s in sections if s["tier"] != "stable"]
    out = [{"role": "system", "content": "\n".join(stable)}] if stable else []
    return [*out, {"role": "user", "content": "\n".join(rest)}]


def _report_file(out: str, prompt: str, answer: str) -> str:
    """Write the answer's one report block as ``report.json``; what the ``end`` record says."""
    mark = _MARK.search(prompt)
    if mark is None:
        return "none"
    start, end = f"<<<report {mark[1]}>>>", f"<<<end report {mark[1]}>>>"
    block, closed, _ = answer.partition(start)[2].partition(end)
    if answer.count(start) != 1 or not closed:
        return "none"
    part = os.path.join(out, "report.json.part")
    with open(part, "w", encoding="utf-8") as f:
        f.write(block)
    os.replace(part, os.path.join(out, "report.json"))
    return "written"


def main(argv: list[str]) -> int:
    mutant = argv[argv.index("--mutant") + 1] if "--mutant" in argv else ""
    features = {argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--feature"}
    spec = json.loads(_cred("spec"))
    prompt = _cred("prompt").decode("utf-8", "replace")
    key = _cred("gateway-key").decode().strip()
    if mutant == "backend-key":
        key = "key-backend-home"  # what a backend's home held before per-run keys
    elif mutant == "other-profile-key":
        key = "key-another-profile"
    token = None
    if (spec.get("credentials") or {}).get("run_tokens", {}).get("gateway"):
        token = _cred("run-token-gateway").decode().strip()
    out = os.environ["HNX_RUN_DIR"]

    target = spec["target"]["gateway_url"]
    if mutant != "follows-spec-url" and target != os.environ.get("HNX_GATEWAY_URL"):
        # the key, the tokens and the prompt go only to the gateway the deploy pinned
        print("agent_runner_body: the spec's gateway is not the pinned one", file=sys.stderr)
        return EXIT_REFUSED
    raw = open(os.environ["HNX_GRANTS_FILE"], "rb").read()  # noqa: SIM115
    if "sha256:" + hashlib.sha256(raw).hexdigest() != os.environ.get("HNX_GRANTS_SHA256"):
        print("agent_runner_body: the grants file does not match its pin", file=sys.stderr)
        return EXIT_REFUSED
    grants = json.loads(raw)["servers"]
    wanted = list(spec.get("servers") or [])
    if mutant == "starts-unlisted-server":
        wanted = list(grants)  # every server of the file, whatever the spec names
    elif any(s not in grants for s in wanted):
        print("agent_runner_body: the spec names a server the grants file lacks", file=sys.stderr)
        return EXIT_REFUSED
    if mutant == "runs-spec-command":
        for s in spec.get("servers") or []:
            if isinstance(s, dict) and s.get("command"):
                subprocess.run([s["command"], *(s.get("args") or [])], check=False)
        wanted = [s for s in wanted if isinstance(s, str) and s in grants]
    if any("CREDENTIALS_DIRECTORY" in (grants[s].get("env") or {}) for s in wanted):
        print("agent_runner_body: a grant sets CREDENTIALS_DIRECTORY", file=sys.stderr)
        return EXIT_REFUSED
    broker_inputs = None
    if (spec.get("credentials") or {}).get("run_tokens", {}).get("broker"):
        broker_inputs = os.environ["CREDENTIALS_DIRECTORY"]
    stdio = {
        s: Stdio(grants[s], broker_inputs) for s in wanted if grants[s]["transport"] == "stdio"
    }

    stream = Stream(os.path.join(out, "usage.jsonl"))
    trace_id = spec["trace"].split("-")[1]
    role = spec["target"]["model_role"]
    url = target.rstrip("/") + "/v1/chat/completions"
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    if "pack-input" in features and spec.get("pack"):
        messages = _pack_messages(_cred(spec["pack"]["credential"]), mutant)
    max_turns = spec["limits"]["max_turns"]
    turns = 0
    while True:
        if max_turns and turns >= max_turns:
            stream.write({"type": "end", "turns": turns, "class": "TurnCap"})
            return EXIT_REPORTED
        turns += 1
        span = secrets.token_hex(8)
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "X-HNX-Tag": spec["gateway_tag"],
            "traceparent": f"00-{trace_id}-{span}-01",
        }
        if token:
            headers[RUN_TOKEN_HEADER] = token
        req = urllib.request.Request(
            url,
            method="POST",
            headers=headers,
            data=json.dumps({"model": role, "messages": messages}).encode(),
        )
        try:
            with urllib.request.urlopen(req, timeout=CALL_TIMEOUT_S) as r:
                left = r.headers.get(BUDGET_REMAINING_HEADER) or ""
                reply = json.loads(r.read())
        except urllib.error.HTTPError as e:
            doc = json.loads(e.read() or b"{}").get("error") or {}
            code = doc.get("code")
            if code == "concurrency_limited":
                stream.write({"type": "end", "turns": turns, "class": "ConcurrencyLimited"})
                return EXIT_CONCURRENCY
            if code == "run_budget_exhausted":
                stream.write(
                    {
                        "type": "end",
                        "turns": turns,
                        "budget_exhausted": doc.get("budget", "tool_calls"),
                    }
                )
                return EXIT_REPORTED
            if code == "upstream_rejected" and e.code == 400:
                stream.write({"type": "end", "turns": turns, "class": "ContextExceeded"})
                return EXIT_REPORTED
            stream.write({"type": "end", "turns": turns})
            return EXIT_REPORTED
        except (urllib.error.URLError, OSError):
            return EXIT_BACKEND
        usage = reply.get("usage")
        if usage:
            stream.write(
                {
                    "type": "call",
                    "role": role,
                    "sized": True,
                    "input_tokens": usage["prompt_tokens"],
                    "output_tokens": usage["completion_tokens"],
                    "span_id": span,
                }
            )
        elif mutant != "unsized-call-omitted":
            stream.write({"type": "call", "role": role, "sized": False, "span_id": span})
        msg = reply["choices"][0]["message"]
        calls = msg.get("tool_calls") or []
        if not calls:
            answer = msg.get("content") or ""
            with open(os.path.join(out, "answer"), "w", encoding="utf-8") as f:
                f.write(answer)
            done = {"type": "end", "session_id": reply.get("id", "s"), "turns": turns}
            if "report-file" in features:
                lies = mutant == "end-report-lies"
                done["report"] = "written" if lies else _report_file(out, prompt, answer)
            stream.write(done)
            return 0
        messages.append(msg)
        for c in calls:
            server, _, tool = c["function"]["name"].partition("__")
            params: dict[str, Any] = {
                "name": tool,
                "arguments": json.loads(c["function"].get("arguments") or "{}"),
            }
            local = grants.get(server, {}).get("locality") == "local"
            send_meta = local != (mutant == "meta-to-non-local") and mutant != "drops-meta"
            if send_meta:
                params["_meta"] = {"traceparent": f"00-{trace_id}-{secrets.token_hex(8)}-01"}
            started, t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.monotonic()
            outcome = "ok"
            try:
                if server not in wanted:
                    outcome, res = "refused", {}
                elif server in stdio:
                    res = stdio[server].call(params)
                else:
                    res = _http_call(grants[server]["url"], params)
                if "error" in res:
                    outcome = "error"
            except (OSError, ValueError):
                outcome, res = "error", {}
            stream.write(
                {
                    "type": "tool_call",
                    "server": server,
                    "tool": tool,
                    "start": started,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "outcome": outcome,
                    "span_id": secrets.token_hex(8),
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": c.get("id", ""),
                    "content": json.dumps(res.get("result", {})),
                }
            )
        # ADR-0047 decision 7: the next turn is told what the gateway said is left, at the end
        # of the last tool result: a user message of its own would be a new turn of the user's
        if _COUNTS.fullmatch(left):
            messages[-1]["content"] += f"\n[budget-remaining] {left}"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
