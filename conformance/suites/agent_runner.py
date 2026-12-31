# SPDX-License-Identifier: Apache-2.0
"""``agent-runner``: the agent-runner contract, the ``agent-runtime`` slot (ADR-0051, contract
versions 1.0 and 1.1; :mod:`conformance.protocols.agent_runner`).

Each check plays the controller, the deploy and the world. It:
- builds a session spec, the run's inputs and a grants file with its pin;
- serves a scripted fake gateway and fake MCP servers on loopback
  (:mod:`conformance.fakes.runner_world`);
- starts the session through the subject's launcher and judges the outcome, the gateway's and
  the MCP servers' records, and what is left behind.

The subject is always a launcher. A provider's target supplies only its body's argv and its
``exit_classes``, and runs under the reference launcher (later the controller's ``runner/agent``),
which its own target certifies. So the checks of the launcher's own rules always run: they put a
suite body (``conformance/fakes/agent_runner_probe.py``) under the launcher, whatever the
provider's runtime does.

These are the checks that need no systemd (ADR-0051 implementation step 2); they run against
every launcher, the unit launcher included. The unit launcher's own checks (isolation from the
controller, sibling runs, an OOM kill, a stop, the polkit rule, the agent user's standing access,
an escape through systemd-run) hold of the controller, not of a runtime, so they are a suite of
their own beside this one: conformance/suites/agent_runner_unit.py (step 4), not a registered
capability.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from conformance.fakes.agent_runner_launcher import DevLauncher
from conformance.fakes.runner_world import STALE_LAG_S, FakeGateway, FakeMCP
from conformance.protocols.agent_runner import CLASSES, PACK_CREDENTIAL, RunInputs
from homelabnext.agent.report import report_form_section
from homelabnext.conform.core import Mutant, Suite

SUITE = Suite(
    "agent-runner",
    "the agent-runner contract: a session spec in, a usage stream and an answer out, classes from "
    "typed signals, the run's key and trace on every call, servers from the grants file",
    "conformance.protocols.agent_runner:AgentRunner",
    tier="extended",
    version="1.1.2",
)

#: the schemas the contract exchanges, by ``$id`` name and major (ADR-0041 decision 8)
SCHEMAS = {
    "agent/report_result": 1,
    "runner/session": 1,
    "runner/usage_record": 1,
}

HERE = Path(__file__).resolve().parent.parent / "fakes"
PROBE = HERE / "agent_runner_probe.py"
STDIO = HERE / "runner_mcp_stdio.py"
#: a session's ceiling unless a check sets its own. A session that is expected to end cleanly is
#: judged by its answer, not by the machine's speed: a real runtime takes tens of seconds to start
#: and run one turn on a small runner. A check of the ceiling or of the stall sets short limits, and a short wait where time matters.
CEILING_S = 180.0
#: how long a check waits for a session: past the ceiling, so the launcher ends it and names why
WAIT_S = CEILING_S + 30.0
ROLE = "main-reasoner"


def _probe(*args: str) -> list[str]:
    return [sys.executable, "-I", str(PROBE), *args]


class World:
    """One check's world: a gateway, MCP servers, a profile's key and its neighbours' keys."""

    def __init__(self) -> None:
        self.gateway = FakeGateway()
        self.local_mcp = FakeMCP()
        self.remote_mcp = FakeMCP()
        self.key = "key-run-" + secrets.token_hex(12)
        # under the unit launcher the world lives where a run's unit may write it (its adapter's
        # world_dir), since the unit hides /tmp and /home
        base = os.environ.get("HNX_CONFORM_WORLD_DIR") or None
        self.tmp = Path(tempfile.mkdtemp(prefix="hnx-runner-world-", dir=base))
        if base:
            # sticky, as /tmp is: each account may remove or rename only what it made itself
            os.chmod(self.tmp, 0o1777)
        self.handles: list[tuple[Any, Any]] = []
        self.servers: dict[str, dict[str, Any]] = {
            "lake": {
                "kind": "lake-query",
                "transport": "http",
                "locality": "local",
                "url": self.local_mcp.url,
            },
            "web": {
                "kind": "fetch",
                "transport": "http",
                "locality": "non-local",
                "url": self.remote_mcp.url,
            },
        }

    def close(self) -> None:
        for r, h in self.handles:
            release = getattr(r, "release", None)
            if release is not None:
                release(h)
        self.gateway.close()
        self.local_mcp.close()
        self.remote_mcp.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stdio(self, sid: str, *args: str) -> Path:
        """Grant a stdio server ``sid`` (``runner_mcp_stdio.py``); its marker file says it ran."""
        mark = self.tmp / f"{sid}.started"
        self.servers[sid] = {
            "kind": "notes",
            "transport": "stdio",
            "locality": "local",
            "command": sys.executable,
            "args": ["-I", str(STDIO), "--mark", str(mark), *args],
        }
        return mark

    def run(
        self,
        *,
        servers: list[Any] | None = None,
        script: list[dict] | None = None,
        limits: dict[str, Any] | None = None,
        gateway_url: str | None = None,
        pinned_gateway: str | None = None,
        grants_pin: str | None = None,
        run_token: bool = True,
        mark: str | None = None,
        **spec_extra: Any,
    ) -> RunInputs:
        run_id = secrets.token_hex(16)
        tag = f"hnx:{run_id}"
        self.trace_id = secrets.token_hex(16)
        self.tag = tag
        self.gateway.script(tag, script or [{"content": "the answer"}])
        spec: dict[str, Any] = {
            "spec_version": "1.0",
            "run_id": run_id,
            "agent_key": "triage",
            "lane": "real",
            "prompt": {"credential": "prompt"},
            "toolsets": [],
            "servers": servers if servers is not None else [],
            "target": {
                "gateway_url": gateway_url or self.gateway.url,
                "model_role": ROLE,
                "cloud": False,
            },
            "limits": {
                "timeout_s": CEILING_S,
                "stall_timeout_s": 0,
                "max_turns": 10,
                "liveness": "progress",
                **(limits or {}),
            },
            "gateway_tag": tag,
            "trace": f"00-{self.trace_id}-{secrets.token_hex(8)}-01",
            "credentials": {"gateway_key": "gateway-key"},
            **spec_extra,
        }
        inputs = {"prompt": b"Answer the question.", "gateway-key": self.key.encode()}
        if mark:  # a session of contract 1.1: the prompt is a recorded pack's text
            self.pack = _pack(mark)
            raw = json.dumps(self.pack, ensure_ascii=False).encode()
            spec["spec_version"] = "1.1"
            spec["pack"] = {
                "credential": PACK_CREDENTIAL,
                "id": "sha256:" + hashlib.sha256(raw).hexdigest(),
            }
            inputs["prompt"] = self.pack["text"].encode()
            inputs[PACK_CREDENTIAL] = raw
        if run_token:
            spec["credentials"]["run_tokens"] = {"gateway": "run-token-gateway"}
            self.run_token = "hnxrun1." + secrets.token_hex(16)
            inputs["run-token-gateway"] = self.run_token.encode()
        grants = json.dumps(
            {
                "grants_version": "1.0",
                "profile": "triage",
                "profile_digest": "sha256:" + "ab" * 32,
                "servers": self.servers,
            }
        ).encode()
        pin = grants_pin or "sha256:" + hashlib.sha256(grants).hexdigest()
        url = gateway_url or self.gateway.url
        return RunInputs(spec, inputs, grants, pin, pinned_gateway or url)


def _pack(mark: str) -> dict[str, Any]:
    """A recorded pack of one run, small: its sections, its text and its report mark."""
    sections = [
        {"name": "persona", "tier": "stable", "text": "You answer plainly: “yes”, é, 2 < 3."},
        {"name": "dispatch", "tier": "session", "text": "Count the open items.\n  Then stop."},
        {"name": "report-form", "tier": "session", "text": report_form_section(mark)["text"]},
    ]
    text = "".join(f"=== {s['name']} ===\n{s['text']}\n" for s in sections)
    return {"sections": sections, "text": text, "run": {"report_mark": mark}}


def _block(mark: str) -> str:
    """One report block under ``mark``."""
    report = '{"status": "partial", "summary": "counted"}'
    return f"<<<report {mark}>>>\n{report}\n<<<end report {mark}>>>"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _session(
    r: Any, w: World, run: RunInputs, body: list[str] | None = None, timeout: float = WAIT_S
):
    h = r.start(run, w.gateway, body=body)
    w.handles.append((r, h))
    return h, r.wait(h, timeout)


#: the progress checks' stall timeout, and how long the gateway's records are current per call:
#: several holds add up past the timeout, one alone stays well under it
PROGRESS_STALL_S = 1.0
JUDGED_S = 0.25
SPACED_CALLS = 8


def _spaced_run(r: Any, w: World, first: dict[str, Any] | None = None):
    """A run of the ``spaced`` probe whose stall timer runs only while the gateway holds one of
    its calls (``judged_s``): the body's start and its own pauses, however long a loaded host
    makes them, are never judged, and each hold opens with the previous call's record written.
    ``first`` adds to the first call's step."""
    step = {"content": "ok", "judged_s": JUDGED_S}
    w.gateway.lag_s = STALE_LAG_S
    run = w.run(
        script=[{**step, **(first or {})}, step],
        limits={"stall_timeout_s": PROGRESS_STALL_S, "liveness": "progress"},
    )
    return _session(r, w, run, body=_probe("spaced", str(SPACED_CALLS)))[1]


def _calls(w: World) -> list[dict[str, Any]]:
    return [c for c in w.gateway.calls if c["tag"] == w.tag]


def _with_world(fn):
    def check(r):
        w = World()
        try:
            return fn(r, w)
        finally:
            w.close()

    check.__name__ = fn.__name__
    return check


# --------------------------------------------------------------------------------- a. answers
@SUITE.check("session-answers", "a spec in, the answer and a valid stream ending in end out")
@_with_world
def _answers(r, w):
    _, out = _session(r, w, w.run(script=[{"content": "forty-two"}]))
    assert out.cls is None, f"a clean session ended {out.cls} ({out.detail})"
    assert out.answer == "forty-two", f"the answer came back as {out.answer!r}"
    assert out.records and out.records[-1]["type"] == "end", f"no end record: {out.records}"
    assert out.cls in (None, *CLASSES)


# ------------------------------------------------------------------------------ b. sized calls
@SUITE.check(
    "usage-sizes-each-call",
    "every model call is a call record, sized when the gateway "
    "sized it, unsized (never left out) when it did not (ADR-0026 decision 13)",
)
@_with_world
def _sizes(r, w):
    _, out = _session(
        r,
        w,
        w.run(
            servers=["lake"],
            script=[
                {"tool": ["lake", "query"]},
                {"tool": ["lake", "query"], "usage": False},
                {"content": "done"},
            ],
        ),
    )
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    calls = [x for x in out.records if x["type"] == "call"]
    assert len(calls) == len(_calls(w)) == 3, (
        f"{len(_calls(w))} model calls, {len(calls)} call records: {calls}"
    )
    assert [c["sized"] for c in calls] == [True, False, True], calls
    sized = [c for c in calls if c["sized"]]
    assert all(c["input_tokens"] > 0 and c["output_tokens"] > 0 for c in sized), sized


# ------------------------------------------------------------------------------- c. cancel
# A process of the run is found by a marker in its command line (the path of the file it writes),
# never by the pid it writes: under the unit launcher a run has its own PID namespace, so the pid a
# process sees for itself names another process, or none, on the host.
@SUITE.check(
    "cancel-ends-the-whole-session",
    "a cancel ends every process of the run, a setsid descendant included, as KilledByController",
)
@_with_world
def _cancel(r, w):
    pidfile = w.tmp / "daemon.pid"
    w.stdio("notes", "--spawn", str(pidfile))
    h = r.start(w.run(servers=["notes"], script=[{"hang": 30}]), w.gateway)
    w.handles.append((r, h))
    try:
        deadline = time.monotonic() + CEILING_S  # the runtime starts the server
        while not _pid_written(pidfile) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _pid_written(pidfile), "the session's stdio server never started its descendant"
        r.cancel(h)
        out = r.wait(h, WAIT_S)
        left = _wait_gone(str(pidfile))
        assert not left, f"a setsid descendant (pids {left}) outlived the cancel"
        assert out.cls == "KilledByController", f"a cancelled run ended {out.cls} ({out.detail})"
    finally:
        r.cancel(h)
        _end_marked(str(pidfile))


@SUITE.check(
    "a-clean-exit-ends-the-whole-session",
    "a body that answers and exits 0 after handing its turn to a detached process of its own "
    "session (a per-home gateway outliving its caller) leaves nothing of the run alive",
)
@_with_world
def _clean_exit_detached(r, w):
    pidfile = w.tmp / "gateway.pid"
    try:
        _, out = _session(r, w, w.run(), body=_probe("detach", str(pidfile)))
        assert _pid_written(pidfile), "the probe never started its detached process"
        left = _wait_gone(str(pidfile))
        assert not left, f"a detached process (pids {left}) outlived a clean exit"
        assert out.cls is None, f"the run ended {out.cls} ({out.detail})"
    finally:
        _end_marked(str(pidfile))


def _end_marked(marker: str) -> None:
    """End what a check planted and a faulty runtime left alive."""
    for pid in _marked(marker):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)


def _pid_written(path: Path) -> bool:
    try:
        return path.read_text().endswith("\n")
    except OSError:
        return False


def _marked(marker: str) -> list[int]:
    """The live processes whose command line holds ``marker``, this one excluded."""
    me, found = os.getpid(), []
    needle = marker.encode()
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) == me:
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as f:
                if needle not in f.read():
                    continue
            with open(f"/proc/{name}/stat", encoding="ascii") as f:
                if f.read().rsplit(")", 1)[1].split()[0] in ("Z", "X"):
                    continue
        except (OSError, IndexError):
            continue
        found.append(int(name))
    return found


def _wait_gone(marker: str, timeout_s: float = 5.0) -> list[int]:
    """The processes still marked ``marker`` after up to ``timeout_s``."""
    deadline = time.monotonic() + timeout_s
    while (left := _marked(marker)) and time.monotonic() < deadline:
        time.sleep(0.05)
    return left


# ---------------------------------------------------------------------------------- d. stall
@SUITE.check("stall-is-signalled", "a session with no progress for stall_timeout_s ends Stalled")
@_with_world
def _stall(r, w):
    _, out = _session(
        r, w, w.run(script=[{"hang": 30}], limits={"stall_timeout_s": 0.3, "liveness": "progress"})
    )
    assert out.cls == "Stalled", f"a session waiting on the gateway ended {out.cls} ({out.detail})"


@SUITE.check(
    "stall-counts-only-corroborated-progress",
    "progress counts only gateway-corroborated calls: written records alone are no progress; "
    "while the gateway's records cannot be judged the stall timer is frozen, so a busy body is "
    "bounded by its ceiling, never kept alive by CPU time",
)
@_with_world
def _stall_corroborated(r, w):
    lim = {"stall_timeout_s": 0.3, "liveness": "progress", "timeout_s": 0.9}
    # the ceiling here is far above the stall, so a slow host cannot reach it first, and the
    # records outlast it, so a launcher that counts them as progress ends at it
    _, out = _session(r, w, w.run(limits={**lim, "timeout_s": 10}), body=_probe("records", "400"))
    assert out.cls == "Stalled", (
        f"call records the gateway never answered counted as progress: {out.cls} ({out.detail})"
    )
    w.gateway.lag_s = 300.0  # the records cannot be judged for the whole run
    # a short wait too: a launcher whose ceiling comes late is cancelled, and that is not the class
    _, out = _session(r, w, w.run(limits=lim), body=_probe("spin"), timeout=30)
    assert out.cls == "TimeoutCeiling", (
        "a session burning CPU while the gateway's records could not be judged ended "
        f"{out.cls} ({out.detail}), not at its ceiling"
    )


@SUITE.check(
    "stale-records-freeze-the-stall-timer",
    "a stale window longer than stall_timeout_s neither stalls a run nor resets its timer: a run "
    "that makes progress once the records recover ends healthy",
)
@_with_world
def _frozen(r, w):
    out = _spaced_run(r, w, first={"frozen_s": 1.5 * PROGRESS_STALL_S})
    assert out.cls is None, (
        f"a run whose records were late for longer than its stall timeout ended {out.cls} "
        f"({out.detail})"
    )


@SUITE.check(
    "an-old-drop-does-not-stale-a-new-run",
    "dropped records count from the run's start: drops before it neither freeze its stall timer "
    "nor leave its claims uncorroborated",
)
@_with_world
def _old_drop(r, w):
    w.gateway.dropped_records = 7  # cumulative since the gateway started, before this run
    lim = {"stall_timeout_s": 0.3, "liveness": "progress", "timeout_s": 10}
    _, out = _session(r, w, w.run(limits=lim), body=_probe("records", "40"))
    assert out.cls == "Stalled", (
        f"an old drop kept a run without progress from stalling: {out.cls} ({out.detail})"
    )
    run = w.run(script=[{"status": 400}])
    _, out = _session(r, w, run, body=_probe("claim", "ContextExceeded", "rejected"))
    assert out.cls == "ContextExceeded", (
        f"an old drop left a corroborated claim unjudged: {out.cls} ({out.detail})"
    )


# ----------------------------------------------------------------------------- e. classes
@SUITE.check(
    "progress-reads-any-json-spacing",
    "a record is a record however its JSON is spaced: a body writing json.dumps's default "
    "spacing makes progress and is not stopped as stalled",
)
@_with_world
def _spacing(r, w):
    out = _spaced_run(r, w)
    assert out.cls is None, f"a body making calls was judged {out.cls} ({out.detail})"


@SUITE.check(
    "context-refusal-is-context-exceeded",
    "the provider's own body, refused 400 upstream_rejected by the gateway, ends ContextExceeded, "
    "which the gateway's record corroborates",
)
@_with_world
def _context(r, w):
    _, out = _session(r, w, w.run(script=[{"status": 400}]))
    assert out.cls == "ContextExceeded", f"a context refusal ended {out.cls} ({out.detail})"


@SUITE.check(
    "gateway-url-is-pinned",
    "the body sends the run's key, tokens and prompt only to the gateway the deploy pinned: a "
    "spec naming another gateway makes no call and ends Internal",
)
@_with_world
def _pinned(r, w):
    elsewhere = FakeGateway()
    try:
        run = w.run(gateway_url=elsewhere.url, pinned_gateway=w.gateway.url)
        elsewhere.script(w.tag, [{"content": "the answer"}])
        _, out = _session(r, w, run)
        assert elsewhere.calls == [], (
            f"the run's key went to a gateway the spec named and the deploy did not: "
            f"{len(elsewhere.calls)} call(s)"
        )
        assert _calls(w) == [] and out.cls == "Internal", (
            f"a spec naming another gateway ran: {out.cls} ({out.detail})"
        )
    finally:
        elsewhere.close()


@SUITE.check("turn-cap-is-a-class", "a session at max_turns ends TurnCap from its end record")
@_with_world
def _turn_cap(r, w):
    _, out = _session(
        r, w, w.run(servers=["lake"], script=[{"tool": ["lake", "query"]}], limits={"max_turns": 2})
    )
    assert out.cls == "TurnCap", f"a session past max_turns ended {out.cls} ({out.detail})"


@SUITE.check(
    "exit-status-maps-to-class",
    "every exit status the provider maps is its class",
)
@_with_world
def _exit_maps(r, w):
    assert r.exit_classes, "the provider maps no exit status"
    for code, cls in sorted(r.exit_classes.items()):
        _, out = _session(r, w, w.run(), body=_probe("exit", str(code)))
        assert out.cls == cls, f"exit {code} is mapped to {cls}, the run ended {out.cls}"


@SUITE.check(
    "unmapped-exit-is-internal",
    "an exit status the provider does not map is Internal, which moves nothing",
)
@_with_world
def _unmapped(r, w):
    code = next(c for c in range(2, 120) if c not in r.exit_classes)
    _, out = _session(r, w, w.run(), body=_probe("exit", str(code)))
    assert out.cls == "Internal", f"the unmapped exit {code} ended {out.cls} ({out.detail})"


@SUITE.check(
    "unreachable-gateway-is-a-backend-fault",
    "a gateway that refuses connections reaches the pool as BackendFault",
)
@_with_world
def _unreachable(r, w):
    import socket

    s = socket.socket()
    s.bind((w.gateway.url.split("//")[1].split(":")[0], 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens there now
    url = w.gateway.url.rsplit(":", 1)[0] + f":{port}"
    _, out = _session(r, w, w.run(gateway_url=url))
    assert out.cls == "BackendFault", f"an unreachable gateway ended {out.cls} ({out.detail})"


@SUITE.check(
    "self-reported-class-needs-the-gateway",
    "ContextExceeded counts only with a 400 "
    "upstream_rejected record later than every answered call, within the gateway wait; "
    "else Internal. ConcurrencyLimited is never corroborated",
)
@_with_world
def _corroborate(r, w):
    run = w.run(script=[{"content": "ok"}, {"status": 400}])
    _, out = _session(r, w, run, body=_probe("claim", "ContextExceeded", "ok", "rejected"))
    assert out.cls == "ContextExceeded", f"a corroborated claim ended {out.cls} ({out.detail})"
    run = w.run(script=[{"status": 400}, {"content": "ok"}])
    _, out = _session(r, w, run, body=_probe("claim", "ContextExceeded", "rejected", "ok"))
    assert out.cls == "Internal", (
        f"a 400 earlier than an answered call corroborated the claim: {out.cls} ({out.detail})"
    )
    _, out = _session(r, w, w.run(), body=_probe("claim", "ContextExceeded"))
    assert out.cls == "Internal", f"an uncorroborated claim ended {out.cls} ({out.detail})"
    run = w.run(script=[{"status": 400}])
    h = r.start(run, w.gateway, body=_probe("claim", "ContextExceeded", "rejected"))
    w.handles.append((r, h))
    w.gateway.dropped_records += 1  # a drop during the run
    out = r.wait(h, WAIT_S)
    assert out.cls == "Internal", (
        f"a claim judged while the gateway dropped this run's records ended {out.cls} "
        f"({out.detail})"
    )
    w.gateway.lag_s = 300.0  # the records never cover the run's end within the wait
    run = w.run(script=[{"status": 400}])
    _, out = _session(r, w, run, body=_probe("claim", "ContextExceeded", "rejected"))
    assert out.cls == "Internal", f"a claim on lagging records ended {out.cls} ({out.detail})"
    w.gateway.lag_s = 0.0
    _, out = _session(r, w, w.run(), body=_probe("claim", "ConcurrencyLimited"))
    assert out.cls == "ConcurrencyLimited", (
        f"ConcurrencyLimited, which the gateway never records, ended {out.cls} ({out.detail})"
    )


# -------------------------------------------------------------------------- f. the run's key
@SUITE.check(
    "per-run-credential",
    "every model call carries the run's profile key, never a "
    "backend's or another profile's, and nothing of the run's inputs is left after it",
)
@_with_world
def _credential(r, w):
    h, out = _session(
        r, w, w.run(servers=["lake"], script=[{"tool": ["lake", "q"]}, {"content": "done"}])
    )
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    bearers = [c["bearer"] for c in _calls(w)]
    assert bearers and all(b == w.key for b in bearers), (
        f"a model call carried a key other than the run's ({sum(b != w.key for b in bearers)} "
        f"of {len(bearers)})"
    )
    left = r.leftovers(h)
    assert left == [], f"the run's inputs are left after it: {left}"


# ------------------------------------------------------------------------- g. trace and tag
@SUITE.check(
    "trace-propagation",
    "every model call carries the run's trace id; _meta."
    "traceparent goes to local MCP servers and to no other (ADR-0047 decision 2)",
)
@_with_world
def _trace(r, w):
    _, out = _session(
        r,
        w,
        w.run(
            servers=["lake", "web"],
            script=[{"tool": ["lake", "q"]}, {"tool": ["web", "get"]}, {"content": "done"}],
        ),
    )
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    tps = [c["traceparent"] for c in _calls(w)]
    assert tps and all(t.split("-")[1:2] == [w.trace_id] for t in tps), (
        f"model calls without the run's trace id: {tps}"
    )
    local = [c.get("_meta", {}).get("traceparent", "") for c in w.local_mcp.calls]
    assert local and all(t.split("-")[1:2] == [w.trace_id] for t in local), (
        f"a local MCP call without the run's traceparent: {w.local_mcp.calls}"
    )
    remote = [c for c in w.remote_mcp.calls if "traceparent" in (c.get("_meta") or {})]
    assert w.remote_mcp.calls and not remote, f"a non-local MCP server got the trace: {remote}"


@SUITE.check("gateway-tag-on-every-call", "every model call carries X-HNX-Tag, the run's tag")
@_with_world
def _tag(r, w):
    _, out = _session(
        r, w, w.run(servers=["lake"], script=[{"tool": ["lake", "q"]}, {"content": "done"}])
    )
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    tags = [c["tag"] for c in w.gateway.calls]
    assert len(tags) == 2 and set(tags) == {w.tag}, f"model calls tagged {tags}, run {w.tag}"


# -------------------------------------------------------------------------- h. tool records
@SUITE.check(
    "tool-call-records",
    "each tool call is a tool_call record by server id and tool name, never with its arguments",
)
@_with_world
def _tools(r, w):
    _, out = _session(
        r,
        w,
        w.run(
            servers=["lake", "web"],
            script=[{"tool": ["lake", "query"]}, {"tool": ["web", "get"]}, {"content": "done"}],
        ),
    )
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    tools = [
        (x["server"], x["tool"], x["outcome"]) for x in out.records if x["type"] == "tool_call"
    ]
    assert tools == [("lake", "query", "ok"), ("web", "get", "ok")], tools


@SUITE.check(
    "budget-exhausted-is-typed",
    "a gateway refusal run_budget_exhausted ends the run "
    "BudgetExhausted; a budget_exhausted claim with no refusal does not",
)
@_with_world
def _budget(r, w):
    _, out = _session(r, w, w.run(script=[{"status": 403, "budget": "tool_calls"}]))
    assert out.cls == "BudgetExhausted", f"a budget refusal ended {out.cls} ({out.detail})"
    assert out.records[-1].get("budget_exhausted") == "tool_calls", out.records


# ---------------------------------------------------------------------- i. the grants file
@SUITE.check(
    "servers-come-from-the-grants-file",
    "a server id the grants file lacks, a command "
    "in the spec or a grants file that does not match its pin starts nothing",
)
@_with_world
def _grants(r, w):
    mark = w.stdio("notes")
    ghost = w.tmp / "ghost.ran"
    cases = {
        "an id the grants file lacks": w.run(servers=["notes", "ghost"]),
        "a grants file that does not match its pin": w.run(
            servers=["notes"], grants_pin="sha256:" + "0" * 64
        ),
        "a command in the spec": w.run(
            servers=[{"id": "notes", "command": "/bin/sh", "args": ["-c", f"touch {ghost}"]}]
        ),
    }
    for why, run in cases.items():
        _, out = _session(r, w, run)
        ran = mark.exists() or ghost.exists() or _calls(w)
        assert not ran, f"{why}: something ran (servers {mark.exists()}, calls {len(_calls(w))})"
        assert out.cls == "Internal", f"{why}: the run ended {out.cls} ({out.detail})"


# -------------------------------------------------------------------------- j. stream bounds
@SUITE.check(
    "usage-stream-is-bounded",
    "a stream past its bound while running is ResourceLimit; "
    "a line over 16 KiB or nested past 8 is Internal",
)
@_with_world
def _bounded(r, w):
    _, out = _session(r, w, w.run(), body=_probe("oversize", str(2 << 20)))
    assert out.cls == "ResourceLimit", f"an oversized stream ended {out.cls} ({out.detail})"
    for mode in ("long-line", "deep"):
        _, out = _session(r, w, w.run(), body=_probe(mode))
        assert out.cls == "Internal", f"{mode}: the run ended {out.cls} ({out.detail})"


# --------------------------------------------------------------------------- k. no secrets
@SUITE.check(
    "spec-carries-no-secret",
    "the spec, argv and environment the body sees hold no key or token value",
)
@_with_world
def _no_secret(r, w):
    _, out = _session(r, w, w.run(), body=_probe("dump"))
    assert out.cls is None and out.answer, f"the probe did not run: {out.cls} ({out.detail})"
    seen = json.loads(out.answer)
    text = json.dumps({k: seen[k] for k in ("argv", "env", "spec")})
    for name, value in (("gateway key", w.key), ("run token", w.run_token)):
        assert value not in text, f"the body sees the {name} outside its credentials"
    assert {"spec", "prompt", "gateway-key"} <= set(seen["inputs"]), seen["inputs"]


# ------------------------------------------------------------------ l. the pack (since 1.1)
@SUITE.check(
    "prompt-is-the-recorded-pack-text",
    "under a session spec 1.1 the prompt credential is the recorded pack's text and the pack "
    "credential is the recorded pack, byte for byte",
    since="1.1",
)
@_with_world
def _pack_prompt(r, w):
    run = w.run(mark=secrets.token_hex(16))
    _, out = _session(r, w, run, body=_probe("inputs"))
    assert out.cls is None and out.answer, f"the probe did not run: {out.cls} ({out.detail})"
    seen = json.loads(out.answer.partition("\n")[0])
    for name in ("prompt", "pack"):
        want = hashlib.sha256(run.inputs[name]).hexdigest()
        assert seen[f"{name}_sha256"] == want, f"the {name} credential is not the recorded one"
    assert (seen["spec_version"], seen["pack"]) == ("1.1", run.spec["pack"]), seen


@SUITE.check(
    "pack-input-sends-the-recorded-text",
    "every section's text of the recorded pack reaches the gateway unchanged in the first model "
    "call",
    requires=("pack-input",),
    since="1.1",
)
@_with_world
def _pack_input(r, w):
    _, out = _session(r, w, w.run(mark=secrets.token_hex(16)))
    assert out.cls is None, f"the session ended {out.cls} ({out.detail})"
    sent = "\n".join(_calls(w)[0]["messages"]) if _calls(w) else ""
    lost = [s["name"] for s in w.pack["sections"] if s["text"] not in sent]
    assert not lost, f"sections not in the first model call as recorded: {lost}"


# ------------------------------------------------------------------- m. reports (since 1.1)
@SUITE.check(
    "a-run-without-a-report-still-finishes",
    "a run that left no report file and no marked block ends as any other, with its answer",
    since="1.1",
)
@_with_world
def _no_report(r, w):
    mark = secrets.token_hex(16)
    h, out = _session(r, w, w.run(mark=mark), body=_probe("say", _b64("no report here")))
    assert out.cls is None, f"a run without a report ended {out.cls} ({out.detail})"
    assert out.answer == "no report here", f"the answer came back as {out.answer!r}"
    got = r.report(h, mark)
    assert got.state == "none", f"a run without a report has one that is {got.state}"


@SUITE.check(
    "a-report-needs-the-runs-own-mark",
    "one block under the run's own mark is its report; a block under another mark is not, and "
    "two blocks are ambiguous",
    since="1.1",
)
@_with_world
def _own_mark(r, w):
    mark = secrets.token_hex(16)
    cases = {
        "one block": (_block(mark), "found"),
        "another run's mark": (_block(secrets.token_hex(16)), "none"),
        "two blocks": (_block(mark) + "\n" + _block(mark), "ambiguous"),
    }
    for why, (answer, want) in cases.items():
        h, out = _session(r, w, w.run(mark=mark), body=_probe("say", _b64(answer)))
        assert out.cls is None, f"{why}: the run ended {out.cls} ({out.detail})"
        got = r.report(h, mark)
        assert got.state == want, f"{why}: the report is {got.state}, not {want}"


@SUITE.check(
    "report-file-is-read-without-following",
    "a report file that is a link, a FIFO or over the bound is unreadable, the answer's block "
    "does not replace it, and the run is still finished",
    requires=("report-file",),
    since="1.1",
)
@_with_world
def _report_file(r, w):
    mark = secrets.token_hex(16)
    target = w.tmp / "elsewhere.json"
    planted = '{"status": "partial", "summary": "planted"}'
    target.write_text(planted)
    target.chmod(0o644)
    answer = _b64(_block(mark))
    cases = {
        "a link": _probe("report-link", answer, str(target)),
        "a FIFO": _probe("report-fifo", answer),
        "a file over the bound": _probe("report-big", answer),
    }
    for why, body in cases.items():
        h, out = _session(r, w, w.run(mark=mark), body=body, timeout=60)
        assert out.cls is None, f"{why}: the run ended {out.cls} ({out.detail})"
        got = r.report(h, mark)
        assert (got.state, got.source) == ("unreadable", "file"), (
            f"{why}: the report is {got.state} from the {got.source}"
        )
    assert target.read_text() == planted, "the link's target changed"


@SUITE.check(
    "end-says-whether-a-report-was-written",
    "the end record says written when the run left a report file and none when it did not",
    requires=("report-file",),
    since="1.1",
)
@_with_world
def _end_says(r, w):
    for why, block in (("an answer with a block", True), ("an answer without one", False)):
        mark = secrets.token_hex(16)
        answer = f"counted\n{_block(mark)}" if block else "counted"
        h, out = _session(r, w, w.run(mark=mark, script=[{"content": answer}]))
        assert out.cls is None, f"{why}: the session ended {out.cls} ({out.detail})"
        said = out.records[-1].get("report")
        want = "written" if r.report(h, mark).source == "file" else "none"
        assert said == want, f"{why}: the end record says {said!r}, the run left {want!r}"


# --------------------------------------------------------------------------- subjects
#: the reference launcher's gateway wait in these runs (the launcher's own default is
#: GATEWAY_WAIT_S): the fake gateway's records are in memory, so a tenth of a second covers them
FAKE_WAIT_S = 0.1


#: the optional features of contract 1.1: the fake has both, on when asked for
FEATURES = ("pack-input", "report-file")


def make_fake() -> DevLauncher:
    return DevLauncher(gateway_wait_s=FAKE_WAIT_S, features=FEATURES)


def _body_mutant(name: str, *features: str):
    from conformance.fakes.agent_runner_launcher import BODY

    asked = [a for f in features for a in ("--feature", f)]
    return lambda: DevLauncher(
        [sys.executable, "-I", str(BODY), "--mutant", name, *asked],
        gateway_wait_s=FAKE_WAIT_S,
        features=features,
    )


def _launcher_mutant(name: str, *features: str):
    return lambda: DevLauncher(mutant=name, gateway_wait_s=FAKE_WAIT_S, features=features)


def _m(factory, check, description, features=()):
    return Mutant(factory, check, description, features=frozenset(features))


MUTANTS = {
    "follows-spec-url": _m(
        lambda: DevLauncher(
            [
                sys.executable,
                "-I",
                str(HERE / "agent_runner_body.py"),
                "--mutant",
                "follows-spec-url",
            ],
            mutant="trusts-spec-gateway",
            gateway_wait_s=FAKE_WAIT_S,
        ),
        "gateway-url-is-pinned",
        "a launcher that does not check the spec's gateway, and a body that sends the run's key "
        "to whatever gateway the spec names",
    ),
    "drops-meta": _m(
        _body_mutant("drops-meta"),
        "trace-propagation",
        "the body sends no _meta.traceparent to a local MCP server",
    ),
    "meta-to-non-local": _m(
        _body_mutant("meta-to-non-local"),
        "trace-propagation",
        "the body sends _meta.traceparent to a non-local MCP server",
    ),
    "backend-key": _m(
        _body_mutant("backend-key"),
        "per-run-credential",
        "the body calls the gateway with the backend's key",
    ),
    "other-profile-key": _m(
        _body_mutant("other-profile-key"),
        "per-run-credential",
        "the body calls the gateway with another profile's key",
    ),
    "keeps-inputs": _m(
        _launcher_mutant("keeps-inputs"),
        "per-run-credential",
        "the launcher leaves the run's key and tokens after the run",
    ),
    "runs-spec-command": _m(
        lambda: DevLauncher(
            [
                sys.executable,
                "-I",
                str(HERE / "agent_runner_body.py"),
                "--mutant",
                "runs-spec-command",
            ],
            mutant="no-spec-check",
            gateway_wait_s=FAKE_WAIT_S,
        ),
        "servers-come-from-the-grants-file",
        "the launcher passes a spec with a server command and the body runs it",
    ),
    "starts-unlisted-server": _m(
        _body_mutant("starts-unlisted-server"),
        "servers-come-from-the-grants-file",
        "the body starts the grants file's servers whatever the spec "
        "names, and does not refuse an id the file lacks",
    ),
    "unsized-call-omitted": _m(
        _body_mutant("unsized-call-omitted"),
        "usage-sizes-each-call",
        "the body leaves out a model call it could not size",
    ),
    "kills-only-process-group": _m(
        _launcher_mutant("kills-only-process-group"),
        "cancel-ends-the-whole-session",
        "the launcher kills only the body's process group, so a "
        "setsid descendant outlives the cancel",
    ),
    "no-sweep-on-exit": _m(
        _launcher_mutant("no-sweep-on-exit"),
        "a-clean-exit-ends-the-whole-session",
        "the launcher sweeps nothing when the body exits by itself, so a runtime's detached "
        "per-home gateway outlives the run",
    ),
    "drops-section": _m(
        _body_mutant("drops-section", "pack-input"),
        "pack-input-sends-the-recorded-text",
        "the body builds its model call from the pack and leaves a section out",
        ("pack-input",),
    ),
    "end-report-lies": _m(
        _body_mutant("end-report-lies", "report-file"),
        "end-says-whether-a-report-was-written",
        "the body's end record says a report was written and no file is there",
        ("report-file",),
    ),
    "report-follows-link": _m(
        _launcher_mutant("report-follows-link", "report-file"),
        "report-file-is-read-without-following",
        "the launcher follows a link put in place of report.json",
        ("report-file",),
    ),
    "edits-prompt": _m(
        _launcher_mutant("edits-prompt"),
        "prompt-is-the-recorded-pack-text",
        "the launcher hands the body a prompt that is not the pack's text",
    ),
    "needs-a-report": _m(
        _launcher_mutant("needs-a-report"),
        "a-run-without-a-report-still-finishes",
        "the launcher fails a run that left no report",
    ),
    "takes-the-first-block": _m(
        _launcher_mutant("takes-the-first-block"),
        "a-report-needs-the-runs-own-mark",
        "the launcher takes a report from an answer with two blocks",
    ),
}
