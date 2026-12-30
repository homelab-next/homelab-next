# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-runtime-hermes-activity-sender
#   kind: job
#   purpose: Forward one agent run's live state (session start, each model call and tool, end) to the status hub's push ingest, summary tier only, never failing or slowing the run.
#   owner: platform
#   trigger: [script:agent-runtime-hermes-usage-plugin]
#   inputs: the run's activity spool ($HNX_RUN_DIR/activity.jsonl, written by the usage plugin); the ingest URL and the sender's bearer token from the runner body
#   outputs: POSTs to the hub's /ingest/agent-activity; nothing on stdout
#   exit:
#     "0": not run as a program; the runner body imports it
"""The runner-side half of the hub's agent activity (ADR-0013 stage 1b, docs/status.md).

Two halves, joined by one file. The usage plugin runs inside the runtime and appends **one
summary record per step** to the run's *activity spool*, ``$HNX_RUN_DIR/activity.jsonl``
(``kind``, ``time``, a tool's *name*, an outcome, token counts: no prompt, no tool input or
output; for an agent the deploy named, a ``tool_start`` may carry ``doing``, the model's own
words for that call). The runner body runs the :class:`Sender`: a daemon thread that reads the spool, adds
the run's identity, builds schema-valid summary events (``schemas/status/agent_activity``) and
POSTs them in small batches to the hub's ``POST /ingest/agent-activity`` with
``Authorization: Bearer <token>``. The token lives only in the runner body (read from a systemd
credential); the runtime, which a model's tool can read the environment of, never has it.

**Reporting never costs a turn.** Nothing here runs on the runtime's call path: the plugin does
one bounded append, the sender is a separate daemon thread with a short timeout. A POST that
fails (refused, timed out, a non-200 answer) drops that batch, counts it and backs off
:data:`BACKOFF_S` seconds; the run never waits on it and never learns of it. The only wait is
:meth:`Sender.close`, which flushes the last events for at most ``flush_s`` seconds. Every error
is swallowed. The sender follows no redirect (the token never reaches another host), refuses a
plain ``http://`` URL unless the caller opted in, and rebuilds every event from a whitelist, so
a line a tool wrote into the spool can name nothing but a kind, a tool name, an outcome,
counts and ``doing``.

``doing`` is never in a summary event: it goes as a detail record ``{event_id, session_id, time,
doing}`` of its ``tool_start``, and only over ``https://``. Over plain HTTP it is left out and
counted (``doing_withheld``).

**What "working" and "stuck" mean here.** The hub derives a session's state from its last event
and an injected clock: a session with no event for its stuck threshold is ``stuck``. A model call
that has been sent and not answered is ``prompt`` (pending); while a *streaming* call delivers
tokens the plugin adds a ``heartbeat`` at most every :data:`HEARTBEAT_S` seconds. A call that does
not stream shows no progress, so it emits no heartbeat: the session looks quiet for the whole call
and is ``stuck`` only after the threshold. That is the truth the runner has, and it is not
papered over with a timer.

Standard library only.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import ssl
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from typing import Any

#: the spool file in the run directory (the plugin writes it, the sender reads it)
SPOOL_FILE = "activity.jsonl"
#: seconds between two heartbeats of one streaming call (progress observed, never a timer alone)
HEARTBEAT_S = 30
#: records and bytes the plugin writes to one run's spool; a run beyond it drops the rest
MAX_SPOOL_RECORDS = 5000
MAX_SPOOL_BYTES = 1_048_576
#: seconds between two POSTs of one run (the hub's rate limit is per sender, shared by every run)
FLUSH_INTERVAL_S = 5.0
#: records per POST
BATCH = 50
#: one POST's timeout, and how long a failed one keeps the sender quiet
TIMEOUT_S = 3.0
BACKOFF_S = 15.0
#: the kinds a spool record may carry (the plugin's; anything else is dropped)
KINDS = (
    "session_start",
    "session_end",
    "prompt",
    "usage",
    "tool_start",
    "tool_end",
    "heartbeat",
    "error",
)
OUTCOMES = ("success", "error", "denied", "pending", "info")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_AGENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}\Z")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
_TOOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_COUNT_MAX = 10_000_000_000
#: characters of the one text a tool call may carry
DOING_MAX = 80


def now_iso(t: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


def tool_name(name: Any) -> str | None:
    """The tool's name when the schema accepts it, else None (never anything but the name)."""
    return name if isinstance(name, str) and _TOOL.match(name) else None


def doing_text(value: Any) -> str | None:
    """``value`` as one line of at most :data:`DOING_MAX` characters, control characters out, or
    None. A longer text loses whole words from its end, never part of one: a secret cut in half
    would no longer be recognised by the hub's screen."""
    if not isinstance(value, str):
        return None
    chars = []
    for c in value[:4096]:
        kind = unicodedata.category(c)
        if kind in ("Cc", "Zl", "Zp"):
            chars.append(" ")
        elif not kind.startswith("C"):  # format characters and the like are dropped
            chars.append(c)
    text = " ".join("".join(chars).split())
    if len(text) > DOING_MAX:
        text = text[: DOING_MAX + 1].rpartition(" ")[0]
    return text or None


def spool_append(run_dir: str | None, record: dict[str, Any], state: dict[str, int]) -> None:
    """The plugin's one append: bounded by :data:`MAX_SPOOL_RECORDS` and :data:`MAX_SPOOL_BYTES`
    per run (``state`` holds the running totals), and a failed write is dropped."""
    if not run_dir:
        return
    line = json.dumps(record, separators=(",", ":")) + "\n"
    if state["records"] >= MAX_SPOOL_RECORDS or state["bytes"] + len(line) > MAX_SPOOL_BYTES:
        return
    try:
        with open(os.path.join(run_dir, SPOOL_FILE), "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        return
    state["records"] += 1
    state["bytes"] += len(line)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kw):
        return None


def tls_context(ca_file: str = "") -> ssl.SSLContext:
    """How the hub is verified: its certificate chain and its name, always, TLS 1.2 or later.
    ``ca_file`` (a site's own CA) is then the only trust anchor; without it, the machine's store.
    Raises when the file cannot be loaded."""
    ctx = ssl.create_default_context(cafile=ca_file or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def url_ok(url: str, allow_plain_http: bool) -> bool:
    """``https://host[:port]/path`` always; ``http://`` only when the caller opted in."""
    m = re.fullmatch(r"(https?)://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9/._-]*", url or "")
    return bool(m) and (m.group(1) == "https" or allow_plain_http)


class Sender:
    """Reads the run's spool and POSTs summary events to the hub's ingest; see the module doc.

    ``identity`` holds the run's ``session_id`` (the run id), ``agent``, ``model``, ``host``,
    ``runtime`` and ``surface``; a value the schema would refuse is left out of every event.
    ``sent``/``dropped``/``failed_posts``/``doing_withheld`` are the counters. ``post`` is the transport (tests
    inject one); the default is :func:`_post`.
    """

    def __init__(
        self,
        url: str,
        token: str,
        run_dir: str,
        identity: dict[str, str],
        *,
        allow_plain_http: bool = False,
        ca_file: str = "",
        post=None,
        clock=time.time,
        flush_interval_s: float = FLUSH_INTERVAL_S,
        timeout_s: float = TIMEOUT_S,
        backoff_s: float = BACKOFF_S,
    ) -> None:
        self.enabled = (
            bool(token)
            and url_ok(url, allow_plain_http)
            and _ID.match(identity.get("session_id", "")) is not None
        )
        self.url, self.token, self.run_dir = url, token, run_dir
        self._tls = None
        if self.enabled and url.startswith("https://"):
            try:
                self._tls = tls_context(ca_file)
            except (OSError, ValueError):  # no trust anchor, nothing is sent
                self.enabled = False
        self.timeout_s, self.backoff_s = timeout_s, backoff_s
        self.identity = {
            "session_id": identity.get("session_id", ""),
            "runtime": identity.get("runtime", "hermes"),
            "surface": "local",
        }
        for key, pattern in (("agent", _AGENT), ("model", _MODEL), ("host", _HOST)):
            if isinstance(identity.get(key), str) and pattern.match(identity[key]):
                self.identity[key] = identity[key]
        self.sent = self.dropped = self.failed_posts = self.doing_withheld = 0
        self._doing: dict[str, str] = {}  # event_id -> text, until its batch is sent or dropped
        self._post = post or self._default_post
        self._clock = clock
        self._interval = flush_interval_s
        self._seq = 0
        self._offset = 0
        self._quiet_until = 0.0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    # -- events ---------------------------------------------------------------------------------
    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        """One schema-valid summary event of this run; ``fields`` are filtered, never trusted."""
        with self._lock:
            self._seq += 1
            seq = self._seq
        ev: dict[str, Any] = dict(self.identity)
        ev.update(event_id=f"{self.identity['session_id']}:{seq}", kind=kind)
        t = fields.get("time")
        ev["time"] = t if isinstance(t, str) and _TIME.match(t) else now_iso(self._clock())
        tool = tool_name(fields.get("tool"))
        if tool:
            ev["tool"] = tool
        if fields.get("outcome") in OUTCOMES:
            ev["outcome"] = fields["outcome"]
        for key in ("tokens_in", "tokens_out"):
            v = fields.get(key)
            if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _COUNT_MAX:
                ev[key] = v
        return ev

    def emit(self, kind: str, **fields: Any) -> None:
        """Append an event the runner body itself reports (session start, end, failure) to the
        spool, behind the plugin's records, so the file's order is the run's order."""
        if not self.enabled:
            return
        rec = {"kind": kind, "time": now_iso(self._clock())}
        rec.update({k: v for k, v in fields.items() if k in ("tool", "outcome")})
        try:
            with open(os.path.join(self.run_dir, SPOOL_FILE), "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        except OSError:
            self.dropped += 1

    # -- the thread -----------------------------------------------------------------------------
    def start(self) -> None:
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="hnx-activity", daemon=True)
            self._thread.start()

    def close(self, flush_s: float = 5.0) -> None:
        """Stop the thread and flush what is left, for at most ``flush_s`` seconds."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=flush_s)
        self._thread = None
        if self.enabled:
            with contextlib.suppress(Exception):  # reporting never raises into the run
                self._drain(final=True, deadline=self._clock() + flush_s)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            with contextlib.suppress(Exception):
                self._drain(final=False)

    def _read_spool(self) -> list[dict[str, Any]]:
        """New complete lines of the spool, whitelisted into events."""
        out: list[dict[str, Any]] = []
        try:
            with open(os.path.join(self.run_dir, SPOOL_FILE), "rb") as f:
                f.seek(self._offset)
                data = f.read(MAX_SPOOL_BYTES)
        except OSError:
            return out
        end = data.rfind(b"\n") + 1  # a half-written last line waits for the next pass
        self._offset += end
        for line in data[:end].splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                self.dropped += 1
                continue
            if isinstance(rec, dict) and rec.get("kind") in KINDS:
                ev = self.event(rec["kind"], **{k: v for k, v in rec.items() if k != "kind"})
                out.append(ev)
                self._keep_doing(ev, rec.get("doing"))
            else:
                self.dropped += 1
        return out

    def _keep_doing(self, ev: dict[str, Any], value: Any) -> None:
        text = doing_text(value) if ev["kind"] == "tool_start" else None
        if text is None:
            return
        if self.url.startswith("https://"):
            self._doing[ev["event_id"]] = text
        else:
            self.doing_withheld += 1

    def _drain(self, final: bool, deadline: float | None = None) -> None:
        events = self._read_spool()
        for i in range(0, len(events), BATCH):
            chunk = events[i : i + BATCH]
            if self._clock() < self._quiet_until or (deadline and self._clock() > deadline):
                self.dropped += len(events) - i
                return
            if self._send(chunk):
                self.sent += len(chunk)
            else:
                self.dropped += len(events) - i
                self.failed_posts += 1
                self._quiet_until = self._clock() + self.backoff_s
                return

    def _send(self, events: list[dict[str, Any]]) -> bool:
        body: dict[str, Any] = {"summary": events}
        detail = [
            {
                "event_id": e["event_id"],
                "session_id": e["session_id"],
                "time": e["time"],
                "doing": self._doing.pop(e["event_id"]),
            }
            for e in events
            if e["event_id"] in self._doing
        ]
        if detail:
            body["detail"] = detail
        try:
            return bool(self._post(self.url, self.token, body, self.timeout_s))
        except Exception:
            return False

    def _default_post(self, url: str, token: str, body: dict[str, Any], timeout_s: float) -> bool:
        req = urllib.request.Request(
            url,
            data=json.dumps(body, separators=(",", ":")).encode(),
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "hnx-agent-activity",
            },
        )
        handlers: list[Any] = [NoRedirect]
        if self._tls is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._tls))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                resp.read(4096)
                return resp.status == 200
        except (urllib.error.URLError, OSError, ValueError):
            return False
