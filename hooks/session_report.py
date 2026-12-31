#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: session-report
#   kind: service
#   purpose: Follow the session files of the folders named in its settings and report each tool call's names and short line to the status hub.
#   owner: status-hub
#   trigger: [manual]
#   inputs: a settings file (--config, JSON); the session files under its claude_projects and codex_sessions; the sender's token
#   outputs: POSTs to the hub's ingest; one line of counts on stderr when something was dropped or unreadable; with --print the bytes on stdout instead
#   exit:
#     "0": stopped, or --once done
#     "2": the settings cannot be used
"""The working sessions of one machine, reported to the status hub (docs/status.md, "Session
cards").

It reads the session files a coding CLI writes and is never in the path of a tool call: a hub that
is away, or a fault here, costs the session nothing.  It follows **only the folders its settings
name**: no folder named, nothing read.

What leaves the machine is built by :func:`encode` from two allow lists.  A command, a prompt, a
tool's input or output, a path or the title of a task never does.  A command is read here for one
thing: the name of the machine it names, out of the settings' own list.  The line a call carries
(``doing``) is the description the CLI wrote beside a shell command (Codex: the first sentence of
its latest note), as plain text of at most 80 characters; a line that looks as if it holds a
secret is not sent at all, and the hub screens every line again.

Settings (JSON)::

    {"url": "https://hub.example.com/ingest/agent-activity", "ca_file": "/etc/x/ca.pem",
     "token_credential": "session-report", "host": "build-01", "agent": "build-session",
     "claude_projects": ["/home/user/.claude/projects/-home-user-work"],
     "codex_sessions": "/home/user/.codex/sessions",
     "machines": {"web-01": ["web-01", "web-01.example.com"]}}

The token is the file ``$CREDENTIALS_DIRECTORY/<token_credential>`` (systemd ``LoadCredential``)
or the environment variable ``token_env`` names.  A second machine runs this same program with its
own ``host``, ``agent``, token and folders.  Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: nothing older than this is ever read at start or sent
WINDOW_S = 3600
#: bytes from a file's end that are read when it is first seen
FIRST_BYTES = 4 * 1024 * 1024
#: a longer line is skipped and counted
MAX_LINE = 8 * 1024 * 1024
#: what one pass reads of one file at most; the rest waits for the next pass
PASS_BYTES = 16 * 1024 * 1024
#: files followed, calls waiting for their result and events waiting to be sent
MAX_FILES, MAX_CALLS, MAX_QUEUE = 500, 1000, 2000
#: tool calls in one POST (each is at most an event and its line)
BATCH = 50
TIMEOUT_S = 5.0
BACKOFF_S = (15.0, 120.0)
DOING_MAX = 80

#: every key that may leave this machine, and no other
SUMMARY_FIELDS = (
    "event_id",
    "session_id",
    "parent_session_id",
    "runtime",
    "engine",
    "host",
    "agent",
    "time",
    "kind",
    "tool",
    "outcome",
    "target",
)
DETAIL_FIELDS = ("event_id", "session_id", "time", "doing")
_SHAPES = {
    "event_id": r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}",
    "session_id": r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}",
    "parent_session_id": r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}",
    "runtime": r"claude-code|codex",
    "engine": r"claude|local|codex",
    "host": r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",
    "agent": r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}",
    "time": r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
    "kind": r"tool_start|tool_end|stop|session_end",
    "tool": r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}",
    "outcome": r"success|error|info",
    "target": r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",
}
_SHAPE = {k: re.compile(v, re.A) for k, v in _SHAPES.items()}
_CLAUDE_SHELL = ("Bash", "PowerShell")
_CODEX_SHELL = ("exec", "exec_command", "shell", "shell_command")
#: a line holding one of these is dropped whole: a few lost words cost less than one secret
_SECRET = tuple(
    re.compile(p)
    for p in (
        r"(?i)\b(?:password|passwd|pwd|passphrase|pass|pw|secret|token|key)s?"
        r"(?:\s+is)?[\s:=]+(?=[A-Za-z]*[^A-Za-z\s])\S+",
        r"(?i)\b(?:password|passwd|passphrase|secret|token|api[_-]?key)\s*[:=]\s*\S+",
        r"(?i)\bbearer\s+\S{8,}",
        r"\b(?:sk|ghp|gho|ghs|glpat|xox[abp]|AKIA)[-_A-Za-z0-9]{12,}",
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}",
        r"-----BEGIN",
        r"://[^/\s:]+:[^/\s@]+@",
        r"(?<![\w-])-p\s*(?=\S*[A-Za-z])(?=\S*[^A-Za-z\s])\S{4,}",
        r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])",
        r"(?=[A-Za-z0-9+/_=-]*?[a-z])(?=[A-Za-z0-9+/_=-]*?[A-Z])"
        r"(?=[A-Za-z0-9+/_=-]*?[0-9])[A-Za-z0-9+/_=-]{24,}",
    )
)


class SettingsError(ValueError):
    """The settings cannot be used."""


# ---------------------------------------------------------------- text
def plain_line(text: Any) -> str | None:
    """``text`` as one plain line: markup and control characters out, at most :data:`DOING_MAX`
    characters, cut at a whole word; None when nothing is left or it looks like a secret."""
    if not isinstance(text, str):
        return None
    text = text[:4096]
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in text)
    text = "".join(c for c in text if not unicodedata.category(c).startswith("C"))
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)  # a link keeps its words
    text = re.sub(r"</?[A-Za-z!][^<>]*>", " ", text)
    text = re.sub(r"[`*<>]+|(?<!\w)_+|_+(?!\w)|^\s*[#>-]+\s+", " ", text)
    text = " ".join(unicodedata.normalize("NFKC", text).split())
    if any(rx.search(text) for rx in _SECRET):
        return None
    if len(text) > DOING_MAX:
        cut = text[: DOING_MAX + 1]
        text = cut[: cut.rfind(" ")].rstrip() if " " in cut else ""
    return text or None


def first_sentence(text: str) -> str:
    return re.split(r"(?<=[.!?])\s|\n", text.strip(), maxsplit=1)[0]


class Machines:
    """The names and addresses of the machines, and the one a command names."""

    def __init__(self, table: Mapping[str, Sequence[str]]) -> None:
        self.of = {str(a).lower(): name for name, aliases in table.items() for a in aliases if a}
        self.rx = None
        if self.of:
            longest = sorted(self.of, key=len, reverse=True)
            # whole names only: not a part of a longer word, number, name or address
            self.rx = re.compile(
                r"(?<![A-Za-z0-9_.-])(?:"
                + "|".join(map(re.escape, longest))
                + r")(?![A-Za-z0-9_-]|\.[A-Za-z0-9])",
                re.I,
            )

    def named(self, command: str) -> str | None:
        """The one machine ``command`` names; None for none, or for two or more."""
        if self.rx is None:
            return None
        found = {
            self.of[m.group(0).lower()]
            for m in self.rx.finditer(command)
            if not _in_path(command, *m.span())
        }
        return found.pop() if len(found) == 1 else None


def _in_path(command: str, start: int, end: int) -> bool:
    """Whether the word there is a folder of a path, which names no machine: ``/etc/app-01/x`` or
    ``app-01/x``, and not ``https://app-01/x``, ``me@app-01`` or an address before its page."""
    if command[max(0, start - 2) : start] == "//" or command[max(0, start - 1) : start] == "@":
        return False
    before, after = command[max(0, start - 1) : start], command[end : end + 1]
    address = not re.search(r"[A-Za-z]", command[start:end])
    return before in ("/", "\\") or (after == "/" and not address)


# ---------------------------------------------------------------- what leaves
def encode(events: Sequence[Mapping[str, Any]]) -> bytes:
    """The one way out: the body of a POST, made of the allow-listed keys alone, each in its
    shape.  An event that lacks a required one, or whose value has another shape, loses that key;
    a line is sent only for an event that is sent, and an event once."""
    summary, detail = [], []
    seen: set[str] = set()
    for e in events:
        out = {}
        for key in SUMMARY_FIELDS:
            value = e.get(key)
            if isinstance(value, str) and _SHAPE[key].fullmatch(value):
                out[key] = value
        if not {"event_id", "session_id", "runtime", "time", "kind"} <= set(out):
            continue
        if (
            out["event_id"] in seen
        ):  # read twice (a replaced file): the hub refuses a batch with both
            continue
        seen.add(out["event_id"])
        line = plain_line(e.get("doing"))
        if line:
            out["has_detail"] = True
            record = {**{k: out[k] for k in DETAIL_FIELDS if k in out}, "doing": line}
            detail.append(record)
        summary.append(out)
    return json.dumps({"summary": summary, "detail": detail}, sort_keys=True).encode("utf-8")


def _event_id(*parts: str) -> str:
    return "sr-" + hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def _child(session: str, agent: str) -> str:
    part = agent
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", agent):
        part = "a-" + hashlib.sha256(agent.encode("utf-8", "replace")).hexdigest()[:24]
    child = f"{session}:{part}"
    if len(child) <= 80:
        return child
    return f"{session[:40]}:{hashlib.sha256(child.encode()).hexdigest()[:32]}"


def _time(value: Any) -> float | None:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when.timestamp() if when.tzinfo else None


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- reading
class File:
    """One session file: where it was read to, and what of it the next lines need."""

    def __init__(self, path: Path, runtime: str) -> None:
        self.path, self.runtime = path, runtime
        self.inode = 0
        self.offset = 0
        self.skip = False  # the first line after a jump into the middle is half a line
        self.session = ""
        self.parent = ""
        self.agent = ""
        self.note = ""  # Codex: the latest note
        self.model = ""


class Follower:
    """Reads what is new in the session files and turns it into events."""

    def __init__(self, settings: Mapping[str, Any], clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self.host = str(settings["host"])
        self.agent = str(settings["agent"])
        self.claude = [Path(p) for p in settings.get("claude_projects") or ()]
        codex = settings.get("codex_sessions")
        self.codex = Path(codex) if codex else None
        self.machines = Machines(settings.get("machines") or {})
        self.files: OrderedDict[Path, File] = OrderedDict()
        #: call id -> (tool, target), for the result that follows
        self.calls: OrderedDict[tuple[str, str], tuple[str, str | None]] = OrderedDict()
        self.unreadable = 0

    def _paths(self) -> Iterator[tuple[Path, str, Path]]:
        for folder in self.claude:
            for pattern in ("*.jsonl", "*/subagents/**/*.jsonl"):
                for path in folder.glob(pattern):
                    yield path, "claude-code", folder
        if self.codex is not None:
            for path in self.codex.glob("**/rollout-*.jsonl"):
                yield path, "codex", self.codex

    def poll(self) -> list[dict[str, Any]]:
        """The events of every new, whole line of the files written to in the last hour."""
        now = self.clock()
        live: list[tuple[float, Path, str]] = []
        for path, runtime, folder in self._paths():
            try:
                mtime = path.stat().st_mtime
                if now - mtime > WINDOW_S:
                    continue
                # a link that leads out of a named folder is another folder's session: not read
                if not path.resolve().is_relative_to(folder.resolve()):
                    continue
            except OSError:
                continue
            live.append((mtime, path, runtime))
        live = sorted(live, reverse=True)[:MAX_FILES]
        keep = {path for _m, path, _r in live}
        for path in [p for p in self.files if p not in keep]:
            del self.files[path]
        events: list[dict[str, Any]] = []
        for _mtime, path, runtime in live:
            state = self.files.get(path)
            if state is None:
                state = self.files[path] = File(path, runtime)
            try:
                for line in self._lines(state):
                    events += self._line(state, line, now)
            except OSError:
                self.unreadable += 1
        return sorted(events, key=lambda e: e["time"])

    def _lines(self, state: File) -> Iterator[bytes]:
        with open(state.path, "rb") as fh:
            st = os.fstat(fh.fileno())
            if state.inode != st.st_ino or st.st_size < state.offset:  # new, replaced or shrunk
                state.inode = st.st_ino
                state.offset = max(0, st.st_size - FIRST_BYTES)
                state.skip = state.offset > 0
                self._head(state, fh)
            fh.seek(state.offset)
            done = 0
            while done < PASS_BYTES:
                line = fh.readline(MAX_LINE)
                if not line.endswith(b"\n"):
                    if len(line) < MAX_LINE:
                        return  # half written: read again once its end is there
                    while line and not line.endswith(b"\n"):
                        line = fh.readline(MAX_LINE)
                    if not line:
                        return
                    state.offset = fh.tell()
                    state.skip = False
                    self.unreadable += 1
                    continue
                done += len(line)
                state.offset = fh.tell()
                if state.skip:
                    state.skip = False
                    continue
                yield line

    def _head(self, state: File, fh: Any) -> None:
        """Who the session is: from the file's name and, for Codex and a helper, its head."""
        if state.runtime == "codex":
            doc = _json(fh.readline(MAX_LINE))
            payload = doc.get("payload") if doc.get("type") == "session_meta" else None
            if isinstance(payload, Mapping):
                state.session = str(payload.get("id") or "")
            state.session = state.session or state.path.stem
            state.agent = "codex"
            return
        if "subagents" in state.path.parts:
            parts = state.path.parts
            state.parent = parts[parts.index("subagents") - 1]
            state.session = _child(state.parent, state.path.stem.removeprefix("agent-"))
            try:
                with open(state.path.with_suffix(".meta.json"), "rb") as meta:
                    kind = _json(meta.read(65536)).get("agentType")
            except OSError:
                kind = None
            state.agent = re.sub(r"[^A-Za-z0-9._:-]", "-", str(kind or "helper"))[:64].strip("-.:_")
        else:
            state.session, state.agent = state.path.stem, self.agent

    def _event(
        self, state: File, when: float, kind: str, ident: str, **more: Any
    ) -> dict[str, Any]:
        codex = state.runtime == "codex"
        engine = None
        if state.model:
            own = state.model.startswith(("gpt-", "o3", "o4", "codex") if codex else "claude-")
            engine = ("codex" if codex else "claude") if own else "local"
        event = {
            "event_id": _event_id(state.session, kind, ident),
            "session_id": state.session,
            "parent_session_id": state.parent or None,
            "runtime": state.runtime,
            "engine": engine,
            "host": self.host,
            "agent": state.agent,
            "time": _iso(when),
            "kind": kind,
            **more,
        }
        return {k: v for k, v in event.items() if v}

    def _call(
        self,
        state: File,
        when: float,
        ident: str,
        tool: str,
        command: str | None,
        doing: str | None,
    ) -> dict[str, Any]:
        target = self.machines.named(command) if command else None
        self.calls[(state.session, ident)] = (tool, target)
        while len(self.calls) > MAX_CALLS:
            self.calls.popitem(last=False)
        return self._event(
            state, when, "tool_start", ident, tool=tool, target=target, doing=plain_line(doing)
        )

    def _result(self, state: File, when: float, ident: str, failed: bool) -> list[dict[str, Any]]:
        call = self.calls.pop((state.session, ident), None)
        if call is None:
            return []
        tool, target = call
        events = [
            self._event(
                state,
                when,
                "tool_end",
                ident,
                tool=tool,
                target=target,
                outcome="error" if failed else "success",
            )
        ]
        if tool == "SubagentHandback" and state.parent:  # the helper's last act
            events.append(self._event(state, when, "session_end", ident, outcome="info"))
        return events

    def _line(self, state: File, line: bytes, now: float) -> list[dict[str, Any]]:
        doc = _json(line)
        if not doc:
            self.unreadable += 1
            return []
        when = _time(doc.get("timestamp"))
        try:
            if state.runtime == "codex":
                return self._codex(state, doc, when, now)
            return self._claude(state, doc, when, now)
        except (AttributeError, KeyError, TypeError, ValueError):
            self.unreadable += 1  # a shape this program does not know
            return []

    def _claude(
        self, state: File, doc: Mapping[str, Any], when: float | None, now: float
    ) -> list[dict[str, Any]]:
        kind = doc.get("type")
        if kind not in ("assistant", "user") or when is None or now - when > WINDOW_S:
            return []
        message = doc.get("message") or {}
        content = message.get("content")
        blocks = [b for b in content if isinstance(b, Mapping)] if isinstance(content, list) else []
        events = []
        if kind == "user":
            for b in blocks:
                if b.get("type") == "tool_result":
                    ident = str(b.get("tool_use_id"))
                    events += self._result(state, when, ident, b.get("is_error") is True)
            return events
        model = str(message.get("model") or "")
        if model and not model.startswith("<"):  # "<synthetic>": the program's own message
            state.model = model
        for b in blocks:
            if b.get("type") != "tool_use":
                continue
            tool = re.sub(r"[^A-Za-z0-9._:/-]", "-", str(b["name"]))[:128]
            given = b.get("input") if isinstance(b.get("input"), Mapping) else {}
            shell = tool in _CLAUDE_SHELL
            command = str(given.get("command") or "") if shell else None
            doing = given.get("description") if shell else None
            events.append(self._call(state, when, str(b["id"]), tool, command, doing))
        if message.get("stop_reason") == "end_turn":
            over = "session_end" if state.parent else "stop"
            ident = str(doc.get("uuid") or message.get("id"))
            events.append(self._event(state, when, over, ident, outcome="info"))
        return events

    def _codex(
        self, state: File, doc: Mapping[str, Any], when: float | None, now: float
    ) -> list[dict[str, Any]]:
        payload = doc.get("payload")
        if not isinstance(payload, Mapping):
            return []
        kind = payload.get("type")
        if doc.get("type") == "turn_context":
            state.model = str(payload.get("model") or state.model)
        if kind == "message" and payload.get("phase") == "commentary":
            words = " ".join(
                str(c.get("text") or "")
                for c in payload.get("content") or ()
                if isinstance(c, Mapping) and c.get("type") == "output_text"
            )
            state.note = first_sentence(words)
        if when is None or now - when > WINDOW_S:
            return []
        if kind in ("custom_tool_call", "function_call"):
            tool = re.sub(r"[^A-Za-z0-9._:/-]", "-", str(payload["name"]))[:128]
            given = payload.get("input", payload.get("arguments"))
            command = str(given or "") if tool in _CODEX_SHELL else None
            return [self._call(state, when, str(payload["call_id"]), tool, command, state.note)]
        if kind in ("custom_tool_call_output", "function_call_output"):
            return self._result(state, when, str(payload["call_id"]), False)
        if kind == "task_complete":
            state.note = ""
            ident = str(payload.get("turn_id") or when)
            return [self._event(state, when, "stop", ident, outcome="info")]
        return []


def _json(raw: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


# ---------------------------------------------------------------- sending
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: urllib would copy the token to the host it names. No new request means
    that the answer is raised as the error it is."""

    def redirect_request(self, *_args: Any) -> None:
        return None


class Sender:
    """Events wait in a bounded queue; a hub that is away loses the oldest, and nothing else."""

    def __init__(self, settings: Mapping[str, Any], clock: Callable[[], float] = time.time) -> None:
        self.url = str(settings["url"])
        self.settings = settings
        self.clock = clock
        self.queue: deque[dict[str, Any]] = deque(maxlen=MAX_QUEUE)
        self.quiet_until = 0.0
        self.pause = BACKOFF_S[0]
        self.sent = self.dropped = 0
        context = ssl.create_default_context(cafile=settings.get("ca_file") or None)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )

    def token(self) -> str:
        name = self.settings.get("token_credential")
        folder = os.environ.get("CREDENTIALS_DIRECTORY")
        if name and folder:
            try:
                return (Path(folder) / str(name)).read_text("utf-8").strip()
            except OSError:
                return ""
        return os.environ.get(str(self.settings.get("token_env") or ""), "").strip()

    def post(self, body: bytes) -> None:
        req = urllib.request.Request(
            self.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token()}",
                "User-Agent": "hnx-session-report",
            },
            method="POST",
        )
        with self.opener.open(req, timeout=TIMEOUT_S) as resp:
            resp.read(65536)

    def add(self, events: Sequence[Mapping[str, Any]]) -> None:
        self.dropped += max(0, len(self.queue) + len(events) - MAX_QUEUE)
        self.queue.extend(dict(e) for e in events)

    def flush(self) -> None:
        """Send what waits, a batch at a time, until it is empty or a POST fails."""
        now = self.clock()
        while self.queue and now >= self.quiet_until:
            batch = [self.queue.popleft() for _ in range(min(BATCH, len(self.queue)))]
            fresh = [e for e in batch if now - (_time(e["time"]) or 0) <= WINDOW_S]
            self.dropped += len(batch) - len(fresh)
            if not fresh:
                continue
            try:
                self.post(encode(fresh))
            except urllib.error.HTTPError as exc:
                if exc.code == 409:  # a line the hub already has otherwise: send without lines
                    try:
                        self.post(encode([{**e, "doing": None} for e in fresh]))
                        self.sent += len(fresh)
                        continue
                    except OSError:
                        pass
                if exc.code in (401, 429) or exc.code >= 500:  # may pass: kept for an hour
                    self._wait(fresh, now)
                else:  # refused: the same bytes would be refused again
                    self.dropped += len(fresh)
                    self.quiet_until = now + self.pause
            except (OSError, http.client.HTTPException):  # away, timeout, a bad certificate
                self._wait(fresh, now)
            else:
                self.sent += len(fresh)
                self.pause = BACKOFF_S[0]

    def _wait(self, batch: list[dict[str, Any]], now: float) -> None:
        self.queue.extendleft(reversed(batch))
        self.quiet_until = now + self.pause
        self.pause = min(self.pause * 2, BACKOFF_S[1])


def load_settings(path: str) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise SettingsError(f"{path} cannot be read ({type(exc).__name__})") from None
    if not isinstance(doc, dict):
        raise SettingsError("the settings are a JSON object")
    for key in ("url", "host", "agent"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise SettingsError(f"{key} is missing")
    parts = urllib.parse.urlsplit(doc["url"])
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise SettingsError("url must be https://, without credentials")
    for key in ("host", "agent"):
        if not _SHAPE[key].fullmatch(doc[key]):
            raise SettingsError(f"{key} is not a plain name")
    folders = doc.get("claude_projects") or []
    if not isinstance(folders, list) or not all(isinstance(f, str) for f in folders):
        raise SettingsError("claude_projects is a list of folders")
    named = [*folders, *([doc["codex_sessions"]] if doc.get("codex_sessions") else [])]
    if not named:
        raise SettingsError("no folder is named (claude_projects, codex_sessions): nothing to read")
    if not all(isinstance(f, str) and os.path.isabs(f) for f in named):
        raise SettingsError("every folder is an absolute path")
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="session_report.py")
    ap.add_argument("--config", required=True, help="the settings file (JSON)")
    ap.add_argument("--interval", type=float, default=5.0, help="seconds between two passes")
    ap.add_argument("--once", action="store_true", help="one pass, then stop")
    ap.add_argument("--print", action="store_true", help="print what would be sent; send nothing")
    args = ap.parse_args(argv)
    try:
        settings = load_settings(args.config)
        follower, sender = Follower(settings), Sender(settings)
    except (SettingsError, OSError, ssl.SSLError) as exc:
        print(f"session_report: {exc}", file=sys.stderr)
        return 2
    said = (0, 0)
    try:
        while True:
            events = follower.poll()
            if args.print:
                for i in range(0, len(events), BATCH):
                    print(encode(events[i : i + BATCH]).decode("utf-8"))
            else:
                sender.add(events)
                sender.flush()
            counts = (sender.dropped, follower.unreadable)
            if counts != said:
                said = counts
                print(
                    f"session_report: sent {sender.sent}, dropped {counts[0]}, "
                    f"unreadable {counts[1]}",
                    file=sys.stderr,
                )
            if args.once:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
