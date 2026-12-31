# SPDX-License-Identifier: Apache-2.0
"""The session reporter (``hooks/session_report.py``): what it reads, and what leaves the machine.
Every machine, path and secret here is invented."""

from __future__ import annotations

import importlib.util
import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from status_helpers import ROOT, T0, Clock

from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.config import IngestSettings, Sender
from homelabnext.status.agents.ingest import make_ingest_server
from homelabnext.status.model import iso
from homelabnext.status.serve import LOOPBACK

_spec = importlib.util.spec_from_file_location("session_report", ROOT / "hooks/session_report.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

#: a documentation address range; A is the web server's, B the database's
NET = "192.0.2."
A, B = NET + "5", NET + "50"
MACHINES = {"web-01": ["web-01", "web-01.example.com", A], "db-01": ["db-01", B]}
#: what must never leave: each is put where only the session file holds it
PASSWORD = "-".join(("Zx9", "invented", "pass"))
NEVER = {
    "command": "cat /srv/quiet-command-marker",
    "prompt": "quiet-prompt-marker",
    "input": "quiet-input-marker",
    "output": "quiet-output-marker",
    "project": "/home/someone/quiet-project-marker",
    "title": "quiet-task-title-marker",
    "password": PASSWORD,
}


def line(kind, content, when=T0, **more):
    message = {"role": kind, "content": content}
    if kind == "assistant":
        message.update(model="claude-invented-1", stop_reason=more.pop("stop", "tool_use"))
    doc = {"type": kind, "timestamp": iso(when), "message": message, "cwd": NEVER["project"]}
    return json.dumps({**doc, **more}) + "\n"


def use(ident, name="Bash", when=T0, **given):
    block = {"type": "tool_use", "id": ident, "name": name, "input": given}
    return line("assistant", [block], when)


def result(ident, text="ok", failed=False, when=T0):
    block = {"type": "tool_result", "tool_use_id": ident, "content": text, "is_error": failed}
    return line("user", [block], when)


class Seat:
    def __init__(self, tmp_path, **more):
        self.project = tmp_path / "projects" / "-work"
        self.codex = tmp_path / "codex"
        self.project.mkdir(parents=True)
        self.codex.mkdir()
        self.clock = Clock(T0 + 5)
        self.settings = {
            "url": "https://hub.example.com/ingest/agent-activity",
            "host": "build-01",
            "agent": "build-session",
            "claude_projects": [str(self.project)],
            "codex_sessions": str(self.codex),
            "machines": MACHINES,
            **more,
        }
        self.follower = R.Follower(self.settings, clock=self.clock)

    def write(self, name, *lines, mode="a"):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, mode, encoding="utf-8") as fh:
            fh.write("".join(lines))
        self.touch(path)
        return path

    def touch(self, path):
        import os

        os.utime(path, (self.clock(), self.clock()))

    def poll(self):
        return self.follower.poll()


@pytest.fixture
def seat(tmp_path):
    return Seat(tmp_path)


def sent(events):
    return R.encode(events).decode("utf-8")


def fill(seat):
    """A session, a helper and a Codex run whose files hold everything that must stay."""
    seat.write(
        "s1.jsonl",
        line("user", NEVER["prompt"]),
        use(
            "a",
            command=f"ssh web-01 {NEVER['command']} --password {PASSWORD}",
            description="Looking at the web server",
        ),
        result("a", NEVER["output"]),
        use("b", "Write", file_path=NEVER["project"], content=NEVER["input"]),
        use("c", command="true", description=f"Signing in with password {PASSWORD}"),
        line("assistant", [{"type": "text", "text": NEVER["output"]}], stop="end_turn", uuid="u1"),
    )
    seat.write("s1/subagents/agent-h1.jsonl", use("d", command="ssh db-01 true"))
    meta = {"agentType": "explorer", "description": NEVER["title"]}
    (seat.project / "s1/subagents/agent-h1.meta.json").write_text(json.dumps(meta))
    rows = [
        {"type": "session_meta", "payload": {"id": "cx-1", "cwd": NEVER["project"]}},
        {"type": "turn_context", "payload": {"model": "gpt-invented"}},
        {
            "type": "response_item",
            "payload": {
                "type": "message",
                "phase": "commentary",
                "content": [{"type": "output_text", "text": "Reading the logs. " + PASSWORD}],
            },
        },
        {
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "name": "exec",
                "call_id": "x1",
                "input": f"run('ssh {B} {NEVER['input']}')",
            },
        },
        {
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call_output",
                "call_id": "x1",
                "output": NEVER["output"],
            },
        },
    ]
    path = seat.codex / "2026" / "rollout-1.jsonl"
    path.parent.mkdir()
    path.write_text("".join(json.dumps({"timestamp": iso(T0), **r}) + "\n" for r in rows))
    seat.touch(path)


def test_no_command_prompt_input_output_path_title_or_password_leaves(seat):
    fill(seat)
    events = seat.poll()
    body = sent(events)
    for what, marker in NEVER.items():
        assert marker not in body, what
    assert "quiet-" not in body and "/home/" not in body
    doc = json.loads(body)
    assert {k for s in doc["summary"] for k in s} <= {*R.SUMMARY_FIELDS, "has_detail"}
    assert all(set(d) == {"event_id", "session_id", "time", "doing"} for d in doc["detail"])
    assert sorted(d["doing"] for d in doc["detail"]) == [
        "Looking at the web server",
        "Reading the logs.",
    ]


def test_each_session_says_who_it_is_and_which_machine_a_command_named(seat):
    fill(seat)
    got = {(e["session_id"], e["kind"], e.get("tool")): e for e in seat.poll()}
    main = got[("s1", "tool_start", "Bash")]
    assert main["agent"] == "build-session" and main["host"] == "build-01"
    assert "parent_session_id" not in main
    helper = got[("s1:h1", "tool_start", "Bash")]
    assert (helper["parent_session_id"], helper["agent"], helper["target"]) == (
        "s1",
        "explorer",
        "db-01",
    )
    codex = got[("cx-1", "tool_start", "exec")]
    assert (codex["runtime"], codex["agent"], codex["engine"], codex["target"]) == (
        "codex",
        "codex",
        "codex",
        "db-01",
    )
    assert got[("cx-1", "tool_end", "exec")]["outcome"] == "success"
    assert ("s1", "stop", None) in got


def test_an_unknown_events_key_never_goes_out():
    event = {
        "event_id": "e",
        "session_id": "s",
        "runtime": "claude-code",
        "time": iso(T0),
        "kind": "tool_start",
        "command": "quiet",
        "project": "quiet",
        "model": "quiet",
        "host": "two words",
    }
    assert json.loads(R.encode([event, event])) == {
        "summary": [{k: event[k] for k in ("event_id", "session_id", "runtime", "time", "kind")}],
        "detail": [],
    }


@pytest.mark.parametrize(
    "command, machine",
    [
        ("ssh web-01 uptime", "web-01"),
        ("ssh user@WEB-01.example.com true", "web-01"),
        (f"curl https://{A}/x", "web-01"),
        (f"ssh {B} true", "db-01"),
        (f"ping {A}.", "web-01"),
        ("ssh web-01 'ping db-01'", None),  # two machines
        # a folder is no machine: the key file's folder has the name of another one
        ("ssh -o UserKnownHostsFile=/srv/keys/db-01/known_hosts me@web-01 true", "web-01"),
        ("cd deploy/db-01 && ssh web-01 uptime", "web-01"),
        ("db-01/run.sh --host web-01", "web-01"),
        ("cat /srv/db-01/log", None),
        ("curl https://web-01/health", "web-01"),
        ("ssh me@web-01", "web-01"),
        ("scp web-01:/srv/db-01/x .", "web-01"),
        ("ssh web-01; ssh web-01", "web-01"),  # one, twice
        ("ssh web-011 true", None),
        ("ssh my-web-01 true", None),
        ("ssh web-01.other.test true", None),
        (f"ping {A}5 1{A}", None),
        ("ls", None),
    ],
)
def test_the_machine_a_command_names(command, machine):
    assert R.Machines(MACHINES).named(command) == machine


@pytest.mark.parametrize(
    "given, line_",
    [
        ("Show\tthe\nlog\x07 now\u2028please", "Show the log now please"),
        ("**Read** `the` <b>log</b> [here](https://example.com/x)", "Read the log here"),
        ("<script>alert(1)</script>", "alert(1)"),
        ("Keep snake_case names", "Keep snake_case names"),
        ("word " * 30, " ".join(["word"] * 16)),
        ("a" * 90, None),
        ("Check the service " + "x" * 80, "Check the service"),
        ("", None),
        (7, None),
        ("Sign in with password Hunter2x", None),
        ("Send Authorization: Bearer abcdefgh12345678", None),
        ("Use 0123456789abcdef0123456789abcdef", None),
    ],
)
def test_a_line_is_plain_text_cut_at_a_word(given, line_):
    assert R.plain_line(given) == line_
    assert line_ is None or len(line_) <= 80


def test_a_half_written_line_waits_for_its_end(seat):
    whole = use("a", command="true")
    seat.write("s1.jsonl", whole[:40])
    assert seat.poll() == []
    seat.write("s1.jsonl", whole[40:])
    assert [e["kind"] for e in seat.poll()] == ["tool_start"]
    assert seat.poll() == []


@pytest.mark.parametrize("how", ["shrunk", "replaced"])
def test_a_file_that_shrinks_or_is_replaced_is_read_again(seat, how):
    path = seat.write("s1.jsonl", use("a", command="true"), use("b", command="true"))
    assert len(seat.poll()) == 2
    if how == "replaced":
        other = seat.project / "other.tmp"
        other.write_text(use("c", command="true") + "x" * 2000 + "\n")
        other.replace(path)
        seat.touch(path)
    else:
        seat.write("s1.jsonl", use("c", command="true"), mode="w")
    assert [e["kind"] for e in seat.poll()] == ["tool_start"]


def test_nothing_older_than_an_hour_is_read(seat):
    seat.write("s1.jsonl", use("a", command="true", when=T0 - 4000), use("b", command="true"))
    assert len(seat.poll()) == 1
    old = seat.write("s2.jsonl", use("c", command="true"))
    import os

    os.utime(old, (T0 - 4000, T0 - 4000))
    assert seat.poll() == [] and old not in seat.follower.files


def test_only_the_named_folders_are_read(seat, tmp_path):
    other = tmp_path / "projects" / "-private"
    other.mkdir()
    (other / "p.jsonl").write_text(use("a", command="true"))
    seat.touch(other / "p.jsonl")
    (seat.project / "link.jsonl").symlink_to(other / "p.jsonl")
    assert seat.poll() == []


def test_a_line_it_cannot_read_is_counted_and_the_rest_goes_on(seat):
    odd = json.dumps({"type": "assistant", "timestamp": iso(T0), "message": "odd"}) + "\n"
    seat.write("s1.jsonl", "not json\n", odd, use("a", command="true"))
    assert len(seat.poll()) == 1 and seat.follower.unreadable == 2


def test_a_long_line_is_skipped_and_positions_stay_bounded(seat, monkeypatch):
    monkeypatch.setattr(R, "MAX_LINE", 1000)
    monkeypatch.setattr(R, "MAX_CALLS", 3)
    seat.write("s1.jsonl", "x" * 5000 + "\n", *[use(str(i), command="true") for i in range(10)])
    assert len(seat.poll()) == 10
    assert len(seat.follower.calls) == 3 and seat.follower.unreadable == 1


@pytest.mark.parametrize(
    "change, said",
    [
        ({"claude_projects": [], "codex_sessions": None}, "no folder is named"),
        ({"url": "http://hub.example.com/x"}, "https"),
        ({"host": "two words"}, "plain name"),
        ({"claude_projects": ["relative"]}, "absolute"),
    ],
)
def test_settings_that_cannot_be_used_are_said(seat, tmp_path, capsys, change, said):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({**seat.settings, **change}))
    assert R.main(["--config", str(path), "--once"]) == 2
    assert said in capsys.readouterr().err


def test_print_shows_the_bytes_and_sends_nothing(tmp_path, capsys, monkeypatch):
    seat = Seat(tmp_path)
    seat.clock.t = __import__("time").time()
    seat.write("s1.jsonl", use("a", command="true", when=seat.clock()))
    path = tmp_path / "settings.json"
    path.write_text(json.dumps(seat.settings))
    monkeypatch.setattr(R.Sender, "post", lambda *a: pytest.fail("sent"))
    assert R.main(["--config", str(path), "--once", "--print"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"][0]["tool"] == "Bash"


def test_a_hub_that_is_away_loses_lines_and_nothing_else(seat, monkeypatch):
    fill(seat)
    events = seat.poll()
    sender = R.Sender(seat.settings, clock=seat.clock)
    tries = []

    def away(body):
        tries.append(body)
        raise urllib.error.URLError("refused")

    monkeypatch.setattr(sender, "post", away)
    sender.add(events)
    sender.flush()
    sender.flush()  # quiet for a while after a failure
    assert len(tries) == 1 and len(sender.queue) == len(events)
    seat.clock.t += R.WINDOW_S + 60
    sender.flush()
    assert not sender.queue and sender.dropped == len(events)
    sender.add([events[0]] * (R.MAX_QUEUE + 10))
    assert len(sender.queue) == R.MAX_QUEUE


def test_a_redirect_is_an_error_and_the_token_goes_nowhere_else(seat, monkeypatch):
    asked: list[tuple[str, str | None]] = []

    class Hub(BaseHTTPRequestHandler):
        def do_POST(self):
            asked.append((self.path, self.headers.get("Authorization")))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            asked.append((self.path, self.headers.get("Authorization")))
            self.send_error(404)

        def log_message(self, *_args):
            return

    monkeypatch.setenv("SEAT_TOKEN", "-".join(("invented", "token")))
    server = ThreadingHTTPServer(("localhost", 0), Hub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://localhost:{server.server_port}/ingest"
        sender = R.Sender({**seat.settings, "url": url, "token_env": "SEAT_TOKEN"}, seat.clock)
        with pytest.raises(urllib.error.HTTPError) as error:
            sender.post(b"{}")
    finally:
        server.shutdown()
        server.server_close()
    assert error.value.code == 302
    assert asked == [("/ingest", "Bearer invented-token")]


def test_the_hub_takes_what_is_sent_and_keeps_it_off_the_agent_pages(seat, tmp_path, monkeypatch):
    fill(seat)
    who = Sender("seat", "invented-token-0123456789", "doing", ("claude-code", "codex"), False)
    store = ActivityStore(tmp_path / "a.db", clock=seat.clock, map_only=["push:seat"])
    server = make_ingest_server(
        store, IngestSettings((who,)), clock=seat.clock, publish=lambda rows: pytest.fail("bus")
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SEAT_TOKEN", who.token)
    try:
        url = f"http://{LOOPBACK}:{server.server_address[1]}/ingest/agent-activity"
        sender = R.Sender({**seat.settings, "url": url, "token_env": "SEAT_TOKEN"}, seat.clock)
        events = seat.poll()
        sender.add(events)
        sender.flush()
        sender.add(events)  # read twice: duplicates, not refused
        sender.flush()
    finally:
        server.shutdown()
        server.server_close()
    assert sender.sent == 2 * len(events) and sender.dropped == 0
    assert store.events(limit=None) == [] and store.sessions() == []
    assert store.numbered_events(limit=100) == []
    rows = store.events(limit=None, map_only=True)
    assert len(rows) == len(events) and server.detail_refused == 0
    assert store.event(rows[0]["event_id"]) is None and store.details(rows[0]["session_id"]) == {}
    assert store.has_event(rows[0]["event_id"])
    assert sorted(store.doing([r["session_id"] for r in rows]).values()) == [
        "Looking at the web server",
        "Reading the logs.",
    ]
