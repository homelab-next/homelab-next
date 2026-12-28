# SPDX-License-Identifier: Apache-2.0
"""``hnx facts mcp``: the agent-fleet facts server, over a real repository, a real snapshot tree,
a stub controller and (for the protocol) a real listener."""

from __future__ import annotations

import copy
import ipaddress
import json
import subprocess
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest

from homelabnext import facts_mcp
from homelabnext.facts_mcp import Facts, SettingsError, check, load_settings, main, make_server
from homelabnext.metrics_mcp import ToolError
from homelabnext.orchestration import fleet_record

LOOP = str(ipaddress.IPv4Address(0x7F000001))
NOW = datetime(2027, 1, 10, 12, 0, 0, tzinfo=UTC)
ME, OTHER = 4242, 4444
USERS = {ME: "mgr-user", OTHER: "stranger"}
TOKEN = "example-read-token"

PROFILES = {
    "lab/profiles/lead.yaml": "agent_key: lead\n",
    "lab/profiles/area-lead.yaml": "agent_key: area-lead\n",
    "lab/profiles/sweeper.yaml": "agent_key: sweeper\nlocal_only: true\n",
}
SCHEDULE = {
    "schedules": [
        {"id": "lead", "agent_key": "lead", "cron": "0 1 * * *"},
        {"id": "area", "agent_key": "area-lead", "cron": "0 2 * * *", "shadow": True},
        {"id": "gone", "agent_key": "gone", "cron": "0 3 * * *"},
    ]
}
GUESTS = {
    "lab/guests/_defaults.yml": "placement: {node: node-a}\n",
    "lab/guests/one.yml": "placement: {node: node-a, vmid: 101}\nstatus: live\n",
    "lab/guests/two.yml": "placement: {node: node-z, vmid: 201}\n",
}

BOARD = """cards:
- {ref: C-1, column: todo, date: '2027-01-10', title: new open, body: long}
- {ref: C-2, column: blocked, date: '2027-01-01', title: old open}
- {ref: C-3, column: done, closed: '2027-01-09', title: just closed, result: shipped}
- {ref: C-4, column: done, closed: '2026-12-01', title: closed long ago}
- {ref: C-5, column: done, title: done with no date}
- id: PRJ-001
  column: partial
  title: a project
  steps:
  - {n: 1, status: done, date: '2027-01-10', text: built it}
  - {n: 2, status: done, date: '2026-12-01', text: long ago}
  - {n: 3, status: todo, text: later}
  - {n: 4, status: done, text: undated}
"""

QUEUE = """# Tasking queue

### RFI-20270109-01
- status: open
- action: one

### TASK-20270109-02
- status: open
- action: two

### TASK-20270109-03
- status: open
- action: HOLD on 2027-01-05-manager-hold-me.md until the sensor is back

### HOLD-20270105-01
- status: hold
- action: do not act on 2027-01-05-manager-wait.md

### HOLD-20270101-01
- status: done
- action: released 2027-01-05-manager-free.md
"""


def note(front: dict, body: str = "text\n") -> str:
    return "---\n" + "".join(f"{k}: {v}\n" for k, v in front.items()) + "---\n" + body


def git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(repo), *args],
        check=True,
        capture_output=True,
    )


class Controller(BaseHTTPRequestHandler):
    jobs: ClassVar[dict] = {}
    seen: ClassVar[list] = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        path, _, query = self.path.partition("?")
        Controller.seen.append((path, self.headers.get("Authorization")))
        if path != "/healthz" and self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            return
        if path == "/healthz":
            body = b"ok"
        elif path == "/admin/queue-summary":
            body = json.dumps({"by_state": {"queued": 1}}).encode()
        else:
            agent = dict(p.split("=") for p in query.split("&"))["agent"]
            body = json.dumps({"jobs": Controller.jobs.get(agent, [])}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def controller():
    Controller.seen = []
    Controller.jobs = {
        "lead": [
            {"state": "running"},
            {"state": "failed", "purpose": "consolidate", "finished_at": "2027-01-10T11:30:00Z"},
            {"state": "failed", "shadow": True, "finished_at": "2027-01-10T11:00:00Z"},
            {"state": "done", "finished_at": "2027-01-10T10:00:00Z"},
        ],
        "area-lead": [{"state": "failed", "finished_at": "2027-01-09T12:00:00Z"}],
    }
    server = ThreadingHTTPServer((LOOP, 0), Controller)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://{LOOP}:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def fleet_sources(at=NOW, **more):
    """What a site's programs hand to the fold: two runs, a held item, a step nobody has."""
    read = f"{at:%Y-%m-%dT%H:%M:%SZ}"
    rows = {
        "in_flight": [{"kind": "run", "id": "run-1", "who": "lead", "since": "2027-01-10T11:40:00Z", "state": "running"}],
        "closed": [{"kind": "run", "id": "run-0", "who": "lead", "at": "2027-01-10T09:00:00Z", "how": "failed"}],
    }  # fmt: skip
    held = [
        {"kind": "item", "id": "0a1b2c3d4e5f", "by": "hold", "since": "2027-01-09T10:00:00Z", "who_acts": "person"},
        {"kind": "item", "id": "Move the sensor", "by": "merge", "since": "2027-01-09T11:00:00Z", "who_acts": "person"},
    ]  # fmt: skip
    ready = [{"kind": "step", "id": "PRJ-001.3", "since": "2027-01-08"}]
    sources = {
        "jobs": {"feeds": ["in_flight", "closed", "runs"], "rows": rows, "read_at": read},
        "builder": {"feeds": ["blocked", "handed_over"], "rows": {"blocked": held, "handed_over": []}, "read_at": read},
        "board": {"feeds": ["ready"], "rows": {"ready": ready}, "read_at": read},
    }  # fmt: skip
    return {
        "schema": fleet_record.SOURCES_SCHEMA, "window_days": 7, "sources": {**sources, **more},
    }  # fmt: skip


def write_record(path, at=NOW, **more):
    path.write_text(fleet_record.encode(fleet_record.fold(fleet_sources(at, **more))))
    return path


@pytest.fixture
def doc(tmp_path, controller):
    repo = tmp_path / "repo"
    files = {**PROFILES, **GUESTS, "lab/schedules.json": json.dumps(SCHEDULE)}
    files["lab/board.yml"] = BOARD
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "one")
    snap = tmp_path / "vault" / "snapshot"
    for d in (
        "tasking", "proposed", "human/approved", "human/completed", "human/denied",
        "agents/findings/adjudication", "agents/findings/rfi", "agents/findings/network",
        "agents/state",
    ):  # fmt: skip
        (snap / d).mkdir(parents=True)
    (snap / "tasking" / "queue.md").write_text(QUEUE)
    write_record(tmp_path / "fleet.json")
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")
    token.chmod(0o600)
    return {
        "listen_host": LOOP,
        "listen_port": 9198,
        "notes_root": str(tmp_path / "vault"),
        "repo": str(repo),
        "profiles_dir": "lab/profiles/",
        "schedule_file": "lab/schedules.json",
        "guests_dir": "lab/guests/",
        "board_file": "lab/board.yml",
        "fleet_record_file": str(tmp_path / "fleet.json"),
        "guest_nodes": ["node-a"],
        "controller_url": controller,
        "token_file": str(token),
        "callers": [{"user": "mgr-user", "agent": "manager", "tools": list(facts_mcp.TOOL_NAMES)}],
    }


def settings(tmp_path, doc):
    path = tmp_path / "facts.yml"
    path.write_text(json.dumps(doc))
    return load_settings(path)


@pytest.fixture
def snap(doc, tmp_path):
    return tmp_path / "vault" / "snapshot"


@pytest.fixture
def facts(tmp_path, doc):
    return Facts(settings(tmp_path, doc), now=lambda: NOW)


def test_schedule_summary(facts):
    got = facts.schedule_facts({})
    assert got["profiles"] == 3
    assert got["scheduled_without_profile"] == ["gone"]
    assert got["profile_without_schedule"] == ["sweeper"]
    assert got["agents_without_a_real_run"] == ["sweeper"]
    assert got["agents_last_failed"] == ["area-lead"]
    assert got["queue_by_state"] == {"queued": 1}
    assert got["guests_by_node"] == {"node-a": 1}
    assert TOKEN not in json.dumps(got)


def test_jobs_skip_shadow_and_unfinished_runs(facts):
    row = facts.schedule_facts({"section": "jobs"})["jobs"]["lead"]
    assert row == {
        "runs_seen": 2,
        "history_cut": False,
        "last_state": "done",
        "last_finished_at": "2027-01-10T10:00:00Z",
        "last_age_s": 7200,
    }


def test_static_sections_do_not_ask_the_controller(facts):
    assert [e["agent_key"] for e in facts.schedule_facts({"section": "schedule"})["entries"]] == [
        "lead", "area-lead", "gone",
    ]  # fmt: skip
    assert [g["name"] for g in facts.schedule_facts({"section": "inventory"})["guests"]] == ["one"]
    assert Controller.seen == []


def test_an_unreadable_source_is_an_error_not_an_empty_answer(tmp_path, doc):
    with pytest.raises(ToolError, match="unreachable"):
        Facts(settings(tmp_path, {**doc, "controller_url": f"http://{LOOP}:1"})).schedule_facts({})
    with pytest.raises(ToolError, match="no file under"):
        Facts(settings(tmp_path, {**doc, "guests_dir": "lab/nowhere/"})).schedule_facts(
            {"section": "inventory"}
        )
    with pytest.raises(ToolError, match="ref"):
        Facts(settings(tmp_path, {**doc, "ref": "refs/heads/nope"})).schedule_facts({})


def test_a_token_readable_by_others_is_refused(tmp_path, doc):
    (tmp_path / "token").chmod(0o640)
    with pytest.raises(ToolError, match="readable by others"):
        Facts(settings(tmp_path, doc)).schedule_facts({"section": "jobs"})
    assert Controller.seen == []


def test_a_wrong_token_is_not_measured(tmp_path, doc):
    (tmp_path / "token").write_text("another\n")
    with pytest.raises(ToolError, match="HTTP 401"):
        Facts(settings(tmp_path, doc)).schedule_facts({"section": "jobs"})


def test_scorecard(facts, snap):
    adj = snap / "agents/findings/adjudication"
    verdicts = [("area-lead", "CONTRADICTED")] * 3 + [("lead", "VALIDATED")] * 6
    for i, (agent, verdict) in enumerate(verdicts):
        name = f"2027-01-0{i + 1}-{agent}-x.md"
        front = {"verdict": verdict, "date": "2027-01-09", "time": "0900Z", "proposal": f'"{name}"'}
        (adj / name).write_text(note(front))
    (adj / "2027-01-09-nobody-y.md").write_text(note({"verdict": "STALE"}))
    (adj / "2027-01-09-lead-z.md").write_text(note({"title": "no verdict"}))
    got = facts.proposal_scorecard({})
    rows = {r["agent"]: r for r in got["agents"]}
    # "lead" does not claim "area-lead"'s notes
    assert rows["lead"]["adjudications"] == 6 and rows["lead"]["judgement"] == "ok"
    assert rows["area-lead"]["judgement"] == "too few"
    assert rows["area-lead"]["tier"] == "shadow" and rows["lead"]["tier"] == "real"
    assert rows["sweeper"]["judgement"] == "no adjudications"
    assert got["not_scored"] == {
        "no_known_agent": 1,
        "no_known_verdict": 1,
        "before_since": 0,
        "replaced_agent": 0,
    }
    again = facts.proposal_scorecard({"min_sample": 3})
    assert {r["agent"]: r["judgement"] for r in again["agents"]}["area-lead"] == "flag"
    later = facts.proposal_scorecard({"since": "2027-01-10"})
    assert later["adjudications_scored"] == 0 and later["not_scored"]["before_since"] == 10


def test_the_author_is_the_proposal_not_an_agent_its_slug_names(facts, snap):
    adj = snap / "agents/findings/adjudication"
    for i, name in enumerate(("2027-01-02-lead-fold-area-lead-in.md", "2027-01-03-x.md")):
        (adj / f"a{i}.md").write_text(note({"verdict": "STALE", "proposal": name}))
    (snap / "proposed/2027-01-03-x.md").write_text(note({"agent": "sweeper"}))
    rows = {r["agent"]: r for r in facts.proposal_scorecard({})["agents"]}
    assert rows["lead"]["adjudications"] == 1 and rows["sweeper"]["adjudications"] == 1
    assert rows["area-lead"]["adjudications"] == 0


def test_an_unreadable_note_is_not_measured(facts, snap):
    locked = snap / "agents/findings/adjudication/l.md"
    locked.write_text("x\n")
    locked.chmod(0)
    assert "could not be read" in facts.proposal_scorecard({})["not_measured"]
    assert "could not be read" in facts.stale_tasking({})["not_measured"]


def test_shadow_runs_do_not_hide_an_older_real_run(facts):
    pages = {
        None: {"jobs": [{"state": "done", "shadow": True}], "next_before_seq": 7},
        "7": {"jobs": [{"state": "failed", "finished_at": "2027-01-10T11:00:00Z"}]},
    }
    facts._get = lambda s, path, query: json.dumps(pages[query.get("before_seq")]).encode()
    assert facts._jobs(["lead"])["lead"]["last_state"] == "failed"
    pages["7"] = {"jobs": [], "next_before_seq": 7}
    assert facts._jobs(["lead"])["lead"]["history_cut"] is True


def test_duplicates(facts, snap):
    for path, title in (
        ("proposed/a.md", '"Tune rule 4021"'),
        ("human/approved/b.md", "rule_id: 4021 is noisy"),
        ("proposed/c.md", "Drop rule 5710"),
        ("human/denied/d.md", "Keep Rule #5710"),
        ("proposed/e.md", "overrule 4444 times"),
    ):
        (snap / path).write_text(note({"title": title}))
    got = facts.proposal_duplicates({})
    assert got["open_twice"]["items"] == [
        {"rule": 4021, "open": ["proposed/a.md", "human/approved/b.md"]}
    ]
    assert got["open_and_already_decided"]["items"] == [
        {"rule": 5710, "open": ["proposed/c.md"], "decided": ["human/denied/d.md"]}
    ]
    assert got["scanned"] == {"open": 4, "decided": 1}


def test_a_missing_folder_is_not_measured(facts, snap):
    (snap / "human/denied").rmdir()
    with pytest.raises(ToolError, match="human/denied/ is not in the snapshot"):
        facts.proposal_duplicates({})
    (snap / "agents/findings/adjudication").rmdir()
    with pytest.raises(ToolError, match="not measured"):
        facts.proposal_scorecard({})


def test_stale_tasking(facts, snap):
    (snap / "agents/findings/network/f.md").write_text(
        "RFI-20270109-01 DISCHARGED: the sensor answers.\n"
        "TASK-20270109-02 is still waiting on a person; another item was resolved long ago.\n"
    )
    # the queue keeper's own report restates every item: never a citation
    (snap / "agents/findings/rfi/r.md").write_text("TASK-20270109-02 resolved?\n")
    for name in ("hold-me", "wait", "free"):
        (snap / f"human/approved/2027-01-05-manager-{name}.md").write_text("x\n")
    got = facts.stale_tasking({})
    assert got["open_items"] == 3
    assert got["candidates"]["items"] == [
        {"id": "RFI-20270109-01", "cited_in": ["agents/findings/network/f.md"]}
    ]
    assert got["held_approved"]["items"] == [
        {"approved": "2027-01-05-manager-hold-me.md", "held_by": "TASK-20270109-03"},
        {"approved": "2027-01-05-manager-wait.md", "held_by": "HOLD-20270105-01"},
    ]
    assert got["not_measured"] == ""


def test_stale_tasking_without_its_sources(facts, snap):
    (snap / "human/approved").rmdir()
    got = facts.stale_tasking({})
    assert got["held_approved"] is None and "human/approved/" in got["not_measured"]
    (snap / "tasking/queue.md").unlink()
    with pytest.raises(ToolError, match=r"queue\.md"):
        facts.stale_tasking({})


def test_a_link_is_not_followed(facts, snap, tmp_path):
    (tmp_path / "outside.md").write_text("RFI-20270109-01 resolved\n")
    (snap / "agents/findings/network/l.md").symlink_to(tmp_path / "outside.md")
    assert facts.stale_tasking({})["candidates"]["count"] == 0


def test_check(tmp_path, doc, snap, capsys):
    now = datetime.now(UTC)  # hermetic: allow check() asks the real clock
    write_record(tmp_path / "fleet.json", now)
    assert check(settings(tmp_path, doc)) == 0
    (snap / "human/approved").rmdir()
    assert check(settings(tmp_path, doc)) == 1
    assert "human/approved/" in capsys.readouterr().err


def run_check(tmp_path, doc, at=NOW):
    s = settings(tmp_path, doc)
    return check(s, Facts(s, now=lambda: at))


@pytest.mark.parametrize(
    "lose",
    [
        lambda snap, tmp: (snap / "tasking/queue.md").unlink(),
        lambda snap, tmp: (snap / "human/denied").rmdir(),
        lambda snap, tmp: (tmp / "fleet.json").unlink(),
        lambda snap, tmp: write_record(tmp / "fleet.json", NOW - timedelta(minutes=31)),
    ],
    ids=["queue-gone", "folder-gone", "record-gone", "record-old"],
)
def test_a_source_that_answers_with_a_fact_missing_or_old_is_red(tmp_path, doc, snap, lose):
    assert run_check(tmp_path, doc) == 0
    lose(snap, tmp_path)
    assert run_check(tmp_path, doc) == 1


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("schedule_file", "lab/none.json"),
        ("board_file", "lab/none.yml"),
        ("profiles_dir", "lab/none/"),
        ("guest_nodes", ["node-none"]),
    ],
)
def test_a_repository_that_lacks_the_fact_is_red(tmp_path, doc, key, value):
    assert run_check(tmp_path, {**doc, key: value}) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"ref": "refs/heads/none"},
        {"token_file": "/nonexistent/token"},
        {"notes_root": "/nonexistent/vault"},
    ],
    ids=["ref", "controller", "snapshot"],
)
def test_a_source_that_cannot_be_asked_is_never_red(tmp_path, doc, change):
    assert run_check(tmp_path, {**doc, **change}) == 100


def test_a_record_from_a_time_to_come_is_not_measured(tmp_path, doc):
    assert run_check(tmp_path, doc, NOW - timedelta(hours=2)) == 100


def unread(at=None):
    """Every source of the fleet record down: no rows, at most the last good time."""
    last = {"last_good": f"{at:%Y-%m-%dT%H:%M:%SZ}"} if at else {}
    feeds = {name: s["feeds"] for name, s in fleet_sources()["sources"].items()}
    return {name: {"feeds": f, **last} for name, f in feeds.items()}


@pytest.mark.parametrize("last_good", [None, NOW - timedelta(hours=3)], ids=["never", "3h-ago"])
def test_a_record_whose_sources_are_all_down_could_not_ask(tmp_path, doc, last_good):
    write_record(tmp_path / "fleet.json", **unread(last_good))
    assert run_check(tmp_path, doc) == 100


def test_a_record_that_records_nothing_down_and_is_undated_is_red(tmp_path, doc):
    path = tmp_path / "fleet.json"
    record = json.loads(path.read_text())
    record["read_at"] = {}
    path.write_text(json.dumps(record))
    assert run_check(tmp_path, doc) == 1


@pytest.mark.parametrize(
    ("spec", "tool"),
    [
        ("HEAD:lab/schedules.json", "schedule_facts"),  # the file's own object
        ("HEAD:lab/profiles", "schedule_facts"),  # a folder that is listed
        ("HEAD:lab", "board_summary"),  # the way to one named file
    ],
    ids=["file", "listing", "path"],
)
def test_a_repository_object_that_cannot_be_read_is_never_red(tmp_path, doc, spec, tool):
    doc = {**doc, "callers": [{"user": "mgr-user", "agent": "manager", "tools": [tool]}]}
    repo = Path(doc["repo"])
    sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", spec], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert run_check(tmp_path, doc) == 0
    broken = repo / ".git" / "objects" / sha[:2] / sha[2:]
    broken.chmod(0o644)
    broken.write_bytes(b"not an object")
    assert run_check(tmp_path, doc) == 100


@pytest.mark.parametrize("fault", ["queue-too-large", "queue-is-a-folder", "file-is-a-folder"])
def test_an_answer_that_cannot_be_read_as_one_is_not_measured(
    tmp_path, doc, snap, monkeypatch, fault
):
    if fault == "queue-too-large":
        monkeypatch.setattr(facts_mcp, "QUEUE_MAX", 10)
    elif fault == "queue-is-a-folder":
        (snap / "tasking/queue.md").unlink()
        (snap / "tasking/queue.md").mkdir()
    else:
        doc = {**doc, "schedule_file": "lab/profiles"}
    assert run_check(tmp_path, doc) == 100


def test_red_wins_over_a_source_that_could_not_be_asked(tmp_path, doc):
    assert run_check(tmp_path, {**doc, "token_file": "/nonexistent/token"}, NOW + timedelta(1)) == 1


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("repo", "relative"),
        ("profiles_dir", "../x/"),
        ("controller_url", "file:///etc/passwd"),
        ("controller_url", "http://u:p@example.com"),
        ("callers", [{"user": "a", "agent": "b", "tools": ["write_anything"]}]),
        ("callers", [{"user": "a", "agent": "claude", "tools": ["stale_tasking"]}]),
        ("token_file", ""),
        ("fleet_record_file", ""),  # the tool is granted
        ("fleet_record_file", "lib/fleet.json"),
        ("fleet_record_file", "/srv/../etc/passwd"),
        ("surprise", 1),
    ],
)
def test_bad_settings_are_refused(tmp_path, doc, key, value):
    bad = copy.deepcopy(doc)
    bad[key] = value
    with pytest.raises(SettingsError):
        settings(tmp_path, bad)


def rpc(url, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    request = urllib.request.Request(url, data=body.encode(), method="POST")
    request.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(request, timeout=10) as answer:
        return json.loads(answer.read())["result"]


def test_over_the_wire_a_caller_gets_its_tools_and_a_stranger_nothing(tmp_path, doc):
    doc["callers"][0]["tools"] = ["stale_tasking"]
    who = [ME]
    cfg = settings(tmp_path, doc)
    facts = Facts(cfg, lookup=lambda *_: who[0], user_of=USERS.get, now=lambda: NOW)
    server = make_server(facts_mcp.Settings(**{**vars(cfg), "listen_port": 0}), facts)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://{LOOP}:{server.server_address[1]}/mcp"
    try:
        assert [t["name"] for t in rpc(url, "tools/list")["tools"]] == ["stale_tasking"]
        # a tool the caller is not granted does not exist for it
        with pytest.raises(KeyError):
            rpc(url, "tools/call", {"name": "schedule_facts", "arguments": {}})
        got = rpc(url, "tools/call", {"name": "stale_tasking", "arguments": {}})
        assert json.loads(got["content"][0]["text"])["open_items"] == 3
        who[0] = OTHER
        with pytest.raises(urllib.error.HTTPError) as exc:
            rpc(url, "tools/list")
        assert exc.value.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_the_command(tmp_path, capsys):
    assert main(["--help"]) == 0
    assert main(["mcp", "--config", str(tmp_path / "none.yml")]) == 2
    from homelabnext import cli

    assert cli.COMMANDS["facts"][1](["--help"]) == 0


def built(tmp_path, doc) -> Facts:
    return Facts(settings(tmp_path, doc), now=lambda: NOW)


def committed(doc, files: dict) -> None:
    repo = Path(doc["repo"])
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "two")


def test_board_summary_is_open_cards_and_recent_changes(tmp_path, doc):
    facts = built(tmp_path, doc)
    got = facts.board_summary({})
    assert got["since"] == "2027-01-09" and got["columns"] == {
        "blocked": 1,
        "done": 3,
        "partial": 1,
        "todo": 1,
    }
    assert [s["ref"] for s in got["steps_done_since"]["items"]] == ["PRJ-001.1"]
    assert [c["ref"] for c in got["open"]["items"]] == ["C-1", "C-2", "PRJ-001"]
    assert [c["ref"] for c in got["added_since"]["items"]] == ["C-1"]
    assert [(c["ref"], c["result"]) for c in got["closed_since"]["items"]] == [("C-3", "shipped")]
    assert "body" not in got["open"]["items"][0]
    assert got["done_without_closed_date"] == 1 and got["steps_done_without_date"] == 1
    # an offset is turned into the UTC date the board is written in
    assert facts.board_summary({"since": "2027-01-10T02:00:00+05:00"})["since"] == "2027-01-09"


def test_board_summary_without_a_board_is_not_measured(tmp_path, doc):
    del doc["board_file"]
    doc["callers"][0]["tools"] = ["stale_tasking"]
    with pytest.raises(ToolError, match="not measured"):
        built(tmp_path, doc).board_summary({})
    bad = copy.deepcopy(doc)
    bad["callers"][0]["tools"] = ["board_summary"]
    with pytest.raises(SettingsError, match="board_file"):
        built(tmp_path, bad)


def test_names_file_counts_aliases_and_drops_replaced_agents(tmp_path, doc, snap):
    adj = snap / "agents/findings/adjudication"
    (adj / "a.md").write_text(note({"verdict": "CONTRADICTED", "proposal": "p.md"}))
    (snap / "human/completed/p.md").write_text(note({"agent": "ld"}))
    # no author: the old agent's file name begins with the new one's name
    (adj / "b.md").write_text(note({"verdict": "STALE", "proposal": "2027-01-09-lead-old-x.md"}))
    committed(doc, {"lab/names.yml": "aliases: {ld: lead}\nreplaced: [lead-old]\n"})

    def scored(extra):
        got = built(tmp_path, {**doc, **extra}).proposal_scorecard({})
        lead = next(r for r in got["agents"] if r["agent"] == "lead")
        return lead["verdicts"], got["not_scored"]["replaced_agent"]

    assert scored({}) == ({"STALE": 1}, 0)
    assert scored({"names_file": "lab/names.yml"}) == ({"CONTRADICTED": 1}, 1)
    # a short name of a replaced agent is replaced too, not the current agent its slug begins with
    (adj / "b.md").write_text(note({"verdict": "STALE", "proposal": "2027-01-09-lead-old-x.md"}))
    (adj / "c.md").write_text(note({"verdict": "STALE", "proposal": "2027-01-09-ld-old-x.md"}))
    committed(
        doc, {"lab/names.yml": "aliases: {ld: lead, ld-old: lead-old}\nreplaced: [lead-old]\n"}
    )
    assert scored({"names_file": "lab/names.yml"}) == ({"CONTRADICTED": 1}, 2)


def test_fleet_record_says_who_works_on_what(facts):
    got = facts.fleet_record({})
    assert got["section"] == "summary" and got["not_measured"] == ""
    assert (
        got["as_of"] == "2027-01-10T11:40:00Z" and got["read_at"]["jobs"] == "2027-01-10T12:00:00Z"
    )
    assert got["in_flight"]["items"] == [
        {"kind": "run", "id": "run-1", "who": "lead", "since": "2027-01-10T11:40:00Z", "state": "running"}
    ]  # fmt: skip
    assert got["rows"] == {
        "in_flight": 1, "blocked": 2, "ready": 1, "handed_over": 0, "closed": 1, "runs": 1,
    }  # fmt: skip
    assert got["blocked_by"] == {"hold": 1, "merge": 1} and got["who_acts"] == {"person": 2}
    ready = facts.fleet_record({"section": "ready"})
    assert ready["ready"]["items"] == [{"kind": "step", "id": "PRJ-001.3", "since": "2027-01-08"}]
    assert "in_flight" not in ready and "blocked_by" not in ready
    # the fold let no text through, so neither does the tool
    assert "sensor" not in json.dumps(facts.fleet_record({"section": "blocked"}))
    for bad in ("titles", "", None, 3, ["ready"]):
        with pytest.raises(ToolError, match="section is one of"):
            facts.fleet_record({"section": bad})


def test_a_source_the_record_could_not_read_is_named(tmp_path, doc):
    unread = {"feeds": ["blocked", "ready"], "last_good": "2027-01-10T11:00:00Z"}
    write_record(tmp_path / "fleet.json", board=unread)
    facts = built(tmp_path, doc)
    got = facts.fleet_record({})
    assert got["rows"]["ready"] is None and got["rows"]["blocked"] == 2  # null, never 0
    assert "board" in got["not_measured"]
    assert "board" in facts.fleet_record({"section": "blocked"})["not_measured"]
    assert facts.fleet_record({"section": "closed"})["not_measured"] == ""
    with pytest.raises(ToolError, match=r"ready.*board.*not measured"):
        facts.fleet_record({"section": "ready"})


@pytest.mark.parametrize(("minutes", "current"), [(29, True), (31, False), (-31, False)])
def test_a_record_that_is_not_of_now_is_not_shown(tmp_path, doc, minutes, current):
    """A stopped timer leaves the old file: its rows are never shown as the present."""
    write_record(tmp_path / "fleet.json", NOW - timedelta(minutes=minutes))
    facts = built(tmp_path, doc)
    if current:
        assert facts.fleet_record({})["age_min"] == minutes
        return
    with pytest.raises(ToolError, match=r"not current.*not measured"):
        facts.fleet_record({})


def test_a_record_that_cannot_be_read_is_an_error(tmp_path, doc):
    path, facts = tmp_path / "fleet.json", built(tmp_path, doc)
    whole = path.read_text()
    for text in ("", "[]", "{", whole.replace("fleet_record/1", "fleet_record/2"), whole + " " * 65536,
                 whole.replace('"closed"', '"others"'), whole.replace('"read_at"', '"read"')):  # fmt: skip
        path.write_text(text)
        with pytest.raises(ToolError, match="not measured"):
            facts.fleet_record({})
    path.unlink()
    with pytest.raises(ToolError, match="not measured"):
        facts.fleet_record({})
    (tmp_path / "elsewhere.json").write_text(whole)
    path.symlink_to(tmp_path / "elsewhere.json")
    with pytest.raises(ToolError, match="not measured"):
        facts.fleet_record({})


def test_a_caller_without_the_fleet_record_does_not_see_it(tmp_path, doc):
    del doc["fleet_record_file"]
    doc["callers"][0]["tools"] = ["stale_tasking"]
    cfg = settings(tmp_path, doc)  # a site without the record needs no file for it
    assert set(facts_mcp.tools_for(cfg.callers[0])) == {"stale_tasking"}
    with pytest.raises(ToolError, match="not measured"):
        Facts(cfg, now=lambda: NOW).fleet_record({})
