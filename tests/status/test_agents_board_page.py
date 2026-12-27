# SPDX-License-Identifier: Apache-2.0
"""The agent board's page (ADR-0067): the fixed files and their headers, nothing inline or from
elsewhere, and the page's own scripts in jsdom over the real routes."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import threading
import tomllib
from pathlib import Path

import pytest
from agent_helpers import AUTHORIZED, front_door, request, summary
from status_helpers import T0
from test_approvals_inplace import _jsdom_dir

from homelabnext.status import webapp
from homelabnext.status.agents import ActivityStore, boardpage
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.serve import make_server
from homelabnext.status.views import PAGE_PANELS, WITHHELD_PANELS, withheld_route

ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / "homelabnext/status/agents/static/board"
DRIVER = Path(__file__).with_name("fixtures") / "board_drive.js"
in_jsdom = pytest.mark.skipif(
    _jsdom_dir() is None,
    reason="jsdom is not installed (set HNX_JSDOM_DIR to a node_modules that has it)",
)
HOSTILE = '<img src=x onerror="window.pwned=1">'


@pytest.fixture
def store(tmp_path, clock):
    return ActivityStore(tmp_path / "activity.db", clock=clock)


@pytest.fixture
def served(tmp_path, clock, store):
    agents = AgentSite(store, front_door=front_door(tmp_path), clock=clock)
    srv = make_server(lambda: {}, agents=agents)
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    host, port = srv.server_address[:2]
    yield f"http://{host}:{port}"
    srv.shutdown()
    srv.server_close()


def test_signed_out_gets_nothing_of_it(served):
    for route in boardpage.ROUTES:
        code, _, body = request(served, route, headers={})
        assert (code, body) == (403, b"forbidden: private view\n"), route
        assert withheld_route(route)


def test_every_file_is_served_with_the_boards_policy(served):
    for route, name in boardpage.ROUTES.items():
        code, headers, body = request(served, route, headers=AUTHORIZED)
        headers = {k.lower(): v for k, v in headers.items()}
        assert code == 200 and body == (BOARD / name).read_bytes(), route
        assert headers["content-type"] == boardpage.FILES[name]
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        policy = headers["content-security-policy"]
        assert "script-src 'self';" in policy and "style-src 'self';" in policy
        assert "default-src 'none'" in policy and "unsafe" not in policy and "http" not in policy


@pytest.mark.parametrize(
    "route",
    [
        "/board/nope",
        "/board/app",
        "/board/app/../board.py",
        "/board/%2e%2e/boardpage.py",
        "/board/app/sample.js",
        "/board//etc/passwd",
    ],
)
def test_a_path_that_is_not_on_the_list_reaches_no_file(served, route):
    code, _, body = request(served, route, headers=AUTHORIZED)
    assert code == 404 and b"SPDX" not in body


def test_the_packaged_files_are_the_fixed_list_and_the_wheel_takes_each():
    there = {p.relative_to(BOARD).as_posix() for p in BOARD.rglob("*") if p.is_file()}
    assert there == set(boardpage.FILES)
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    patterns = data["tool"]["setuptools"]["package-data"]["homelabnext"]
    for name in there:
        path = (BOARD / name).relative_to(ROOT / "homelabnext")
        assert any(
            path.parent == Path(p).parent and fnmatch.fnmatch(path.name, Path(p).name)
            for p in patterns
        ), name


def test_nothing_is_inline_or_from_elsewhere():
    for path in BOARD.rglob("*"):
        if path.suffix not in (".js", ".css", ".html"):
            continue
        text = path.read_text()
        assert not re.search(r"https?:|data:[a-z]+/|[\"'(=]//[a-z0-9]", text), path.name
        assert not re.search(r"\b(eval|Function)\(|innerHTML|outerHTML|insertAdjacentHTML", text)
    page = (BOARD / "index.html").read_text()
    assert not re.search(r"<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)", page)
    # besides the hub's own app tags, which every signed-in page carries (status.webapp)
    assert webapp.HEAD in page
    links = re.findall(r'(?:src|href)="([^"]*)"', page.replace(webapp.HEAD, ""))
    assert links and all(link in boardpage.ROUTES for link in links)


def test_the_menu_entry_is_a_private_page():
    assert PAGE_PANELS["board"] == boardpage.PAGE and "board" in WITHHELD_PANELS


# ---- the page's own scripts ----


def run(base: str, steps: list, replace: dict | None = None, events: list | None = None) -> dict:
    given = {"base": base, "headers": AUTHORIZED, "replace": replace or {}, "steps": steps}
    if events:
        given["events"] = events
    done = subprocess.run(
        ["node", str(DRIVER)],
        env={**os.environ, "NODE_PATH": _jsdom_dir()},
        input=json.dumps(given),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    said = json.loads(done.stdout)
    assert said["errors"] == []
    assert all(a["method"] == "GET" and a["url"].startswith(("/board/",)) for a in said["asked"])
    return said


def lab(store) -> None:
    """One session with two subagents of one type, one local run, one Codex run, one stuck."""
    events = [
        summary(
            1,
            session="main-1",
            host="devbox",
            engine="claude",
            model="zzmodel",
            kind="tool_start",
            tool="Task",
            outcome=None,
        ),
    ]
    for child in ("main-1:a1", "main-1:a2"):
        events.append(
            summary(
                1,
                session=child,
                parent_session_id="main-1",
                host="devbox",
                engine="claude",
                agent="zzagent",
                kind="tool_end",
                tool="zztool",
            )
        )
    events += [
        summary(
            1,
            session="local-1",
            host="zzhost",
            engine="local",
            model="example-model",
            tool="Read",
            workflow={"run": "wave-1", "lane": "zzlane", "role": "zzrole", "phase": "build"},
        ),
        summary(
            1,
            session="codex-1",
            host="devbox",
            runtime="codex",
            engine="codex",
            tool="mcp__broker__request",
        ),
        summary(1, session="dead-1", host="devbox", t=T0 - 3600, kind="tool_start", outcome=None),
    ]
    store.add(events, via="test")


STATE = """
JSON.stringify({
  agents: A.live.agents.map((a) => [a.id, a.state, a.engine]),
  slots: [...A.board.L.parts.values()].filter((p) => p.type === 'slot').map((p) => p.id),
  head: [$('st-tokens').textContent, $('st-phase').textContent],
})
"""
PANELS = """
(() => {
  const texts = [];
  for (const a of A.live.agents) {
    setFocus({ type: 'agent', id: a.id });
    showPanel();
    texts.push($('panel').textContent);
  }
  for (const id of A.board.L.parts.keys()) {
    setFocus(id.startsWith('rack:') ? { type: 'rack', id } : { type: 'part', id });
    showPanel();
    texts.push($('panel').textContent);
  }
  return JSON.stringify(texts);
})()
"""
INJECTED = (
    "[document.querySelectorAll('img, iframe, svg, script:not([src])').length, window.pwned || 0]"
)


@in_jsdom
def test_the_board_of_a_small_lab(served, store):
    lab(store)
    said = run(served, [["frames", 3], ["eval", STATE], ["eval", PANELS]])
    state, panels = (json.loads(r) for r in said["results"])
    assert sorted(state["agents"]) == [
        ["codex-1", "running", "codex"],
        ["dead-1", "stuck", "not reported"],
        ["local-1", "running", "local"],
        ["main-1", "running", "claude"],
        ["main-1:a1", "running", "claude"],
        ["main-1:a2", "running", "claude"],
    ]
    assert len(state["slots"]) == 6  # two subagents of one type are two slots
    assert state["head"] == ["not reported", "Build"]
    drawn = " ".join(said["drawn"]).lower()
    assert "not used" in drawn and "stuck" in drawn
    assert "undefined" not in drawn and "nan" not in drawn.split()
    text = " ".join(panels)
    assert "not reported" in text and "undefined" not in text


@in_jsdom
def test_hostile_names_are_shown_as_text(served, store):
    lab(store)
    names = ("zzmodel", "zzagent", "zztool", "zzhost", "zzlane", "zzrole")
    said = run(
        served,
        [["frames", 3], ["eval", PANELS], ["eval", INJECTED], ["eval", "$('ticker').textContent"]],
        {n: f"{n}{HOSTILE}" for n in names},
    )
    panels, injected, ticker = said["results"]
    assert injected == [0, 0]
    seen = " ".join([*json.loads(panels), ticker, *said["drawn"]])
    assert HOSTILE in seen


@in_jsdom
def test_it_asks_every_three_seconds_while_visible_and_not_while_hidden(served, store):
    lab(store)
    count = "1"
    said = run(
        served,
        [
            ["timers", 9100],
            ["eval", count],
            ["hidden", True],
            ["eval", "window.location.href"],
        ],
    )
    visible = [a for a in said["asked"] if "events.json" in a["url"]]
    assert 3 <= len(visible) <= 5
    quiet = run(served, [["hidden", True], ["timers", 60000]])
    assert len([a for a in quiet["asked"] if "events.json" in a["url"]]) == 1
    back = run(served, [["hidden", True], ["timers", 60000], ["hidden", False], ["timers", 100]])
    assert len([a for a in back["asked"] if "events.json" in a["url"]]) == 2


@in_jsdom
def test_the_detail_views_say_what_is_not_here(served, store):
    lab(store)
    steps = [["frames", 2]]
    for view in ("report", "changes", "tests", "doc", "settings"):
        steps += [
            ["eval", f"openLarge({{ view: '{view}', id: 'main-1' }}); $('large').textContent"]
        ]
    said = run(served, steps)
    for text in said["results"]:
        assert re.search(r"not on this board|read only", text), text


def answer(next_: str, agents: str, events: str = "", *, reset: bool = False) -> dict:
    """One answer of events.json: ``agents`` and the events' senders are one letter each."""
    return {
        "run": {"id": "now", "wave": "now", "status": "working", "lanes": [
            {"id": "s:x", "title": "devbox", "after": ""}], "phases": [], "tokens": None,
            "start": 0, "end": 0, "live": True},
        "agents": [
            {"id": a, "label": a, "role": "", "lens": "", "lane": "s:x", "phase": "", "model": "m",
             "engine": "claude", "state": "working", "outcome": {"key": "out.working"},
             "parent": "", "start": 0, "end": 0, "tools": 0, "context_at": [], "compacted": []}
            for a in agents
        ],
        "events": [
            {"t": n, "who": a, "kind": "read", "dir": "out", "target": "m:files", "detail": "",
             "size": 0, "call": "Read", "say": {"key": "act.reads_files", "args": {}}}
            for n, a in enumerate(events)
        ],
        "from": 0, "to": 0, "next": next_, "more": False, "reset": reset, "truncated": False,
    }  # fmt: skip


HELD = "A.live.agents.map((a) => a.id).join('') + ':' + A.live.events.map((e) => e.who).join('')"


@in_jsdom
def test_the_cursor_is_sent_back_as_it_came_and_who_joins_is_read_from_the_start(served):
    said = run(
        served,
        [["timers", 100], *[step for _ in range(4) for step in (["eval", HELD], ["timers", 3000])]],
        events=[
            answer("1.aa", "ab", "ab"),
            answer("2.aa", "a", "a"),  # b left
            answer("3.aa", "ab", "b"),  # and is back: everything again
            answer("4.aa", "ab", "aabb"),
            answer("9.bb", "c", "c", reset=True),  # the store was made again
            answer("9.bb", "c"),
        ],
    )  # fmt: skip
    asked = [a["url"].partition("after=")[2] for a in said["asked"] if "events.json" in a["url"]]
    assert asked[:5] == ["0", "1.aa", "2.aa", "0", "4.aa"]
    assert said["results"] == ["ab:ab", "a:aba", "ab:aabb", "c:c"]
