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
        # the board's own style also styles the hub's way back to the phone app
        more = webapp.BACK_CSS.encode() if name == "app/own.css" else b""
        assert code == 200 and body == (BOARD / name).read_bytes() + more, route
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
                kind="tool_start",
                tool="zztool",
                outcome=None,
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
        summary(1, session="dead-1", host="zzhost", t=T0 - 3600, kind="tool_start", outcome=None),
    ]
    store.add(events, via="test")


STATE = """
JSON.stringify({
  agents: A.live.agents.map((a) => [a.id.replace(/^a~/, ''), a.state, a.engine]),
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
    for name in names:
        assert f"{name}{HOSTILE}" in seen, name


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


def answer(
    next_: str,
    agents: str,
    events: str = "",
    *,
    reset: bool = False,
    more: bool = False,
    change: dict | None = None,
) -> dict:
    """One answer of events.json: ``agents`` and the events' senders are one letter each;
    ``change`` sets fields of agents by their letter."""
    doc = {
        "run": {"id": "now", "wave": "now", "status": "working", "lanes": [
            {"id": "s:x", "title": "devbox", "after": ""},
            {"id": "s:y", "title": "buildbox", "after": ""}], "phases": [], "tokens": None,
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
        "from": 0, "to": 0, "next": next_, "more": more, "reset": reset, "truncated": False,
    }  # fmt: skip
    for agent in doc["agents"]:
        agent.update((change or {}).get(agent["id"], {}))
    return doc


def asked_after(said: dict) -> list[str]:
    return [a["url"].partition("after=")[2] for a in said["asked"] if "events.json" in a["url"]]


HELD = "(A.live.agents.map((a) => a.id).join('') + ':' + A.live.events.map((e) => e.who).join('')).replace(/a~/g, '')"


#: the page's clock a minute on
LATER = ["eval", "{ const now = Date.now; Date.now = () => now() + 61000; } 0"]


@in_jsdom
def test_the_cursor_is_sent_back_as_it_came_and_who_joins_is_read_from_the_start(served):
    said = run(
        served,
        [["timers", 100], *[s for _ in range(4) for s in (["eval", HELD], LATER, ["timers", 3000])]],
        events=[
            answer("1.aa", "ab", "ab"),
            answer("2.aa", "a", "a"),  # b left
            answer("3.aa", "ab", "b"),  # and is back: everything again
            answer("4.aa", "ab", "aabb"),
            answer("9.bb", "c", "c", reset=True),  # the store was made again
            answer("9.bb", "c"),
        ],
    )  # fmt: skip
    asked = asked_after(said)
    assert asked[:5] == ["0", "1.aa", "2.aa", "0", "4.aa"]
    assert said["results"][::2] == ["ab:ab", "a:aba", "ab:aabb", "c:c"]


@in_jsdom
def test_who_joins_is_read_from_the_start_at_most_once_a_minute(served):
    said = run(
        served,
        [["timers", 100], ["timers", 3000], ["timers", 3000], ["eval", HELD], ["timers", 3000],
         LATER, ["timers", 3000]],
        events=[
            answer("1", "a", "a"),
            answer("2", "ab"),  # b joins: from the start
            answer("3", "ab", "ab"),
            answer("4", "abc", "c"),  # c joins within the minute: the delta is taken
            answer("5", "abc"),  # still within it
            answer("6", "abc", "abcc"),  # a minute on: from the start, for c's older events
        ],
    )  # fmt: skip
    assert asked_after(said) == ["0", "1", "0", "3", "4", "5", "0"]
    assert said["results"][0] == "abc:abc"


@in_jsdom
def test_a_store_where_somebody_joins_on_every_page_is_still_read(served):
    said = run(
        served,
        [["timers", 100], ["eval", HELD]],
        events=[
            answer("1", "a", "a", more=True),
            answer("2", "ab", more=True),  # b joins: once more from the start
            answer("3", "abc", "a", more=True),
            answer("4", "abcd", "b", more=True),  # and no further restart
            answer("5", "abcde", "c"),
        ],
    )
    assert asked_after(said) == ["0", "1", "0", "3", "4"]
    assert said["results"] == ["abcde:abc"]


@in_jsdom
@pytest.mark.parametrize(
    "field, value",
    [
        ("phase", "test"),
        ("role", "check"),
        ("lens", "security"),
        ("label", "other"),
        ("engine", "codex"),
        ("lane", "s:y"),
        ("runtime", "codex"),
        ("host", "buildbox"),
    ],
)
def test_a_changed_agent_is_drawn_anew(served, field, value):
    seen = f"A.board.agents.get(A.live.agents[0].id)['{field}']"
    said = run(
        served,
        [["timers", 100], ["timers", 3000], ["eval", seen]],
        events=[answer("1", "a"), answer("2", "a", change={"a": {field: value}})],
    )
    assert said["results"] == ["buildbox" if field == "lane" else value]


@in_jsdom
def test_a_page_left_open_keeps_the_newest_20000_events(served):
    held = """
    WV.server('/api/agent?id=' + encodeURIComponent(A.live.agents[0].id))
      .then((r) => r.json()).then((kept) => [A.live.events.length, kept.length])
    """
    said = run(
        served,
        [["timers", 100], ["eval", held], ["timers", 3000], ["eval", held]],
        events=[answer("1", "a", "a" * 15000), answer("2", "a", "a" * 8000)],
    )
    assert said["results"] == [[15000, 15000], [20000, 20000]]


@in_jsdom
def test_a_session_may_be_called_what_the_page_calls_its_own_parts(served, store):
    names = ("git", "desk", "gate", "owner")
    store.add([summary(1, session=n, host="devbox", tool="Read") for n in names], via="test")
    said = run(
        served,
        [
            ["frames", 3],
            ["eval", "A.live.agents.map((a) => A.board.agents.get(a.id).log.length)"],
            ["eval", f"A.live.agents.filter((a) => {json.dumps(names)}.includes(a.id)).length"],
            ["eval", "A.board.desk.steps"],
        ],
    )
    assert said["results"] == [[1, 1, 1, 1], 0, 0]


@in_jsdom
def test_the_line_of_an_agent_that_left_the_board_shows_its_id_without_the_prefix(served):
    first = answer("1", "ab", "ab")
    for event in first["events"]:
        event["kind"] = "web"  # a read has no line of its own
    said = run(
        served,
        [["timers", 100], ["timers", 3000], ["frames", 3], ["eval", "$('ticker').textContent"]],
        events=[first, answer("2", "a")],
    )
    (ticker,) = said["results"]
    assert "b" in ticker and "~" not in ticker
