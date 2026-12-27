# SPDX-License-Identifier: Apache-2.0
"""The agent board's data routes (ADR-0067): the front door, the shape, the hub's states, the
engine, two subagents of one type, and nothing from the detail tier."""

from __future__ import annotations

import json
import threading
import time

import pytest
from agent_helpers import (
    AUTHORIZED,
    front_door,
    load_hook,
    request,
    summary,
)
from status_helpers import T0

from homelabnext.status.agents import ActivityStore, board, summary_problems
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.serve import make_server
from homelabnext.status.views import withheld_route

hook = load_hook()
MARKER = "zz-detail-marker-7f3a"
WF = {"run": "wave-1", "lane": "a", "role": "build", "phase": "build"}


@pytest.fixture
def store(tmp_path, clock):
    return ActivityStore(tmp_path / "activity.db", clock=clock)


@pytest.fixture
def site(store, clock):
    return board.BoardSite(store, clock=clock)


@pytest.fixture
def served(tmp_path, clock, store):
    agents = AgentSite(store, front_door=front_door(tmp_path), clock=clock)
    srv = make_server(lambda: {}, agents=agents)
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    host, port = srv.server_address[:2]
    yield f"http://{host}:{port}"
    srv.shutdown()
    srv.server_close()


def _get(base: str, path: str, headers=AUTHORIZED):
    code, sent, body = request(base, path, headers=headers)
    return code, {k.lower(): v for k, v in sent.items()}, body


def _hooked(store, event: str, t: float, *, engine=None, **data) -> dict:
    """One hook payload through the hook's own mapping into the store."""
    mapped = hook.map_event(
        {"session_id": "main-1", "hook_event_name": event, **data},
        host="devbox",
        now=t,
        engine=engine,
    )
    assert mapped is not None
    assert summary_problems(mapped[0]) == []
    store.add([mapped[0]], via="test")
    return mapped[0]


@pytest.mark.parametrize(
    "path", ["/board", "/board/runs.json", "/board/events.json?run=now", "/board/nope"]
)
def test_signed_out_is_refused(served, path):
    code, _, body = _get(served, path, headers={})
    assert code == 403 and b"session" not in body


def test_signed_in_gets_json_that_is_never_stored(served, store):
    store.add([summary(1)], via="test")
    for path in ("/board/runs.json", "/board/events.json?run=now&after=0"):
        code, headers, body = _get(served, path)
        assert code == 200
        assert headers["content-type"] == "application/json"
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        json.loads(body)
    assert withheld_route("/board/runs.json")
    assert request(served, "/board/runs.json", method="POST", headers=AUTHORIZED)[0] == 405


@pytest.mark.parametrize(
    "query, code",
    [
        ("run=w:never", 404),
        ("run=s:never", 404),
        ("", 400),
        ("run=../etc", 400),
        ("run=now&run=now", 400),
        ("run=now&after=-1", 400),
        ("run=now&after=x", 400),
        ("run=now&after=12", 400),
    ],
)
def test_bad_and_unknown_requests(served, store, query, code):
    store.add([summary(1)], via="test")
    got, _, body = _get(served, f"/board/events.json?{query}")
    assert got == code and "error" in json.loads(body)


def test_a_hostile_tool_name_comes_back_as_data(served, store):
    name = "javascript:alert"
    store.add([summary(1, tool=name, kind="tool_start", outcome=None)], via="test")
    code, headers, body = _get(served, "/board/events.json?run=now")
    assert code == 200 and headers["content-type"] == "application/json"
    (ev,) = json.loads(body)["events"]
    assert ev["say"] == {"key": "act.tool", "args": {"name": name}}
    assert ev["target"] == "" and ev["kind"] == "other"
    # markup never reaches the store: the hook keeps a name's safe characters only
    kept = _hooked(store, "PreToolUse", T0, tool_name="<img src=x onerror=alert(1)>")
    assert "<" not in kept["tool"]


def test_two_subagents_of_one_type_at_once_are_two_agents(store, site):
    one, two = (
        {"agent_id": "a1", "agent_type": "builder"},
        {"agent_id": "a2", "agent_type": "builder"},
    )
    _hooked(store, "PreToolUse", T0 - 9, tool_name="Task")
    _hooked(store, "SubagentStart", T0 - 8, **one)
    _hooked(store, "SubagentStart", T0 - 8, **two)  # the same second
    _hooked(store, "PreToolUse", T0 - 7, tool_name="Read", **one)
    _hooked(store, "PreToolUse", T0 - 6, tool_name="Edit", **two)
    _hooked(store, "PostToolUse", T0 - 5, tool_name="Read", tool_response={}, **one)
    _hooked(store, "SubagentStop", T0 - 4, **one)
    said = site.events("now")
    agents = {a["id"]: a for a in said["agents"]}
    assert set(agents) == {"main-1", "main-1:a1", "main-1:a2"}
    assert [agents[i]["label"] for i in ("main-1:a1", "main-1:a2")] == ["builder", "builder"]
    assert agents["main-1:a1"]["state"] == "done" and agents["main-1:a2"]["state"] == "working"
    assert agents["main-1:a2"]["parent"] == "main-1"
    assert (agents["main-1:a1"]["tools"], agents["main-1:a2"]["tools"]) == (1, 1)
    # one session and its subagents: one lane, named by host and session
    assert said["run"]["lanes"] == [{"id": "s:main-1", "title": "devbox · main-1", "after": ""}]
    assert {e["who"] for e in said["events"] if e["kind"] == "write"} == {"main-1:a2"}


def test_states_are_the_hubs_own(store, site):
    store.add(
        [
            summary(1, session="dead", t=T0 - 3600, kind="tool_start", outcome=None),
            summary(1, session="asks", kind="approval_request", outcome="pending"),
            summary(1, session="over", kind="session_end", outcome="info"),
            summary(1, session="broke", outcome="error"),
        ],
        via="test",
    )
    said = site.events("now")
    states = {a["id"]: a["state"] for a in said["agents"]}
    assert states == {"dead": "stuck", "asks": "waiting", "over": "done", "broke": "errored"}
    assert said["run"]["status"] == "errored" and said["run"]["live"] is True


def test_the_engine_is_what_was_said_and_nothing_else(store, site):
    store.add(
        [
            summary(1, session="a", model="claude-looking-name"),
            summary(1, session="b", runtime="codex"),
            summary(1, session="c", engine="local", model="example-model"),
        ],
        via="test",
    )
    agents = {a["id"]: a for a in site.events("now")["agents"]}
    assert [agents[i]["engine"] for i in "abc"] == ["not reported", "not reported", "local"]
    assert agents["b"]["model"] == "not reported"
    assert site.events("now")["run"]["tokens"] is None  # nobody reported any: not 0


def test_hook_engine_flag_and_environment(tmp_path):
    raw = json.dumps({"session_id": "s", "hook_event_name": "Stop"}).encode()

    def engine(argv, env):
        spool = tmp_path / str(len(list(tmp_path.iterdir())))
        assert hook.main(["--spool", str(spool), *argv], stdin=raw, env=env, clock=lambda: T0) == 0
        return json.loads(next(spool.glob("*.json")).read_text())["summary"].get("engine")

    assert engine([], {}) is None
    assert engine(["--engine", "claude"], {}) == "claude"
    assert engine(["--engine", "claude"], {"HNX_ACTIVITY_ENGINE": "local"}) == "local"
    assert engine(["--engine", "claude"], {"HNX_ACTIVITY_ENGINE": "gpu"}) is None
    assert engine(["--engine", "lcoal"], {}) is None  # still reported, the engine unsaid


@pytest.mark.parametrize(
    "agent_id",
    ["x" * 5000, "a\n\r\x00\x1b[31m", "../../etc/passwd", "a:b", " ", {"a": 1}, "\ud800"],
)
def test_a_hostile_agent_id_gives_a_safe_session_of_its_own(agent_id):
    def child(value, session="main-1"):
        got = hook.map_event(
            {"session_id": session, "hook_event_name": "SubagentStart", "agent_id": value}, now=T0
        )
        assert got is not None and summary_problems(got[0]) == []
        assert got[0]["parent_session_id"] == session
        return got[0]["session_id"]

    sid = child(agent_id)
    assert sid.startswith("main-1:a-") and len(sid) <= 80  # the longest id a public page shows
    assert sid != child(f"{agent_id}-other")
    long = "s" * 128
    assert len(child(agent_id, long)) <= 80
    assert child(agent_id, long) != child("b", long)


def test_an_event_without_an_agent_id_stays_on_the_session():
    got = hook.map_event({"session_id": "s", "hook_event_name": "Stop", "agent_id": ""}, now=T0)
    assert got is not None and got[0]["session_id"] == "s" and "parent_session_id" not in got[0]


def test_workflow_runs_lanes_and_their_subagents(store, site):
    store.add(
        [
            summary(1, session="w1", workflow=WF),
            summary(1, session="w1:child", parent_session_id="w1"),
            summary(
                1, session="w2", workflow={**WF, "lane": "b", "role": "check", "lens": "safety"}
            ),
            summary(1, session="free"),
        ],
        via="test",
    )
    runs = {r["id"]: r for r in site.runs()}
    assert next(iter(runs)) == "now" and set(runs) == {"now", "w:wave-1", "s:free"}
    said = site.events("w:wave-1")
    assert [x["id"] for x in said["run"]["lanes"]] == ["a", "b"]
    agents = {a["id"]: a for a in said["agents"]}
    assert agents["w1:child"]["lane"] == "a" and agents["w1:child"]["role"] == ""
    assert said["run"]["lenses"] == ["safety"] and said["run"]["phases"] == ["build"]
    assert {x["id"] for x in runs["now"]["lanes"]} == {"w:wave-1/a", "w:wave-1/b", "s:free"}


def test_parents_that_name_each_other_end(store, site):
    store.add(
        [
            summary(1, session="a", parent_session_id="b"),
            summary(1, session="b", parent_session_id="a"),
        ],
        via="test",
    )
    assert len(site.events("now")["agents"]) == 2


def test_the_cursor_gives_late_events_and_bounds_an_answer(store, site, monkeypatch):
    monkeypatch.setattr(board, "MAX_EVENTS", 2)
    store.add([summary(n, t=T0 - 10 + n) for n in (1, 2, 3)], via="test")
    first = site.events("now")
    assert len(first["events"]) == 2 and first["more"] is True
    rest = site.events("now", first["next"])
    assert len(rest["events"]) == 1 and rest["more"] is False
    store.add([summary(4, t=T0 - 60)], via="test")  # older than all, arriving last
    late = site.events("now", rest["next"])
    assert [e["t"] for e in late["events"]] == [int((T0 - 60) * 1000)] and late["reset"] is False
    lost = site.events("now", "999999.00000000")
    assert lost["reset"] is True and len(lost["events"]) == 2 and lost["more"] is True


def test_a_number_used_again_after_a_purge_or_in_a_new_store_is_noticed(store, site):
    store.add([summary(1)], via="test")
    store.add([summary(2, session="late", t=T0 - 60)], via="test")
    cursor = site.events("now")["next"]
    with store._db() as db:  # what a purge of the late batch leaves
        db.execute("DELETE FROM summary WHERE session_id = 'late'")
    store.add([summary(3, session="new")], via="test")
    said = site.events("now", cursor)
    assert said["reset"] is True and {e["who"] for e in said["events"]} == {"s-1", "new"}
    assert site.events("now", said["next"])["reset"] is False


def test_a_long_chain_of_parents_is_walked_once(store, site):
    n = 5000
    rows = {
        f"s{i}": {"parent_session_id": f"s{i + 1}" if i + 1 < n else None, "workflow": None}
        for i in range(n)
    }
    rows[f"s{n - 2}"]["workflow"] = WF
    started = time.process_time()
    found = board._families(rows)
    assert time.process_time() - started < 1
    assert found["s0"] == (f"s{n - 1}", WF) and found[f"s{n - 1}"] == (f"s{n - 1}", None)
    circle = {"b": {"parent_session_id": "c"}, "c": {"parent_session_id": "b"},
              "d": {"parent_session_id": "c"}}  # fmt: skip
    got = board._families({k: {**v, "workflow": None} for k, v in circle.items()})
    assert {root for root, _ in got.values()} == {"b"}
    assert board._families({"x": {"parent_session_id": "gone", "workflow": WF}}) == {
        "x": ("gone", WF)
    }


def test_the_lanes_of_one_answer_are_bounded(store, site, monkeypatch):
    monkeypatch.setattr(board, "MAX_LANES", 2)
    store.add([summary(1, session=f"s{n}", t=T0 - n) for n in range(4)], via="test")
    said = site.events("now")
    assert [a["id"] for a in said["agents"]] == ["s1", "s0"] and said["truncated"] is True


def test_nothing_of_the_detail_tier_is_in_any_answer(served, store):
    doc = summary(1, has_detail=True, kind="approval_request", outcome="pending", workflow=WF)
    detail = {k: doc[k] for k in ("event_id", "session_id", "time")}
    detail.update(
        dict.fromkeys(("prompt", "command", "tool_input", "tool_output", "error"), MARKER)
    )
    detail["approval"] = {"decision": "ask", "payload": MARKER}
    store.add([doc], [detail], via="test")
    assert MARKER in json.dumps(store.detail(doc["event_id"]))
    for path in ("runs.json", "events.json?run=now", "events.json?run=w:wave-1"):
        code, _, body = _get(served, f"/board/{path}")
        assert code == 200 and MARKER.encode() not in body and b"has_detail" not in body


def test_a_secret_in_a_workflow_name_is_redacted(store):
    store.add([summary(1, workflow={"run": f"ghp_{'A1b2' * 9}", "lane": "a"})], via="test")
    (ev,) = store.events()
    assert ev["workflow"] == {"run": "redacted", "lane": "a"}
