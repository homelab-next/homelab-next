# SPDX-License-Identifier: Apache-2.0
"""``hnx tasking mcp``: the tasking-queue op-outbox server, over real HTTP to a real listener."""

from __future__ import annotations

import copy
import dataclasses
import ipaddress
import json
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime

import pytest

from homelabnext import tasking_mcp
from homelabnext.tasking_mcp import SettingsError, Tasking, load_settings, main, make_server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
NOW = datetime(2027, 1, 10, 9, 30, 15, tzinfo=UTC)
ME, READER, OTHER, SEAT = 4242, 4343, 4444, 4545
USERS = {ME: "mgr-user", READER: "reader", OTHER: "stranger", SEAT: "seat-user"}

DOC = {
    "root": "/srv/example-tasking",
    "listen_host": LOOP,
    "listen_port": 9195,
    "max_pending": 3,
    "callers": [
        {
            "user": "mgr-user",
            "agent": "manager",
            "lanes": {
                "real": {"propose": True},
                "shadow": {"propose": True, "statuses": ["done", "open"]},
            },
        },
        {"user": "reader", "agent": "reader", "lanes": {"real": {}}},
        {"user": "seat-user", "agent": "seat", "lanes": {"real": {"holds": True}}},
    ],
    "paths": {"/mcp": "real", "/mcp-shadow": "shadow"},
}

QUEUE = """---
type: tasking-queue
---

# Tasking queue

```
### TASK-<yyyymmdd>-<nn>
- status: open
```

## Open tasks

### RFI-20270109-01
- status: open
- created: 2027-01-09T08:00:00Z
- created_by: example-agent
- assigned_to: Claude
- ltov: 2027-01-16T08:00:00Z
- action: Check the example sensor is reporting.
- done_when: the sensor answers within the last hour
- approval: none
- update (2027-01-09T12:00Z, example-agent): looked, still quiet

### TASK-20270101-01
- status: open
- created: 2027-01-01T08:00:00Z
- created_by: example-agent
- assigned_to: somebody-else
- ltov: 2027-01-02T08:00:00Z
- action: Old and badly assigned.

### HOLD-20270105-01
- status: hold
- created: 2027-01-05T08:00:00Z
- created_by: example-agent
- assigned_to: Claude
- action: Wait for the renewal.

### HOLD-20270106-01
- status: open
- created: 2027-01-06T08:00:00Z
- created_by: seat
- assigned_to: Claude
- action: Wait for the guest.

### BAD heading
- status: open
"""
ARCHIVE = """# Archive

### TASK-20261201-01
- status: done
- created: 2026-12-01T08:00:00Z
"""


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "tasking"
    (r / "snapshot" / "tasking").mkdir(parents=True)
    (r / "outbox").mkdir()
    (r / "snapshot" / "tasking" / "queue.md").write_text(QUEUE)
    (r / "snapshot" / "tasking" / "archive.md").write_text(ARCHIVE)
    return r


def write_settings(tmp_path, root, doc=None, **over):
    doc = {**copy.deepcopy(doc or DOC), "root": str(root), **over}
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return p


def make(tmp_path, root, uid=ME, **over):
    s = load_settings(write_settings(tmp_path, root, **over))
    s = dataclasses.replace(s, listen_port=0)
    return s, Tasking(s, lookup=lambda peer, local: uid, user_of=USERS.get, now=lambda: NOW)


class Srv:
    def __init__(self, s, t):
        self.srv = make_server(s, t)
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        self.base = f"{LOOP}:{self.srv.server_address[1]}"

    def post(self, path, msg):
        req = urllib.request.Request(
            f"http://{self.base}{path}",
            data=json.dumps(msg).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            return e.code, None

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def served(tmp_path, root):
    made = []

    def start(uid=ME, **over):
        s, t = make(tmp_path, root, uid, **over)
        made.append(Srv(s, t))
        return made[-1]

    yield start
    for srv in made:
        srv.close()


def rpc(srv, method, params=None, path="/mcp"):
    msg = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        msg["params"] = params
    status, body = srv.post(path, msg)
    assert status == 200, status
    return body


def tool(srv, name, args=None, path="/mcp"):
    res = rpc(srv, "tools/call", {"name": name, "arguments": args or {}}, path)["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def ops(root, agent="manager"):
    d = root / "outbox" / "tasking-ops" / agent
    return sorted(d.glob("*.json")) if d.is_dir() else []


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(bogus=1), "unknown setting"),
        (lambda d: d.update(listen_host="0.0.0.0"), "listen_host"),
        (lambda d: d.update(root="relative"), "root"),
        (lambda d: d.update(max_pending=0), "max_pending"),
        (lambda d: d.update(queue_path="../x.md"), "queue_path"),
        (lambda d: d.update(archive_path="tasking/queue.md"), "different"),
        (lambda d: d["callers"][0].update(agent="claude-code"), "claude"),
        (lambda d: d["callers"][1].update(user="mgr-user"), "once"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(propose="yes"), "propose"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(holds="yes"), "holds"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(statuses=["hold"]), "statuses"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(statuses=[]), "statuses"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(extra=1), "propose?"),
        (lambda d: d.update(paths={"/m/../x": "real"}), "paths"),
    ],
)
def test_bad_settings_are_refused(tmp_path, mutate, needle):
    doc = copy.deepcopy(DOC)
    mutate(doc)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    with pytest.raises(SettingsError, match=needle):
        load_settings(p)


def test_good_settings_load_with_defaults(tmp_path, root):
    s = load_settings(write_settings(tmp_path, root))
    assert s.queue_path == "tasking/queue.md" and s.max_pending == 3
    assert s.callers[0].lanes["real"].statuses == ("done",)
    assert s.callers[1].lanes["real"].propose is False
    assert [c.lanes["real"].holds for c in s.callers] == [False, False, True]


# ---------------------------------------------------------------- who is asking


def test_unknown_callers_and_missing_lanes_get_nothing(served):
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert served(uid=OTHER).post("/mcp", ping) == (403, None)  # a user not in callers
    assert served(uid=31337).post("/mcp", ping) == (403, None)  # a uid with no name
    assert served(uid=None).post("/mcp", ping) == (403, None)  # no /proc entry
    assert served(uid=READER).post("/mcp-shadow", ping) == (403, None)  # no such lane
    assert served().post("/mcp", ping)[0] == 200
    assert served().post("/nowhere", ping)[0] == 404


def test_a_refused_caller_never_reaches_a_tool(served, root):
    srv = served(uid=OTHER)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "queue_list_active", "arguments": {}}}  # fmt: skip
    assert srv.post("/mcp", msg) == (403, None)
    assert ops(root) == []


def test_tools_are_per_lane(tmp_path, root):
    s, _ = make(tmp_path, root)
    reads = {"queue_list_active", "queue_validate"}
    assert set(tasking_mcp.tools_for(s.callers[0].lanes["real"])) == reads | {
        "queue_propose_update",
        "queue_propose_sweep",
    }
    assert set(tasking_mcp.tools_for(s.callers[1].lanes["real"])) == reads
    assert set(tasking_mcp.tools_for(s.callers[2].lanes["real"])) == reads | {
        "queue_propose_hold",
        "queue_propose_release",
    }


def test_a_read_only_lane_cannot_call_a_propose_tool(served, root):
    srv = served(uid=READER)
    res = rpc(srv, "tools/call", {"name": "queue_propose_sweep", "arguments": {"kind": "closed"}})
    assert res["error"]["message"] == "unknown tool"
    assert ops(root, "reader") == []


def test_tools_list_marks_writes_and_schemas(served):
    tools = {t["name"]: t for t in rpc(served(), "tools/list")["result"]["tools"]}
    assert tools["queue_list_active"]["annotations"] == {"readOnlyHint": True}
    assert tools["queue_propose_update"]["annotations"]["readOnlyHint"] is False
    props = tools["queue_propose_update"]["inputSchema"]["properties"]
    assert props["status"]["enum"] == ["done"]
    assert tools["queue_propose_sweep"]["inputSchema"]["properties"]["kind"]["enum"] == [
        "expired",
        "closed",
    ]
    assert tools["queue_propose_sweep"]["inputSchema"]["required"] == ["kind"]


# ---------------------------------------------------------------- reads


def test_list_active_orders_by_expiry_and_shapes_rows(served):
    err, out = tool(served(), "queue_list_active")
    assert not err
    assert [i["id"] for i in out["items"]] == [
        "TASK-20270101-01",  # clamped to created+24h: long past
        "HOLD-20270105-01",  # no ltov: created+7d = 2027-01-12
        "HOLD-20270106-01",
        "RFI-20270109-01",
    ]
    rfi = out["items"][3]
    assert rfi["status"] == "open" and rfi["updates"] == 1 and rfi["hold"] is False
    assert rfi["done_when"].startswith("the sensor answers")
    assert out["items"][1]["hold"] is True
    assert out["pending_ops"] == 0 and out["count"] == 4


def test_validate_reports_problems_and_exempts_holds(served):
    err, out = tool(served(), "queue_validate")
    assert not err and out["ok"] is False
    found = {(p["id"], p["kind"]) for p in out["problems"]}
    assert ("TASK-20270101-01", "assignee-invalid") in found
    assert ("TASK-20270101-01", "done-when-missing") in found
    assert ("TASK-20270101-01", "expired") in found
    assert ("", "malformed-heading") in found
    assert not any(p["id"] == "HOLD-20270105-01" for p in out["problems"])
    assert not any(p["id"] == "RFI-20270109-01" for p in out["problems"])  # the fenced example too


def test_validate_flags_repeats_and_unknown_status(root, served):
    q = root / "snapshot" / "tasking" / "queue.md"
    q.write_text(
        QUEUE
        + "\n### RFI-20270109-01\n- status: answered-ish-maybe\n- created: 2027-01-09T08:00:00Z\n"
        + "- assigned_to: Claude\n- done_when: x\n"
        + "\n### TASK-20261201-01\n- status: open\n- created: 2027-01-09T08:00:00Z\n"
        + "- assigned_to: Claude\n- done_when: x\n"
    )
    _err, out = tool(served(), "queue_validate")
    found = {(p["id"], p["kind"]) for p in out["problems"]}
    assert ("RFI-20270109-01", "repeated-id") in found
    assert ("RFI-20270109-01", "status-unrecognized") not in found  # first block is judged
    assert ("TASK-20261201-01", "also-archived") in found


def test_a_clean_queue_validates_ok(root, served):
    (root / "snapshot" / "tasking" / "queue.md").write_text(
        "### RFI-20270109-01\n- status: open\n- created: 2027-01-09T08:00:00Z\n"
        "- assigned_to: claude\n- ltov: 2027-01-16T08:00:00Z\n- done_when: ok\n"
    )
    assert tool(served(), "queue_validate")[1] == {
        "ok": True, "items": 1, "problems": [], "truncated": False,
    }  # fmt: skip


def test_no_snapshot_is_a_plain_error_not_an_empty_queue(root, served):
    (root / "snapshot" / "tasking" / "queue.md").unlink()
    err, text = tool(served(), "queue_list_active")
    assert err and "no queue" in text


def test_a_linked_queue_file_is_refused(root, served, tmp_path):
    q = root / "snapshot" / "tasking" / "queue.md"
    q.unlink()
    (tmp_path / "elsewhere.md").write_text(QUEUE)
    q.symlink_to(tmp_path / "elsewhere.md")
    err, text = tool(served(), "queue_list_active")
    assert err and "refused" in text


# ---------------------------------------------------------------- propose_update


def test_propose_update_appends_one_record_and_changes_nothing_else(root, served):
    before = (root / "snapshot" / "tasking" / "queue.md").read_text()
    err, out = tool(
        served(),
        "queue_propose_update",
        {"id": "RFI-20270109-01", "status": "done", "reason": "sensor answered at 09:00Z"},
    )
    assert not err and out["applied"] is False
    assert out["path"] == "tasking-ops/manager/20270110T093015Z-001.json"
    rec = json.loads((root / "outbox" / out["path"]).read_text())
    assert rec == {
        "format": "hnx-tasking-op/1", "agent": "manager", "lane": "real", "op": "update",
        "id": "RFI-20270109-01", "status": "done", "reason": "sensor answered at 09:00Z",
        "seen_status": "open", "written": "20270110T093015Z",
    }  # fmt: skip
    assert (root / "snapshot" / "tasking" / "queue.md").read_text() == before
    assert oct((root / "outbox" / out["path"]).stat().st_mode & 0o777) == oct(0o600)
    assert tool(served(), "queue_list_active")[1]["pending_ops"] == 1


@pytest.mark.parametrize(
    "args, needle",
    [
        ({"id": "RFI-20270109-99", "status": "done", "reason": "r"}, "not an active item"),
        ({"id": "TASK-20261201-01", "status": "done", "reason": "r"}, "already archived"),
        ({"id": "HOLD-20270105-01", "status": "done", "reason": "r"}, "HOLD"),
        ({"id": "../etc", "status": "done", "reason": "r"}, "item id"),
        ({"id": "RFI-20270109-01\n- status: x", "status": "done", "reason": "r"}, "item id"),
        ({"id": 7, "status": "done", "reason": "r"}, "item id"),
        ({"id": "RFI-20270109-01", "status": "partial", "reason": "r"}, "status is one of"),
        ({"id": "RFI-20270109-01", "status": "open", "reason": "r"}, "status is one of"),
        ({"id": "RFI-20270109-01", "status": "hold", "reason": "r"}, "status is one of"),
        ({"id": "RFI-20270109-01", "status": None, "reason": "r"}, "status is one of"),
        ({"id": "RFI-20270109-01", "status": "done", "reason": ""}, "reason"),
        ({"id": "RFI-20270109-01", "status": "done", "reason": "   "}, "reason"),
        ({"id": "RFI-20270109-01", "status": "done", "reason": "x" * 1001}, "reason"),
        ({"id": "RFI-20270109-01", "status": "done", "reason": "a\x00b"}, "reason"),
        ({"id": "RFI-20270109-01", "status": "done"}, "reason"),
    ],
)
def test_propose_update_refusals_write_nothing(root, served, args, needle):
    err, text = tool(served(), "queue_propose_update", args)
    assert err and needle in text
    assert ops(root) == []


def test_extra_arguments_are_refused(root, served):
    err, _ = tool(served(), "queue_propose_update", {"id": "RFI-20270109-01", "status": "done",
                                                      "reason": "r", "force": True})  # fmt: skip
    assert err and ops(root) == []


def test_a_lane_may_widen_its_statuses_but_never_to_hold(root, served):
    srv = served()
    err, _ = tool(srv, "queue_propose_update",
                  {"id": "RFI-20270109-01", "status": "open", "reason": "r"},
                  "/mcp-shadow")  # fmt: skip
    assert not err
    assert tool(srv, "queue_propose_update",
                {"id": "RFI-20270109-01", "status": "open", "reason": "r"})[0]  # fmt: skip


def test_lookalike_hold_status_text_cannot_be_proposed(root, served):
    # a status that merely starts with an allowed word is not an allowed status
    err, _ = tool(served(), "queue_propose_update",
                  {"id": "RFI-20270109-01", "status": "done (hold released)", "reason": "r"})  # fmt: skip
    assert err and ops(root) == []


# ---------------------------------------------------------------- holds

HOLD = {"action": "Do not start EX-7.", "rationale": "guest is off", "done_when": "it is back"}


def test_a_hold_and_its_release_are_one_record_each(root, served):
    before = (root / "snapshot" / "tasking" / "queue.md").read_text()
    srv = served(uid=SEAT)
    err, out = tool(srv, "queue_propose_hold", {**HOLD, "related": "a.md"})
    assert not err and out == {"path": "tasking-ops/seat/20270110T093015Z-001.json",
                               "applied": False}  # fmt: skip
    head = {"format": "hnx-tasking-op/1", "agent": "seat", "lane": "real",
            "written": "20270110T093015Z"}  # fmt: skip
    rec = json.loads((root / "outbox" / out["path"]).read_text())
    assert rec == {**head, "op": "hold", **HOLD, "related": "a.md"}
    err, out = tool(
        srv, "queue_propose_release", {"id": "HOLD-20270106-01", "reason": "it is back"}
    )
    assert not err and out["applied"] is False
    assert json.loads((root / "outbox" / out["path"]).read_text()) == {
        **head, "op": "release", "id": "HOLD-20270106-01", "reason": "it is back",
        "seen_status": "open",
    }  # fmt: skip
    assert (root / "snapshot" / "tasking" / "queue.md").read_text() == before


@pytest.mark.parametrize(
    "name, args, needle",
    [
        ("queue_propose_hold", {**HOLD, "action": "a\n### HOLD-20270110-09"}, "action"),
        ("queue_propose_hold", {**HOLD, "done_when": " "}, "done_when"),
        ("queue_propose_hold", {**HOLD, "rationale": "x" * 1001}, "rationale"),
        ("queue_propose_hold", {**HOLD, "related": ["a.md"]}, "related"),
        ("queue_propose_hold", {"action": "a", "rationale": "b"}, "done_when"),
        ("queue_propose_hold", {**HOLD, "status": "done"}, "arguments"),
        ("queue_propose_release", {"id": "RFI-20270109-01", "reason": "r"}, "hold's id"),
        ("queue_propose_release", {"id": "HOLD-20270106-02", "reason": "r"}, "not an active"),
        ("queue_propose_release", {"id": "HOLD-20270105-01", "reason": "r"}, "its own holds"),
        ("queue_propose_release", {"id": "HOLD-20270106-01", "reason": "a\nb"}, "reason"),
        ("queue_propose_release", {"id": "HOLD-20270106-01", "reason": "a\ud800"}, "reason"),
        ("queue_propose_release", {"id": "HOLD-20270106-01"}, "reason"),
    ],
)
def test_hold_refusals_write_nothing(root, served, name, args, needle):
    err, text = tool(served(uid=SEAT), name, args)
    assert err and needle in text
    assert ops(root, "seat") == []


def test_holding_and_proposing_are_separate_rights(root, served):
    def unknown(uid, name, args):
        res = rpc(served(uid=uid), "tools/call", {"name": name, "arguments": args})
        return res.get("error", {}).get("message") == "unknown tool"

    release = {"id": "HOLD-20270106-01", "reason": "r"}
    for uid in (ME, READER):  # an agent that may propose may not hold
        assert unknown(uid, "queue_propose_hold", HOLD)
        assert unknown(uid, "queue_propose_release", release)
    assert unknown(SEAT, "queue_propose_sweep", {"kind": "closed"})
    update = {"id": "RFI-20270109-01", "status": "done", "reason": "r"}
    assert unknown(SEAT, "queue_propose_update", update)
    assert ops(root) == ops(root, "seat") == ops(root, "reader") == []


# ---------------------------------------------------------------- propose_sweep


@pytest.mark.parametrize("kind", ["expired", "closed"])
def test_propose_sweep_records_the_kind(root, served, kind):
    err, out = tool(served(), "queue_propose_sweep", {"kind": kind})
    assert not err and out["kind"] == kind and out["applied"] is False
    rec = json.loads((root / "outbox" / out["path"]).read_text())
    assert rec["op"] == "sweep" and rec["kind"] == kind and rec["agent"] == "manager"


@pytest.mark.parametrize("kind", ["all", "archive-all", "", None, 3, ["closed"]])
def test_propose_sweep_refuses_everything_else(root, served, kind):
    err, text = tool(served(), "queue_propose_sweep", {"kind": kind})
    assert err and "kind is one of" in text and ops(root) == []


# ---------------------------------------------------------------- the outbox


def test_records_are_create_only_and_numbered_within_one_second(root, served):
    srv = served()
    paths = [tool(srv, "queue_propose_sweep", {"kind": "closed"})[1]["path"] for _ in range(3)]
    assert paths == [f"tasking-ops/manager/20270110T093015Z-00{n}.json" for n in (1, 2, 3)]
    first = (root / "outbox" / paths[0]).read_bytes()
    # an existing record is never replaced, even when the counter is reset by a new server
    again = served()
    err, text = tool(again, "queue_propose_sweep", {"kind": "closed"})
    assert err and "waiting to be applied" in text
    assert (root / "outbox" / paths[0]).read_bytes() == first


def test_pending_limit_stops_a_flood_until_the_applier_catches_up(root, served):
    srv = served()
    for _ in range(3):
        assert not tool(srv, "queue_propose_sweep", {"kind": "expired"})[0]
    err, text = tool(srv, "queue_propose_sweep", {"kind": "expired"})
    assert err and "3 requests" in text
    assert len(ops(root)) == 3
    ops(root)[0].unlink()  # the applier consumed one
    assert not tool(srv, "queue_propose_sweep", {"kind": "expired"})[0]


def test_a_taken_name_is_never_overwritten(root, served):
    d = root / "outbox" / "tasking-ops" / "manager"
    d.mkdir(parents=True)
    taken = d / "20270110T093015Z-001.json"
    taken.write_text("not mine\n")
    _err, out = tool(served(), "queue_propose_sweep", {"kind": "closed"})
    assert out["path"].endswith("-002.json") and taken.read_text() == "not mine\n"


def test_outbox_is_per_agent(root, served, tmp_path):
    tool(served(), "queue_propose_sweep", {"kind": "closed"})
    assert len(ops(root, "manager")) == 1 and ops(root, "reader") == []
    assert tool(served(uid=READER), "queue_list_active")[1]["pending_ops"] == 0


def test_a_linked_outbox_directory_is_refused(root, served, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (root / "outbox" / "tasking-ops").mkdir()
    (root / "outbox" / "tasking-ops" / "manager").symlink_to(target)
    err, text = tool(served(), "queue_propose_sweep", {"kind": "closed"})
    assert err and "refused" in text and list(target.iterdir()) == []


# ---------------------------------------------------------------- command line


def test_main_usage_and_settings_errors(tmp_path, capsys):
    assert main(["--help"]) == 0
    assert main([]) == 2
    assert main(["mcp"]) == 2
    bad = tmp_path / "bad.yml"
    bad.write_text("{}")
    assert main(["mcp", "--config", str(bad)]) == 2
    assert "required" in capsys.readouterr().err


def test_check_prints_one_line_per_caller_and_fails_on_missing_trees(tmp_path, root, capsys):
    path = write_settings(tmp_path, root)
    assert main(["mcp", "--config", str(path), "--check"]) == 0
    out = capsys.readouterr().out
    assert "caller manager" in out and "caller reader" in out
    (root / "outbox").rmdir()
    assert main(["mcp", "--config", str(path), "--check"]) == 100


def test_cli_registers_the_subcommand():
    from homelabnext import cli

    assert "tasking" in cli.COMMANDS
    assert cli.COMMANDS["tasking"][1](["--help"]) == 0


def test_the_tool_names_are_every_tool_and_a_refused_call_is_logged(tmp_path, root, served, capsys):
    s, _ = make(tmp_path, root)
    offered = {
        n for c in s.callers for lane in c.lanes.values() for n in tasking_mcp.tools_for(lane)
    }
    assert offered == tasking_mcp.TOOL_NAMES
    res = rpc(served(uid=READER), "tools/call", {"name": "queue_propose_sweep", "arguments": {}})
    assert res["error"]["message"] == "unknown tool"
    (got,) = [
        json.loads(ln) for ln in capsys.readouterr().err.splitlines() if ln.startswith('{"event"')
    ]
    assert (got["server"], got["tool"]) == (tasking_mcp.SERVER_NAME, "queue_propose_sweep")
    assert got["caller"] == s.callers[1].agent
