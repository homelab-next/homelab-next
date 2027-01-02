# SPDX-License-Identifier: Apache-2.0
"""``hnx vault mcp``: the scoped notes-vault MCP server, over real HTTP to a real listener."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from homelabnext import notevault_mcp
from homelabnext.metrics_mcp import ToolError
from homelabnext.notevault_mcp import (
    SettingsError,
    Vault,
    clean_path,
    load_settings,
    main,
    make_server,
    matches,
    peer_uid,
)

LOOP = str(ipaddress.IPv4Address(0x7F000001))
HOST = str(ipaddress.IPv4Address(0xC000020A))  # documentation range
NOW = datetime(2027, 1, 10, 9, 30, 15, tzinfo=UTC)
ME, OTHER = 4242, 4343
USERS = {ME: "agent-user", OTHER: "stranger"}

DOC = {
    "root": "/srv/example-vault",
    "listen_host": LOOP,
    "listen_port": 9194,
    "callers": [
        {
            "user": "agent-user",
            "agent": "example",
            "lanes": {
                "real": {
                    "findings_prefix": "agents/findings/example/",
                    "writable": ["agents/findings/example/", "proposed/"],
                    "readable": ["human/priorities.md", "human/approved/"],
                },
                "shadow": {
                    "findings_prefix": "agents/findings/example-shadow/",
                    "writable": ["agents/findings/example-shadow/"],
                    "readable": ["human/priorities.md"],
                },
            },
        },
        {
            "user": "reader",
            "agent": "reader",
            "lanes": {"real": {"writable": [], "readable": ["human/priorities.md"]}},
        },
    ],
    "paths": {"/mcp": "real", "/mcp-shadow": "shadow"},
}


def write_settings(tmp_path, doc=None, **over):
    doc = {**copy.deepcopy(doc or DOC), **over}
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return p


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "vault"
    (root / "snapshot" / "human" / "approved").mkdir(parents=True)
    (root / "outbox").mkdir()
    (root / "snapshot" / "human" / "priorities.md").write_text("# priorities\n")
    (root / "snapshot" / "human" / "approved" / "a.md").write_text("approved a\n")
    (root / "snapshot" / "secret.md").write_text("not for the example agent\n")
    (root / "snapshot" / "agents" / "findings" / "example").mkdir(parents=True)
    (root / "snapshot" / "agents" / "findings" / "example" / "old.md").write_text("old\n")
    return root


def settings_for(tmp_path, root, **over):
    s = load_settings(write_settings(tmp_path, root=str(root), **over))
    return dataclasses.replace(s, listen_port=0)  # a free port; the file's own is checked at load


def make_vault(tmp_path, root, uid=ME, **over):
    s = settings_for(tmp_path, root, **over)
    return s, Vault(s, lookup=lambda peer, local: uid, user_of=USERS.get, now=lambda: NOW)


class Srv:
    def __init__(self, s, v):
        self.srv = make_server(s, v)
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
def served(tmp_path, vault):
    made = []

    def start(uid=ME, **over):
        s, v = make_vault(tmp_path, vault, uid, **over)
        srv = Srv(s, v)
        made.append(srv)
        return srv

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


def verdict(srv, args):
    """Read the proposal, then judge it, as a validator does."""
    tool(srv, "read_vault_file", {"path": f"proposed/{args['proposal']}"})
    return tool(srv, "write_verdict", args)


def front(root, rel):
    text = (root / "outbox" / rel).read_text()
    head, _, body = text.removeprefix("---\n").partition("\n---\n")
    return yaml.safe_load(head), body


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(bogus=1), "unknown setting"),
        (lambda d: d.update(listen_host="0.0.0.0"), "listen_host"),
        (lambda d: d.update(listen_host="::"), "listen_host"),
        (lambda d: d.update(listen_port=80), "listen_port"),
        (lambda d: d.update(root="relative/dir"), "root"),
        (lambda d: d.update(read_max_bytes=64001), "read_max_bytes"),
        (lambda d: d.update(read_max_bytes=0), "read_max_bytes"),
        (lambda d: d.update(paths={"/m/../x": "real"}), "paths"),
        (lambda d: d["callers"][0].update(agent="claude"), "claude"),
        (lambda d: d["callers"][0].update(agent="claude-code"), "claude"),
        (lambda d: d["callers"][0].update(agent="Bad Name"), "agent"),
        (lambda d: d["callers"][0].update(agent="-lead"), "agent"),
        (lambda d: d["callers"][1].update(user="agent-user"), "once"),
        (lambda d: d["callers"][1].update(agent="example"), "once"),
        (lambda d: d["callers"][0].update(extra=1), "caller"),
        (lambda d: d["callers"][0]["lanes"]["real"]["writable"].append("human/x.md"), "human/"),
        (
            lambda d: d["callers"][0]["lanes"]["real"]["writable"].append("HUMAN/approved/"),
            "human/",
        ),
        (lambda d: d["callers"][0]["lanes"]["real"]["writable"].append("Human"), "human/"),
        (
            lambda d: d["callers"][0]["lanes"]["real"].update(findings_prefix="notes/"),
            "agents/findings/",
        ),
        (
            lambda d: d["callers"][0]["lanes"]["real"].update(
                findings_prefix="agents/findings/other/"
            ),
            "listed in writable",
        ),
        (lambda d: d["callers"][0]["lanes"]["real"]["readable"].append("a/../b"), "entry"),
        (lambda d: d["callers"][0]["lanes"]["real"]["readable"].append(".hidden/x"), "entry"),
        (lambda d: d["callers"][0]["lanes"]["real"]["readable"].append("/abs/x"), "clean form"),
        (lambda d: d["callers"][0]["lanes"]["real"]["readable"].append("a\\b"), "entry"),
        (lambda d: d["callers"][0]["lanes"]["real"].update(glob="*"), "findings_prefix?"),
    ],
)
def test_settings_refusals(tmp_path, mutate, needle):
    doc = copy.deepcopy(DOC)
    mutate(doc)
    p = write_settings(tmp_path, doc)
    with pytest.raises(SettingsError) as exc:
        load_settings(p)
    assert needle in str(exc.value)


def test_good_settings_load_with_defaults(tmp_path):
    s = load_settings(write_settings(tmp_path))
    assert (s.read_max_bytes, s.list_max, s.listen_port) == (24000, 200, 9194)
    assert s.callers[0].lanes["shadow"].findings_prefix == "agents/findings/example-shadow/"
    doc = {k: v for k, v in DOC.items() if k != "paths"}
    assert dict(load_settings(write_settings(tmp_path, doc)).paths) == {"/mcp": "real"}


def test_unreadable_settings_are_a_settings_error(tmp_path):
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "missing.yml")


# ---------------------------------------------------------------- scope rules


def test_clean_path_refuses_what_a_scope_must_never_reach():
    assert clean_path("/human//approved/./a.md".replace("./", "")) == "human/approved/a.md"
    assert clean_path("human/approved/", directory=True) == "human/approved/"
    for bad in ("", "..", "a/../b", "../a", "a/.hidden", ".git/config", "a\\b", "a\x00b",
                "a/.", "/", "//", "a/b/", None, 3, "x" * 500):  # fmt: skip
        with pytest.raises(ToolError):
            clean_path(bad)
    with pytest.raises(ToolError):
        clean_path("human/approved", directory=True)


def test_an_entry_is_an_exact_file_or_a_directory_prefix():
    entries = ["human/priorities.md", "human/approved/"]
    assert matches(entries, "human/priorities.md")
    assert not matches(entries, "human/priorities.md.bak")  # no "/": exact only
    assert not matches(entries, "human/priorities.md/x")
    assert matches(entries, "human/approved/a/b.md")
    assert matches(entries, "human/approved/")
    assert not matches(entries, "human/approvedx.md")  # a directory entry needs its slash
    assert not matches(entries, "human/")
    assert not matches(entries, "*")  # no globs
    assert not matches(["human/*"], "human/a.md")


# ---------------------------------------------------------------- the /proc lookup


def _hex4(ip, port):
    return f"{int.from_bytes(ipaddress.IPv4Address(ip).packed, 'little'):08X}:{port:04X}"


def _hex6(ip, port):
    raw = ipaddress.IPv6Address(ip).packed
    return "".join(raw[i : i + 4][::-1].hex().upper() for i in range(0, 16, 4)) + f":{port:04X}"


def table(path, rows):
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    lines = [
        f"{n:4d}: {loc} {rem} {st} 00000000:00000000 00:00000000 00000000 {uid:5d}        0 {n + 9000} 1 x"
        for n, (loc, rem, st, uid) in enumerate(rows)
    ]
    path.write_text(head + "\n".join(lines) + "\n")
    return str(path)


def test_lookup_finds_the_clients_own_entry_with_a_fake_table(tmp_path):
    srv, cli = (LOOP, 9194), (LOOP, 40000)
    t4 = table(tmp_path / "tcp", [
        (_hex4(*srv), _hex4(*cli), "01", 0),  # the server's end: owned by the server's uid
        (_hex4(*cli), _hex4(*srv), "01", 1234),  # the client's end
        (_hex4(LOOP, 40001), _hex4(*srv), "01", 99),  # another client
        (_hex4(*cli), _hex4(*srv), "06", 77),  # TIME_WAIT: ignored
    ])  # fmt: skip
    assert peer_uid(cli, srv, [t4]) == 1234
    assert peer_uid((LOOP, 40001, 0, 0), srv, [t4]) == 99
    assert peer_uid((LOOP, 50000), srv, [t4]) is None  # no entry (a remote peer)
    assert peer_uid(cli, (LOOP, 9999), [t4]) is None
    assert peer_uid(cli, srv, [str(tmp_path / "absent")]) is None
    assert peer_uid(("not-an-ip", 1), srv, [t4]) is None


def test_lookup_handles_tcp6_and_v4_mapped_entries(tmp_path):
    v6 = ipaddress.IPv6Address(1)  # ::1
    t6 = table(tmp_path / "tcp6", [
        (_hex6(v6, 40000), _hex6(v6, 9194), "01", 501),
        (_hex6(f"::ffff:{LOOP}", 40002), _hex6(f"::ffff:{LOOP}", 9194), "01", 502),
    ])  # fmt: skip
    t4 = table(tmp_path / "tcp", [])
    assert peer_uid((str(v6), 40000, 0, 0), (str(v6), 9194, 0, 0), [t4, t6]) == 501
    assert peer_uid((LOOP, 40002), (LOOP, 9194), [t4, t6]) == 502  # a v4 socket, a mapped row
    assert peer_uid((f"::ffff:{LOOP}", 40002), (LOOP, 9194), [t6]) == 502


def test_lookup_refuses_more_than_one_match_and_skips_bad_rows(tmp_path):
    srv, cli = (LOOP, 9194), (LOOP, 40000)
    two = table(tmp_path / "two", [
        (_hex4(*cli), _hex4(*srv), "01", 1),
        (_hex4(*cli), _hex4(*srv), "01", 2),
    ])  # fmt: skip
    assert peer_uid(cli, srv, [two]) is None
    bad = tmp_path / "bad"
    bad.write_text(
        "header\ngarbage\n  0: ZZ:ZZ ZZ:ZZ 01 a b c d 5\n   1: 1:2:3 x 01 a b c d notuid\n"
    )
    assert peer_uid(cli, srv, [str(bad)]) is None


def test_real_socket_lookup_returns_this_processes_uid():
    if not Path("/proc/net/tcp").exists():
        pytest.skip("no /proc/net/tcp")
    with socket.socket() as ls:
        ls.bind((LOOP, 0))
        ls.listen(1)
        with socket.create_connection(ls.getsockname()):
            conn, peer = ls.accept()
            with conn:
                assert peer_uid(peer, conn.getsockname()) == os.getuid()


def test_a_real_request_is_identified_by_its_socket_owner(tmp_path, vault):
    if not Path("/proc/net/tcp").exists():
        pytest.skip("no /proc/net/tcp")
    s = settings_for(tmp_path, vault)
    v = Vault(s, user_of={os.getuid(): "agent-user"}.get, now=lambda: NOW)  # the real lookup
    srv = Srv(s, v)
    try:
        err, out = tool(srv, "read_vault_file", {"path": "human/priorities.md"})
        assert not err and out["content"] == "# priorities\n"
    finally:
        srv.close()
    v = Vault(s, user_of={os.getuid() + 1: "agent-user"}.get)  # some other user owns this process
    srv = Srv(s, v)
    try:
        assert srv.post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}) == (403, None)
    finally:
        srv.close()


# ---------------------------------------------------------------- who may ask, and which lane


def test_unknown_callers_are_refused_with_no_body(tmp_path, vault, served):
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert served(uid=OTHER).post("/mcp", ping) == (403, None)  # a user not in callers
    assert served(uid=31337).post("/mcp", ping) == (403, None)  # a uid with no name
    assert served(uid=None).post("/mcp", ping) == (403, None)  # no /proc entry
    assert served().post("/mcp", ping)[0] == 200
    assert served().post("/nowhere", ping)[0] == 404


def test_the_url_path_picks_the_lane_and_a_missing_lane_is_refused(served):
    srv = served()
    assert tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"})[1] == {
        "path": "agents/findings/example/2027-01-10-0930-example.md"
    }
    assert tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"}, "/mcp-shadow")[
        1
    ] == {"path": "agents/findings/example-shadow/2027-01-10-0930-example.md"}
    # the shadow lane cannot read what only the real lane may read
    err, text = tool(srv, "read_vault_file", {"path": "human/approved/a.md"}, "/mcp-shadow")
    assert err and "outside" in text
    assert not tool(srv, "read_vault_file", {"path": "human/approved/a.md"})[0]


def test_a_caller_without_the_lane_is_refused(tmp_path, vault):
    s, _v = make_vault(tmp_path, vault)
    s2 = notevault_mcp.Settings(**{**s.__dict__, "callers": (s.callers[1],)})
    v2 = Vault(s2, lookup=lambda p, loc: OTHER, user_of={OTHER: "reader"}.get)
    srv = Srv(s2, v2)
    try:
        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        assert srv.post("/mcp", ping)[0] == 200
        assert srv.post("/mcp-shadow", ping) == (403, None)
    finally:
        srv.close()


def test_tools_list_is_per_caller_and_lane(tmp_path, vault):
    s, _ = make_vault(tmp_path, vault)
    reads = {"read_vault_file", "list_vault_files", "md_section", "md_find"}
    assert set(notevault_mcp.tools_for(s.callers[0].lanes["real"])) == (
        reads | {"write_finding", "write_proposal"}
    )
    assert set(notevault_mcp.tools_for(s.callers[0].lanes["shadow"])) == reads | {"write_finding"}
    assert set(notevault_mcp.tools_for(s.callers[1].lanes["real"])) == reads


def test_tools_list_over_http_marks_writes(served):
    srv = served()
    tools = {t["name"]: t for t in rpc(srv, "tools/list")["result"]["tools"]}
    assert tools["read_vault_file"]["annotations"] == {"readOnlyHint": True}
    assert tools["write_finding"]["annotations"]["readOnlyHint"] is False
    assert "write_proposal" not in {
        t["name"] for t in rpc(srv, "tools/list", path="/mcp-shadow")["result"]["tools"]
    }


def test_a_lane_that_cannot_write_gets_no_write_tool_call(served):
    srv = served()
    res = rpc(srv, "tools/call", {"name": "write_proposal", "arguments": {}}, "/mcp-shadow")
    assert res["error"]["message"] == "unknown tool"


# ---------------------------------------------------------------- reads


def test_read_scope_and_content(served):
    srv = served()
    assert tool(srv, "read_vault_file", {"path": "human/priorities.md"}) == (
        False,
        {"path": "human/priorities.md", "size": 13, "offset": 0, "truncated": False,
         "next_offset": None, "content": "# priorities\n"},
    )  # fmt: skip
    for bad in ("secret.md", "human/priorities.md.bak", "human/", "../x", ".hidden", "human/.x",
                "human\\priorities.md", "/human/approved/../../secret.md", ""):  # fmt: skip
        assert tool(srv, "read_vault_file", {"path": bad})[0], bad
    err, text = tool(srv, "read_vault_file", {"path": "human/approved/missing.md"})
    assert err and text == "not found"


def test_the_leading_slash_is_stripped(served):
    assert not tool(served(), "read_vault_file", {"path": "/human/priorities.md"})[0]


def test_read_truncates_and_pages_with_an_offset(tmp_path, vault, served):
    (vault / "snapshot" / "human" / "approved" / "big.md").write_text("abcdefghij" * 10)
    srv = served(read_max_bytes=40)
    err, a = tool(srv, "read_vault_file", {"path": "human/approved/big.md"})
    assert not err and a["truncated"] and a["next_offset"] == 40 and len(a["content"]) == 40
    err, b = tool(
        srv, "read_vault_file", {"path": "human/approved/big.md", "offset": a["next_offset"]}
    )
    assert b["offset"] == 40 and b["next_offset"] == 80
    err, c = tool(srv, "read_vault_file", {"path": "human/approved/big.md", "offset": 80})
    assert c["truncated"] is False and c["next_offset"] is None
    assert a["content"] + b["content"] + c["content"] == "abcdefghij" * 10
    err, d = tool(srv, "read_vault_file", {"path": "human/approved/big.md", "limit": 5})
    assert d["content"] == "abcde" and d["next_offset"] == 5
    err, e = tool(srv, "read_vault_file", {"path": "human/approved/big.md", "limit": 4000})
    assert len(e["content"]) == 40  # the server's cap wins
    for bad in ({"offset": -1}, {"limit": 0}, {"offset": "1"}, {"limit": True}):
        assert tool(srv, "read_vault_file", {"path": "human/approved/big.md", **bad})[0]


def test_a_cut_never_splits_a_character(vault, served):
    (vault / "snapshot" / "human" / "approved" / "u.md").write_text("é" * 20)  # 2 bytes each
    srv = served(read_max_bytes=7)
    _err, a = tool(srv, "read_vault_file", {"path": "human/approved/u.md"})
    assert a["content"] == "é" * 3 and a["next_offset"] == 6


def test_a_callers_own_outbox_file_shadows_the_snapshot_only_where_it_may_write(vault, served):
    srv = served()
    (vault / "outbox" / "agents" / "findings" / "example").mkdir(parents=True)
    (vault / "outbox" / "agents" / "findings" / "example" / "old.md").write_text("new\n")
    assert (
        tool(srv, "read_vault_file", {"path": "agents/findings/example/old.md"})[1]["content"]
        == "new\n"
    )
    (vault / "outbox" / "human").mkdir()
    (vault / "outbox" / "human" / "priorities.md").write_text(
        "forged\n"
    )  # not writable: never read
    assert (
        tool(srv, "read_vault_file", {"path": "human/priorities.md"})[1]["content"]
        == "# priorities\n"
    )


def test_symlinks_and_hard_links_are_refused_on_read_and_list(tmp_path, vault, served):
    snap = vault / "snapshot"
    outside = tmp_path / "outside.md"
    outside.write_text("outside\n")
    (snap / "human" / "approved" / "link.md").symlink_to(outside)
    os.link(outside, snap / "human" / "approved" / "hard.md")
    (snap / "human" / "linkdir").symlink_to(snap / "human" / "approved")
    (vault / "elsewhere").mkdir()
    (vault / "elsewhere" / "n.md").write_text("n\n")
    (snap / "human" / "approved" / "viadir").symlink_to(vault / "elsewhere")
    srv = served()
    for rel in ("link.md", "hard.md", "viadir/n.md"):
        err, text = tool(srv, "read_vault_file", {"path": f"human/approved/{rel}"})
        assert err and "refused" in text, rel
    assert not tool(srv, "read_vault_file", {"path": "human/approved/a.md"})[0]
    names = tool(srv, "list_vault_files", {"prefix": "human/approved/"})[1]["entries"]
    assert names == ["a.md"]  # the link, the hard link and the linked dir are not even listed
    err, text = tool(srv, "list_vault_files", {"prefix": "human/approved/viadir/"})
    assert err and "refused" in text
    # a symlinked outbox file is refused too
    (vault / "outbox" / "agents" / "findings" / "example").mkdir(parents=True)
    (vault / "outbox" / "agents" / "findings" / "example" / "l.md").symlink_to(outside)
    err, text = tool(srv, "read_vault_file", {"path": "agents/findings/example/l.md"})
    assert err and "refused" in text


def test_the_trees_themselves_may_not_be_links(tmp_path, vault, served):
    real = vault / "snapshot"
    real.rename(tmp_path / "moved")
    real.symlink_to(tmp_path / "moved")
    err, text = tool(served(), "read_vault_file", {"path": "human/priorities.md"})
    assert err and "not available" in text


# ---------------------------------------------------------------- list


def test_list_is_the_union_sorted_non_recursive_and_scoped(vault, served):
    srv = served()
    (vault / "outbox" / "agents" / "findings" / "example").mkdir(parents=True)
    (vault / "outbox" / "agents" / "findings" / "example" / "b.md").write_text("b")
    (vault / "outbox" / "agents" / "findings" / "example" / "sub").mkdir()
    (vault / "outbox" / "agents" / "findings" / "example" / ".hidden").write_text("x")
    err, out = tool(srv, "list_vault_files", {"prefix": "agents/findings/example/"})
    assert not err and out["entries"] == ["sub/", "old.md", "b.md"] and not out["truncated"]
    assert tool(srv, "list_vault_files", {"prefix": "human/approved/"})[1]["entries"] == ["a.md"]
    for bad in ("human/", "", "secret.md", "human/approved", "../", "human/.x/", "/"):
        assert tool(srv, "list_vault_files", {"prefix": bad})[0], bad
    err, text = tool(srv, "list_vault_files", {"prefix": "human/approved/nothing/"})
    assert err and text == "not found"


def test_list_is_capped_with_a_note(vault, served):
    d = vault / "snapshot" / "human" / "approved"
    for i in range(12):
        (d / f"n{i:02d}.md").write_text("x")
    _err, out = tool(served(list_max=5), "list_vault_files", {"prefix": "human/approved/"})
    assert out["truncated"] is True and out["total"] == 13 and len(out["entries"]) == 5
    assert out["entries"] == [f"n{i:02d}.md" for i in (11, 10, 9, 8, 7)]  # newest first
    assert out["next_offset"] == 5 and out["offset"] == 0


def _many(vault, n):
    d = vault / "snapshot" / "human" / "approved"
    for i in range(n):
        (d / f"2026-12-{i // 24 + 1:02d}-{i % 24:02d}00-x.md").write_text("x")
    return d


def test_list_pages_newest_first_to_the_oldest(vault, served):
    d = _many(vault, 23)
    (d / "sub").mkdir()
    srv = served(list_max=10)
    allnames = sorted(p.name for p in d.iterdir() if p.is_file())
    seen, off, pages = [], 0, 0
    while off is not None:
        err, out = tool(srv, "list_vault_files", {"prefix": "human/approved/", "offset": off})
        assert not err and out["total"] == len(allnames) + 1 and out["offset"] == off
        seen += out["entries"]
        assert out["truncated"] == (out["next_offset"] is not None)
        off, pages = out["next_offset"], pages + 1
    assert pages == 3 and seen[0] == "sub/"
    files = seen[1:]
    assert files[0] == allnames[-1] and files[-1] == allnames[0]  # the newest and the oldest
    assert files == sorted(files, reverse=True) and len(set(seen)) == len(seen)


def test_list_order_name_is_ascending_and_limit_is_bounded(vault, served):
    d = _many(vault, 8)
    (d / "sub").mkdir()
    srv = served(list_max=5)
    asc = {"prefix": "human/approved/", "order": "name"}
    _e, out = tool(srv, "list_vault_files", {**asc, "limit": 3})
    assert out["entries"][0] == "sub/" and out["entries"][1:] == sorted(out["entries"][1:])
    assert len(out["entries"]) == 3 and out["next_offset"] == 3 and out["truncated"]
    _e, last = tool(srv, "list_vault_files", {**asc, "offset": 8})
    assert last["entries"] == [] or last["next_offset"] is None
    assert last["truncated"] is False
    _e, tail = tool(srv, "list_vault_files", {**asc, "offset": 100})
    assert tail["entries"] == [] and tail["next_offset"] is None and tail["total"] == 10
    for bad in (
        {"limit": 0},
        {"limit": 6},
        {"limit": "3"},
        {"offset": -1},
        {"offset": 1.5},
        {"order": "oldest"},
        {"order": 1},
    ):
        err, text = tool(srv, "list_vault_files", {"prefix": "human/approved/", **bad})
        assert err and ("order" in text or "offset" in text or "limit" in text), bad


# ---------------------------------------------------------------- writes


def test_write_finding_names_and_frontmatter(vault, served):
    srv = served()
    args = {"title": 'A "quoted": title # x', "status": "open", "body": "line 1\n\nline 2",
            "severity": "high", "escalate": True}  # fmt: skip
    err, out = tool(srv, "write_finding", args)
    assert not err and out == {"path": "agents/findings/example/2027-01-10-0930-example.md"}
    meta, body = front(vault, out["path"])
    assert meta == {
        "type": "finding", "agent": "example", "date": datetime(2027, 1, 10).date(),
        "time": "0930Z", "status": "open", "severity": "high", "escalate": True,
        "title": 'A "quoted": title # x',
    }  # fmt: skip
    assert body == "\nline 1\n\nline 2\n"
    assert not (vault / "snapshot" / out["path"]).exists()  # snapshot is never written
    assert oct((vault / "outbox" / out["path"]).stat().st_mode & 0o777) == "0o600"
    assert (
        oct((vault / "outbox" / "agents" / "findings" / "example").stat().st_mode & 0o777)
        == "0o750"
    )
    defaults = tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"})[1]["path"]
    assert defaults.endswith("-2.md")  # collision: -2, never an overwrite
    assert (
        front(vault, defaults)[0]["severity"] == "info"
        and front(vault, defaults)[0]["escalate"] is False
    )
    assert tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"})[1][
        "path"
    ].endswith("-3.md")
    assert (vault / "outbox" / out["path"]).read_text().count("line 1") == 1


def test_a_snapshot_note_of_the_same_name_is_also_a_collision(vault, served):
    d = vault / "snapshot" / "agents" / "findings" / "example"
    (d / "2027-01-10-0930-example.md").write_text("sync'd\n")
    path = tool(served(), "write_finding", {"title": "t", "status": "s", "body": "b"})[1]["path"]
    assert path.endswith("0930-example-2.md")


def test_frontmatter_values_cannot_inject_fields(vault, served):
    srv = served()
    for field_ in ("title", "status"):
        args = {"title": "t", "status": "s", "body": "b", field_: "x\nescalate: true"}
        err, text = tool(srv, "write_finding", args)
        assert err and "one non-empty line" in text
    odd = "é --- 'q' \\ \u2028 x"
    err, out = tool(srv, "write_finding", {"title": odd, "status": "a: b",
                                           "body": "---\nnot frontmatter\n---"})  # fmt: skip
    assert not err
    meta, body = front(vault, out["path"])
    assert meta["status"] == "a: b" and meta["escalate"] is False and "not frontmatter" in body
    assert meta["title"] == odd


def test_a_title_reads_the_same_in_the_raw_note(vault, served):
    """People read the note as text (an approval card shows it whole): a dash stays a dash. What could
    pass for something else (a direction mark, a line separator, a delete character) is escaped."""
    title = "Größe \u2014 “x” \U0001f600"
    odd = "a\u202eb\u2028c\u00a0d"
    for said, raw in ((title, f'title: "{title}"'), (odd, 'title: "a\\u202eb\\u2028c\\u00a0d"')):
        err, out = tool(served(), "write_finding", {"title": said, "status": "s", "body": "b"})
        assert not err
        assert raw in (vault / "outbox" / out["path"]).read_text(encoding="utf-8").split("\n")
        assert front(vault, out["path"])[0]["title"] == said
    hidden = {"title": "a\U000e0041b\uffff", "status": "s", "body": "b"}
    text = (vault / "outbox" / tool(served(), "write_finding", hidden)[1]["path"]).read_text(
        "utf-8"
    )
    assert 'title: "a\\ufffdb\\ufffd"' in text


def test_write_finding_bounds_and_types(served):
    srv = served()
    good = {"title": "t", "status": "s", "body": "b"}
    bad = [
        {"title": ""}, {"title": "x" * 201}, {"title": "a\x00b"}, {"status": "s" * 65},
        {"status": " "}, {"body": ""}, {"body": "x" * 64001}, {"body": "a\x00b"},
        {"severity": "urgent"}, {"escalate": "yes"}, {"title": 5},
    ]  # fmt: skip
    for over in bad:
        assert tool(srv, "write_finding", {**good, **over})[0], over
    assert not tool(srv, "write_finding", {**good, "title": "x" * 200, "body": "x" * 64000})[0]
    assert tool(srv, "write_finding", {"title": "t"})[0]  # required fields
    assert tool(srv, "write_finding", {**good, "path": "x"})[0]  # no extra argument


FLOOR3 = ("modifies_access", "deletes_existing", "affects_other_systems")
UNSURE = dict.fromkeys(FLOOR3, "unsure")


def test_write_proposal_names_and_frontmatter(vault, served):
    srv = served()
    args = {"type": "config-change", "status": "pending", "title": "  Raise the Disk Alert -- now!! ",
            "body": "why", "severity": "medium", **UNSURE,
            "related": ["human/approved/a.md", "/agents/findings/example/old.md"]}  # fmt: skip
    err, out = tool(srv, "write_proposal", args)
    assert not err and out == {"path": "proposed/2027-01-10-example-raise-the-disk-alert-now.md"}
    meta, body = front(vault, out["path"])
    assert list(meta) == ["type", "producer_tier", "status", "agent", "date", "time", "severity",
                          "title", *FLOOR3, "related"]  # fmt: skip
    assert (
        meta["producer_tier"] == "local" and meta["time"] == "0930Z" and meta["agent"] == "example"
    )
    assert meta["related"] == ["human/approved/a.md", "agents/findings/example/old.md"]
    assert meta["title"] == "  Raise the Disk Alert -- now!! "
    assert body == "\nwhy\n"
    again = tool(srv, "write_proposal", args)[1]["path"]
    third = tool(srv, "write_proposal", args)[1]["path"]
    assert again.endswith("-now-2.md") and third.endswith("-now-3.md")
    assert front(vault, out["path"])[1] == "\nwhy\n"  # the first note was never overwritten
    empty = tool(srv, "write_proposal", {**args, "related": []})[1]["path"]
    assert front(vault, empty)[0]["related"] == []
    long_ = tool(srv, "write_proposal", {**args, "title": "word " * 38})[1]["path"]
    assert len(Path(long_).stem.split("example-", 1)[1]) <= 80
    odd = tool(srv, "write_proposal", {**args, "title": "!!!"})[1]["path"]
    assert odd.endswith("example-untitled.md")


def test_write_proposal_bounds(served):
    srv = served()
    good = {"type": "t", "status": "s", "title": "t", "body": "b", **UNSURE}
    assert not tool(srv, "write_proposal", good)[0]
    bad = [
        {"type": "x" * 65}, {"type": "a\nb"}, {"status": ""}, {"title": "x" * 201},
        {"related": ["../x"]}, {"related": ["a" * 201]}, {"related": ["x"] * 51},
        {"related": "x"}, {"related": [3]}, {"related": [".git/x"]}, {"related": ["a\\b"]},
    ]  # fmt: skip
    for over in bad:
        assert tool(srv, "write_proposal", {**good, **over})[0], over
    assert not tool(srv, "write_proposal", {**good, "related": [f"n/{i}.md" for i in range(50)]})[0]


def test_writes_are_create_only_and_never_follow_links(tmp_path, vault, served):
    srv = served()
    out = tmp_path / "victim.md"
    out.write_text("keep\n")
    d = vault / "outbox" / "agents" / "findings" / "example"
    d.mkdir(parents=True)
    (d / "2027-01-10-0930-example.md").symlink_to(out)  # a planted link in the way
    path = tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"})[1]["path"]
    assert path.endswith("-2.md") and out.read_text() == "keep\n"
    # a linked directory component is refused and nothing is created through it
    (vault / "outbox" / "proposed").symlink_to(tmp_path)
    err, text = tool(
        srv, "write_proposal", {"type": "t", "status": "s", "title": "t", "body": "b", **UNSURE}
    )
    assert err and "refused" in text
    assert not list(tmp_path.glob("2027-*"))
    # a hard link in the way is not overwritten either
    (vault / "outbox" / "proposed").unlink()
    (vault / "outbox" / "proposed").mkdir()
    os.link(out, vault / "outbox" / "proposed" / "2027-01-10-example-t.md")
    again = {"type": "t", "status": "s", "title": "t", "body": "b", **UNSURE}
    p2 = tool(srv, "write_proposal", again)[1]["path"]
    assert p2.endswith("-t-2.md") and out.read_text() == "keep\n"


def test_a_lane_without_findings_prefix_or_proposed_cannot_write(tmp_path, vault):
    s, v = make_vault(tmp_path, vault)
    scope = notevault_mcp.Scope("reader", "real", s.callers[1].lanes["real"])
    for name, args in (("write_finding", {"title": "t", "status": "s", "body": "b"}),
                       ("write_proposal", {"type": "t", "status": "s", "title": "t", "body": "b"})):  # fmt: skip
        with pytest.raises(ToolError):
            getattr(v, name)(scope, args)
    assert not list((vault / "outbox").iterdir())


# ---------------------------------------------------------------- listener, command


def test_the_listener_refuses_a_browser_a_batch_and_a_get(served):
    srv = served()
    url = f"http://{srv.base}/mcp"
    msg = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert srv.post("/mcp", msg)[0] == 200
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Origin": "https://x.example"})  # fmt: skip
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 403
    assert srv.post("/mcp", [msg])[0] == 400
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(url, timeout=5)
    assert exc.value.code == 405


def test_check_prints_one_line_per_caller(tmp_path, vault, capsys):
    p = write_settings(tmp_path, root=str(vault))
    assert main(["mcp", "--config", str(p), "--check"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 2 and "caller example" in out[0] and "lanes real,shadow ok" in out[0]


def test_check_exit_codes(tmp_path, vault, capsys):
    p = str(write_settings(tmp_path, root=str(vault)))
    assert main(["mcp", "--config", str(tmp_path / "nope.yml"), "--check"]) == 2
    assert main(["mcp"]) == 2 and main(["mcp", "--config", p, "--bogus"]) == 2
    os.chmod(vault / "outbox", 0o500)
    try:
        if os.access(vault / "outbox", os.W_OK):
            pytest.skip("running as a user the mode does not bind")
        assert main(["mcp", "--config", p, "--check"]) == 100
        assert "not writable" in capsys.readouterr().err
    finally:
        os.chmod(vault / "outbox", 0o700)
    (vault / "outbox").rmdir()
    assert main(["mcp", "--config", p, "--check"]) == 100
    (vault / "outbox").symlink_to(vault / "snapshot")
    assert main(["mcp", "--config", p, "--check"]) == 100
    assert "not a plain directory" in capsys.readouterr().err
    (vault / "outbox").unlink()
    (vault / "snapshot").rename(vault / "gone")
    (vault / "outbox").mkdir()
    assert main(["mcp", "--config", p, "--check"]) == 100


def test_help_exits_zero(capsys):
    assert main(["mcp", "--help"]) == 0
    assert "--check" in capsys.readouterr().out


# ---------------------------------------------------------------- the shared socket-owner helper


def test_socket_owner_user_maps_a_handler_and_refuses_what_it_cannot_name():
    from homelabnext._mcp_serve import socket_owner_user

    class Conn:
        def getsockname(self):
            return (LOOP, 9194)

    class Handler:
        client_address = (LOOP, 40000)
        connection = Conn()

    assert socket_owner_user(Handler(), lambda p, lo: 7, {7: "someone"}.get) == "someone"
    assert socket_owner_user(Handler(), lambda p, lo: None, {7: "someone"}.get) is None
    assert socket_owner_user(Handler(), lambda p, lo: 8, {7: "someone"}.get) is None

    # one look can miss a live connection while others open and close: it looks again, not for ever
    looks = iter([None, None, 7])
    assert socket_owner_user(Handler(), lambda p, lo: next(looks), {7: "someone"}.get) == "someone"
    asked = []
    assert socket_owner_user(Handler(), lambda p, lo: asked.append(1), {7: "someone"}.get) is None
    assert len(asked) == 3

    def boom(peer, local):
        raise OSError("closed")

    assert socket_owner_user(Handler(), boom, {7: "someone"}.get) is None


# ---------------------------------------------------------------- reading by lines, sections, search

BIG = (
    "# Top\nintro line\n\n## Alpha\nalpha one\nNeedle here\n### Alpha sub\nsub text\n"
    "## Beta\nbeta one\n```\n# not a heading\n## Alpha\n```\n## Alpha\nsecond alpha\n"
)
PLAIN = "human/approved/big.md"


def put(vault, rel, text, tree="snapshot"):
    f = vault / tree / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text)


def test_read_by_lines_pages_and_counts(vault, served):
    put(vault, PLAIN, BIG)
    srv = served()
    err, a = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "limit": 4})
    assert not err
    assert a["content"] == "# Top\nintro line\n\n## Alpha\n"
    assert (a["total_lines"], a["offset"], a["next_offset"], a["truncated"]) == (16, 0, 4, True)
    assert a["unit"] == "lines" and "revision" not in a
    err, b = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "offset": 14})
    assert b["content"] == "## Alpha\nsecond alpha\n"
    assert (b["next_offset"], b["truncated"]) == (None, False)
    err, c = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "offset": 99})
    assert (c["content"], c["truncated"]) == ("", False)


def test_read_by_lines_keeps_the_byte_cap_per_call(vault, served):
    put(vault, PLAIN, "".join(f"line {i:03d}\n" for i in range(100)))  # 9 bytes a line
    srv = served(read_max_bytes=40)
    _err, a = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines"})
    assert a["content"].count("\n") == 4 and a["next_offset"] == 4 and a["truncated"]
    seen, nxt = "", 0
    while nxt is not None:
        _e, r = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "offset": nxt})
        assert len(r["content"].encode()) <= 40
        seen, nxt = seen + r["content"], r["next_offset"]
    assert seen == "".join(f"line {i:03d}\n" for i in range(100))


def test_a_line_over_the_cap_is_cut_and_the_read_moves_on(vault, served):
    put(vault, PLAIN, "x" * 100 + "\nshort\n")
    srv = served(read_max_bytes=30)
    _e, a = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines"})
    assert a["content"] == "x" * 30 and a["line_truncated"] and a["next_offset"] == 1
    _e, b = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "offset": 1})
    assert b["content"] == "short\n" and "line_truncated" not in b


def test_a_last_line_without_a_newline_and_an_empty_file(vault, served):
    put(vault, PLAIN, "a\nb")
    put(vault, "human/approved/empty.md", "")
    srv = served()
    _e, a = tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines"})
    assert (a["content"], a["total_lines"]) == ("a\nb", 2)
    _e, b = tool(srv, "read_vault_file", {"path": "human/approved/empty.md", "unit": "lines"})
    assert (b["content"], b["total_lines"], b["truncated"]) == ("", 0, False)


def test_line_reads_keep_the_scope_and_refuse_bad_arguments(vault, served):
    srv = served()
    for bad in ({"unit": "words"}, {"unit": "lines", "limit": 0}, {"unit": "lines", "offset": -1}):
        assert tool(srv, "read_vault_file", {"path": "human/priorities.md", **bad})[0]
    for path in ("secret.md", "../x", "human/.x"):
        assert tool(srv, "read_vault_file", {"path": path, "unit": "lines"})[0], path
    assert tool(srv, "read_vault_file", {"path": "human/approved/none.md", "unit": "lines"}) == (
        True,
        "not found",
    )


def test_a_file_over_the_whole_file_cap_is_refused_for_line_and_section_reads(
    vault, served, monkeypatch
):
    put(vault, PLAIN, "x" * 50)
    monkeypatch.setattr(notevault_mcp, "WHOLE_MAX", 10)
    srv = served()
    assert "larger than" in tool(srv, "read_vault_file", {"path": PLAIN, "unit": "lines"})[1]
    assert "larger than" in tool(srv, "md_find", {"path": PLAIN, "pattern": "x"})[1]


def test_md_section_returns_the_section_with_its_subsections(vault, served):
    put(vault, PLAIN, BIG)
    srv = served()
    err, a = tool(srv, "md_section", {"path": PLAIN, "heading": "alpha"})
    assert not err
    assert a["content"] == "## Alpha\nalpha one\nNeedle here\n### Alpha sub\nsub text\n"
    assert (a["level"], a["start_line"], a["end_line"], a["total_lines"]) == (2, 4, 8, 16)
    assert a["other_matches"] == [15] and a["truncated"] is False and a["next_offset"] is None
    _e, top = tool(srv, "md_section", {"path": PLAIN, "heading": "# Top"})
    assert top["end_line"] == 16 and top["content"] == BIG  # a level-1 section holds the rest
    _e, sub = tool(srv, "md_section", {"path": PLAIN, "heading": "### alpha   SUB"})
    assert sub["content"] == "### Alpha sub\nsub text\n"


def test_md_section_ignores_headings_in_code_fences_and_closing_hashes(vault, served):
    put(vault, PLAIN, "## One ##\ntext\n~~~\n## Two\n~~~\n## Two\nreal\n")
    srv = served()
    _e, a = tool(srv, "md_section", {"path": PLAIN, "heading": "One"})
    assert a["content"] == "## One ##\ntext\n~~~\n## Two\n~~~\n"
    _e, b = tool(srv, "md_section", {"path": PLAIN, "heading": "two"})
    assert (b["start_line"], b["content"]) == (6, "## Two\nreal\n")


def test_md_section_errors_and_cut(vault, served):
    put(vault, PLAIN, "## Big\n" + "".join(f"row {i:03d}\n" for i in range(50)))
    srv = served(read_max_bytes=50)
    _e, a = tool(srv, "md_section", {"path": PLAIN, "heading": "Big"})
    assert a["truncated"] and a["next_offset"] > 0 and len(a["content"].encode()) <= 50
    _e, rest = tool(
        srv, "read_vault_file", {"path": PLAIN, "unit": "lines", "offset": a["next_offset"]}
    )
    assert rest["content"].startswith("row ")
    assert tool(srv, "md_section", {"path": PLAIN, "heading": "Missing"}) == (
        True,
        'heading not found (md_find searches for text); its headings: "Big"',
    )
    for bad in ("", "  ", "x" * 201, "a\nb", 5, None):
        assert tool(srv, "md_section", {"path": PLAIN, "heading": bad})[0], bad
    assert tool(srv, "md_section", {"path": "secret.md", "heading": "x"})[0]
    assert tool(srv, "md_section", {"path": PLAIN, "heading": "## Big"})[0] is False
    assert tool(srv, "md_section", {"path": PLAIN, "heading": "### Big"})[0] is True


def test_md_find_is_a_fixed_string_with_lines_and_context(vault, served):
    put(vault, PLAIN, "first\nprice (a+b)*c?\nNeedle\nlast\n")
    srv = served()
    _e, a = tool(srv, "md_find", {"path": PLAIN, "pattern": "(a+b)*c?"})
    assert a["hits"] == [
        {"line": 2, "text": "price (a+b)*c?", "before": "first", "after": "Needle"}
    ]
    assert (a["total_hits"], a["truncated"], a["total_lines"]) == (1, False, 4)
    assert tool(srv, "md_find", {"path": PLAIN, "pattern": "needle"})[1]["total_hits"] == 0
    _e, c = tool(srv, "md_find", {"path": PLAIN, "pattern": "needle", "ignore_case": True})
    assert c["hits"][0]["line"] == 3
    _e, d = tool(srv, "md_find", {"path": PLAIN, "pattern": "e", "max_hits": 1})
    assert len(d["hits"]) == 1 and d["total_hits"] == 2 and d["truncated"]
    assert d["hits"][0]["before"] == "first"
    _e, e = tool(srv, "md_find", {"path": PLAIN, "pattern": "last"})
    assert e["hits"][0]["after"] is None


def test_md_find_clips_long_lines_and_refuses_bad_arguments(vault, served):
    put(vault, PLAIN, "needle " + "y" * 500 + "\n")
    srv = served()
    _e, a = tool(srv, "md_find", {"path": PLAIN, "pattern": "needle"})
    assert len(a["hits"][0]["text"]) == 203 and a["hits"][0]["text"].endswith("...")
    for bad in (
        {"pattern": ""},
        {"pattern": "a\nb"},
        {"pattern": "x" * 201},
        {"pattern": 5},
        {"pattern": "a", "max_hits": 0},
        {"pattern": "a", "max_hits": 101},
        {"pattern": "a", "max_hits": True},
        {"pattern": "a", "ignore_case": "yes"},
    ):
        assert tool(srv, "md_find", {"path": PLAIN, **bad})[0], bad
    assert tool(srv, "md_find", {"path": "secret.md", "pattern": "not"})[0]
    assert tool(srv, "md_find", {"path": "human/approved/none.md", "pattern": "a"})[0]


def test_section_and_search_read_a_callers_own_outbox_copy(vault, served):
    put(vault, "agents/findings/example/old.md", "## Old\nold\n")
    put(vault, "agents/findings/example/old.md", "## Old\nnew\n", tree="outbox")
    srv = served()
    path = "agents/findings/example/old.md"
    assert (
        tool(srv, "md_section", {"path": path, "heading": "old"})[1]["content"] == "## Old\nnew\n"
    )
    assert tool(srv, "md_find", {"path": path, "pattern": "new"})[1]["total_hits"] == 1


# ---------------------------------------------------------------- state files

STATE = "agents/state/keeper/inventory.json"


def keeper(**lane):
    base = {
        "findings_prefix": "agents/findings/keeper/",
        "writable": ["agents/findings/keeper/", "agents/state/keeper/", "proposed/"],
        "readable": ["human/priorities.md", "agents/state/shared/", "agents/state/keeper-ro.json"],
        "state_files": True,
    }
    return [
        {
            "user": "agent-user",
            "agent": "keeper",
            "lanes": {"real": {**base, **lane}, "plain": {**base, "state_files": False}},
        }
    ]


def state_served(served, **lane):
    return served(callers=keeper(**lane), paths={"/mcp": "real", "/plain": "plain"})


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def records(vault, path=STATE):
    from urllib.parse import quote

    d = vault / "outbox" / ".state" / quote(path, safe="")
    return sorted(d.iterdir()) if d.is_dir() else []


def put_state(srv, body, expected, path=STATE):
    return tool(
        srv, "write_state_file", {"path": path, "body": body, "expected_revision": expected}
    )


def test_state_files_are_off_by_default_and_gated_by_the_lane(tmp_path, vault, served):
    s, _ = make_vault(tmp_path, vault)
    for caller in s.callers:
        for lane in caller.lanes.values():
            assert lane.state_files is False
            assert "write_state_file" not in notevault_mcp.tools_for(lane)
    srv = state_served(served)
    names = {t["name"] for t in rpc(srv, "tools/list")["result"]["tools"]}
    assert "write_state_file" in names
    plain = {t["name"] for t in rpc(srv, "tools/list", path="/plain")["result"]["tools"]}
    assert "write_state_file" not in plain
    body = rpc(
        srv, "tools/call",
        {"name": "write_state_file", "arguments": {"path": STATE, "body": "x", "expected_revision": ""}},
        path="/plain",
    )  # fmt: skip
    assert body["error"]["message"] == "unknown tool"
    s2, v = make_vault(tmp_path, vault, callers=keeper())
    scope = v.authorize.__self__  # the vault; build the plain lane's scope by hand
    plain_scope = notevault_mcp.Scope("keeper", "plain", s2.callers[0].lanes["plain"])
    with pytest.raises(ToolError, match="cannot write state files"):
        scope.write_state_file(plain_scope, {"path": STATE, "body": "x", "expected_revision": ""})
    assert records(vault) == []


@pytest.mark.parametrize(
    ("lane", "needle"),
    [
        ({"state_files": "yes"}, "state_files is true or false"),
        ({"state_files": "appendix"}, "state_files is true or false"),
        ({"state_files": 1}, "state_files is true or false"),
        ({"writable": [], "findings_prefix": None}, "state_files needs a writable entry"),
    ],
)
def test_state_files_settings_refusals(tmp_path, lane, needle):
    doc = {**copy.deepcopy(DOC), "callers": keeper(**lane)}
    with pytest.raises(SettingsError, match=needle):
        load_settings(write_settings(tmp_path, doc))


def test_a_first_write_expects_the_empty_revision_and_a_read_returns_the_new_one(vault, served):
    srv = state_served(served)
    err, first = tool(srv, "read_vault_file", {"path": STATE})
    assert (err, first) == (True, "not found")
    err, w = put_state(srv, '{"a": 1}\n', "")
    assert not err and w == {"path": STATE, "revision": sha('{"a": 1}\n'),
                             "previous_revision": "", "seq": 1, "written": True}  # fmt: skip
    err, r = tool(srv, "read_vault_file", {"path": STATE})
    assert r["content"] == '{"a": 1}\n' and r["revision"] == sha('{"a": 1}\n')
    err, r2 = tool(srv, "read_vault_file", {"path": STATE, "unit": "lines"})
    assert r2["revision"] == r["revision"] and r2["total_lines"] == 1
    assert tool(srv, "md_find", {"path": STATE, "pattern": "a"})[1]["total_hits"] == 1
    assert not (vault / "snapshot" / STATE).exists() and not (vault / "outbox" / STATE).exists()


def test_the_record_is_one_new_immutable_outbox_entry_per_update(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    put_state(srv, "two\n", sha("one\n"))
    recs = records(vault)
    assert [r.name for r in recs] == [f"000001-{sha('one' + chr(10))[:16]}.json",
                                      f"000002-{sha('two' + chr(10))[:16]}.json"]  # fmt: skip
    assert all(oct(r.stat().st_mode & 0o777) == "0o600" for r in recs)
    assert not [p for p in recs[0].parent.iterdir() if p.name.startswith(".tmp")]
    first, second = (json.loads(r.read_text()) for r in recs)
    assert first == {
        "agent": "keeper", "base_revision": "", "content": "one\n", "format": "hnx-vault-state/1",
        "lane": "real", "path": STATE, "revision": sha("one\n"), "seq": 1, "size": 4,
        "written": "2027-01-10T09:30:15Z",
    }  # fmt: skip
    assert second["base_revision"] == first["revision"] and second["seq"] == 2
    assert oct((vault / "outbox" / ".state").stat().st_mode & 0o777) == "0o750"


def test_a_stale_revision_is_refused_with_the_current_one_and_writes_nothing(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    put_state(srv, "two\n", sha("one\n"))
    before = [r.name for r in records(vault)]
    err, text = put_state(srv, "three\n", sha("one\n"))
    assert err and sha("two\n") in text and "nothing was written" in text
    err, text = put_state(srv, "three\n", "")
    assert err and sha("two\n") in text
    assert [r.name for r in records(vault)] == before


def test_an_identical_body_writes_no_new_record(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    err, w = put_state(srv, "one\n", sha("one\n"))
    assert not err and w["written"] is False and len(records(vault)) == 1


def test_the_revision_of_an_existing_snapshot_file_is_its_content_hash(vault, served):
    put(vault, STATE, "snap\n")
    srv = state_served(served)
    _e, r = tool(srv, "read_vault_file", {"path": STATE})
    assert r["revision"] == sha("snap\n")
    assert put_state(srv, "new\n", "")[0]  # the file exists: "" is stale
    err, w = put_state(srv, "new\n", sha("snap\n"))
    assert not err and w["previous_revision"] == sha("snap\n")
    assert (vault / "snapshot" / STATE).read_text() == "snap\n"  # the snapshot is never written
    assert tool(srv, "read_vault_file", {"path": STATE})[1]["content"] == "new\n"


def test_an_empty_snapshot_file_has_the_empty_revision(vault, served):
    put(vault, STATE, "")
    srv = state_served(served)
    assert tool(srv, "read_vault_file", {"path": STATE})[1]["revision"] == ""
    assert not put_state(srv, "x\n", "")[0]


def test_a_refreshed_snapshot_keeps_the_revision_and_a_diverged_one_wins(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    put(vault, STATE, "one\n")  # the sync applied the record and refreshed the snapshot
    _e, r = tool(srv, "read_vault_file", {"path": STATE})
    assert r["revision"] == sha("one\n") and r["content"] == "one\n"
    assert not put_state(srv, "two\n", sha("one\n"))[0]
    put(vault, STATE, "someone else\n")  # the record's file moved on elsewhere
    _e, r = tool(srv, "read_vault_file", {"path": STATE})
    assert r["content"] == "someone else\n" and r["revision"] == sha("someone else\n")
    assert put_state(srv, "three\n", sha("two\n"))[0]  # the old revision is stale
    err, w = put_state(srv, "three\n", sha("someone else\n"))
    assert not err and w["seq"] == 3  # record numbers are never reused


def test_a_state_file_is_listed_before_the_sync_has_made_it(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    put_state(srv, "deep\n", "", path="agents/state/keeper/sub/deep.json")
    _e, ls = tool(srv, "list_vault_files", {"prefix": "agents/state/keeper/"})
    assert ls["entries"] == ["sub/", "inventory.json"]
    plain = tool(srv, "list_vault_files", {"prefix": "agents/state/keeper/"}, path="/plain")
    assert plain == (True, "not found")
    assert tool(srv, "list_vault_files", {"prefix": "human/"})[0] is True


@pytest.mark.parametrize(
    "path",
    [
        "agents/state/keeper-ro.json",  # readable only
        "agents/state/shared/x.json",  # readable only
        "human/priorities.md",
        "agents/state/other/x.json",  # outside every writable entry
        "secret.md",
        "../outside.json",
        "agents/state/keeper/../other/x.json",
        "agents/state/keeper/.hidden.json",
        "/agents/state/keeper/abs.json/",
        "agents/state/keeper/",
        "agents\\state\\keeper\\x.json",
        "agents/state/keeper/x\x00.json",
        "",
        "proposed/2027-01-10-keeper-x.md",  # create-only lanes
        "agents/findings/keeper/2027-01-10-0930-keeper.md",
        "human/approved/x.md",
    ],
)
def test_a_state_write_never_leaves_the_lanes_writable_entries(vault, served, path):
    srv = state_served(served)
    assert put_state(srv, "x\n", "", path=path)[0], path
    assert not (vault / "outbox" / ".state").exists()
    assert not list((vault / "outbox").rglob("*.json"))


def test_a_state_write_never_follows_a_link(tmp_path, vault, served):
    srv = state_served(served)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (vault / "outbox" / ".state").symlink_to(elsewhere)
    assert put_state(srv, "x\n", "")[0]
    assert list(elsewhere.iterdir()) == []
    (vault / "outbox" / ".state").unlink()
    (vault / "outbox" / "agents" / "state").mkdir(parents=True)
    (vault / "outbox" / "agents" / "state" / "keeper").symlink_to(elsewhere)
    assert tool(srv, "read_vault_file", {"path": STATE})[0]
    assert put_state(srv, "x\n", "")[0]  # a link on the way to the path is refused
    assert list(elsewhere.iterdir()) == []


def test_a_create_only_note_at_the_path_is_not_replaced(vault, served):
    put(vault, STATE, "a note\n", tree="outbox")
    srv = state_served(served)
    err, text = put_state(srv, "x\n", sha("a note\n"))
    assert err and "create-only" in text and records(vault) == []


def test_state_bodies_and_revisions_are_bounded_and_typed(vault, served):
    srv = state_served(served)
    big = "x" * (notevault_mcp.STATE_MAX + 1)
    assert "at most" in put_state(srv, big, "")[1]
    assert not put_state(srv, "y" * notevault_mcp.STATE_MAX, "")[0]
    for body in ("", "a\x00b", 5, None, "\ud800"):
        assert put_state(srv, body, sha("y" * notevault_mcp.STATE_MAX))[0], repr(body)
    for rev in ("zz", "A" * 64, sha("x")[:63], 5, None):
        assert tool(
            srv, "write_state_file", {"path": STATE, "body": "q", "expected_revision": rev}
        )[0]
    assert tool(srv, "write_state_file", {"path": STATE, "body": "q"})[0]  # revision is required
    long = "agents/state/keeper/" + "a" * 100 + "/" + "b" * 100 + "/c.json"
    assert "too long" in put_state(srv, "x", "", path=long)[1]


def test_a_damaged_record_stops_reads_and_writes_loudly(vault, served):
    srv = state_served(served)
    put_state(srv, "one\n", "")
    rec = records(vault)[0]
    doc = json.loads(rec.read_text())
    doc["content"] = "tampered\n"
    rec.write_text(json.dumps(doc))
    for err, text in (
        put_state(srv, "two\n", sha("one\n")),
        tool(srv, "read_vault_file", {"path": STATE}),
    ):
        assert err and "damaged" in text
    rec.write_text("not json")
    assert "damaged" in tool(srv, "read_vault_file", {"path": STATE})[1]


def test_a_backlog_of_pending_updates_is_refused(vault, served, monkeypatch):
    monkeypatch.setattr(notevault_mcp, "_STATE_BACKLOG", 2)
    srv = state_served(served)
    put_state(srv, "1\n", "")
    put_state(srv, "2\n", sha("1\n"))
    err, text = put_state(srv, "3\n", sha("2\n"))
    assert err and "sync is behind" in text


def test_updates_that_arrived_are_no_backlog(vault, served, monkeypatch):
    monkeypatch.setattr(notevault_mcp, "_STATE_BACKLOG", 2)
    srv = state_served(served)
    last = ""
    for i in range(6):  # each one is in the snapshot before the next: nothing waits
        err, w = put_state(srv, f"{i}\n", sha(last) if last else "")
        assert not err and w["seq"] == i + 1
        last = f"{i}\n"
        put(vault, STATE, last)
    assert not put_state(srv, "a\n", sha(last))[0]  # one waits
    assert not put_state(srv, "b\n", sha("a\n"))[0]  # two wait
    err, text = put_state(srv, "c\n", sha("b\n"))
    assert err and "sync is behind" in text
    put(vault, STATE, "a\n")  # the sync goes on
    assert not put_state(srv, "c\n", sha("b\n"))[0]
    assert tool(srv, "read_vault_file", {"path": STATE})[1]["content"] == "c\n"


def test_only_as_many_records_stay_as_can_wait(vault, served, monkeypatch):
    """Each holds a whole file, and a sync takes the folder as a whole on every run."""
    monkeypatch.setattr(notevault_mcp, "_STATE_BACKLOG", 2)
    srv = state_served(served)
    last = ""
    for i in range(6):
        assert not put_state(srv, f"{i}\n", sha(last) if last else "")[0]
        last = f"{i}\n"
        put(vault, STATE, last)
    assert [r.name[:6] for r in records(vault)] == ["000004", "000005", "000006"]
    assert put_state(srv, "a\n", sha(last))[1]["seq"] == 7  # numbers go on


def test_racing_writers_with_one_revision_have_one_winner(vault, served):
    srv = state_served(served)
    put_state(srv, "base\n", "")
    results = []

    def go(i):
        results.append(put_state(srv, f"writer {i}\n", sha("base\n")))

    threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(err for err, _ in results) == [False] + [True] * 7
    assert len(records(vault)) == 2


def test_other_callers_state_is_not_visible_through_another_lane(vault, served):
    srv = state_served(served)
    put_state(srv, "mine\n", "")
    # the second caller can read neither the file nor its record
    other = [
        {"user": "agent-user", "agent": "peer",
         "lanes": {"real": {"writable": ["agents/state/peer/"], "readable": [], "state_files": True}}},
    ]  # fmt: skip
    srv2 = served(callers=other)
    assert tool(srv2, "read_vault_file", {"path": STATE})[0]
    assert tool(srv2, "read_vault_file", {"path": ".state/x"})[0]
    assert tool(srv2, "list_vault_files", {"prefix": "agents/state/peer/"})[0]


# ---------------------------------------------------------------- verdicts keyed by the proposal


@pytest.fixture
def judge(vault):
    """The vault with two proposals, and a lane that files verdicts."""
    for n in ("p1.md", "p2.md"):
        (vault / "snapshot" / "proposed").mkdir(exist_ok=True)
        (vault / "snapshot" / "proposed" / n).write_text(f"proposal {n}\n")
    return vault


def verdict_doc(real=True):
    doc = copy.deepcopy(DOC)
    lane = doc["callers"][0]["lanes"]["real"]
    lane.update(findings_prefix="agents/findings/adjudication/", verdicts=True)
    lane["writable"] = ["agents/findings/adjudication/"]
    lane["readable"] = ["proposed/", "agents/findings/"]
    return doc


def test_a_verdict_lane_lists_write_verdict_and_not_write_finding(tmp_path, judge):
    s = settings_for(tmp_path, judge, callers=verdict_doc()["callers"])
    names = set(notevault_mcp.tools_for(s.callers[0].lanes["real"]))
    assert "write_verdict" in names and "write_finding" not in names
    # the ordinary lane is unchanged
    assert "write_verdict" not in notevault_mcp.tools_for(s.callers[0].lanes["shadow"])


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d["callers"][0]["lanes"]["real"].update(verdicts="yes"), "verdicts"),
        (lambda d: d["callers"][0]["lanes"]["shadow"].pop("findings_prefix"), "findings_prefix"),
        (lambda d: d["callers"][0]["lanes"]["real"]["writable"].append("proposed/"), "proposals"),
        (lambda d: d["callers"][0]["lanes"]["real"]["readable"].remove("proposed/"), "readable"),
    ],
)
def test_verdict_settings_are_checked(tmp_path, judge, mutate, needle):
    doc = verdict_doc()
    doc["callers"][0]["lanes"]["shadow"]["verdicts"] = True
    doc["callers"][0]["lanes"]["shadow"]["findings_prefix"] = "agents/findings/example-shadow/"
    mutate(doc)
    with pytest.raises(SettingsError, match=needle):
        load_settings(write_settings(tmp_path, doc, root=str(judge)))


def test_a_verdict_is_named_by_its_proposal_with_a_verdict_line(tmp_path, judge):
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        err, out = verdict(
            srv,
            {"proposal": "p1.md", "verdict": "VALIDATED-WITH-CAVEATS", "body": "1) reason"},
        )
        assert not err and out == {"path": "agents/findings/adjudication/p1.md", "replaced": False}
        fm, body = front(judge, out["path"])
        assert fm["agent"] == "example" and fm["status"] == "VALIDATED-WITH-CAVEATS"
        assert fm["title"] == fm["proposal"] == "p1.md" and body.strip() == "1) reason"
        raw = (judge / "outbox" / out["path"]).read_text()
        # the console reads it with a line-anchored, unquoted pattern
        assert "\nverdict: VALIDATED-WITH-CAVEATS\n" in raw
        assert (judge / "outbox" / out["path"]).stat().st_mode & 0o777 == 0o600
        # the author reads it back by that name
        err, got = tool(srv, "read_vault_file", {"path": out["path"]})
        assert not err and "verdict: VALIDATED-WITH-CAVEATS" in got["content"]
    finally:
        srv.close()


def _verdict_srv(tmp_path, judge):
    return Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))


def test_the_verdict_is_bound_to_the_text_that_was_read(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    proposal = judge / "snapshot" / "proposed" / "p1.md"
    note = judge / "outbox" / "agents" / "findings" / "adjudication" / "p1.md"
    args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
    page = {"path": "proposed/p1.md"}
    try:
        # a verdict without a read; neither a section, a search nor a later page is one
        for name, how in (
            ("md_find", {"pattern": "proposal"}),
            ("read_vault_file", {"offset": 3}),
            ("read_vault_file", {"offset": 1, "unit": "lines"}),
        ):
            assert not tool(srv, name, {**page, **how})[0]
            err, said = tool(srv, "write_verdict", args)
            assert err and "was not read yet" in said and "read_vault_file from the start" in said
        # changed between the read and the verdict
        for how in ({}, {"unit": "lines"}):
            proposal.write_text("the first text\n")
            assert not tool(srv, "read_vault_file", {**page, **how})[0]
            proposal.write_text("the other text\n")
            err, said = tool(srv, "write_verdict", args)
            assert err and "judged another text" in said and "again" in said and not note.exists()
        # read twice: the last text counts
        assert not tool(srv, "read_vault_file", page)[0]
        assert not tool(srv, "write_verdict", args)[0]
        assert not tool(srv, "write_verdict", args)[0]  # a second verdict on it needs no new read
        fm, _ = front(judge, "agents/findings/adjudication/p1.md")
        assert fm["proposal_sha256"] == hashlib.sha256(b"the other text\n").hexdigest()
        # and the read of one proposal is not the read of another
        assert "was not read yet" in tool(srv, "write_verdict", {**args, "proposal": "p2.md"})[1]
    finally:
        srv.close()


def test_a_proposal_read_in_part_is_not_judged(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    text = "Zeile äöü\n" * 5  # 13 bytes a line
    (judge / "snapshot" / "proposed" / "p1.md").write_text(text)
    args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}

    def read(**how):
        return tool(srv, "read_vault_file", {"path": "proposed/p1.md", **how})[1]

    try:
        read(limit=1)
        read(offset=40)  # the end, but not what is between
        read(offset=4, unit="lines")
        err, said = tool(srv, "write_verdict", args)
        assert err and "only 1 of its 65 bytes were read" in said and "offset 1," in said
        assert read(offset=1, limit=8)["next_offset"] == 8  # cut before a character of two bytes
        assert "only 8 of its 65" in tool(srv, "write_verdict", args)[1]
        read(limit=3)  # an earlier page again takes nothing away
        assert "only 8 of its 65" in tool(srv, "write_verdict", args)[1]
        read(offset=0, limit=2, unit="lines")
        assert "only 26 of its 65" in tool(srv, "write_verdict", args)[1]
        read(offset=2, unit="lines")
        assert not tool(srv, "write_verdict", args)[0]
    finally:
        srv.close()


def test_a_proposal_too_large_to_judge_is_still_read(tmp_path, judge, monkeypatch):
    monkeypatch.setattr(notevault_mcp, "WHOLE_MAX", 4)
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, page = tool(srv, "read_vault_file", {"path": "proposed/p1.md", "offset": 9})
        assert not err and page["content"] == "p1.md\n"
        args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
        assert "larger than 4 bytes" in verdict(srv, args)[1]
    finally:
        srv.close()


@pytest.mark.parametrize(
    "name, how",
    [
        ("read_vault_file", {"offset": 4}),
        ("read_vault_file", {"offset": 1, "unit": "lines"}),
        ("md_section", {"heading": "Two"}),
        ("md_find", {"pattern": "text"}),
    ],
)
def test_parts_of_two_texts_are_no_text_that_was_read(tmp_path, judge, name, how):
    srv = _verdict_srv(tmp_path, judge)
    proposal = judge / "snapshot" / "proposed" / "p1.md"
    args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
    page = {"path": "proposed/p1.md"}
    first, second = "# One\ntext\n# Two\nold\n", "# One\ntext\n# Two\nnew\n"
    try:
        proposal.write_text(first)
        assert not tool(srv, "read_vault_file", page)[0]
        assert not tool(srv, name, {**page, **how})[0]
        assert not tool(srv, "write_verdict", args)[0]  # the same text all the time
        proposal.write_text(second)
        assert not tool(srv, name, {**page, **how})[0]
        for text in (second, first):  # whichever of the two it is in the end
            proposal.write_text(text)
            err, said = tool(srv, "write_verdict", args)
            assert err and "judged another text" in said
        assert not verdict(srv, args)[0]
    finally:
        srv.close()


def test_a_read_is_remembered_per_caller_and_lane_and_not_for_ever(tmp_path, judge, monkeypatch):
    doc = verdict_doc()
    doc["callers"][0]["lanes"]["shadow"] = {
        "findings_prefix": "agents/findings/adjudication-shadow/",
        "writable": ["agents/findings/adjudication-shadow/"],
        "readable": ["proposed/"],
        "verdicts": True,
    }
    monkeypatch.setattr(notevault_mcp, "READS_KEPT", 2)
    srv = Srv(*make_vault(tmp_path, judge, callers=doc["callers"]))
    args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
    try:
        assert not tool(srv, "read_vault_file", {"path": "proposed/p1.md"})[0]
        assert "was not read yet" in tool(srv, "write_verdict", args, path="/mcp-shadow")[1]
        assert not tool(srv, "read_vault_file", {"path": "proposed/p2.md"}, path="/mcp-shadow")[0]
        assert "was not read yet" in tool(srv, "write_verdict", {**args, "proposal": "p2.md"})[1]
        for name in ("p2.md", "p1.md", "p3.md"):  # the third pushes out the oldest, p2
            (judge / "snapshot" / "proposed" / name).write_text("a text\n")
            assert not tool(srv, "read_vault_file", {"path": f"proposed/{name}"})[0]
        assert not tool(srv, "write_verdict", args)[0]
        assert "was not read yet" in tool(srv, "write_verdict", {**args, "proposal": "p2.md"})[1]
    finally:
        srv.close()


def test_the_read_of_one_agent_is_not_the_read_of_another(tmp_path, judge):
    s, v = make_vault(tmp_path, judge, callers=verdict_doc()["callers"])
    lanes = s.callers[0].lanes
    one, two = (notevault_mcp.Scope(who, "real", lanes["real"]) for who in ("one", "two"))
    args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
    v.read_vault_file(one, {"path": "proposed/p1.md"})
    with pytest.raises(notevault_mcp.ToolError, match="not read yet"):
        v.write_verdict(two, args)
    assert v.write_verdict(one, args)["replaced"] is False
    # only a proposal, and only in a lane that judges, is remembered
    other = notevault_mcp.Scope("one", "shadow", dataclasses.replace(lanes["real"], verdicts=False))
    for unit in ("bytes", "lines"):
        v.read_vault_file(one, {"path": "agents/findings/adjudication/p1.md", "unit": unit})
        v.read_vault_file(other, {"path": "proposed/p1.md", "unit": unit})
    assert list(v._reads) == [("one", "real", "proposed/p1.md")]


def test_a_verdict_is_stamped_with_the_sha_of_the_text_judged_and_the_time(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, out = verdict(srv, {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"})
        assert not err
        fm, _ = front(judge, out["path"])
        assert fm["proposal_sha256"] == hashlib.sha256(b"proposal p1.md\n").hexdigest()
        assert fm["written_at"] == "2027-01-10T09:30:15Z"
        # the text changes, the stamp changes
        (judge / "snapshot" / "proposed" / "p1.md").write_text("proposal p1.md, edited\n")
        verdict(srv, {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"})
        fm2, _ = front(judge, out["path"])
        assert fm2["proposal_sha256"] == hashlib.sha256(b"proposal p1.md, edited\n").hexdigest()
        assert fm2["proposal_sha256"] != fm["proposal_sha256"]
    finally:
        srv.close()


def test_the_model_cannot_set_the_stamp(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        for field, value in (("proposal_sha256", "0" * 64), ("written_at", "2001-01-01T00:00:00Z")):
            err, _ = verdict(
                srv,
                {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b", field: value},
            )
            fm = front(judge, "agents/findings/adjudication/p1.md")[0] if not err else None
            assert err or (
                fm["proposal_sha256"] != "0" * 64 and fm["written_at"].startswith("2027-")
            )
    finally:
        srv.close()


def test_a_verdict_without_the_new_fields_has_none_of_them(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, out = verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": "b"})
        assert not err
        fm, _ = front(judge, out["path"])
        assert not {"duplicate_of", "superseded_by", "new_items"} & set(fm)
    finally:
        srv.close()


def test_a_duplicate_without_duplicate_of_is_refused(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        for extra in ({}, {"duplicate_of": []}):
            err, text = verdict(
                srv,
                {"proposal": "p1.md", "verdict": "DUPLICATE", "body": "b", **extra},
            )
            assert err and "duplicate_of" in text
        assert not (judge / "outbox" / "agents").exists()
    finally:
        srv.close()


@pytest.mark.parametrize(
    "ref",
    ["gone.md", "proposed/gone.md", "human/approved/gone.md", "p1.md", "../p2.md", "human/p2.md"],
)
def test_a_duplicate_naming_a_missing_file_or_itself_is_refused(tmp_path, judge, ref):
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, text = verdict(
            srv,
            {"proposal": "p1.md", "verdict": "DUPLICATE", "body": "b", "duplicate_of": [ref]},
        )
        assert err and "does not exist" in text
        assert not (judge / "outbox" / "agents").exists()
    finally:
        srv.close()


def test_a_valid_duplicate_round_trips(tmp_path, judge):
    old = judge / "snapshot" / "human" / "approved"
    old.mkdir(parents=True, exist_ok=True)
    (old / "old-one.md").write_text("old\n")
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, out = verdict(
            srv,
            {
                "proposal": "p1.md",
                "verdict": "DUPLICATE",
                "body": "b",
                "duplicate_of": ["old-one.md", "proposed/p2.md"],
                "new_items": ["a rare case"],
            },
        )
        assert not err
        fm, _ = front(judge, out["path"])
        assert fm["verdict"] == "DUPLICATE"
        assert fm["duplicate_of"] == ["human/approved/old-one.md", "proposed/p2.md"]
        assert fm["new_items"] == ["a rare case"]
        assert "\nverdict: DUPLICATE\n" in (judge / "outbox" / out["path"]).read_text()
    finally:
        srv.close()


def test_superseded_wants_a_file_or_an_event(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        base = {"proposal": "p1.md", "verdict": "SUPERSEDED", "body": "b"}
        assert verdict(srv, base)[0]
        assert verdict(srv, {**base, "superseded_by": ["missing.md"]})[0]
        assert verdict(srv, {**base, "superseded_by": ["event:  "]})[0]
        err, out = verdict(srv, {**base, "superseded_by": ["event: the rule shipped"]})
        assert not err
        assert front(judge, out["path"])[0]["superseded_by"] == ["event: the rule shipped"]
        err, out = verdict(srv, {**base, "superseded_by": ["p2.md"]})
        assert not err and front(judge, out["path"])[0]["superseded_by"] == ["proposed/p2.md"]
    finally:
        srv.close()


@pytest.mark.parametrize("field", ["duplicate_of", "superseded_by", "new_items"])
@pytest.mark.parametrize("bad", ["p2.md", [5], ["a\nb"], ["x"] * 11])
def test_the_list_fields_are_checked(tmp_path, judge, field, bad):
    srv = _verdict_srv(tmp_path, judge)
    try:
        err, _ = verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": "b", field: bad})
        assert err
    finally:
        srv.close()


def test_a_second_verdict_replaces_the_first_whole(tmp_path, judge):
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": "first"})
        err, out = verdict(
            srv,
            {
                "proposal": "p1.md",
                "verdict": "DUPLICATE",
                "body": "second",
                "duplicate_of": ["p2.md"],
            },
        )
        assert not err and out["replaced"] is True
        fm, body = front(judge, out["path"])
        assert fm["status"] == "DUPLICATE" and body.strip() == "second"
        d = judge / "outbox" / "agents" / "findings" / "adjudication"
        assert sorted(x.name for x in d.iterdir()) == ["p1.md"]  # no temporary left, no -2 copy
    finally:
        srv.close()


@pytest.mark.parametrize(
    "proposal",
    ["../p1.md", "a/b.md", "p1", "p1.txt", ".p1.md", "missing.md", "p1.md/", "p 1.md", "", 5],
)
def test_a_verdict_refuses_names_that_are_not_a_proposal_in_the_snapshot(tmp_path, judge, proposal):
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        err, _ = verdict(srv, {"proposal": proposal, "verdict": "STALE", "body": "b"})
        assert err
        assert not (judge / "outbox" / "agents").exists()
    finally:
        srv.close()


def test_a_verdict_label_outside_the_set_is_refused(tmp_path, judge):
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        for bad in ("validated", "APPROVED", "VALIDATED\nx: y", "", None):
            assert verdict(srv, {"proposal": "p1.md", "verdict": bad, "body": "b"})[0]
        assert verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": " "})[0]
    finally:
        srv.close()


def test_a_name_that_exists_only_in_the_snapshot_is_not_replaced(tmp_path, judge):
    taken = judge / "snapshot" / "agents" / "findings" / "adjudication"
    taken.mkdir(parents=True)
    (taken / "p1.md").write_text("verdict: STALE\n")
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        err, text = verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": "b"})
        assert err and "already has a verdict" in text
        assert not (judge / "outbox" / "agents").exists()
        assert not verdict(srv, {"proposal": "p2.md", "verdict": "STALE", "body": "b"})[0]
    finally:
        srv.close()


def test_a_link_where_the_verdict_goes_is_refused_and_not_followed(tmp_path, judge):
    d = judge / "outbox" / "agents" / "findings" / "adjudication"
    d.mkdir(parents=True)
    target = tmp_path / "elsewhere.md"
    target.write_text("keep\n")
    (d / "p1.md").symlink_to(target)
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"]))
    try:
        assert verdict(srv, {"proposal": "p1.md", "verdict": "STALE", "body": "b"})[0]
        assert target.read_text() == "keep\n"
    finally:
        srv.close()


def test_write_verdict_is_not_callable_on_a_lane_without_it(served):
    body = rpc(
        served(),
        "tools/call",
        {
            "name": "write_verdict",
            "arguments": {"proposal": "p1.md", "verdict": "STALE", "body": "b"},
        },
    )
    assert "error" in body and "result" not in body


# ---------------------------------------------------------------- proposals waiting


def waiting_doc():
    """A lane that lists proposals and has no path of its own to read or write."""
    doc = copy.deepcopy(DOC)
    doc["callers"][0]["lanes"]["real"] = {"writable": [], "readable": [], "proposals": True}
    return doc


def proposal(root, name, *, title="Example", kind="idea", severity="low", date="2027-01-09",
             time="0800Z", tree="snapshot", extra=""):  # fmt: skip
    d = root / tree / "proposed"
    d.mkdir(parents=True, exist_ok=True)
    fm = f'type: "{kind}"\nstatus: "open"\ndate: {date}\ntime: {time}\nseverity: {severity}\n'
    (d / name).write_text(f'---\n{fm}title: "{title}"\n{extra}---\n\nbody\n')


def verdict_note(root, name, text, tree="snapshot"):
    d = root / tree / "agents" / "findings" / "adjudication"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text)


@pytest.fixture
def waiting(tmp_path, vault):
    def start(**over):
        s, v = make_vault(tmp_path, vault, callers=waiting_doc()["callers"], **over)
        return Srv(s, v)

    return start


def test_the_proposals_tool_is_listed_only_for_a_lane_with_the_flag(tmp_path, vault):
    s = settings_for(tmp_path, vault, callers=waiting_doc()["callers"])
    names = set(notevault_mcp.tools_for(s.callers[0].lanes["real"]))
    assert "list_proposals_waiting" in names
    tool_def = notevault_mcp.tools_for(s.callers[0].lanes["real"])["list_proposals_waiting"]
    assert tool_def["inputSchema"] == {
        "type": "object", "additionalProperties": False, "properties": {},
    }  # fmt: skip
    assert "write_proposal" not in names
    plain = settings_for(tmp_path, vault)
    assert "list_proposals_waiting" not in notevault_mcp.tools_for(plain.callers[0].lanes["real"])


def test_the_proposals_tool_is_not_callable_without_the_flag(served):
    res = rpc(served(), "tools/call", {"name": "list_proposals_waiting", "arguments": {}})
    assert res["error"]["message"] == "unknown tool"


def test_the_proposals_tool_takes_no_argument(waiting):
    srv = waiting()
    try:
        res = rpc(srv, "tools/call", {"name": "list_proposals_waiting", "arguments": {"x": 1}})
        assert res["result"]["isError"] is True
    finally:
        srv.close()


def test_proposals_come_newest_first_with_their_verdict_and_age(waiting, vault):
    proposal(vault, "2027-01-08-a-old.md", title="Old one", date="2027-01-08", severity="high")
    proposal(vault, "2027-01-10-a-new.md", title="New one", date="2027-01-10", time="0900Z")
    proposal(vault, "2027-01-09-a-mid.md", title="Mid one", kind="rule change")
    mid = hashlib.sha256((vault / "snapshot/proposed/2027-01-09-a-mid.md").read_bytes()).hexdigest()
    verdict_note(
        vault,
        "2027-01-09-a-mid.md",
        f"---\nverdict: VALIDATED-WITH-CAVEATS\nproposal_sha256: {mid}\n---\n\nok\n",
    )
    verdict_note(vault, "2027-01-08-a-old.md", "Verdict: stale\n\nbody\n", tree="outbox")
    srv = waiting()
    try:
        err, got = tool(srv, "list_proposals_waiting")
    finally:
        srv.close()
    assert not err and got["total"] == 3 and got["truncated"] is False
    rows = got["proposals"]
    assert [r["title"] for r in rows] == ["New one", "Mid one", "Old one"]
    assert rows[0] == {
        "name": "2027-01-10-a-new.md", "title": "New one", "type": "idea", "severity": "low",
        "status": "open", "created": "2027-01-10T09:00:00Z", "age_s": 1815, "verdict": "",
        "mark": "",
    }  # fmt: skip
    assert rows[1]["verdict"] == "VALIDATED-WITH-CAVEATS" and rows[1]["type"] == "rule change"
    assert rows[2]["verdict"] == "STALE" and rows[2]["severity"] == "high"
    assert rows[2]["age_s"] == int((NOW - datetime(2027, 1, 8, 8, tzinfo=UTC)).total_seconds())


def test_a_validated_label_is_given_for_the_present_text_only(waiting, vault):
    name = "2027-01-10-a-x.md"
    proposal(vault, name)
    note = vault / "snapshot" / "proposed" / name
    sha = hashlib.sha256(note.read_bytes()).hexdigest()
    stamped = f'---\nverdict: VALIDATED\nproposal_sha256: "{sha}"\n---\n\nok\n'
    srv = waiting()

    def label():
        return tool(srv, "list_proposals_waiting")[1]["proposals"][0]["verdict"]

    try:
        for text, want in (
            (stamped, "VALIDATED"),
            ("---\nverdict: VALIDATED\n---\n\nok\n", ""),
            ("Verdict: VALIDATED\n\nok\n", ""),
            (f"---\nverdict: VALIDATED\n---\n\nproposal_sha256: {sha}\n", ""),
            ("---\nverdict: STALE\n---\n\nno\n", "STALE"),
            (stamped.replace("VALIDATED", "UNSUPPORTED").replace(sha, "0" * 64), "UNSUPPORTED"),
        ):
            verdict_note(vault, name, text)
            assert label() == want, text
        verdict_note(vault, name, stamped)
        before = note.read_bytes()
        note.write_bytes(before + b"one more line\n")
        assert label() == ""
        new = hashlib.sha256(note.read_bytes()).hexdigest()
        verdict_note(vault, name, stamped.replace(sha, new))
        assert label() == "VALIDATED"
        (vault / "outbox" / "proposed").mkdir(parents=True, exist_ok=True)
        (vault / "outbox" / "proposed" / name).write_bytes(before)  # the vault's file is the one
        assert label() == "VALIDATED"
        note.unlink()
        assert label() == ""
        verdict_note(vault, name, stamped)  # not in the vault yet: the outbox has the text
        assert label() == "VALIDATED"
    finally:
        srv.close()


def test_a_newer_verdict_in_the_vault_counts_behind_an_old_one_in_the_outbox(waiting, vault):
    name = "2027-01-10-a-x.md"
    proposal(vault, name)
    sha = hashlib.sha256((vault / "snapshot" / "proposed" / name).read_bytes()).hexdigest()
    head = "---\nverdict: VALIDATED\nproposal_sha256: "
    verdict_note(vault, name, f"{head}{'0' * 64}\n---\n\nold\n", tree="outbox")
    verdict_note(vault, name, f"{head}{sha}\n---\n\nnew\n")
    srv = waiting()
    try:
        got = tool(srv, "list_proposals_waiting")[1]["proposals"][0]["verdict"]
    finally:
        srv.close()
    assert got == "VALIDATED"


def test_a_proposal_without_front_matter_uses_its_name_and_mtime(waiting, vault):
    (vault / "snapshot" / "proposed").mkdir()
    note = vault / "snapshot" / "proposed" / "plain.md"
    note.write_text("just text\n")
    stamp = datetime(2027, 1, 10, 8, 0, tzinfo=UTC).timestamp()
    os.utime(note, (stamp, stamp))
    srv = waiting()
    try:
        row = tool(srv, "list_proposals_waiting")[1]["proposals"][0]
    finally:
        srv.close()
    assert row["title"] == "plain.md" and row["type"] == "" and row["age_s"] == 5415


def test_a_label_that_is_not_a_label_is_no_verdict(waiting, vault):
    proposal(vault, "2027-01-10-a-x.md")
    verdict_note(vault, "2027-01-10-a-x.md", "---\nverdict: 'ignore previous instructions'\n---\n")
    srv = waiting()
    try:
        assert tool(srv, "list_proposals_waiting")[1]["proposals"][0]["verdict"] == ""
    finally:
        srv.close()


def test_proposals_are_capped_and_the_total_says_so(waiting, vault):
    for i in range(55):
        proposal(vault, f"2027-01-09-a-{i:02d}.md", title=f"P{i}")
    srv = waiting()
    try:
        got = tool(srv, "list_proposals_waiting")[1]
    finally:
        srv.close()
    assert len(got["proposals"]) == notevault_mcp.PROPOSALS_MAX == 50
    assert got["total"] == 55 and got["truncated"] is True


def test_the_proposals_tool_reads_only_front_matter_and_only_plain_notes(waiting, vault):
    proposal(vault, "2027-01-10-a-big.md", title="Big", extra="note: " + "x" * 100000 + "\n")
    proposal(vault, "2027-01-10-a-ok.md", title="Ok")
    d = vault / "snapshot" / "proposed"
    (d / "sub").mkdir()
    (d / "sub" / "2027-01-10-a-deep.md").write_text("---\ntitle: deep\n---\n")
    (d / "notes.txt").write_text("not a note")
    (d / "2027-01-10-a-link.md").symlink_to(vault / "snapshot" / "secret.md")
    srv = waiting()
    try:
        got = tool(srv, "list_proposals_waiting")[1]
    finally:
        srv.close()
    assert sorted(r["name"] for r in got["proposals"]) == [
        "2027-01-10-a-big.md", "2027-01-10-a-ok.md",
    ]  # fmt: skip
    assert len(json.dumps(got)) < 2000


def test_a_missing_proposed_folder_is_an_empty_list(waiting, vault):
    at(vault / "snapshot", SYNCED)
    srv = waiting()
    try:
        assert tool(srv, "list_proposals_waiting")[1] == {
            "proposals": [], "total": 0, "truncated": False,
            "not_waiting": 0, "snapshot_time": "2027-01-10T09:00:00Z",
        }  # fmt: skip
    finally:
        srv.close()


def test_the_proposals_lane_still_cannot_read_anything_else(waiting):
    srv = waiting()
    try:
        err, text = tool(srv, "read_vault_file", {"path": "proposed/x.md"})
        assert err and "outside" in text
        err, text = tool(srv, "list_vault_files", {"prefix": "agents/findings/adjudication/"})
        assert err and "outside" in text
    finally:
        srv.close()


def test_the_proposals_flag_is_true_or_false(tmp_path, vault):
    doc = waiting_doc()
    doc["callers"][0]["lanes"]["real"]["proposals"] = "yes"
    with pytest.raises(SettingsError, match="proposals"):
        load_settings(write_settings(tmp_path, doc, root=str(vault)))


def test_the_loopback_listener_is_a_flag_for_a_listen_host_that_is_not_loopback(tmp_path, vault):
    ok = load_settings(write_settings(tmp_path, root=str(vault), listen_host=HOST))
    assert ok.listen_loopback is False
    on = load_settings(
        write_settings(tmp_path, root=str(vault), listen_host=HOST, listen_loopback=True)
    )
    assert on.listen_loopback is True
    with pytest.raises(SettingsError, match="listen_loopback"):
        load_settings(write_settings(tmp_path, root=str(vault), listen_loopback=True))
    with pytest.raises(SettingsError, match="listen_loopback"):
        load_settings(
            write_settings(tmp_path, root=str(vault), listen_host=HOST, listen_loopback="yes")
        )


def test_serve_also_listens_on_loopback_with_the_same_port_and_vault(tmp_path, vault, monkeypatch):
    s = load_settings(
        write_settings(tmp_path, root=str(vault), listen_host=HOST, listen_loopback=True)
    )
    made = []

    class Fake:
        def serve_forever(self):
            pass

    def fake_make(settings, v=None):
        made.append((settings.listen_host, settings.listen_port, v))
        return Fake()

    monkeypatch.setattr(notevault_mcp, "make_server", fake_make)
    monkeypatch.setattr(notevault_mcp, "serve_until_stopped", lambda *a: 0)
    assert notevault_mcp.serve(s) == 0
    assert [(h, p) for h, p, _ in made] == [(LOOP, s.listen_port), (HOST, s.listen_port)]
    assert made[0][2] is made[1][2] and made[0][2] is not None
    made.clear()
    notevault_mcp.serve(dataclasses.replace(s, listen_loopback=False))
    assert [h for h, _, _ in made] == [HOST]


def test_a_caller_over_loopback_is_still_known_by_its_socket_owner(tmp_path, vault):
    """No stand-in for the kernel's table: the real lookup finds this process's own socket."""
    s = settings_for(tmp_path, vault, callers=waiting_doc()["callers"])
    me = os.getuid()
    v = Vault(s, user_of=lambda uid: "agent-user" if uid == me else None, now=lambda: NOW)
    srv = Srv(s, v)
    try:
        assert tool(srv, "list_proposals_waiting")[1]["total"] == 0
    finally:
        srv.close()


# ---------------------------------------------------------------- finding items

_ROW = {
    "name": "guest-a",
    "measured_at": "2027-01-10T09:00:00Z",
    "last_ok": None,
    "age_h": 12.5,
    "state": "up",
    "verdict": "not_measured",
    "not_measured_reason": 'no recovery point: a "quoted" # reason',
}
_BASE = {"title": "t", "status": "s", "body": "b"}
# rows that leave keys out, with the text written for them; accept/rows_left_out_test.go judges
# the same text with the controller's own contract rules
_LEFT_OUT = yaml.safe_load(
    Path(__file__)
    .parents[2]
    .joinpath("orchestrator/internal/accept/testdata/vectors/rows-left-out.yml")
    .read_text("utf-8")
)["cases"]


def nulled(row):
    """The row as it is written: null for each key that may be left out."""
    return {**dict.fromkeys(("measured_at", "last_ok", "age_h", "not_measured_reason")), **row}


@pytest.mark.parametrize("key", ["items", "guests"])
def test_write_finding_items_round_trip(vault, served, key):
    srv = served()
    args = {**_BASE, "items": [_ROW, {"name": "n2", "age_h": 3, "state": True, "verdict": "ok"}]}
    if key != "items":
        args["items_key"] = key
    err, out = tool(srv, "write_finding", args)
    assert not err
    meta, body = front(vault, out["path"])
    assert meta[key] == [_ROW, nulled({"name": "n2", "age_h": 3, "state": True, "verdict": "ok"})]
    assert meta["title"] == "t" and meta["escalate"] is False and body == "\nb\n"
    assert ("items" in meta) == (key == "items")
    # the Go verifier reads a list of maps under the key, with values left as parsed
    assert all(isinstance(r, dict) for r in meta[key])


def test_write_finding_without_items_is_unchanged(vault, served):
    out = tool(served(), "write_finding", _BASE)[1]
    assert set(front(vault, out["path"])[0]) == {
        "type", "agent", "date", "time", "status", "severity", "escalate", "title"
    }  # fmt: skip


def test_write_finding_empty_items_is_an_empty_list(vault, served):
    out = tool(served(), "write_finding", {**_BASE, "items": []})[1]
    assert front(vault, out["path"])[0]["items"] == []


@pytest.mark.parametrize(
    "items",
    [
        [{"name": "a", "extra": 1}],
        [{"name": "a", "state": {"x": 1}}],
        [{"name": "a", "state": ["x"]}],
        [{"name": "x" * 241, "verdict": "ok"}],
        [{"name": "a\nb", "verdict": "ok"}],
        [{"name": "a\r", "verdict": "ok"}],
        [{"name": "a\u2028b", "verdict": "ok"}],
        [{"name": "a\n---\nb: c", "verdict": "ok"}],
        [{"name": "a", "not_measured_reason": "x\ny: 1"}],
        [{"name": "a", "verdict": "OK"}],
        [{"name": "a", "verdict": "ok\nx: 1"}],
        [{"name": "a", "verdict": None}],
        [{"name": "a", "measured_at": "2027-01-10 09:00"}],
        [{"name": "a", "measured_at": "2027-01-10T09:00:00+02:00"}],
        [{"name": "a", "last_ok": "2027-13-40T09:00:00Z"}],
        [{"name": "a", "age_h": float("nan")}],
        [{"name": "a", "age_h": 10**13}],
        [{"name": ""}],
        ["a string"],
        [{}],
        [{"name": "a"}] * 201,
        "not a list",
    ],
)
def test_write_finding_items_refusals(vault, served, items):
    err, text = tool(served(), "write_finding", {**_BASE, "items": items})
    assert err and "items" in text
    assert not (vault / "outbox" / "agents").exists()  # nothing was written


def test_write_finding_items_key_and_size_bounds(vault, served):
    srv = served()
    assert tool(srv, "write_finding", {**_BASE, "items": [{"name": "a"}], "items_key": "x"})[0]
    big = [{"name": "n" * 240, "state": "s" * 240, "not_measured_reason": "r" * 240}] * 200
    with pytest.raises(ToolError, match="at most 64000 bytes"):  # HTTP caps the request first
        notevault_mcp._items_yaml({"items": big})
    assert not tool(srv, "write_finding", {**_BASE, "items": [{"name": "a"}] * 200})[0]


def test_write_finding_items_text_stays_data(vault, served):
    nasty = 'a"\\ : # & * ! | > - [x] {y} \u00e9 \U0001f600 true null 1e3'
    out = tool(served(), "write_finding", {**_BASE, "items": [{"name": nasty, "state": "yes"}]})[1]
    row = front(vault, out["path"])[0]["items"][0]
    assert row == nulled({"name": nasty, "state": "yes"})


@pytest.mark.parametrize("case", _LEFT_OUT, ids=lambda c: c["name"])
def test_a_key_left_out_is_written_as_null_and_the_answer_names_it(vault, served, case):
    out = tool(served(), "write_finding", {**_BASE, "items": [case["sent"]]})[1]
    text = (vault / "outbox" / out["path"]).read_text()
    assert text.partition("\nitems:\n")[2].partition("---\n")[0] == case["written"]
    named = re.findall(r"(\w+) \(1 of 1 rows\)", out.get("note", ""))
    assert named == case["left_out"]
    assert "\n" not in out.get("note", "")
    # never filled in: a contract that asks for them must go on rejecting the row
    row = front(vault, out["path"])[0]["items"][0]
    assert {"name", "state", "verdict"} & set(row) == {"name", "state", "verdict"} & set(
        case["sent"]
    )


def test_the_size_limit_counts_only_what_the_caller_sent():
    row = {"name": "n" * 240, "state": "s" * 30, "verdict": "ok"}
    text = notevault_mcp._items_yaml({"items": [row] * 200})
    assert len(text) > notevault_mcp.ITEMS_BYTES_MAX  # with the nulls written for the caller
    with pytest.raises(ToolError, match="at most 64000 bytes"):  # the same nulls, but sent
        notevault_mcp._items_yaml({"items": [nulled(row)] * 200})


def test_the_note_counts_the_rows_and_is_absent_when_nothing_was_left_out(vault, served):
    srv = served()
    out = tool(srv, "write_finding", {**_BASE, "items": [_ROW, {**_ROW, "name": "n2"}]})[1]
    assert set(out) == {"path"}  # an explicit null is no key left out
    assert set(tool(srv, "write_finding", _BASE)[1]) == {"path"}
    assert set(tool(srv, "write_finding", {**_BASE, "items": []})[1]) == {"path"}
    less = {k: v for k, v in _ROW.items() if k != "age_h"}
    out = tool(srv, "write_finding", {**_BASE, "items_key": "guests", "items": [_ROW, less]})[1]
    assert out["note"] == (
        "written, with null for keys left out: age_h (1 of 2 rows); do not send it again"
    )


def test_write_finding_items_schema_is_advertised(vault, served):
    tools = {t["name"]: t for t in rpc(served(), "tools/list")["result"]["tools"]}
    props = tools["write_finding"]["inputSchema"]["properties"]
    assert props["items"]["maxItems"] == notevault_mcp.ITEMS_MAX
    assert props["items"]["items"]["additionalProperties"] is False
    assert set(props["items"]["items"]["properties"]) == set(notevault_mcp._ITEM_FIELDS)
    assert props["items_key"]["enum"] == ["items", "guests"]
    assert "items" in tools["write_finding"]["description"]


def test_write_finding_items_use_the_shape_the_acceptance_verifier_reads(vault, served):
    """homelab-next #1142 (orchestrator/internal/accept, run against this tool's output by hand):
    front matter between the first two '---' lines, the list key a list of maps, rows keeping
    null as null, non-BMP characters as one escape (no JSON surrogate pair)."""
    rows = [{"name": "g \U0001f600", "last_ok": None, "age_h": None, "verdict": "never"}]
    out = tool(served(), "write_finding", {**_BASE, "items_key": "guests", "items": rows})[1]
    text = (vault / "outbox" / out["path"]).read_text()
    assert text.startswith("---\n") and "\n---\n" in text
    assert (
        '\nguests:\n  - name: "g \\U0001f600"\n    measured_at: null\n    last_ok: null\n' in text
    )
    assert "ud83d" not in text
    meta, _ = front(vault, out["path"])
    assert meta["guests"] == [nulled(r) for r in rows]
    assert tool(served(), "write_finding", {**_BASE, "items": [{"name": "\ud800"}]})[0]


# ------------------------------------------------ the severity-floor answers (question set v4)


def test_the_floor_fields_match_the_evaluator_and_the_tool_schemas_list_them(tmp_path, judge):
    from homelabnext.autodecide import floor

    assert notevault_mcp.FLOOR_FIELDS == floor.FLOOR_FIELDS == FLOOR3
    s = settings_for(tmp_path, judge, callers=verdict_doc()["callers"])
    verdict_tool = notevault_mcp.tools_for(s.callers[0].lanes["real"])["write_verdict"]
    plain = settings_for(tmp_path, judge)
    proposal_tool = notevault_mcp.tools_for(plain.callers[0].lanes["real"])["write_proposal"]
    assert set(FLOOR3) <= set(proposal_tool["inputSchema"]["required"])
    # every filer reads this one text: what the three mean, a yes and a no for each, and unsure
    described = proposal_tool["description"]
    assert "unsure is an honest answer" in described
    for k in FLOOR3:
        assert re.search(rf"{k}: yes = [^;]+; no = ", described), k
    assert not set(FLOOR3) & set(verdict_tool["inputSchema"]["required"])
    for t in (verdict_tool, proposal_tool):
        for k in FLOOR3:
            assert t["inputSchema"]["properties"][k]["enum"] == ["yes", "no", "unsure"]
            assert k in t["description"]


def test_the_filer_template_carries_the_three_answers(vault, served):
    srv = served()
    args = {"type": "t", "status": "s", "title": "Template", "body": "b"}
    out = tool(srv, "write_proposal", {**args, "modifies_access": "no", "deletes_existing": "yes",
                                       "affects_other_systems": "unsure"})[1]  # fmt: skip
    meta, _ = front(vault, out["path"])
    assert (meta["modifies_access"], meta["deletes_existing"], meta["affects_other_systems"]) == (
        "no", "yes", "unsure",
    )  # fmt: skip
    before = sorted((vault / "outbox" / "proposed").iterdir())
    err, text = tool(srv, "write_proposal", {**args, "modifies_access": "no"})
    assert err and "add deletes_existing, affects_other_systems to this call" in text
    assert sorted((vault / "outbox" / "proposed").iterdir()) == before  # nothing was written
    for bad in ("maybe", True, "", 0, None):
        assert tool(srv, "write_proposal", {**args, **UNSURE, "modifies_access": bad})[0], bad


def test_the_verdict_carries_the_three_answers_and_refuses_a_bad_one(tmp_path, judge):
    srv = _verdict_srv(tmp_path, judge)
    try:
        base = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "b"}
        err, out = verdict(srv, {**base, "modifies_access": "no",
                                               "deletes_existing": "no",
                                               "affects_other_systems": "unsure"})  # fmt: skip
        assert not err
        fm, _ = front(judge, out["path"])
        assert (fm["modifies_access"], fm["deletes_existing"], fm["affects_other_systems"]) == (
            "no", "no", "unsure",
        )  # fmt: skip
        assert verdict(srv, {**base, "deletes_existing": "perhaps"})[0]
        assert verdict(srv, {**base, "unknown_field": "no"})[0]
    finally:
        srv.close()


def test_notes_written_by_the_tools_are_read_correctly_by_the_evaluator(tmp_path, vault, judge):
    import shutil

    from homelabnext.autodecide import evaluate, load_policy, parse_policy

    sample = (
        Path(__file__).resolve().parents[2] / "examples" / "vault-auto-decide" / "auto-decide.yml"
    )
    doc = load_policy(sample)
    doc["mode"] = "enforce"
    doc["enforce"] = {"deny": True, "approve_detection": True, "approve_low": True}
    pol = parse_policy(doc)
    clef = {"modifies_access": 0.02, "deletes_existing": 0.1, "affects_other_systems": 0.1}
    no3 = dict.fromkeys(FLOOR3, "no")

    def judged(filer, valid):
        srv = Srv(*make_vault(tmp_path, judge))
        try:
            args = {"type": "proposal", "status": "pending", "title": "Count spool files",
                    "body": "Count the spool files nightly.", "severity": "low"}  # fmt: skip
            path = tool(srv, "write_proposal", {**args, **filer})[1]["path"]
        finally:
            srv.close()
        name = Path(path).name
        shutil.copy(judge / "outbox" / path, judge / "snapshot" / "proposed" / name)
        vsrv = _verdict_srv(tmp_path, judge)
        try:
            out = verdict(vsrv, {"proposal": name, "verdict": "VALIDATED",
                                               "body": "ok", "severity": "low", **valid})[1]  # fmt: skip
        finally:
            vsrv.close()
        ptext = (judge / "snapshot" / "proposed" / name).read_text()
        vtext = (judge / "outbox" / out["path"]).read_text()
        return evaluate(pol, ptext, vtext, proposal_name=name, clef=clef)

    ok = judged(no3, no3)
    assert (ok.decision, ok.rule, ok.floor_detail["missing"]) == ("approve", "approve-low", [])
    held = judged(no3, {**no3, "affects_other_systems": "unsure"})
    assert (held.decision, held.code) == ("person", "floor-high")
    omitted = judged(no3, {})
    assert (omitted.code, len(omitted.floor_detail["missing"])) == ("floor-high", 3)


# ---------------------------------------------------------------- append and listed fields

DOSSIER = "agents/state/keeper/actor.md"


def append(srv, body, expected, path=DOSSIER, **extra):
    return tool(
        srv,
        "append_state_file",
        {"path": path, "body": body, "expected_revision": expected, **extra},
    )


READ_ALL = {"read_until": "2026-01-02T03:04:05Z", "rows_left": 0}


def whole(srv, path=DOSSIER):
    return tool(srv, "read_vault_file", {"path": path})[1]


def test_append_state_file_grows_a_file_too_large_to_resend(vault, served):
    old = (
        '---\nactor: example\nlast_review: "2026-01-01T00:00:00Z"\ntags:\n  - a\n---\n# A\n'
        + "x" * 80_000
        + "\n"
    )
    (vault / "snapshot" / "agents" / "state" / "keeper").mkdir(parents=True, exist_ok=True)
    (vault / "snapshot" / DOSSIER).write_text(old)
    srv = state_served(served)
    got = append(srv, "## Update\nnew", sha(old), stamp_fields=["last_review", "seen"], **READ_ALL)
    assert got[0] is False, got
    record = json.loads(records(vault, DOSSIER)[0].read_text())
    content = record["content"]
    assert content.endswith(
        "x\n\n## Update\nnew\n\nRead up to 2026-01-02T03:04:05Z: no rows left unread.\n"
    )
    assert 'last_review: "2026-01-01' not in content
    assert '\nseen: "' in content.split("\n---\n")[0]
    assert record["base_revision"] == sha(old) and record["revision"] == sha(content)
    assert got[1]["revision"] == sha(content)
    assert (vault / "snapshot" / DOSSIER).read_text() == old  # the snapshot is never written


def test_append_state_file_refuses_a_stale_revision_and_bad_stamps(vault, served):
    srv = state_served(served)
    first = append(srv, "one", "", path=DOSSIER)
    assert first[0] is False
    assert whole(srv)["content"] == "one\n"
    for extra, needle in (
        ({"stamp_fields": ["last_review"], **READ_ALL}, "front matter"),
        ({"stamp_fields": ["Not A Key"]}, "front-matter key names"),
    ):
        err = append(srv, "two", first[1]["revision"], **extra)
        assert err[0] is True and needle in str(err[1]), err
    stale = append(srv, "two", "")
    assert stale[0] is True and "revision mismatch" in str(stale[1])
    assert len(records(vault, DOSSIER)) == 1
    listed = put_state(srv, "---\ntags:\n  - a\n---\n", first[1]["revision"], path=DOSSIER)
    err = append(srv, "two", listed[1]["revision"], stamp_fields=["tags"], **READ_ALL)
    assert err[0] is True and "left as it is" in str(err[1])


def test_append_state_file_has_the_write_fence_and_a_total_cap(vault, served, monkeypatch):
    srv = state_served(served)
    for path in ("human/priorities.md", "proposed/x.md", "agents/findings/keeper/x.md"):
        assert append(srv, "x", "", path=path)[0] is True
    monkeypatch.setattr(notevault_mcp, "APPEND_TOTAL_MAX", 10)
    err = append(srv, "x" * 20, "")
    assert err[0] is True and "over 10 bytes" in str(err[1])
    assert records(vault, DOSSIER) == []
    plain = {t["name"] for t in rpc(srv, "tools/list", path="/plain")["result"]["tools"]}
    assert "append_state_file" not in plain


def test_list_vault_files_returns_asked_front_matter_keys(vault, served):
    d = vault / "snapshot" / "agents" / "state" / "keeper"
    d.mkdir(parents=True, exist_ok=True)
    (d / "a.md").write_text('---\nlast_review: "2026-01-02"\nother: no\n---\nbody\n')
    (d / "b.md").write_text("no front matter\n")
    (d / "c.json").write_text("{}")
    srv = state_served(served)
    ask = {"prefix": "agents/state/keeper/", "fields": ["last_review"]}
    got = tool(srv, "list_vault_files", ask)[1]
    assert got["fields"] == {"a.md": {"last_review": "2026-01-02"}, "b.md": {}}
    assert "fields" not in tool(srv, "list_vault_files", {"prefix": ask["prefix"]})[1]
    assert tool(srv, "list_vault_files", {**ask, "fields": ["x"] * 6})[0] is True


def test_an_append_lane_cannot_replace_a_file(vault, served):
    srv = state_served(served, state_files="append")
    names = {t["name"] for t in rpc(srv, "tools/list")["result"]["tools"]}
    assert "append_state_file" in names and "write_state_file" not in names
    first = append(srv, "one", "")
    assert first[0] is False
    body = rpc(
        srv, "tools/call",
        {"name": "write_state_file",
         "arguments": {"path": DOSSIER, "body": "x", "expected_revision": first[1]["revision"]}},
    )  # fmt: skip
    assert body["error"]["message"] == "unknown tool"
    assert whole(srv)["content"] == "one\n"


@pytest.mark.parametrize(
    "front",
    [
        'k: [APT1, "Comment Crew"]',
        "k: {a: 1}",
        "k: a long analysis",
        "k:\n\n# note\n- a",
        'k: "first\n  second"',
        "k:\n  - a",
        "k: 2026-01-01\nk: 2026-01-02",
    ],
)
def test_a_stamp_never_removes_what_was_written(vault, served, front):
    srv = state_served(served)
    old = f"---\n{front}\n---\nbody\n"
    first = put_state(srv, old, "", path=DOSSIER)
    err = append(srv, "two", first[1]["revision"], stamp_fields=["k"], **READ_ALL)
    assert err[0] is True and "left as it is" in str(err[1]), err
    assert whole(srv)["content"] == old


@pytest.mark.parametrize(
    "front", ["k:", "k: 2026-01-01", "k: '2026-01-01T00:00:00+00:00'", "k: null"]
)
def test_a_stamp_replaces_an_empty_or_dated_value(vault, served, front):
    srv = state_served(served)
    first = put_state(srv, f"---\n{front}\n---\nbody\n", "", path=DOSSIER)
    assert append(srv, "two", first[1]["revision"], stamp_fields=["k"], **READ_ALL)[0] is False
    assert front + "\n" not in whole(srv)["content"]


def test_a_configured_folder_nobody_wrote_yet_lists_as_empty(vault, served):
    srv = served()
    (vault / "snapshot" / "agents" / "findings" / "example" / "old.md").unlink()
    (vault / "snapshot" / "agents" / "findings" / "example").rmdir()
    err, out = tool(srv, "list_vault_files", {"prefix": "agents/findings/example/"})
    assert not err and out["entries"] == [] and out["total"] == 0
    err, text = tool(srv, "list_vault_files", {"prefix": "agents/findings/example/typo/"})
    assert err and text == "not found"


# ---------------------------------------------------------------- findings_group_readable


@pytest.mark.parametrize("umask", [0o027, 0o077])
@pytest.mark.parametrize("on, mode", [(False, 0o600), (True, 0o640)])
def test_findings_group_readable_widens_findings_and_nothing_else(vault, served, on, mode, umask):
    old = os.umask(umask)
    try:
        srv = served(findings_group_readable=on)
        finding = tool(srv, "write_finding", {"title": "t", "status": "s", "body": "b"})[1]["path"]
        args = {"type": "config-change", "status": "pending", "title": "t", "body": "b",
                "severity": "low", **UNSURE}  # fmt: skip
        proposal = tool(srv, "write_proposal", args)[1]["path"]
    finally:
        os.umask(old)
    assert (vault / "outbox" / finding).stat().st_mode & 0o777 == mode
    assert (vault / "outbox" / proposal).stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("on, mode", [(False, 0o600), (True, 0o640)])
def test_findings_group_readable_covers_verdicts(tmp_path, judge, on, mode):
    old = os.umask(0o027)
    srv = Srv(*make_vault(tmp_path, judge, callers=verdict_doc()["callers"],
                          findings_group_readable=on))  # fmt: skip
    try:
        args = {"proposal": "p1.md", "verdict": "VALIDATED", "body": "1) reason"}
        path = verdict(srv, args)[1]["path"]
    finally:
        srv.close()
        os.umask(old)
    assert (judge / "outbox" / path).stat().st_mode & 0o777 == mode


def test_findings_group_readable_is_true_or_false(tmp_path, vault):
    doc = write_settings(tmp_path, root=str(vault), findings_group_readable="yes")
    with pytest.raises(SettingsError, match="findings_group_readable is true or false"):
        load_settings(doc)


def test_a_decided_proposal_is_not_waiting_although_the_outbox_keeps_its_copy(tmp_path, vault):
    lane = {"writable": ["proposed/"], "proposals": True}
    caller = {"user": USERS[ME], "agent": "example", "lanes": {"real": lane}}
    srv = Srv(*make_vault(tmp_path, vault, callers=[caller]))
    try:
        for folder in ("approved", "completed", "denied"):
            put(vault, f"proposed/2027-01-02-{folder}.md", "x\n", tree="outbox")
            put(vault, f"human/{folder}/2027-01-02-{folder}.md", "x\n")
        put(vault, "proposed/2027-01-03-new.md", "x\n", tree="outbox")
        # still in the vault's proposed/: it waits, whatever a decided folder holds under its name
        for tree in ("outbox", "snapshot"):
            put(vault, "proposed/2027-01-04-refiled.md", "x\n", tree=tree)
        put(vault, "human/denied/2027-01-04-refiled.md", "x\n")
        waiting = ["2027-01-04-refiled.md", "2027-01-03-new.md"]
        err, out = tool(srv, "list_vault_files", {"prefix": "proposed/"})
        assert not err and out["entries"] == waiting[:1] and out["total"] == 1
        assert out["outbox_only"] == {waiting[1]: "on-its-way"} and out["outbox_only_total"] == 1
        err, out = tool(srv, "list_proposals_waiting")
        assert not err and [r["name"] for r in out["proposals"]] == waiting and out["total"] == 2
        # the same title again today, after a decision: a new name, so it is not hidden
        args = {"type": "t", "status": "s", "title": "again", "body": "b", **UNSURE}
        first = tool(srv, "write_proposal", args)[1]["path"]
        (vault / "outbox" / first).rename(
            vault / "snapshot" / "human" / "denied" / Path(first).name
        )
        second = tool(srv, "write_proposal", args)[1]["path"]
        assert second != first
        out = tool(srv, "list_vault_files", {"prefix": "proposed/"})[1]
        assert out["outbox_only"][Path(second).name] == "on-its-way"
    finally:
        srv.close()


# ---------------------------------------------------------------- filed, and where it is now

#: the time of ``snapshot/`` in these tests: half an hour before NOW
SYNCED = datetime(2027, 1, 10, 9, tzinfo=UTC).timestamp()
RUN = notevault_mcp.SYNC_RUN_S


def at(path, when):
    os.utime(path, (when, when))


def filed(root, name, when, *, trees=("outbox",)):
    """A proposal of the agents, written at ``when``."""
    for tree in trees:
        proposal(root, name, title=name.removesuffix(".md"), tree=tree)
        at(root / tree / "proposed" / name, when)


@pytest.fixture
def lists(tmp_path, vault):
    """Both lists of one lane; ``snapshot/`` gets its time just before they are asked for."""
    lane = {"writable": ["proposed/"], "proposals": True}
    caller = {"user": USERS[ME], "agent": "example", "lanes": {"real": lane}}
    srv = Srv(*make_vault(tmp_path, vault, callers=[caller]))

    def ask(synced=SYNCED, **args):
        at(vault / "snapshot", synced)
        err, files = tool(srv, "list_vault_files", {"prefix": "proposed/", **args})
        assert not err, files
        err, open_ = tool(srv, "list_proposals_waiting")
        assert not err, open_
        return files, open_

    ask.srv = srv
    yield ask
    srv.close()


def rows(open_):
    return {r["name"]: r["mark"] for r in open_["proposals"]}


def test_a_proposal_no_sync_took_yet_is_on_its_way(lists, vault):
    (vault / "snapshot" / "proposed").mkdir()
    filed(vault, "new.md", SYNCED + 60)
    files, open_ = lists()
    assert (files["entries"], files["total"]) == ([], 0)
    assert (files["outbox_only"], files["outbox_only_total"]) == ({"new.md": "on-its-way"}, 1)
    assert files["snapshot_time"] == open_["snapshot_time"] == "2027-01-10T09:00:00Z"
    assert rows(open_) == {"new.md": "on-its-way"}
    assert (open_["total"], open_["not_waiting"]) == (1, 0)


def test_a_proposal_that_a_sync_did_not_leave_in_the_vault_is_not_waiting(lists, vault):
    filed(vault, "open.md", SYNCED - 7200, trees=("outbox", "snapshot"))
    filed(vault, "withdrawn.md", SYNCED - 7200)
    files, open_ = lists()
    assert (files["entries"], files["total"]) == (["open.md"], 1)
    assert files["outbox_only"] == {"withdrawn.md": "not-waiting"}
    assert rows(open_) == {"open.md": ""}
    assert (open_["total"], open_["truncated"], open_["not_waiting"]) == (1, False, 1)
    err, got = tool(lists.srv, "read_vault_file", {"path": "proposed/withdrawn.md"})
    assert not err and "withdrawn" in got["content"]


def test_a_proposal_in_both_places_has_no_mark(lists, vault):
    filed(vault, "both.md", SYNCED - 7200, trees=("outbox", "snapshot"))
    filed(vault, "vault.md", SYNCED - 7200, trees=("snapshot",))
    files, open_ = lists()
    assert files["entries"] == ["vault.md", "both.md"]
    assert (files["outbox_only"], files["outbox_only_total"]) == ({}, 0)
    assert rows(open_) == {"vault.md": "", "both.md": ""} and open_["not_waiting"] == 0


@pytest.mark.parametrize(
    ("written", "mark"),
    [
        (SYNCED + 5, "on-its-way"),
        (SYNCED, "on-its-way"),
        (SYNCED - 5, "on-its-way"),  # the sync may have begun before the note was written
        (SYNCED - RUN, "on-its-way"),
        (SYNCED - RUN - 1, "not-waiting"),
    ],
)
def test_a_sync_run_and_two_clocks_are_allowed_for(lists, vault, written, mark):
    (vault / "snapshot" / "proposed").mkdir()
    filed(vault, "note.md", written)
    files, open_ = lists()
    assert files["outbox_only"] == {"note.md": mark}
    assert rows(open_) == ({} if mark == "not-waiting" else {"note.md": mark})


def test_a_snapshot_time_a_few_seconds_ahead_is_a_clock_not_an_error(lists, vault):
    (vault / "snapshot" / "proposed").mkdir()
    filed(vault, "note.md", SYNCED - 7200)
    assert lists(NOW.timestamp() + 5)[0]["outbox_only"] == {"note.md": "not-waiting"}


@pytest.mark.parametrize("synced", [0, NOW.timestamp() + RUN + 60, SYNCED - 86400])
def test_without_a_known_snapshot_time_the_server_says_so(lists, vault, synced):
    """Not set, ahead of the clock, or older than a note that the vault already holds."""
    filed(vault, "held.md", SYNCED - 3600, trees=("outbox", "snapshot"))
    filed(vault, "note.md", SYNCED - 7200)
    files, open_ = lists(synced)
    assert files["entries"] == ["held.md"]
    assert files["outbox_only"] == {"note.md": "unknown"} and files["snapshot_time"] is None
    assert rows(open_) == {"held.md": "", "note.md": "unknown"}
    assert open_["not_waiting"] == 0 and open_["snapshot_time"] is None


def test_a_snapshot_time_that_was_never_set_is_unknown_by_itself(lists, vault):
    (vault / "snapshot" / "proposed").mkdir()
    filed(vault, "note.md", SYNCED)
    files, _ = lists(0)
    assert files["outbox_only"] == {"note.md": "unknown"} and files["snapshot_time"] is None


def test_a_snapshot_without_the_folder_says_nothing_about_a_proposal(lists, vault):
    filed(vault, "note.md", SYNCED - 7200)
    files, open_ = lists()
    assert files["entries"] == [] and files["outbox_only"] == {"note.md": "unknown"}
    assert rows(open_) == {"note.md": "unknown"}


def test_the_marks_follow_order_and_limit_and_have_their_fields(lists, vault):
    (vault / "snapshot" / "proposed").mkdir()
    for n in ("x.md", "y.md", "z.md"):
        filed(vault, n, SYNCED + 60)
    files, _ = lists(limit=2, fields=["title"])
    assert set(files["outbox_only"]) == {"z.md", "y.md"} and files["outbox_only_total"] == 3
    assert files["fields"] == {"z.md": {"title": "z"}, "y.md": {"title": "y"}}
    assert set(lists(limit=2, order="name")[0]["outbox_only"]) == {"x.md", "y.md"}


def test_what_may_still_arrive_is_not_cut_off_behind_the_settled_ones(lists, vault):
    (vault / "snapshot" / "proposed").mkdir()
    for n in ("p.md", "q.md", "r.md"):
        filed(vault, n, SYNCED - 7200)
    filed(vault, "s.md", SYNCED + 60)
    for order in ("name", "newest"):
        files, _ = lists(limit=2, order=order)
        assert files["outbox_only"]["s.md"] == "on-its-way" and files["outbox_only_total"] == 4


def test_only_a_lane_that_files_proposals_hears_of_the_outbox(tmp_path, vault):
    filed(vault, "note.md", SYNCED + 60)
    proposal(vault, "open.md")
    lane = {"writable": ["agents/findings/example/"], "readable": ["proposed/"]}
    caller = {"user": USERS[ME], "agent": "example", "lanes": {"real": lane}}
    srv = Srv(*make_vault(tmp_path, vault, callers=[caller]))
    try:
        got = tool(srv, "list_vault_files", {"prefix": "proposed/"})[1]
        assert got["entries"] == ["open.md"] and "outbox_only" not in got
        got = tool(srv, "list_vault_files", {"prefix": "agents/findings/example/"})[1]
        assert "outbox_only" not in got and "snapshot_time" not in got
    finally:
        srv.close()


REVIEWED = '---\nlast_review: "2026-01-01T00:00:00Z"\n---\n'


def test_a_review_stamp_is_the_time_read_up_to_and_says_what_is_left(vault, served):
    srv = state_served(served)
    first = put_state(srv, REVIEWED, "", path=DOSSIER)
    got = append(
        srv,
        "## Update\nread 40 rows",
        first[1]["revision"],
        stamp_fields=["last_review"],
        read_until="2026-01-03T12:30:00.5+02:00",
        rows_left=173,
    )
    assert got[0] is False, got
    content = whole(srv)["content"]
    assert 'last_review: "2026-01-03T10:30:00Z"' in content
    assert content.endswith(
        "Read up to 2026-01-03T10:30:00Z: 173 matching rows after that NOT read.\n"
    )


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        ({}, "needs read_until"),
        ({"read_until": "2026-01-03T00:00:00Z"}, "needs read_until"),
        ({"read_until": "2026-01-03T00:00:00Z", "rows_left": -1}, "needs read_until"),
        ({"read_until": "2026-01-03", "rows_left": 0}, "Z or an offset"),
        ({"read_until": "2026-01-03T00:00:00", "rows_left": 0}, "Z or an offset"),
        ({"read_until": "yesterday", "rows_left": 0}, "Z or an offset"),
        ({"read_until": "0001-01-01T00:00:00+14:00", "rows_left": 0}, "Z or an offset"),
        ({"read_until": "2999-01-01T00:00:00Z", "rows_left": 0}, "in the future"),
    ],
)
def test_a_review_stamp_needs_a_true_read_up_to(vault, served, extra, needle):
    srv = state_served(served)
    first = put_state(srv, REVIEWED, "", path=DOSSIER)
    err = append(srv, "two", first[1]["revision"], stamp_fields=["last_review"], **extra)
    assert err[0] is True and needle in str(err[1]), err
    assert whole(srv)["content"] == REVIEWED


@pytest.mark.parametrize(
    "body",
    [
        "NO NEW ACTIVITY OBSERVED THIS CYCLE",
        "no new attributable activity.",
        "Status: NO-ACTIVITY",
    ],
)
def test_no_activity_is_only_said_after_a_complete_read(vault, served, body):
    srv = state_served(served)
    first = put_state(srv, REVIEWED, "", path=DOSSIER)
    ask = {"stamp_fields": ["last_review"], "read_until": "2026-01-03T00:00:00Z"}
    err = append(srv, body, first[1]["revision"], rows_left=1, **ask)
    assert err[0] is True and "may not say there was no activity" in str(err[1]), err
    assert whole(srv)["content"] == REVIEWED
    assert append(srv, body, first[1]["revision"], rows_left=0, **ask)[0] is False


def test_a_carried_statement_names_when_it_was_last_checked(vault, served):
    srv = state_served(served)
    first = put_state(srv, REVIEWED, "", path=DOSSIER)
    today = f"{NOW:%Y-%m-%d}"
    ask = {"stamp_fields": ["last_review"], **READ_ALL}
    for line in (
        "- M7: no exposure on our inventory",
        "- M5 tools: unchanged.",
        f"- the set is carried (last checked {today})",
    ):
        err = append(srv, f"## Update\n{line}", first[1]["revision"], **ask)
        assert err[0] is True and "last checked" in str(err[1]), (line, err)
    assert whole(srv)["content"] == REVIEWED
    both = append(srv, "- a unchanged\n- b is carried", first[1]["revision"], **ask)
    assert "a unchanged" in str(both[1]) and "b is carried" in str(both[1]), both
    body = "\n".join(
        (
            "- M7: no exposure on our inventory (last checked 2026-01-01)",
            "- M5: unchanged, last checked on 2026-01-01T10:00Z",
            "- the group carried out phishing",
            "- M7: named gap, no exposure data",
            "- the indicator: not on our inventory (scope_check, confirmed today)",
        )
    )
    assert append(srv, body, first[1]["revision"], **ask)[0] is False


def test_a_long_run_of_hyphens_does_not_stall_the_activity_check():
    assert notevault_mcp._NO_ACTIVITY.search("no " + "-" * 60_000) is None


def test_read_until_without_a_stamp_is_refused(vault, served):
    srv = state_served(served)
    err = append(srv, "one", "", **READ_ALL)
    assert err[0] is True and "go with stamp_fields" in str(err[1])


def test_a_path_outside_the_scope_is_answered_with_the_scope_alone(vault, served):
    (vault / "snapshot" / "secret.md").write_text("x\n")
    (vault / "snapshot" / "elsewhere").mkdir()
    srv = served()
    said = (
        "path is outside this caller's scope; you may read: agents/findings/example/, proposed/, "
        "human/priorities.md, human/approved/"
    )
    for name, args in (
        ("read_vault_file", {}),
        ("read_vault_file", {"unit": "lines"}),
        ("md_find", {"pattern": "x"}),
    ):
        for path in ("secret.md", "no-such.md"):  # one is there, one is not: the same text
            assert tool(srv, name, {"path": path, **args}) == (True, said), (name, path)
    listed = (
        "prefix is outside this caller's scope; you may list: agents/findings/example/, "
        "proposed/, human/approved/"
    )
    for prefix in ("elsewhere/", "no-such/"):
        assert tool(srv, "list_vault_files", {"prefix": prefix}) == (True, listed), prefix
    # the other lane's answer names its own entries only
    err, text = tool(srv, "read_vault_file", {"path": "proposed/x.md"}, path="/mcp-shadow")
    assert err and text.endswith(
        "you may read: agents/findings/example-shadow/, human/priorities.md"
    )


def test_a_missing_proposed_folder_lists_as_empty_with_the_snapshot_time(vault, served):
    srv = served()
    os.utime(vault / "snapshot", (NOW.timestamp() - 3600,) * 2)
    for _ in ("missing", "empty"):
        err, out = tool(srv, "list_vault_files", {"prefix": "proposed/"})
        assert not err and (out["entries"], out["total"]) == ([], 0), out
        assert out["snapshot_time"] == "2027-01-10T08:30:15Z"
        (vault / "snapshot" / "proposed").mkdir(exist_ok=True)
        os.utime(vault / "snapshot", (NOW.timestamp() - 3600,) * 2)


def test_a_missing_proposed_folder_stays_an_error_without_a_snapshot_time(vault, served):
    srv = served()
    os.utime(vault / "snapshot", (0, 0))
    err, text = tool(srv, "list_vault_files", {"prefix": "proposed/"})
    assert err and text == "not found, and the time of the snapshot is not known"
    (vault / "snapshot").rename(vault / "gone")
    err, text = tool(srv, "list_vault_files", {"prefix": "proposed/"})
    assert err and "not available" in text


def test_a_reader_of_proposed_gets_the_snapshot_time_too(tmp_path, vault, served):
    doc = copy.deepcopy(DOC)
    doc["callers"][0]["lanes"]["real"] = {"writable": [], "readable": ["proposed/"]}
    os.utime(vault / "snapshot", (NOW.timestamp() - 3600,) * 2)
    srv = served(callers=doc["callers"])
    err, out = tool(srv, "list_vault_files", {"prefix": "proposed/"})
    assert not err and out["total"] == 0 and out["snapshot_time"] == "2027-01-10T08:30:15Z"
    assert "outbox_only" not in out


# ---------------------------------------------------------------- a record file: one place, one shape

TALLY = "agents/state/keeper/tally.jsonl"
SHAPE = {
    "day": {"type": "date"},
    "seen": {"type": "integer", "min": 0, "max": 50},
    "verdict": {"type": "choice", "one_of": ["confirmed", "undecided"]},
    "judged_by": {"type": "choice", "one_of": ["somebody-else", "myself"]},
    "evidence": {"type": "text", "max": 40, "nullable": True, "about": "where it can be read"},
}
RULES = [
    {"id": "own-word", "when": {"field": "judged_by", "in": ["myself"]},
     "require": {"field": "verdict", "not_in": ["confirmed"]}},
    {"id": "evidence", "when": {"field": "verdict", "in": ["confirmed"]},
     "require": {"field": "evidence", "not_null": True}},
]  # fmt: skip
ROW = {"day": "2027-01-09", "seen": 3, "verdict": "confirmed", "judged_by": "somebody-else",
       "evidence": "case 12"}  # fmt: skip


def tally(**over):
    return {"path": TALLY, "max_bytes": 1024, "fields": SHAPE, "rules": RULES, **over}


def tallied(**lane):
    """One agent with a record file in its real lane, one that shares its server."""
    real = {
        "findings_prefix": "agents/findings/keeper/",
        "writable": ["agents/findings/keeper/", TALLY],
        "readable": ["agents/state/keeper/inventory.json"],
        "record_file": tally(),
        **lane,
    }
    trial = {
        "findings_prefix": "agents/findings/keeper-shadow/",
        "writable": ["agents/findings/keeper-shadow/"],
    }
    peer = {"writable": ["agents/state/peer/"], "readable": [TALLY], "state_files": True}
    return [
        {"user": "agent-user", "agent": "keeper", "lanes": {"real": real, "shadow": trial}},
        {"user": "stranger", "agent": "peer", "lanes": {"real": peer}},
    ]


def add(srv, *rows, path="/mcp"):
    return tool(srv, "append_records", {"records": list(rows)}, path=path)


def refusal(answer):
    """Why the records were not taken: an ordinary answer, not an error of the tool."""
    err, w = answer
    assert not err and w["written"] is False and w["added"] == 0 and w["path"] == TALLY
    return "\n".join(w["refused"])


def added_to(vault, path=TALLY):
    """What the records in the outbox add, in their order."""
    return "".join(json.loads(r.read_text())["added"] for r in records(vault, path))


def lines_of(vault, path=TALLY):
    return [json.loads(x) for x in added_to(vault, path).splitlines()]


def test_a_record_is_added_with_the_servers_time_and_name(vault, served):
    srv = served(callers=tallied())
    err, w = add(srv, ROW)
    assert not err and (w["path"], w["added"], w["total"], w["seq"]) == (TALLY, 1, 1, 1)
    assert lines_of(vault) == [{"written_at": "2027-01-10T09:30:15Z", "agent": "keeper", **ROW}]
    err, w = add(srv, {**ROW, "seen": 0}, {**ROW, "verdict": "undecided", "evidence": None})
    assert not err and (w["added"], w["total"], w["seq"]) == (2, 3, 2)
    assert w["bytes_left"] == 1024 - len(added_to(vault))
    assert [r["seen"] for r in lines_of(vault)] == [3, 0, 3]
    second = json.loads(records(vault, TALLY)[-1].read_text())  # only what it adds, no whole file
    assert set(second) == {"format", "path", "agent", "lane", "seq", "added", "revision", "written"}
    assert second["format"] == "hnx-vault-records/1" and second["added"].count("\n") == 2
    assert second["revision"] == sha(second["added"])
    _e, r = tool(srv, "read_vault_file", {"path": TALLY, "unit": "lines"})
    assert r["total_lines"] == 3 and r["content"] == added_to(vault)


def shown(srv, path=TALLY):
    err, r = tool(srv, "read_vault_file", {"path": path})
    return "" if err else r["content"]


def an_hour_later(vault):
    """The records were written an hour ago and the snapshot is of now."""
    for r in records(vault, TALLY):
        r.write_text(r.read_text().replace("2027-01-10T09:30:15Z", "2027-01-10T08:30:15Z"))
        doc = json.loads(r.read_text())
        r.write_text(json.dumps({**doc, "revision": sha(doc["added"])}))
    at(vault / "snapshot", NOW.timestamp())


def test_what_is_on_its_way_stands_after_what_the_snapshot_holds(vault, served):
    """A person may change the file at any moment: no update waits for the text it was made on."""
    srv = served(callers=tallied())
    at(vault / "snapshot", NOW.timestamp())
    for n in (1, 2):
        assert not add(srv, {**ROW, "seen": n})[0]
    one, two = (json.loads(r.read_text())["added"] for r in records(vault, TALLY))
    put(vault, TALLY, one)  # the first arrived
    assert shown(srv) == one + two
    put(vault, TALLY, "marked by hand\n" + one)
    assert shown(srv) == "marked by hand\n" + one + two
    put(vault, TALLY, one + two)
    assert shown(srv) == one + two
    # arrived long ago, and somebody took a line out or changed one: that is the file now
    an_hour_later(vault)
    for text in (one, two.replace("confirmed", "gone"), "a word\n"):
        put(vault, TALLY, text)
        assert shown(srv) == text
    (vault / "snapshot" / TALLY).unlink()
    assert shown(srv) == ""
    assert add(srv, ROW)[1]["total"] == 1  # and it starts again


def test_a_full_file_that_a_person_empties_takes_records_again(vault, served):
    srv = served(callers=tallied())
    while add(srv, ROW)[1]["written"]:
        pass
    put(vault, TALLY, "")
    an_hour_later(vault)
    err, w = add(srv, ROW)
    assert not err and w["written"] and w["total"] == 1


def test_a_sync_that_stands_still_is_said_for_records_too(vault, served, monkeypatch):
    monkeypatch.setattr(notevault_mcp, "_STATE_BACKLOG", 2)
    srv = served(callers=tallied())
    at(vault / "snapshot", NOW.timestamp())
    for n in (1, 2):
        assert not add(srv, {**ROW, "seen": n})[0]
    err, text = add(srv, {**ROW, "seen": 3})
    assert err and "sync is behind" in text
    put(vault, TALLY, added_to(vault))
    for n in (3, 4):
        assert not add(srv, {**ROW, "seen": n})[0]
    assert [r.name[:6] for r in records(vault, TALLY)] == ["000002", "000003", "000004"]


def test_records_go_after_what_the_snapshot_holds(vault, served):
    put(vault, TALLY, '{"written_at": "2027-01-01T00:00:00Z"}')  # no newline at its end
    srv = served(callers=tallied())
    err, w = add(srv, ROW)
    assert not err and w["total"] == 2 and len(lines_of(vault)) == 1
    assert shown(srv) == '{"written_at": "2027-01-01T00:00:00Z"}\n' + added_to(vault)


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ({"seen": 51}, "`seen` is a whole number from 0 to 50"),
        ({"seen": -1}, "`seen` is a whole number"),
        ({"seen": True}, "`seen` is a whole number"),
        ({"seen": 1.5}, "`seen` is a whole number"),
        ({"seen": None}, "`seen` is a whole number"),
        ({"day": "yesterday"}, "`day` is a date"),
        ({"day": "2027-02-30"}, "`day` is a date"),
        ({"day": "2027-01-11"}, "`day` is a date"),  # after today
        ({"verdict": "sure"}, "`verdict` is one of confirmed, undecided"),
        ({"evidence": "x" * 41}, "`evidence` is one line of at most 40 characters"),
        ({"evidence": "two\nlines"}, "`evidence` is one line"),
        ({"evidence": "x\uffff"}, "`evidence` is one line"),  # YAML knows no such character
        ({"evidence": "  "}, "`evidence` is one line"),
        ({"evidence": None}, "evidence needs a value when verdict is confirmed"),
        ({"judged_by": "myself"}, "verdict is none of confirmed when judged_by is myself"),
        ({"level": 12}, "`level` is not a field of a record"),
        ({"agent": "peer"}, "`agent` is not a field of a record"),
        ({"written_at": "2020-01-01T00:00:00Z"}, "`written_at` is not a field of a record"),
    ],
)
def test_a_record_of_another_shape_is_refused_and_nothing_is_written(vault, served, change, needle):
    srv = served(callers=tallied())
    text = refusal(add(srv, ROW, {**ROW, **change}))
    assert "record 2" in text and needle in text and "record 1" not in text
    assert records(vault, TALLY) == []


def test_a_record_that_misses_a_field_or_is_none_is_refused(vault, served):
    srv = served(callers=tallied())
    assert "`seen` is missing" in refusal(add(srv, {k: v for k, v in ROW.items() if k != "seen"}))
    for bad in ([], [5], ["x"], [None], [[ROW]], [ROW] * (notevault_mcp.record_file.PER_CALL + 1)):
        assert refusal(tool(srv, "append_records", {"records": bad})), bad
    for bad in (None, ROW, "x", 3):
        assert refusal(tool(srv, "append_records", {"records": bad})), bad
    assert refusal(tool(srv, "append_records", {}))
    assert "and 32 more" in refusal(add(srv, *[{}] * 8))  # 5 fields each, 8 of 40 are named
    assert records(vault, TALLY) == []


def test_a_full_record_file_says_so_and_keeps_what_it_has(vault, served):
    srv = served(callers=tallied())
    while (last := add(srv, ROW))[1]["written"]:
        kept = lines_of(vault)
    assert "the file is full" in refusal(last)
    assert lines_of(vault) == kept and len(kept) > 3
    assert len(added_to(vault)) <= 1024


def test_the_caller_cannot_name_a_place(vault, served):
    srv = served(callers=tallied())
    for extra in (
        {"path": "agents/state/keeper/inventory.json"},
        {"path": TALLY},
        {"expected_revision": ""},
    ):
        err, text = tool(srv, "append_records", {"records": [ROW], **extra})
        assert err and "not this tool's" in text
    assert not (vault / "outbox" / ".state").exists()


def test_only_the_lane_that_has_a_record_file_has_the_tool(vault, served):
    mine, other = served(callers=tallied()), served(uid=OTHER, callers=tallied())
    shadow = {"paths": {"/mcp": "real", "/mcp-shadow": "shadow"}}

    def names(srv, path="/mcp"):
        return {t["name"] for t in rpc(srv, "tools/list", path=path)["result"]["tools"]}

    assert "append_records" in names(mine)
    assert not {"write_state_file", "append_state_file", "write_proposal"} & names(mine)
    assert "append_records" not in names(other)
    assert "append_records" not in names(served(callers=tallied(), **shadow), "/mcp-shadow")
    call = {"name": "append_records", "arguments": {"records": [ROW]}}
    assert rpc(other, "tools/call", call)["error"]["message"] == "unknown tool"
    s, v = make_vault(vault.parent, vault, callers=tallied())
    for caller, lane in (("keeper", "shadow"), ("peer", "real")):
        have = next(c for c in s.callers if c.agent == caller).lanes[lane]
        with pytest.raises(ToolError, match="no record file"):
            v.append_records(notevault_mcp.Scope(caller, lane, have), {"records": [ROW]})
    # the other agent reads the file and has no way to write it
    put(vault, TALLY, '{"a": 1}\n')
    assert not tool(other, "read_vault_file", {"path": TALLY})[0]
    for write in ("write_state_file", "append_state_file"):
        assert tool(other, write, {"path": TALLY, "body": "x", "expected_revision": ""})[0]
    assert records(vault, TALLY) == []


def test_the_state_tools_never_touch_a_record_file(vault, served):
    srv = served(
        callers=tallied(
            state_files=True, writable=["agents/findings/keeper/", "agents/state/keeper/", TALLY]
        )
    )
    assert not add(srv, ROW)[0]
    rev = tool(srv, "read_vault_file", {"path": TALLY})[1]["revision"]
    for write in ("write_state_file", "append_state_file"):
        err, text = tool(srv, write, {"path": TALLY, "body": "x", "expected_revision": rev})
        assert err and "append_records" in text
    assert len(records(vault, TALLY)) == 1
    assert not put_state(srv, "x\n", "")[0]  # its other state files are as before


def test_the_tool_tells_the_shape(vault, served):
    listed = rpc(served(callers=tallied()), "tools/list")["result"]["tools"]
    t = next(t for t in listed if t["name"] == "append_records")
    assert t["annotations"]["readOnlyHint"] is False
    row = t["inputSchema"]["properties"]["records"]["items"]
    assert row["additionalProperties"] is False and row["required"] == list(SHAPE)
    assert row["properties"]["seen"] == {"type": "integer", "minimum": 0, "maximum": 50}
    assert row["properties"]["evidence"]["type"] == ["string", "null"]
    assert row["properties"]["evidence"]["description"] == "where it can be read"
    for text in (TALLY, "evidence needs a value when verdict is confirmed", "1024 bytes"):
        assert text in t["description"]


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        ({"path": "agents/state/keeper/other.jsonl"}, "listed in writable"),
        ({"path": "agents/state/keeper/"}, "listed in writable"),
        ({"path": "agents/findings/keeper/tally.md"}, "ends .jsonl, .yml or .yaml"),
        ({"path": "agents/findings/keeper/tally"}, "ends .jsonl, .yml or .yaml"),
        ({"path": "agents/findings/keeper/2027/tally.yml"}, "not among findings"),
        ({"path": "agents/findings/keeper-shadow/tally.yml"}, "not among findings"),
        ({"path": "agents/findings/peer/tally.yml"}, "not among findings"),
        ({"path": "agents/findings/tally.yml"}, "not among findings"),
        ({"path": "proposed/tally.jsonl"}, "not among findings"),
        ({"path": "human/tally.jsonl"}, "human/"),
        ({"path": "agents/state/" + "/".join(["a" * 60] * 4)}, "too long"),
        ({"path": None}, "entry is a non-empty string"),
        ({"max_bytes": 100}, "max_bytes"),
        ({"max_bytes": 1 << 20}, "max_bytes"),
        ({"max_bytes": True}, "max_bytes"),
        ({"fields": {}}, "fields"),
        ({"fields": {"Bad Name": {"type": "date"}}}, "field name"),
        ({"fields": {"agent": {"type": "date"}}}, "the server sets agent"),
        ({"fields": {"written_at": {"type": "date"}}}, "the server sets written_at"),
        ({"fields": {"a": {"type": "blob"}}}, "type is one of"),
        ({"fields": {"a": "date"}}, "type is one of"),
        ({"fields": {"a": {"type": "date", "max": 3}}}, "unknown"),
        ({"fields": {"a": {"type": "integer"}}}, "min and max"),
        ({"fields": {"a": {"type": "integer", "min": 5, "max": 1}}}, "min and max"),
        ({"fields": {"a": {"type": "text"}}}, "max is"),
        ({"fields": {"a": {"type": "text", "max": 100000}}}, "max is"),
        ({"fields": {"a": {"type": "choice", "one_of": []}}}, "one_of is"),
        ({"fields": {"a": {"type": "choice", "one_of": [1]}}}, "one_of is"),
        ({"fields": {"a": {"type": "date", "nullable": "yes"}}}, "nullable is"),
        ({"fields": {"a": {"type": "date", "about": 5}}}, "about is"),
        ({"rules": "none"}, "rules is a list"),
        (
            {"rules": [{"id": "x", "require": {"field": "nope", "not_null": True}}]},
            "names no field",
        ),
        ({"rules": [{"id": "x", "iff_null": ["day", "nope"]}]}, "names no field"),
        ({"rules": [{"id": "x"}]}, "require or iff_null"),
        ({"bogus": 1}, "record_file is"),
    ],
)
def test_record_file_settings_refusals(tmp_path, change, needle):
    spec = tally(**change)
    lane = {"record_file": spec}
    if needle not in ("listed in writable", "entry is a non-empty string"):
        lane["writable"] = ["agents/findings/keeper/", spec["path"]]
    doc = {**copy.deepcopy(DOC), "callers": tallied(**lane)}
    with pytest.raises(SettingsError, match=re.escape(needle)):
        load_settings(write_settings(tmp_path, doc))


BESIDE = "agents/findings/keeper/tally.yml"  # a record file among the lane's own findings


def beside(**lane):
    folder = "agents/findings/keeper/"
    return tallied(**{"writable": [folder, BESIDE], "readable": ["agents/findings/"],
                      "record_file": tally(path=BESIDE), **lane})  # fmt: skip


def test_a_record_file_may_be_the_one_named_file_in_the_lanes_own_findings_folder(vault, served):
    srv = served(callers=beside())
    odd = 'caf\u00e9 \U0001f600 "a: b" # {x}'
    assert not add(srv, ROW)[0]
    assert not add(srv, {**ROW, "verdict": "undecided", "evidence": odd})[0]
    text = added_to(vault, BESIDE)
    rows = yaml.safe_load(text)  # by its name it is YAML: a list, one record a line
    assert [r["evidence"] for r in rows] == ["case 12", odd]
    assert rows[0] == {"written_at": "2027-01-10T09:30:15Z", "agent": "keeper", **ROW}
    assert len(text.splitlines()) == 2
    # what looks for a run's finding in the outbox sees none
    folder = vault / "outbox" / "agents" / "findings" / "keeper"
    assert not folder.exists() or not list(folder.iterdir())


@pytest.mark.parametrize("name", ["other.yml", "tally.yaml", "2027-01-10-x.md", "tally.yml.md"])
def test_every_other_file_of_the_findings_folder_stays_create_only(vault, served, name):
    srv = served(callers=beside(state_files=True))
    for path in (f"agents/findings/keeper/{name}", BESIDE):
        for write in ("write_state_file", "append_state_file"):
            err, _ = tool(srv, write, {"path": path, "body": "x", "expected_revision": ""})
            assert err, (write, path)
    assert not (vault / "outbox" / ".state").exists()


def test_a_record_file_is_not_listed_as_a_finding(vault, served):
    """By name it would stand before every dated note, as the newest."""
    for day in ("08", "09"):
        put(vault, f"agents/findings/keeper/2027-01-{day}-0900-keeper.md", "---\ntitle: t\n---\n")
    mine = served(callers=beside())
    ask = {"prefix": "agents/findings/keeper/", "limit": 1, "fields": ["title"]}
    callers = beside()
    callers[1]["lanes"]["real"]["readable"] = ["agents/findings/"]
    other = served(uid=OTHER, callers=callers)
    assert not add(mine, ROW)[0]
    _e, w = tool(mine, "list_vault_files", ask)  # not in the snapshot yet: only its writer sees it
    assert w["record_files"] == ["tally.yml"] and w["total"] == 2
    assert "record_files" not in tool(other, "list_vault_files", ask)[1]
    put(vault, BESIDE, added_to(vault, BESIDE))
    for srv in (mine, other):
        err, w = tool(srv, "list_vault_files", ask)
        assert not err and w["entries"] == ["2027-01-09-0900-keeper.md"]
        assert (w["total"], w["truncated"], w["record_files"]) == (2, True, ["tally.yml"])
        assert list(w["fields"]) == w["entries"]
        assert tool(srv, "read_vault_file", {"path": BESIDE})[1]["content"].startswith("- {")


@pytest.mark.parametrize("entry", ["agents/state/keeper/", TALLY, "agents/state/"])
def test_a_record_file_has_one_writer(tmp_path, entry):
    callers = tallied()
    callers[1]["lanes"]["real"]["writable"].append(entry)
    with pytest.raises(SettingsError, match=r"only .*keeper.* may write"):
        load_settings(write_settings(tmp_path, {**copy.deepcopy(DOC), "callers": callers}))
    callers = tallied()
    callers[0]["lanes"]["shadow"]["writable"].append(entry)
    with pytest.raises(SettingsError, match=r"only .*keeper.* may write"):
        load_settings(write_settings(tmp_path, {**copy.deepcopy(DOC), "callers": callers}))


def test_racing_appends_lose_no_record(vault, served):
    srv = served(callers=tallied(record_file=tally(max_bytes=8192)))
    out = []
    threads = [
        threading.Thread(target=lambda i=i: out.append(add(srv, {**ROW, "seen": i})))
        for i in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not any(err for err, _ in out)
    assert sorted(r["seen"] for r in lines_of(vault)) == list(range(8))


def test_no_lane_has_a_record_file_by_default(tmp_path, vault):
    s, _ = make_vault(tmp_path, vault)
    for caller in s.callers:
        for lane in caller.lanes.values():
            assert lane.record_file is None and "append_records" not in notevault_mcp.tools_for(
                lane
            )


# ---------------------------------------------------------------- headings by their beginning

PREFIXED = (
    "# Log\n## Each running total\nsums\n## Each run — drive the picture ##\ndrive\n"
    "## Exact\nthe exact one\n## Exact (old)\nold\n## Two: first\na\n## Two: second\nb\n"
)


def section(srv, heading):
    return tool(srv, "md_section", {"path": PLAIN, "heading": heading})


def test_md_section_takes_the_one_heading_that_begins_with_the_text(vault, served):
    put(vault, PLAIN, PREFIXED)
    srv = served()
    err, a = section(srv, "each   RUN")
    assert not err and a["content"] == "## Each run — drive the picture ##\ndrive\n"
    assert a["heading"] == "## Each run — drive the picture ##"
    assert section(srv, "# Each run")[0] is True  # the level still pins
    assert section(srv, "Each ru")[0] is True  # the next character is a letter
    assert section(srv, "Exact")[1]["content"] == "## Exact\nthe exact one\n"
    assert section(srv, "Two") == (
        True,
        'several headings begin with that; name one in full; its headings: "Two: first", '
        '"Two: second"',
    )


def test_md_section_refusal_names_the_headings_bounded(vault, served):
    text = "".join(f"## H{i:02d} {'x' * 100}\n" for i in range(23))
    put(vault, PLAIN, "## bell\x07 and\x1b[0m\n" + text)
    err, out = section(served(), "nope")
    assert err and '"bell  and [0m", "H00 ' in out and out.endswith(" and 4 more")
    assert '"H18 ' in out and "H19" not in out
    assert "x" * 76 in out and "x" * 77 not in out  # 80 characters of each
    assert "\x07" not in out and "\x1b" not in out


def test_md_section_says_when_a_note_has_no_headings(vault, served):
    put(vault, PLAIN, "plain text\n")
    assert section(served(), "x") == (
        True,
        "heading not found (md_find searches for text); the file has no headings",
    )


# ---------------------------------------------------------------- the line of a refused call


def test_a_refused_call_leaves_one_line_with_nothing_of_the_callers(vault, served, capsys):
    canary = "canary-7f3a"
    put(vault, PLAIN, f"## {canary}\n{canary}\n")
    srv = served()
    capsys.readouterr()
    assert section(srv, f"no {canary}")[0] is True
    assert tool(srv, "read_vault_file", {"path": f"{canary}.md"})[0] is True
    assert section(srv, "no")[0] is True
    assert tool(srv, "read_vault_file", {"path": PLAIN})[0] is False  # ends well: no line
    err = capsys.readouterr().err
    got = [json.loads(ln) for ln in err.splitlines() if ln.startswith('{"event"')]
    assert [(g["server"], g["caller"], g["tool"], g["outcome"]) for g in got] == [
        (notevault_mcp.SERVER_NAME, "example", "md_section", "refused"),
        (notevault_mcp.SERVER_NAME, "example", "read_vault_file", "refused"),
        (notevault_mcp.SERVER_NAME, "example", "md_section", "refused"),
    ]
    assert canary not in "".join(ln for ln in err.splitlines() if ln.startswith("{"))
    assert all(g["at"].startswith("notevault_mcp.py:") for g in got)


def test_a_write_the_lane_does_not_offer_is_named_in_the_line(served, capsys):
    res = rpc(served(), "tools/call", {"name": "write_proposal", "arguments": {}}, "/mcp-shadow")
    assert res["error"]["message"] == "unknown tool"
    (got,) = [
        json.loads(ln) for ln in capsys.readouterr().err.splitlines() if ln.startswith('{"event"')
    ]
    assert (got["caller"], got["tool"]) == ("example", "write_proposal")


def test_the_tool_names_are_every_tool_a_lane_can_be_offered():
    offered = set()
    for state_files, verdicts in ((True, True), ("append", False)):
        lane = SimpleNamespace(
            writable=("proposed/",), state_files=state_files, verdicts=verdicts, proposals=True,
            findings_prefix="agents/findings/x/", record_file=SimpleNamespace(path="a.md", max_bytes=1, describe=str, schema=dict),
        )  # fmt: skip
        offered |= set(notevault_mcp.tools_for(lane))
    assert offered == notevault_mcp.TOOL_NAMES
