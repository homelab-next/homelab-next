# SPDX-License-Identifier: Apache-2.0
"""``hnx vault mcp``: the scoped notes-vault MCP server, over real HTTP to a real listener."""

from __future__ import annotations

import copy
import dataclasses
import ipaddress
import json
import os
import socket
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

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
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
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
    assert set(notevault_mcp.tools_for(s.callers[0].lanes["real"])) == {
        "read_vault_file", "list_vault_files", "write_finding", "write_proposal"}  # fmt: skip
    assert set(notevault_mcp.tools_for(s.callers[0].lanes["shadow"])) == {
        "read_vault_file", "list_vault_files", "write_finding"}  # fmt: skip
    assert set(notevault_mcp.tools_for(s.callers[1].lanes["real"])) == {
        "read_vault_file", "list_vault_files"}  # fmt: skip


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
    assert not err and out["entries"] == ["b.md", "old.md", "sub/"] and not out["truncated"]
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
    assert out["entries"] == sorted(out["entries"])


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
    assert oct((vault / "outbox" / out["path"]).stat().st_mode & 0o777) == "0o640"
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


def test_write_proposal_names_and_frontmatter(vault, served):
    srv = served()
    args = {"type": "config-change", "status": "pending", "title": "  Raise the Disk Alert -- now!! ",
            "body": "why", "severity": "medium",
            "related": ["human/approved/a.md", "/agents/findings/example/old.md"]}  # fmt: skip
    err, out = tool(srv, "write_proposal", args)
    assert not err and out == {"path": "proposed/2027-01-10-example-raise-the-disk-alert-now.md"}
    meta, body = front(vault, out["path"])
    assert list(meta) == ["type", "producer_tier", "status", "agent", "date", "time", "severity",
                          "title", "related"]  # fmt: skip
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
    good = {"type": "t", "status": "s", "title": "t", "body": "b"}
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
    err, text = tool(srv, "write_proposal", {"type": "t", "status": "s", "title": "t", "body": "b"})
    assert err and "refused" in text
    assert not list(tmp_path.glob("2027-*"))
    # a hard link in the way is not overwritten either
    (vault / "outbox" / "proposed").unlink()
    (vault / "outbox" / "proposed").mkdir()
    os.link(out, vault / "outbox" / "proposed" / "2027-01-10-example-t.md")
    p2 = tool(srv, "write_proposal", {"type": "t", "status": "s", "title": "t", "body": "b"})[1][
        "path"
    ]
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
