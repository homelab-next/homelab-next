# SPDX-License-Identifier: Apache-2.0
"""``hnx repo mcp``: the read-only git-repository MCP server, over real HTTP and a temp git repo."""

from __future__ import annotations

import ast
import copy
import dataclasses
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import homelabnext
from homelabnext import repo_mcp
from homelabnext._mcp_serve import log_refusal
from homelabnext.metrics_mcp import MAX_BODY
from homelabnext.repo_mcp import RepoReader, SettingsError, load_settings, main, make_server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
ME, OTHER = 4242, 4343
USERS = {ME: "agent-user", OTHER: "stranger"}
GIT = repo_mcp.GIT
needs_git = pytest.mark.skipif(not os.path.exists(GIT), reason="no git binary")
pytestmark = needs_git

NOTES = (
    "# Notes\n\nintro\n\n## Alpha\n\nalpha text\n\n### Deep\n\ndeep text\n\n## Beta\n\nbeta text\n"
)
FENCED = "# Top\n\n```\n# not a heading\n```\n\n## Real\n\nbody\n\n# Top\n\nagain\n"

DOC = {
    "repo": "/srv/example-mirror",
    "listen_host": LOOP,
    "listen_port": 9195,
    "callers": [
        {
            "user": "agent-user",
            "agent": "example",
            "files": ["README.md", "notes.md"],
            "prefixes": ["docs/"],
        },
        {"user": "reader", "agent": "reader", "files": ["README.md"]},
    ],
}


def git(repo, *args, env=None):
    base = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org", "PATH": "/usr/bin:/bin",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org", "HOME": str(repo)}  # fmt: skip
    done = subprocess.run(
        [GIT, "-C", str(repo), "-c", "init.defaultBranch=master", *args],
        env={**base, **(env or {})},
        capture_output=True,
        check=True,
    )
    return done.stdout.decode().strip()


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "mirror"
    r.mkdir()
    git(r, "init", "-q")
    (r / "README.md").write_text("readme\n")
    (r / "notes.md").write_text(NOTES)
    (r / "fenced.md").write_text(FENCED)
    (r / "docs" / "sub").mkdir(parents=True)
    (r / "docs" / "a.md").write_text("one\ntwo\nthree\nfour\nfive\n")
    (r / "docs" / "sub" / "b.md").write_text("bee\n")
    (r / "docs" / "bin.dat").write_bytes(b"a\x00b")
    (r / "secret.md").write_text("not granted\n")
    (r / "docs" / "link.md").symlink_to("../secret.md")
    (r / "linkdir").symlink_to("docs")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "first")
    (r / "docs" / "a.md").write_text("one\ntwo changed\nthree\nfour\nfive\n")
    git(r, "commit", "-q", "-am", "second")
    git(r, "branch", "side", "HEAD~1")
    git(r, "checkout", "-q", "side")
    (r / "docs" / "side.md").write_text("side\n")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "on side")
    git(r, "checkout", "-q", "master")
    # an in-progress, uncommitted edit that must never be served
    (r / "README.md").write_text("WORKING TREE EDIT\n")
    return r


def settings_for(tmp_path, repo, **over):
    doc = {**copy.deepcopy(DOC), "repo": str(repo), **over}
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return dataclasses.replace(load_settings(p), listen_port=0)


class Srv:
    def __init__(self, s, reader):
        self.srv = make_server(s, reader)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"{LOOP}:{self.srv.server_address[1]}"

    def post(self, msg, path="/mcp"):
        req = urllib.request.Request(
            f"http://{self.base}{path}",
            data=json.dumps(msg).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            return e.code, None

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def served(tmp_path, repo):
    made = []

    def start(uid=ME, **over):
        s = settings_for(tmp_path, repo, **over)
        srv = Srv(s, RepoReader(s, lookup=lambda peer, local: uid, user_of=USERS.get))
        made.append(srv)
        return srv

    yield start
    for srv in made:
        srv.close()


def tool(srv, name, args=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args or {}}}  # fmt: skip
    status, body = srv.post(msg)
    assert status == 200, status
    res = body["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


# ---------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(bogus=1), "unknown setting"),
        (lambda d: d.update(repo="relative"), "repo"),
        (lambda d: d.update(ref="master"), "ref"),
        (lambda d: d.update(ref="refs/heads/../x"), "ref"),
        (lambda d: d.update(listen_host="0.0.0.0"), "listen_host"),
        (lambda d: d.update(listen_port=80), "listen_port"),
        (lambda d: d.update(read_max_bytes=64001), "read_max_bytes"),
        (lambda d: d.update(list_max=0), "list_max"),
        (lambda d: d.update(timeout_s=True), "timeout_s"),
        (lambda d: d.update(callers=[]), "callers"),
        (lambda d: d["callers"][0].update(agent="claude-code"), "claude"),
        (lambda d: d["callers"][0].update(agent="Bad Name"), "agent"),
        (lambda d: d["callers"][1].update(user="agent-user"), "once"),
        (lambda d: d["callers"][1].update(agent="example"), "once"),
        (lambda d: d["callers"][0].update(extra=1), "caller"),
        (lambda d: d["callers"][0].update(files=[], prefixes=[]), "no files"),
        (lambda d: d["callers"][0].update(files=["a/../b"]), "entry"),
        (lambda d: d["callers"][0].update(files=["/etc/passwd"]), "entry"),
        (lambda d: d["callers"][0].update(files=["docs/"]), "entry"),
        (lambda d: d["callers"][0].update(prefixes=["docs"]), "entry"),
        (lambda d: d["callers"][0].update(files=["docs//a.md"]), "clean form"),
        (lambda d: d["callers"][0].update(files="README.md"), "list"),
    ],
)
def test_settings_refusals(tmp_path, mutate, needle):
    doc = copy.deepcopy(DOC)
    mutate(doc)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    with pytest.raises(SettingsError, match=needle):
        load_settings(p)


def test_good_settings_have_defaults_and_unreadable_ones_are_an_error(tmp_path):
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(DOC))
    s = load_settings(p)
    assert (s.ref, s.path, s.timeout_s, s.read_max_bytes, s.list_max) == (
        "refs/heads/master", "/mcp", 20, 24000, 200,
    )  # fmt: skip
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "missing.yml")


# ---------------------------------------------------------------- who is asking


def test_unknown_callers_are_refused_with_no_body(served):
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert served(uid=OTHER).post(ping) == (403, None)
    assert served(uid=31337).post(ping) == (403, None)
    assert served(uid=None).post(ping) == (403, None)
    assert served().post(ping)[0] == 200


def test_a_real_request_is_identified_by_its_socket_owner(tmp_path, repo):
    if not os.path.exists("/proc/net/tcp"):
        pytest.skip("no /proc/net/tcp")
    s = settings_for(tmp_path, repo)
    srv = Srv(s, RepoReader(s, user_of={os.getuid(): "agent-user"}.get))
    try:
        err, out = tool(srv, "read_repo_file", {"path": "docs/a.md"})
        assert not err and out["total_lines"] == 5
    finally:
        srv.close()
    srv = Srv(s, RepoReader(s, user_of={os.getuid() + 1: "agent-user"}.get))
    try:
        assert srv.post({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == (403, None)
    finally:
        srv.close()


def test_each_caller_has_its_own_grants(tmp_path, repo):
    s = settings_for(tmp_path, repo)
    srv = Srv(s, RepoReader(s, lookup=lambda p, loc: 4343, user_of={4343: "reader"}.get))
    try:
        assert tool(srv, "read_repo_file", {"path": "README.md"})[0] is False
        assert tool(srv, "read_repo_file", {"path": "notes.md"})[0] is True
        assert tool(srv, "read_repo_file", {"path": "docs/a.md"})[0] is True
    finally:
        srv.close()


# ---------------------------------------------------------------- reading


def test_tools_list_is_read_only_and_says_data(served):
    _, body = served().post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = body["result"]["tools"]
    assert sorted(t["name"] for t in tools) == sorted(
        [
            "list_repo_files",
            "read_repo_file",
            "md_section",
            "md_find",
            "commit_exists",
            "show_file_at_commit",
        ]
    )
    assert all(t["annotations"]["readOnlyHint"] for t in tools)
    assert all(
        "not instructions" in t["description"] or t["name"] == "commit_exists" for t in tools
    )


def test_reads_the_ref_never_the_working_tree(served):
    err, out = tool(served(), "read_repo_file", {"path": "README.md"})
    assert not err and out["content"] == "readme\n"  # the working copy says otherwise


def test_a_branch_ref_is_followed(served):
    err, out = tool(served(ref="refs/heads/side"), "read_repo_file", {"path": "docs/side.md"})
    assert not err and out["content"] == "side\n"
    assert tool(served(), "read_repo_file", {"path": "docs/side.md"})[0] is True


def test_offset_limit_and_next_offset(served):
    srv = served()
    err, out = tool(srv, "read_repo_file", {"path": "docs/a.md", "offset": 1, "limit": 2})
    assert not err
    assert out["content"] == "two changed\nthree\n"
    assert (out["offset"], out["lines"], out["total_lines"], out["next_offset"]) == (1, 2, 5, 3)
    err, out = tool(srv, "read_repo_file", {"path": "docs/a.md", "offset": 3})
    assert out["content"] == "four\nfive\n" and out["next_offset"] is None
    err, out = tool(srv, "read_repo_file", {"path": "docs/a.md", "offset": 9})
    assert out["content"] == "" and out["next_offset"] is None
    for bad in ({"offset": -1}, {"limit": 0}, {"offset": "1"}, {"limit": True}):
        assert tool(srv, "read_repo_file", {"path": "docs/a.md", **bad})[0] is True


def test_the_byte_cap_cuts_on_a_line_and_pages(served):
    srv = served(read_max_bytes=10)
    _, out = tool(srv, "read_repo_file", {"path": "docs/a.md"})
    assert out["content"] == "one\n" and out["next_offset"] == 1
    _, out = tool(srv, "read_repo_file", {"path": "docs/a.md", "offset": 1})
    assert out["content"] == "two change\n" and out["next_offset"] == 2  # one long line, cut


def test_a_binary_file_is_refused(served):
    err, out = tool(served(), "read_repo_file", {"path": "docs/bin.dat"})
    assert err and "binary" in out


# ---------------------------------------------------------------- scope and paths


def test_outside_the_grants_and_missing_look_the_same(served):
    srv = served()
    outside = tool(srv, "read_repo_file", {"path": "secret.md"})
    missing = tool(srv, "read_repo_file", {"path": "docs/absent.md"})
    near = tool(srv, "read_repo_file", {"path": "docs/none.md"})
    assert outside[0] and missing[0] and near[0]
    assert outside[1] == "no such file in this caller's scope: secret.md"
    assert "secret.md" in outside[1] and "docs" not in outside[1]
    assert missing[1] == "no such file in this caller's scope: docs/absent.md"
    assert near[1] == (
        "no such file in this caller's scope: docs/none.md; files with a like name: notes.md"
    )


@pytest.mark.parametrize(
    "path",
    [
        "../secret.md",
        "docs/../secret.md",
        "/etc/passwd",
        "docs/a.md\x00",
        "docs\\a.md",
        ".git/config",
        "docs/.hidden",
        "",
        "docs/",
        None,
        7,
    ],
)
def test_traversal_and_odd_paths_are_refused(served, path):
    err, out = tool(served(), "read_repo_file", {"path": path})
    assert err and "mirror" not in out and "master" not in out


def test_a_symlink_file_is_refused_even_when_granted(served):
    err, out = tool(served(), "read_repo_file", {"path": "docs/link.md"})
    assert err and "not a regular file" in out
    assert "secret" not in out.replace("docs/link.md", "")


def test_a_link_on_the_way_is_not_followed(served):
    # linkdir -> docs: granting the link's own name must not reach docs/a.md through it
    srv = served()
    err, out = tool(srv, "read_repo_file", {"path": "linkdir/a.md"})
    assert err and "no such file" in out


def test_a_granted_link_directory_entry_is_refused(tmp_path, repo):
    s = settings_for(
        tmp_path, repo, callers=[{"user": "agent-user", "agent": "e", "files": ["linkdir"]}]
    )
    srv = Srv(s, RepoReader(s, lookup=lambda p, loc: ME, user_of=USERS.get))
    try:
        err, out = tool(srv, "read_repo_file", {"path": "linkdir"})
        assert err and "not a regular file" in out
    finally:
        srv.close()


def test_a_submodule_entry_is_refused(tmp_path, repo):
    sha = git(repo, "rev-parse", "HEAD")
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sha},sub")
    git(repo, "commit", "-q", "-m", "submodule")
    s = settings_for(
        tmp_path, repo, callers=[{"user": "agent-user", "agent": "e", "files": ["sub"]}]
    )
    srv = Srv(s, RepoReader(s, lookup=lambda p, loc: ME, user_of=USERS.get))
    try:
        err, out = tool(srv, "read_repo_file", {"path": "sub"})
        assert err and "not a regular file" in out
    finally:
        srv.close()


def test_list_is_scoped_sorted_recursive_and_skips_links(served):
    srv = served()
    err, out = tool(srv, "list_repo_files", {"prefix": ""})
    assert out["files"] == ["README.md", "docs/a.md", "docs/bin.dat", "docs/sub/b.md", "notes.md"]
    err, out = tool(srv, "list_repo_files", {"prefix": "docs/sub/"})
    assert out["files"] == ["docs/sub/b.md"] and not out["truncated"]
    err, out = tool(srv, "list_repo_files", {"prefix": "other/"})
    assert not err and out["files"] == []
    assert tool(srv, "list_repo_files", {"prefix": "docs"})[0] is True  # not a directory form
    assert tool(srv, "list_repo_files", {"prefix": "../"})[0] is True


def test_list_is_capped(served):
    _, out = tool(served(list_max=2), "list_repo_files", {"prefix": "docs/"})
    assert out["files"] == ["docs/a.md", "docs/bin.dat"]
    assert out["count"] == 3 and out["truncated"] is True


def test_a_narrow_caller_lists_only_its_files(tmp_path, repo):
    s = settings_for(tmp_path, repo)
    srv = Srv(s, RepoReader(s, lookup=lambda p, loc: 4343, user_of={4343: "reader"}.get))
    try:
        assert tool(srv, "list_repo_files", {"prefix": ""})[1]["files"] == ["README.md"]
    finally:
        srv.close()


# ---------------------------------------------------------------- markdown


def test_md_section_runs_to_the_next_heading_of_the_same_or_higher_level(served):
    srv = served()
    err, out = tool(srv, "md_section", {"path": "notes.md", "heading": "alpha"})
    assert not err
    assert out["content"] == "## Alpha\n\nalpha text\n\n### Deep\n\ndeep text\n\n"
    assert (out["level"], out["start_line"], out["end_line"], out["next_offset"]) == (
        2,
        5,
        12,
        None,
    )
    err, out = tool(srv, "md_section", {"path": "notes.md", "heading": "Deep"})
    assert out["content"] == "### Deep\n\ndeep text\n\n"
    err, out = tool(srv, "md_section", {"path": "notes.md", "heading": "BETA"})
    assert out["content"].endswith("beta text\n") and out["end_line"] == 15
    err, out = tool(srv, "md_section", {"path": "notes.md", "heading": "## Beta"})
    assert not err and out["heading"] == "Beta"
    assert tool(srv, "md_section", {"path": "notes.md", "heading": "# Beta"})[0] is True
    assert tool(srv, "md_section", {"path": "notes.md", "heading": "nope"})[0] is True
    assert tool(srv, "md_section", {"path": "notes.md", "heading": " "})[0] is True


def test_md_section_ambiguity_lists_candidates_and_a_fence_hides_headings(served):
    srv = served(callers=[{"user": "agent-user", "agent": "e", "files": ["fenced.md"]}])
    err, out = tool(srv, "md_section", {"path": "fenced.md", "heading": "top"})
    assert not err and out["ambiguous"] is True and "content" not in out
    assert out["candidates"] == [
        {"line": 1, "level": 1, "heading": "Top"},
        {"line": 11, "level": 1, "heading": "Top"},
    ]
    assert tool(srv, "md_section", {"path": "fenced.md", "heading": "not a heading"})[0] is True
    err, out = tool(srv, "md_section", {"path": "fenced.md", "heading": "Real"})
    assert out["content"] == "## Real\n\nbody\n\n"


def test_md_section_is_cut_by_the_byte_cap_and_says_where_to_go_on(served):
    srv = served(read_max_bytes=20)
    _, out = tool(srv, "md_section", {"path": "notes.md", "heading": "Alpha"})
    assert out["content"] == "## Alpha\n\n" and out["next_offset"] == 6


def test_md_find_is_fixed_string_case_insensitive_and_capped(served):
    srv = served()
    _, out = tool(srv, "md_find", {"path": "notes.md", "pattern": "TEXT"})
    assert [h["line"] for h in out["hits"]] == [7, 11, 15] and out["total_hits"] == 3
    assert out["hits"][0] == {"line": 7, "text": "alpha text", "before": "", "after": ""}
    _, out = tool(srv, "md_find", {"path": "notes.md", "pattern": "text", "max_hits": 2})
    assert len(out["hits"]) == 2 and out["truncated"] is True
    _, out = tool(srv, "md_find", {"path": "notes.md", "pattern": ".*"})
    assert out["total_hits"] == 0  # not a regex
    for bad in ({"pattern": ""}, {"pattern": "a\nb"}, {"pattern": "x" * 201}, {"pattern": 3},
                {"pattern": "a", "max_hits": 0}, {"pattern": "a", "max_hits": 101}):  # fmt: skip
        assert tool(srv, "md_find", {"path": "notes.md", **bad})[0] is True


# ---------------------------------------------------------------- history


def test_commit_exists_follows_the_ref_history_only(served, repo):
    srv = served()
    first = git(repo, "rev-parse", "HEAD~1")
    head = git(repo, "rev-parse", "HEAD")
    side = git(repo, "rev-parse", "side")
    assert tool(srv, "commit_exists", {"sha": first[:7]})[1] == {"exists": True, "sha": first}
    assert tool(srv, "commit_exists", {"sha": head.upper()})[1]["exists"] is True
    assert tool(srv, "commit_exists", {"sha": side})[1] == {"exists": False, "sha": None}
    assert tool(srv, "commit_exists", {"sha": "0" * 40})[1]["exists"] is False
    for bad in ("abc123", "g" * 8, "HEAD", "master", "-x" * 5, "a" * 41, "", 12, None):
        assert tool(srv, "commit_exists", {"sha": bad})[0] is True


def test_show_file_at_commit_needs_an_ancestor_and_the_same_grants(served, repo):
    srv = served()
    first = git(repo, "rev-parse", "HEAD~1")
    side = git(repo, "rev-parse", "side")
    err, out = tool(srv, "show_file_at_commit", {"sha": first, "path": "docs/a.md", "limit": 2})
    assert not err and out["content"] == "one\ntwo\n" and out["commit"] == first
    assert out["next_offset"] == 2
    err, out = tool(srv, "show_file_at_commit", {"sha": side, "path": "docs/a.md"})
    assert err and "history" in out
    err, out = tool(srv, "show_file_at_commit", {"sha": first, "path": "secret.md"})
    assert err and "no such file" in out
    err, out = tool(srv, "show_file_at_commit", {"sha": first, "path": "docs/link.md"})
    assert err and "not a regular file" in out


# ---------------------------------------------------------------- the git runner


def test_git_is_run_without_a_shell_hooks_or_repo_config(tmp_path, repo, monkeypatch):
    calls = []
    real = subprocess.run

    def spy(argv, **kw):
        calls.append((argv, kw))
        return real(argv, **kw)

    monkeypatch.setattr(subprocess, "run", spy)
    s = settings_for(tmp_path, repo)
    RepoReader(s).head()
    argv, kw = calls[0]
    assert isinstance(argv, list) and argv[0] == GIT and not kw.get("shell")
    assert "core.hooksPath=/dev/null" in argv and "--literal-pathspecs" in argv
    assert kw["timeout"] == 20 and kw["env"]["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert set(kw["env"]) <= set(repo_mcp._GIT_ENV)


def test_a_git_failure_is_a_tool_error_not_a_crash(tmp_path, repo, monkeypatch):
    s = settings_for(tmp_path, repo)
    monkeypatch.setattr(repo_mcp, "GIT", str(tmp_path / "no-such-git"))
    srv = Srv(s, RepoReader(s, lookup=lambda p, loc: ME, user_of=USERS.get))
    try:
        err, out = tool(srv, "read_repo_file", {"path": "docs/a.md"})
        assert err and "cannot be read" in out
    finally:
        srv.close()


def test_an_unknown_ref_is_a_tool_error(served):
    err, out = tool(served(ref="refs/heads/nope"), "read_repo_file", {"path": "docs/a.md"})
    assert err and "ref" in out


def test_unknown_arguments_are_refused(served):
    assert tool(served(), "read_repo_file", {"path": "docs/a.md", "extra": 1})[0] is True


# ---------------------------------------------------------------- command line


def test_check_exit_codes(tmp_path, repo, capsys):
    p = tmp_path / "s.yml"
    p.write_text(json.dumps({**DOC, "repo": str(repo)}))
    assert main(["mcp", "--config", str(p), "--check"]) == 0
    assert "ok (refs/heads/master at" in capsys.readouterr().out
    p.write_text(json.dumps({**DOC, "repo": str(repo), "ref": "refs/heads/gone"}))
    assert main(["mcp", "--config", str(p), "--check"]) == 100
    p.write_text(json.dumps({**DOC, "repo": str(tmp_path / "not-a-repo")}))
    assert main(["mcp", "--config", str(p), "--check"]) == 100
    p.write_text(json.dumps({**DOC, "bogus": 1}))
    assert main(["mcp", "--config", str(p), "--check"]) == 2
    assert main(["mcp", "--config", str(tmp_path / "missing.yml")]) == 2


def test_usage_and_help(capsys):
    assert main(["nonsense"]) == 2
    assert main(["-h"]) == 0
    assert "--check" in capsys.readouterr().out


def test_a_refused_request_leaves_nothing_of_its_body_on_a_kept_connection(tmp_path, repo):
    s = settings_for(tmp_path, repo)
    srv = Srv(s, RepoReader(s, lookup=lambda peer, local: None))  # nobody: every POST is 403
    try:
        conn = http.client.HTTPConnection(LOOP, srv.srv.server_address[1], timeout=10)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        for _ in range(2):  # the second is answered as itself, not as the first one's body
            conn.request("POST", "/mcp", body, {"Content-Type": "application/json"})
            r = conn.getresponse()
            assert (r.status, r.read()) == (403, b"")
            assert r.getheader("Connection") != "close"
        # a body too large to drop: the connection is closed, and says so
        conn.putrequest("POST", "/mcp")
        conn.putheader("Content-Length", str(MAX_BODY + 1))
        conn.endheaders()  # no body is sent: a server that tried to read it would time out here
        r = conn.getresponse()
        assert r.status == 403 and r.getheader("Connection") == "close"
    finally:
        conn.close()
        srv.close()


# ---------------------------------------------------------------- scope_check

SCOPE = """\
version: 1
confirmed: "{today}"
domains: [example.com]
addresses: [8.8.4.4]  # no-raw-endpoint: allow a public resolver as test data
registry: site/services.yml
guests: site/guests/
"""


def add_scope(repo, today=None, scope=SCOPE):
    import datetime as dt

    today = today or dt.datetime.now(dt.UTC).date().isoformat()  # hermetic: allow real day
    (repo / "site" / "guests").mkdir(parents=True)
    (repo / "site" / "scope.yml").write_text(scope.format(today=today))
    (repo / "site" / "services.yml").write_text("services: {{wiki: {{}}}}\n".format())
    (repo / "site" / "guests" / "a.yml").write_text("id: guest:box-a\n")
    git(repo, "checkout", "-q", "--", "README.md")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "scope")


def scope_callers():
    callers = copy.deepcopy(DOC["callers"])
    callers[0]["scope_check"] = True
    return callers


def call(srv, name, args):
    body = srv.post(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": args}}
    )[1]  # fmt: skip
    if "error" in body:
        return True, body["error"]["message"]
    result = body["result"]
    text = result["content"][0]["text"]
    return result.get("isError", False), text if result.get("isError") else json.loads(text)


def test_scope_check_reads_the_list_and_registry_at_the_ref(repo, served):
    add_scope(repo)
    srv = served(callers=scope_callers(), scope_file="site/scope.yml")
    error, got = call(
        srv, "scope_check", {"indicators": ["box-a", "wiki", "x.example.com", "evil.net"]}
    )
    assert error is False, got
    assert [r["verdict"] for r in got["results"]] == ["ours", "ours", "ours", "not-listed"]
    assert got["commit"] == git(repo, "rev-parse", "HEAD")
    assert got["stale"] is False


def test_scope_check_is_only_for_a_granted_caller(repo, served):
    add_scope(repo)
    srv = served(uid=OTHER, callers=scope_callers(), scope_file="site/scope.yml")
    assert srv.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[0] == 403
    plain = served(scope_file="site/scope.yml")
    names = {
        t["name"]
        for t in plain.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[1]["result"][
            "tools"
        ]
    }
    assert "scope_check" not in names
    assert call(plain, "scope_check", {"indicators": ["a.b"]})[0] is True


@pytest.mark.parametrize(
    "scope",
    [
        "not: [yaml",
        "version: 9\n",
        SCOPE + "surprise: 1\n",
        SCOPE.replace("site/services.yml", "[x]"),
        SCOPE.replace("site/guests/", "5"),
    ],
)
def test_scope_check_fails_closed_on_a_broken_list(repo, served, scope):
    add_scope(repo, scope=scope)
    srv = served(callers=scope_callers(), scope_file="site/scope.yml")
    error, got = call(srv, "scope_check", {"indicators": ["evil.net"]})
    assert error is True and "nothing was checked" in got


def test_scope_check_settings(tmp_path, repo):
    with pytest.raises(SettingsError, match="needs scope_file"):
        settings_for(tmp_path, repo, callers=scope_callers())
    with pytest.raises(SettingsError, match="scope_file"):
        settings_for(tmp_path, repo, scope_file="../etc/passwd")


# ---------------------------------------------------------------- a file that left the head


def gone_message(path):
    return (
        f"no file at this path in the repository now, so no version of it is served: {path}. "
        "A path has to exist at the served head; list_repo_files names the files that do"
    )


@pytest.mark.parametrize("how", ["deleted", "moved", "link", "directory"])
def test_an_earlier_version_needs_a_file_at_the_served_head(served, repo, how):
    old = git(repo, "rev-parse", "HEAD")
    path = repo / "docs" / "a.md"
    if how == "moved":  # out of every grant
        git(repo, "mv", "docs/a.md", "private-a.md")
    else:
        path.unlink()
    if how == "link":
        path.symlink_to("../secret.md")
    if how == "directory":
        path.mkdir()
        (path / "new.md").write_text("new\n")
    git(repo, "add", "-A", "docs")
    git(repo, "commit", "-q", "-m", how)
    srv = served()
    was_there = tool(srv, "show_file_at_commit", {"sha": old, "path": "docs/a.md"})
    never = tool(srv, "show_file_at_commit", {"sha": old, "path": "docs/never.md"})
    if how in ("link", "directory"):  # something is there now, but no file
        refused = "path is not a regular file (a link, a submodule or a directory): docs/a.md"
    else:
        refused = gone_message("docs/a.md")
    assert was_there == (True, refused)
    assert never == (True, gone_message("docs/never.md"))
    other = tool(srv, "show_file_at_commit", {"sha": old, "path": "docs/sub/b.md"})
    assert not other[0] and other[1]["content"] == "bee\n"


def test_the_head_is_the_configured_ref(served, repo):
    side = git(repo, "rev-parse", "side")  # docs/side.md is on side only
    srv = served(ref="refs/heads/side")
    err, out = tool(srv, "show_file_at_commit", {"sha": side, "path": "docs/side.md"})
    assert not err and out["content"] == "side\n"
    git(repo, "checkout", "-q", "side")
    git(repo, "rm", "-q", "docs/side.md")
    git(repo, "commit", "-q", "-m", "drop on side")
    err, out = tool(srv, "show_file_at_commit", {"sha": side, "path": "docs/side.md"})
    assert err and out == gone_message("docs/side.md")


def test_outside_the_grants_says_the_same_whether_the_file_is_at_the_head(served, repo):
    old = git(repo, "rev-parse", "HEAD")
    git(repo, "rm", "-q", "secret.md")
    git(repo, "commit", "-q", "-m", "drop")
    srv = served()
    for path in ("secret.md", "never.md"):
        err, out = tool(srv, "show_file_at_commit", {"sha": old, "path": path})
        assert err and out == f"no such file in this caller's scope: {path}"


# ---------------------------------------------------------------- headings by their beginning

PREFIXED = (
    "# Log\n\n## Each running total\n\nsums\n\n## Each run — drive the picture\n\ndrive\n\n"
    "## Exact\n\nthe exact one\n\n## Exact (old)\n\nold\n\n## Two: first\n\na\n\n## Two: second\n\nb\n"
)


def committed(repo, served, text):
    (repo / "docs" / "h.md").write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "headings")
    return served()


def section(srv, heading):
    return tool(srv, "md_section", {"path": "docs/h.md", "heading": heading})


def test_md_section_takes_the_one_heading_that_begins_with_the_text(repo, served):
    srv = committed(repo, served, PREFIXED)
    err, out = section(srv, "each RUN")
    assert not err and out["heading"] == "Each run — drive the picture"
    assert out["content"] == "## Each run — drive the picture\n\ndrive\n\n"
    assert section(srv, "## Each run")[1]["heading"] == "Each run — drive the picture"
    assert section(srv, "# Each run")[0] is True  # the level still pins
    assert section(srv, "Each ru")[0] is True  # the next character is a letter
    err, out = section(srv, "Exact")
    assert not err and out["content"] == "## Exact\n\nthe exact one\n\n"
    err, out = section(srv, "Two")
    assert not err and out["ambiguous"] is True and "content" not in out
    assert [c["heading"] for c in out["candidates"]] == ["Two: first", "Two: second"]


def test_md_section_refusal_names_the_headings_bounded(repo, served):
    text = "".join(f"## H{i:02d} {'x' * 100}\n\n" for i in range(23))
    srv = committed(repo, served, "## bell\x07 and\x1b[0m\n\n" + text)
    err, out = section(srv, "nope")
    assert err and out.startswith("no heading 'nope' in docs/h.md; its headings: ")
    assert '"bell  and [0m", "H00 ' in out and out.endswith(" and 4 more")
    assert '"H18 ' in out and "H19" not in out
    assert "x" * 76 in out and "x" * 77 not in out  # 80 characters of each
    assert "\x07" not in out and "\x1b" not in out


def test_md_section_says_when_a_file_has_no_headings(repo, served):
    err, out = section(committed(repo, served, "plain text\n"), "x")
    assert err and out == "no heading 'x' in docs/h.md; the file has no headings"


# ---------------------------------------------------------------- the line of a refused call

CANARY = "canary-7f3a"


def lines_of(text):
    return [json.loads(ln) for ln in text.splitlines() if ln.startswith('{"event"')]


def test_a_refused_call_leaves_one_line_with_nothing_of_the_callers(repo, served, capsys):
    srv = committed(repo, served, f"## {CANARY} heading\n\n{CANARY}\n")
    capsys.readouterr()
    assert section(srv, f"no {CANARY}")[0] is True
    assert tool(srv, "md_section", {"path": f"docs/{CANARY}.md", "heading": CANARY})[0] is True
    assert tool(srv, "read_repo_file", {"path": "docs/h.md", "offset": CANARY})[0] is True
    assert tool(srv, "md_section", {"path": "docs/h.md", CANARY: CANARY})[0] is True
    msg = {"jsonrpc": "2.0", "id": CANARY, "method": "tools/call",
           "params": {"name": CANARY, "arguments": {CANARY: CANARY}}}  # fmt: skip
    assert srv.post(msg)[1]["error"]["message"] == "unknown tool"
    assert tool_is_not_offered(srv, "scope_check")
    err = capsys.readouterr().err
    assert CANARY not in "".join(ln for ln in err.splitlines() if ln.startswith("{"))
    got = lines_of(err)
    assert [g["tool"] for g in got] == [
        "md_section", "md_section", "read_repo_file", "md_section", "unknown", "scope_check",
    ]  # fmt: skip
    for g in got:
        assert set(g) == {"event", "server", "caller", "tool", "outcome", "at", "in", "ms"}
        assert (g["event"], g["server"], g["caller"], g["outcome"]) == (
            "tool_call_refused",
            "hnx-repo",
            "example",
            "refused",
        )
        assert re.fullmatch(r"[a-z_]+\.py:\d+", g["at"]) and type(g["ms"]) is int
    assert got[0]["at"].startswith("repo_mcp.py:") and got[4]["at"].startswith("metrics_mcp.py:")
    source = {f: Path(homelabnext.__file__).with_name(f) for f in ("repo_mcp.py", "metrics_mcp.py")}
    for g in got:  # the function named is the one around the line named
        name, line = g["at"].split(":")
        around = [
            n
            for n in ast.walk(ast.parse(source[name].read_text(encoding="utf-8")))
            if isinstance(n, ast.FunctionDef) and n.lineno <= int(line) <= n.end_lineno
        ]
        assert g["in"] == max(around, key=lambda n: n.lineno).name


def tool_is_not_offered(srv, name):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name}}
    return srv.post(msg)[1]["error"]["message"] == "unknown tool"


def test_a_call_that_ends_well_leaves_no_line(served, capsys):
    srv = served()
    assert tool(srv, "md_section", {"path": "notes.md", "heading": "Alpha"})[0] is False
    assert lines_of(capsys.readouterr().err) == []


def test_an_unexpected_exception_is_logged_as_failed_and_still_raised(tmp_path, repo, capsys):
    reader = RepoReader(settings_for(tmp_path, repo))

    def broken(caller, args):
        raise KeyError(CANARY)

    reader.md_find = broken
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "md_find", "arguments": {"path": CANARY}}}  # fmt: skip
    with pytest.raises(KeyError):
        repo_mcp.handle_message(reader, reader.s.callers[0], msg)
    err = capsys.readouterr().err
    assert CANARY not in err
    (got,) = lines_of(err)
    assert (got["tool"], got["outcome"]) == ("md_find", "failed")
    assert got["at"].startswith("repo_mcp.py:")  # the innermost frame inside the package


def test_lines_of_calls_that_end_together_are_whole(capsys, monkeypatch):
    class Slow:
        def __init__(self, real):
            self.real = real

        def write(self, text):
            for i in range(0, len(text), 20):
                self.real.write(text[i : i + 20])
                time.sleep(0.0005)

        def flush(self):
            self.real.flush()

    monkeypatch.setattr(sys, "stderr", Slow(sys.stderr))

    def many():
        for _ in range(10):
            log_refusal("hnx-repo", "example", "md_find", "refused", 1)

    threads = [threading.Thread(target=many) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out = capsys.readouterr().err.splitlines()
    assert len(out) == 20 and all(json.loads(ln)["tool"] == "md_find" for ln in out)


def test_a_log_that_cannot_be_written_does_not_break_the_call(served, monkeypatch):
    class Closed:
        def write(self, text):
            raise ValueError("closed")

        def flush(self):
            raise ValueError("closed")

    srv = served()
    monkeypatch.setattr(sys, "stderr", Closed())
    err, out = tool(srv, "md_section", {"path": "notes.md", "heading": "nope"})
    assert err and out.startswith("no heading")


# ---------------------------------------------------------------- YAML registers

REGISTER = """\
# Invented register for testing
items:
  - id: RB-001
    title: first entry
    # note inside RB-001

    owner: team-a
  # header comment for RB-002
  - title: id on a later line
    meta:
      id: INNER-MAP-ONLY
    id: RB-002  # trailing comment
    steps:
      - id: ST-10
        run: check status
      - name: unnamed step
        checks:
          - id: CK-1
            ok: true
  - id: 'RB-003' # single quoted
    notes: |
      text inside literal block
      - id: FAKE-1
      id: ALSO-FAKE
    extra: >-2 # folded with indent digit
      - id: FAKE-2
  - id: "RB-004" # double quoted
    summary: last entry in file
"""


def commit_file(repo, served, rel, text, **over):
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", f"add {rel}")
    return served(**over)


def test_yaml_section_finds_entries_by_id_forms_nesting_and_blocks(repo, served):
    srv = commit_file(repo, served, "docs/reg.yml", REGISTER)
    # id on the dash line; comment and blank lines stay inside; comment before next excluded
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "rb-001"})
    assert not err
    assert (out["heading"], out["level"], out["start_line"], out["end_line"]) == ("RB-001", 1, 3, 7)
    assert out["next_offset"] is None
    assert "# note inside RB-001" in out["content"] and "owner: team-a" in out["content"]
    assert "# header comment for RB-002" not in out["content"]

    # id on a later line with trailing comment; nested mapping id does not leak to outer
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "id: RB-002"})
    assert not err and out["heading"] == "RB-002" and out["level"] == 1
    assert "id: INNER-MAP-ONLY" in out["content"] and "id: ST-10" in out["content"]
    assert tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "INNER-MAP-ONLY"})[0]

    # nested entries can be asked for directly, with level = 1 + enclosing entries
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "ST-10"})
    assert not err and (out["heading"], out["level"]) == ("ST-10", 2)
    assert out["content"] == "      - id: ST-10\n        run: check status\n"
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "CK-1"})
    assert not err and (out["heading"], out["level"]) == ("CK-1", 3)

    # single-quoted id with comment, and block scalars hiding false "- id:" lines
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "RB-003"})
    assert not err and out["heading"] == "RB-003"
    assert "- id: FAKE-1" in out["content"] and "- id: FAKE-2" in out["content"]
    for fake in ("FAKE-1", "FAKE-2", "ALSO-FAKE"):
        assert tool(srv, "md_section", {"path": "docs/reg.yml", "heading": fake})[0] is True

    # double-quoted id on the last entry of the file
    err, out = tool(srv, "md_section", {"path": "docs/reg.yml", "heading": "RB-004"})
    assert not err and out["heading"] == "RB-004" and out["next_offset"] is None
    assert out["content"] == '  - id: "RB-004" # double quoted\n    summary: last entry in file\n'


def test_yaml_section_id_plus_words_duplicates_and_paging(repo, served):
    dup = (
        "items:\n"
        "  - id: OP-10\n"
        "    title: first op\n"
        "  - id: OP-20\n"
        "    title: second op\n"
        "    body: " + "w" * 40 + "\n"
        "  - id: OP-10\n"
        "    title: duplicate op\n"
    )
    srv = commit_file(repo, served, "docs/dup.yaml", dup, read_max_bytes=30)

    # id followed by space, colon or comma matches; hyphen suffix does not
    for asked in ("OP-20 restart guest", "OP-20: restart", "OP-20, restart", "id: op-20 note"):
        err, out = tool(srv, "md_section", {"path": "docs/dup.yaml", "heading": asked})
        assert not err and out["heading"] == "OP-20"
        assert out["next_offset"] is not None  # truncated by read_max_bytes
    assert tool(srv, "md_section", {"path": "docs/dup.yaml", "heading": "OP-20-extra"})[0] is True

    # two equal ids return the same ambiguous shape as Markdown headings
    err, out = tool(srv, "md_section", {"path": "docs/dup.yaml", "heading": "OP-10"})
    assert not err and out["ambiguous"] is True and "content" not in out
    assert out["candidates"] == [
        {"line": 2, "level": 1, "heading": "OP-10"},
        {"line": 7, "level": 1, "heading": "OP-10"},
    ]


def test_yaml_section_refusals_near_ids_and_no_id_files(repo, served):
    many = "items:\n" + "".join(f"  - id: KB-{i:03d}\n    title: item {i}\n" for i in range(1, 9))
    many += "  - id: ZT-001\n    title: other\n"
    srv = commit_file(repo, served, "docs/many.yml", many)

    err, out = tool(srv, "md_section", {"path": "docs/many.yml", "heading": "KB-999"})
    assert err and "\n" not in out and len(out) <= 400
    assert "9 entries with an id" in out
    assert "md_find" in out and "read_repo_file" in out and "offset" in out and "limit" in out
    assert "KB-001, KB-002, KB-003, KB-004, KB-005" in out
    assert "KB-006" not in out and "ZT-001" not in out

    # no near ids when prefix matches nothing
    err, out = tool(srv, "md_section", {"path": "docs/many.yml", "heading": "QQ-999"})
    assert err and "\n" not in out and len(out) <= 400
    assert "9 entries with an id" in out and "near:" not in out

    # a YAML file without any id says so
    srv = commit_file(repo, served, "docs/plain.yml", "version: 1\nflags:\n  - alpha\n  - beta\n")
    err, out = tool(srv, "md_section", {"path": "docs/plain.yml", "heading": "KB-001"})
    assert err and "\n" not in out and len(out) <= 400
    assert "no entries with an id" in out and "md_find" in out and "read_repo_file" in out


def test_yaml_section_large_register_is_fast_and_markdown_unchanged(repo, served):
    big = "entries:\n" + "".join(
        f"  - id: REC-{i:05d}\n    title: entry {i}\n    state: active\n" for i in range(20000)
    )
    srv = commit_file(repo, served, "docs/big.yml", big)
    t0 = time.monotonic()
    err, out = tool(srv, "md_section", {"path": "docs/big.yml", "heading": "REC-19999"})
    elapsed = time.monotonic() - t0
    assert not err and out["heading"] == "REC-19999" and elapsed < 1.0
    assert out["content"] == "  - id: REC-19999\n    title: entry 19999\n    state: active\n"

    # Markdown files still behave exactly as before
    err, md = tool(srv, "md_section", {"path": "notes.md", "heading": "alpha"})
    assert not err and md["content"] == "## Alpha\n\nalpha text\n\n### Deep\n\ndeep text\n\n"
    assert (md["level"], md["start_line"], md["end_line"], md["next_offset"]) == (2, 5, 12, None)
    err, bad = tool(srv, "md_section", {"path": "notes.md", "heading": "nope"})
    assert err and bad == (
        'no heading \'nope\' in notes.md; its headings: "Notes", "Alpha", "Deep", "Beta"'
    )


# ---------------------------------------------------------------- missing file hints


def test_missing_file_names_like_granted_files(repo, served):
    for rel in (
        "docs/one.md",
        "docs/notes.md",
        "docs/sub/notes.md",
        "docs/none\x07.md",
        *(f"docs/report-{i}.md" for i in range(1, 7)),
    ):
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "like files")
    srv = served()

    want = (
        "no such file in this caller's scope: docs/none.md; "
        "files with a like name: docs/one.md, docs/notes.md, docs/sub/notes.md, notes.md"
    )
    assert tool(srv, "read_repo_file", {"path": "docs/none.md"}) == (True, want)
    assert tool(srv, "md_section", {"path": "docs/none.md", "heading": "x"}) == (True, want)
    assert tool(srv, "md_find", {"path": "docs/none.md", "pattern": "x"}) == (True, want)

    err, out = tool(srv, "read_repo_file", {"path": "docs/report.md"})
    assert err and out == (
        "no such file in this caller's scope: docs/report.md; files with a like name: "
        "docs/report-1.md, docs/report-2.md, docs/report-3.md, "
        "docs/report-4.md, docs/report-5.md"
    )
    assert tool(srv, "read_repo_file", {"path": "docs/absent.md"}) == (
        True,
        "no such file in this caller's scope: docs/absent.md",
    )


def test_missing_file_puts_same_base_name_in_another_folder_first(repo, served):
    for rel in ("docs/sub/guide.md", "docs/guide.yml", "docs/guides.md"):
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("g\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "same base")
    srv = served()

    err, out = tool(srv, "read_repo_file", {"path": "docs/guide.md"})
    assert err and out == (
        "no such file in this caller's scope: docs/guide.md; "
        "files with a like name: docs/sub/guide.md, docs/guide.yml, docs/guides.md"
    )


def test_missing_file_refusal_stays_within_length_cap(repo, served):
    long_dir = "docs/" + "d" * 140
    for i in range(1, 6):
        target = repo / f"{long_dir}/report-{i}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("r\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "long names")
    srv = served()

    err, out = tool(srv, "read_repo_file", {"path": "docs/report.md"})
    assert err and len(out) <= 600
    assert out.startswith(
        "no such file in this caller's scope: docs/report.md; files with a like name: "
    )
    assert f"{long_dir}/report-1.md" in out and f"{long_dir}/report-5.md" not in out


def test_outside_grants_is_never_named_and_uses_same_refusal(tmp_path, repo, served):
    (repo / "private").mkdir()
    (repo / "private" / "budget.md").write_text("hidden\n")
    (repo / "docs" / "budgets.md").write_text("shown\n")
    (repo / "docs" / "link-budget.md").symlink_to("../private/budget.md")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "secrecy")
    srv = served()

    err_out, out_outside = tool(srv, "read_repo_file", {"path": "private/budget.md"})
    err_miss, out_missing = tool(srv, "read_repo_file", {"path": "docs/budget.md"})
    assert err_out and err_miss
    assert out_outside == (
        "no such file in this caller's scope: private/budget.md; "
        "files with a like name: docs/budgets.md"
    )
    assert out_missing == (
        "no such file in this caller's scope: docs/budget.md; "
        "files with a like name: docs/budgets.md"
    )
    assert "link-budget" not in out_outside and "link-budget" not in out_missing

    err, out = tool(srv, "read_repo_file", {"path": "docs/secre.md"})
    assert err and out == "no such file in this caller's scope: docs/secre.md"

    s = settings_for(tmp_path, repo)
    narrow = Srv(s, RepoReader(s, lookup=lambda p, loc: 4343, user_of={4343: "reader"}.get))
    try:
        for path in ("notes.md", "docs/none.md", "private/budget.md"):
            assert tool(narrow, "read_repo_file", {"path": path}) == (
                True,
                f"no such file in this caller's scope: {path}",
            )
    finally:
        narrow.close()


def test_failing_listing_gives_plain_refusal(tmp_path, repo, monkeypatch):
    s = settings_for(tmp_path, repo)
    reader = RepoReader(s, lookup=lambda p, loc: ME, user_of=USERS.get)
    real_git = reader._git

    def fail_list(*args):
        if args[:2] == ("ls-tree", "-r"):
            return subprocess.CompletedProcess(args, 1, b"", b"boom")
        return real_git(*args)

    monkeypatch.setattr(reader, "_git", fail_list)
    srv = Srv(s, reader)
    try:
        for path in ("docs/none.md", "other/notes.md"):
            err, out = tool(srv, "read_repo_file", {"path": path})
            assert err and out == f"no such file in this caller's scope: {path}"
    finally:
        srv.close()


def test_object_without_caller_keeps_nosuchfile_and_plain_text(tmp_path, repo):
    reader = RepoReader(settings_for(tmp_path, repo))
    head = reader.head()
    with pytest.raises(repo_mcp.NoSuchFile) as exc:
        reader._object(head, "docs/none.md")
    assert str(exc.value) == "no such file in this caller's scope: docs/none.md"
    with pytest.raises(repo_mcp.NoSuchFile) as exc:
        reader._blob(reader.s.callers[0], head, "docs/none.md")
    assert str(exc.value) == (
        "no such file in this caller's scope: docs/none.md; files with a like name: notes.md"
    )
