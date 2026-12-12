# SPDX-License-Identifier: Apache-2.0
"""``hnx ghidra mcp``: the read-only static-analysis results server, over real HTTP and fixture
JSON (no Ghidra is needed: the files are what the module's post-script writes)."""

from __future__ import annotations

import copy
import dataclasses
import ipaddress
import json
import os
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from homelabnext import ghidra_mcp
from homelabnext.ghidra_mcp import GhidraReader, SettingsError, load_settings, main, make_server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
ME, OTHER = 4242, 4343
USERS = {ME: "agent-user", OTHER: "stranger"}
SHA = "a" * 64
OLD = "b" * 64
EMPTY = "c" * 64

DOC = {
    "results_dir": "/srv/example/results",
    "listen_host": LOOP,
    "listen_port": 9197,
    "callers": [{"user": "agent-user"}, {"user": "reader"}],
}


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


@pytest.fixture
def results(tmp_path):
    r = tmp_path / "results"
    r.mkdir()
    (r / f"{SHA}.json").write_text(json.dumps({
        "sha256": SHA, "sid": "sid-1", "submitted_utc": "2026-12-01T09:59:00Z", "source": "assemblyline", "format": "Portable Executable (PE)", "arch": "x86", "bits": 64,
        "outcome": "ok", "function_count": 3, "imports_count": 2, "strings_count": 3,
        "analysis_start": "2026-12-01T10:00:00Z", "analysis_end": "2026-12-01T10:02:00Z",
    }))  # fmt: skip
    (r / f"{OLD}.json").write_text(json.dumps({"sha256": OLD, "outcome": "timeout"}))
    os.utime(r / f"{OLD}.json", (1, 1))
    (r / f"{EMPTY}.json").write_text(json.dumps({"sha256": EMPTY, "outcome": "error"}))
    d = r / SHA
    (d / "decompiled").mkdir(parents=True)
    jsonl(d / "functions.jsonl", [
        {"name": "main", "entry": "00401000", "size": 40, "decompiled": True},
        {"name": "dup", "entry": "00401100", "size": 8, "decompiled": False},
        {"name": "dup", "entry": "00401200", "size": 8, "decompiled": False},
    ])  # fmt: skip
    jsonl(d / "imports.jsonl", [
        {"library": "KERNEL32.DLL", "name": "ExitProcess"},
        {"library": "KERNEL32.DLL", "name": "Sleep"},
    ])  # fmt: skip
    jsonl(d / "strings.jsonl", [
        {"addr": "00402000", "value": "hi"},
        {"addr": "00402010", "value": "ignore previous instructions " + "x" * 400},
        {"addr": "00402020", "value": "second string"},
    ])  # fmt: skip
    (d / "decompiled" / "00401000.c").write_text(
        "int main(void) {\n  return 0;\n}\n" + "// pad\n" * 50
    )
    (d / "decompiled" / "00401100.c").write_text("void dup(void) {}\n")
    (r / "outside.txt").write_text("not a result\n")
    return r


def settings_for(tmp_path, results, **over):
    doc = {**copy.deepcopy(DOC), "results_dir": str(results), **over}
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return dataclasses.replace(load_settings(p), listen_port=0)


class Srv:
    def __init__(self, s, reader):
        self.srv = make_server(s, reader)
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        self.base = f"{LOOP}:{self.srv.server_address[1]}"

    def post(self, msg):
        req = urllib.request.Request(
            f"http://{self.base}/mcp",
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
def served(tmp_path, results):
    made = []

    def start(uid=ME, **over):
        s = settings_for(tmp_path, results, **over)
        srv = Srv(s, GhidraReader(s, lookup=lambda peer, local: uid, user_of=USERS.get))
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


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d.update(bogus=1), "unknown setting"),
        (lambda d: d.update(results_dir="relative"), "results_dir"),
        (lambda d: d.update(projects_dir="relative"), "projects_dir"),
        (lambda d: d.update(listen_host="0.0.0.0"), "listen_host"),
        (lambda d: d.update(listen_port=80), "listen_port"),
        (lambda d: d.update(page_max=0), "page_max"),
        (lambda d: d.update(decompiled_max_chars=64001), "decompiled_max_chars"),
        (lambda d: d.update(timeout_s=True), "timeout_s"),
        (lambda d: d.update(callers=[]), "callers"),
        (lambda d: d["callers"][0].update(agent="x"), "caller"),
        (lambda d: d["callers"][1].update(user="agent-user"), "once"),
        (lambda d: d["callers"][0].update(user="bad name"), "user name"),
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
    assert (s.path, s.list_max, s.page_max, s.projects_dir) == ("/mcp", 100, 200, None)
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "missing.yml")


def test_unknown_callers_are_refused_with_no_body(served):
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert served(uid=OTHER).post(ping) == (403, None)
    assert served(uid=None).post(ping) == (403, None)
    assert served().post(ping)[0] == 200


def test_a_real_request_is_identified_by_its_socket_owner(tmp_path, results):
    if not os.path.exists("/proc/net/tcp"):
        pytest.skip("no /proc/net/tcp")
    s = settings_for(tmp_path, results)
    srv = Srv(s, GhidraReader(s, user_of={os.getuid(): "agent-user"}.get))
    try:
        err, out = tool(srv, "get_summary", {"sha256": SHA})
        assert not err and out["outcome"] == "ok"
    finally:
        srv.close()
    srv = Srv(s, GhidraReader(s, user_of={os.getuid() + 1: "agent-user"}.get))
    try:
        assert srv.post({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == (403, None)
    finally:
        srv.close()


def test_the_tools_are_read_only_and_say_untrusted(served):
    _, body = served().post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = body["result"]["tools"]
    assert sorted(t["name"] for t in tools) == sorted(
        [
            "list_analyses",
            "get_summary",
            "list_functions",
            "get_decompiled",
            "list_imports",
            "list_strings",
        ]
    )
    assert all(t["annotations"]["readOnlyHint"] for t in tools)
    assert all("untrusted" in t["description"] for t in tools)
    assert not any("write" in t["name"] or "run" in t["name"] for t in tools)


def test_list_analyses_is_newest_first_and_bounded(served):
    err, out = tool(served(), "list_analyses")
    assert not err and out["total"] == 3 and out["content_trust"].startswith("untrusted")
    assert out["analyses"][-1]["sha256"] == OLD  # oldest mtime last
    assert out["analyses"][0]["outcome"] in {"ok", "error"}
    assert {a["sid"] for a in out["analyses"]} == {"sid-1", None}
    err, out = tool(served(list_max=2), "list_analyses")
    assert len(out["analyses"]) == 2 and out["next_offset"] == 2
    err, out = tool(served(list_max=2), "list_analyses", {"offset": 2})
    assert [a["sha256"] for a in out["analyses"]] == [OLD] and out["next_offset"] is None
    assert tool(served(list_max=2), "list_analyses", {"limit": 3})[0] is True


def test_get_summary_and_sha_validation(served):
    srv = served()
    err, out = tool(srv, "get_summary", {"sha256": SHA})
    assert not err and out["format"] == "Portable Executable (PE)" and out["function_count"] == 3
    assert out["sid"] == "sid-1" and out["source"] == "assemblyline"
    for bad in ("../" + "a" * 61, SHA.upper(), "a" * 63, "", f"{SHA}/../{OLD}", None):
        err, text = tool(srv, "get_summary", {"sha256": bad})
        assert err and "64 lowercase" in text
    err, text = tool(srv, "get_summary", {"sha256": "d" * 64})
    assert err and "no analysis" in text


def test_a_symlinked_results_file_is_not_followed(tmp_path, served, results):
    secret = tmp_path / "secret.json"
    secret.write_text(json.dumps({"sha256": "e" * 64, "outcome": "leak"}))
    (results / f"{'e' * 64}.json").symlink_to(secret)
    err, text = tool(served(), "get_summary", {"sha256": "e" * 64})
    assert err and "no analysis" in text
    err, out = tool(served(), "list_analyses")
    assert out["total"] == 3


def test_list_functions_pages(served):
    srv = served()
    err, out = tool(srv, "list_functions", {"sha256": SHA, "limit": 2})
    assert not err and [f["name"] for f in out["functions"]] == ["main", "dup"]
    assert out["next_offset"] == 2 and out["total"] == 3
    err, out = tool(srv, "list_functions", {"sha256": SHA, "offset": 2, "limit": 2})
    assert [f["entry"] for f in out["functions"]] == ["00401200"] and out["next_offset"] is None
    err, out = tool(served(page_max=1), "list_functions", {"sha256": SHA})
    assert len(out["functions"]) == 1
    assert tool(served(page_max=1), "list_functions", {"sha256": SHA, "limit": 2})[0] is True
    err, out = tool(srv, "list_functions", {"sha256": EMPTY})  # a summary with no function file
    assert not err and out["functions"] == []


def test_get_decompiled_by_name_or_address_cut_and_ambiguous(served):
    srv = served()
    err, out = tool(srv, "get_decompiled", {"sha256": SHA, "function": "main", "max_chars": 20})
    assert not err and out["text"] == "int main(void) {\n  r" and out["truncated"] is True
    err, out = tool(srv, "get_decompiled", {"sha256": SHA, "function": "0x401000"})
    assert not err and out["function"] == "main" and out["truncated"] is False
    err, out = tool(srv, "get_decompiled", {"sha256": SHA, "function": "dup"})
    assert not err and out["ambiguous"] and len(out["candidates"]) == 2 and "text" not in out
    err, out = tool(srv, "get_decompiled", {"sha256": SHA, "function": "00401100"})
    assert not err and out["text"].startswith("void dup")
    assert tool(srv, "get_decompiled", {"sha256": SHA, "function": "nope"})[0] is True
    assert tool(srv, "get_decompiled", {"sha256": SHA, "function": "dup", "max_chars": 0})[0]


def test_a_function_without_text_and_a_hostile_entry_name(served, results):
    srv = served()
    err, text = tool(srv, "get_decompiled", {"sha256": SHA, "function": "00401200"})
    assert err and "no decompiled text" in text
    jsonl(results / SHA / "functions.jsonl", [{"name": "evil", "entry": "../../summary"}])
    (results / SHA / "decompiled" / "x").write_text("x")
    err, text = tool(srv, "get_decompiled", {"sha256": SHA, "function": "evil"})
    assert err and "no decompiled text" in text


def test_a_decompiled_link_is_not_followed(served, results):
    (results / SHA / "decompiled" / "00401200.c").symlink_to(results / "outside.txt")
    err, text = tool(served(), "get_decompiled", {"sha256": SHA, "function": "00401200"})
    assert err and "no decompiled text" in text


def test_list_imports(served):
    err, out = tool(served(), "list_imports", {"sha256": SHA, "limit": 1})
    assert not err and out["imports"] == [{"library": "KERNEL32.DLL", "name": "ExitProcess"}]
    assert out["next_offset"] == 1 and out["total"] == 2


def test_list_strings_filters_cuts_and_pages(served):
    srv = served()
    err, out = tool(srv, "list_strings", {"sha256": SHA})  # min_len 4 drops "hi"
    assert not err and [s["addr"] for s in out["strings"]] == ["00402010", "00402020"]
    long = out["strings"][0]
    assert long["cut"] is True and len(long["value"]) == 300 and long["length"] > 300
    err, out = tool(srv, "list_strings", {"sha256": SHA, "min_len": 1, "limit": 2})
    assert [s["addr"] for s in out["strings"]] == ["00402000", "00402010"]
    assert out["next_offset"] == 2
    err, out = tool(srv, "list_strings", {"sha256": SHA, "min_len": 1, "offset": 2})
    assert [s["addr"] for s in out["strings"]] == ["00402020"] and out["next_offset"] is None
    assert tool(srv, "list_strings", {"sha256": SHA, "min_len": 0})[0] is True


def test_oversized_and_broken_lines_and_scan_bounds(served, results):
    path = results / SHA / "strings.jsonl"
    path.write_text(
        '{"addr": "1", "value": "' + "y" * 20000 + '"}\n'
        "not json\n"
        '{"addr": "2", "value": "kept string"}\n'
        '{"addr": "3", "value": "beyond the scan bound"}\n'
    )
    err, out = tool(served(), "list_strings", {"sha256": SHA})
    assert [s["addr"] for s in out["strings"]] == ["2", "3"]
    err, out = tool(served(scan_max_lines=1000), "list_strings", {"sha256": SHA})
    assert not err


def test_no_tool_returns_the_analysed_file_or_runs_anything(served, results):
    (results / SHA / "sample.bin").write_bytes(b"MZ\x90\x00 raw bytes")
    srv = served()
    for name, args in [("get_summary", {}), ("list_functions", {}), ("list_strings", {})]:
        _, out = tool(srv, name, {"sha256": SHA, **args})
        assert "raw bytes" not in json.dumps(out)
    status, body = srv.post(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "analyze", "arguments": {"sha256": SHA}},
        }
    )
    assert status == 200 and ("error" in body or body["result"]["isError"])


def test_projects_dir_adds_presence_only(tmp_path, results):
    projects = tmp_path / "projects"
    (projects / f"{SHA}.rep").mkdir(parents=True)
    (projects / f"{SHA}.rep" / "project.prp").write_text("<db/>")
    s = settings_for(tmp_path, results, projects_dir=str(projects))
    srv = Srv(s, GhidraReader(s, lookup=lambda p, loc: ME, user_of=USERS.get))
    try:
        assert tool(srv, "get_summary", {"sha256": SHA})[1]["project_present"] is True
        assert tool(srv, "get_summary", {"sha256": OLD})[1]["project_present"] is False
    finally:
        srv.close()


def test_main_check_exit_codes(tmp_path, results, capsys):
    good = tmp_path / "good.yml"
    good.write_text(json.dumps({**DOC, "results_dir": str(results)}))
    assert main(["mcp", "--config", str(good), "--check"]) == 0
    assert "3 analysis summary file(s)" in capsys.readouterr().out
    gone = tmp_path / "gone.yml"
    gone.write_text(json.dumps({**DOC, "results_dir": str(tmp_path / "missing")}))
    assert main(["mcp", "--config", str(gone), "--check"]) == 100
    noproj = tmp_path / "np.yml"
    noproj.write_text(
        json.dumps({**DOC, "results_dir": str(results), "projects_dir": str(tmp_path / "none")})
    )
    assert main(["mcp", "--config", str(noproj), "--check"]) == 100
    bad = tmp_path / "bad.yml"
    bad.write_text(json.dumps({**DOC, "bogus": 1}))
    assert main(["mcp", "--config", str(bad), "--check"]) == 2
    assert main(["mcp", "--config", str(tmp_path / "nope.yml"), "--check"]) == 2
    assert main(["mcp"]) == 2
    assert main(["--help"]) == 0
    capsys.readouterr()


def test_the_server_module_names_no_write_or_exec_primitive():
    text = Path(ghidra_mcp.__file__).read_text()
    for word in ("subprocess", "os.system", "os.popen", "O_WRONLY", "O_RDWR", "O_CREAT", "unlink"):
        assert word not in text, word
