# SPDX-License-Identifier: Apache-2.0
"""``hnx backups mcp``: the read-only backup-recoverability MCP server, against fake Proxmox APIs."""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from homelabnext import backups_mcp
from homelabnext.backups_mcp import (
    BackupOutcomes,
    Endpoint,
    Settings,
    SettingsError,
    handle_message,
    load_settings,
    make_server,
)

LOOP = str(ipaddress.IPv4Address(0x7F000001))
HOST = str(ipaddress.IPv4Address(0xC000020A))  # documentation range
HOST2 = str(ipaddress.IPv4Address(0xC000020B))
NAME = "backup.example.internal"
NOW = datetime(2027, 1, 10, 12, 0, tzinfo=UTC)
NOW_S = int(NOW.timestamp())
PVE_TOK = "audit@pve!ro=" + "a" * 24
PBS_TOK = "audit@pbs!ro:" + "b" * 24
H = 3600


def guest(vmid, name="g", node="alpha", **kw):
    return {
        "vmid": vmid,
        "name": f"{name}{vmid}",
        "node": node,
        "type": "qemu",
        "template": 0,
        **kw,
    }


def run(vmid, ago_h, status="OK", dur=60):
    start = NOW_S - ago_h * H
    return {
        "id": vmid,
        "starttime": start,
        "endtime": start + dur,
        "status": status,
        "type": "vzdump",
    }


def point(vmid, ago_h, **kw):
    return {
        "content": "backup",
        "vmid": vmid,
        "ctime": NOW_S - ago_h * H,
        "size": 10,
        "volid": "x",
        **kw,
    }


def pve_routes(**over):
    routes = {
        "/api2/json/cluster/resources": [
            guest(100),
            guest(101),
            guest(102),
            guest(103),
            guest(104),
            guest(105, template=1),
            guest(106, pool="p1"),
            guest(900),
            guest(107, node="other"),
        ],
        "/api2/json/cluster/backup": [
            {"id": "j1", "enabled": 1, "vmid": "100,101,102,103,105", "storage": "pbs"},
            {"id": "j2", "enabled": 1, "pool": "p1", "storage": "pbs"},
            {"id": "j3", "enabled": 0, "vmid": "104"},
        ],
        "/api2/json/access/permissions": {"/": {"Datastore.Allocate": 1, "Sys.Audit": 1}},
        "/api2/json/nodes/alpha/storage": [
            {"storage": "pbs", "active": 1},
            {"storage": "local", "active": 1},
        ],
        "/api2/json/nodes/alpha/storage/pbs/content": [
            point(100, 5),
            point(100, 30),
            point(101, 100),
            point(103, 1),
            point(104, 2),
            point(106, 3),
        ],
        "/api2/json/nodes/alpha/storage/local/content": [point(103, 40)],
        "/api2/json/nodes/alpha/tasks": [
            run(None, 20, "job errors: ... failed"),
            run(None, 10),
            run(101, 30, "ERROR: boom"),
            run(102, 8, "ERROR: still bad"),
            run(103, 6),
        ],
        "/api2/json/status/datastore-usage": [
            {
                "store": "main",
                "total": 1000,
                "used": 950,
                "avail": 50,
                "gc-status": {"still-bad": 0},
            },
            {"store": "spare", "total": 1000, "used": 100, "avail": 900},
        ],
        "/api2/json/nodes/localhost/tasks": [
            {
                "worker_type": "verify",
                "worker_id": "main",
                "starttime": NOW_S - H,
                "endtime": NOW_S,
                "status": "OK",
            },
            {
                "worker_type": "prune",
                "worker_id": "main:vm/100",
                "starttime": NOW_S - 2 * H,
                "endtime": NOW_S - H,
                "status": "ERROR: nope",
            },
            {
                "worker_type": "reader",
                "user": "drill@pbs!drill",
                "worker_id": "main:vm/100/AAAA",
                "starttime": NOW_S - H,
                "endtime": NOW_S,
                "status": "connection reset",
            },
            {
                "worker_type": "reader",
                "user": "drill@pbs!drill",
                "worker_id": "main:vm/101/BBBB",
                "starttime": NOW_S - 3 * H,
                "endtime": NOW_S - 2 * H,
                "status": "connection reset",
            },
            {
                "worker_type": "reader",
                "user": "node@pbs!node",
                "worker_id": "main:vm/102/CCCC",
                "starttime": NOW_S - H,
                "endtime": NOW_S,
                "status": "OK",
            },
            {
                "worker_type": "garbage_collection",
                "worker_id": "main",
                "starttime": NOW_S - H,
                "status": None,
            },
        ],
    }
    routes.update(over)
    return routes


class Api(BaseHTTPRequestHandler):
    routes: ClassVar[dict] = {}
    seen: ClassVar[list] = []
    status = 200
    pad = 0
    auth: str | None = None

    def log_message(self, *_a):
        pass

    def _reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        type(self).seen.append(
            (self.command, u.path, parse_qs(u.query), self.headers.get("Authorization"))
        )
        if u.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example.internal/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        time.sleep(type(self).slow.get(u.path, 0))
        if type(self).status != 200:
            return self._reply(type(self).status)
        if self.headers.get("Authorization") != type(self).auth:
            return self._reply(401)
        if u.path not in type(self).routes:
            return self._reply(404)
        doc = {"data": type(self).routes[u.path]}
        if type(self).pad:
            doc["pad"] = "x" * type(self).pad
        return self._reply(200, json.dumps(doc).encode())

    def do_POST(self):
        type(self).seen.append((self.command, self.path, {}, None))
        self._reply(405)

    do_PUT = do_DELETE = do_PATCH = do_POST


def start(routes, auth):
    cls = type(
        "Fake",
        (Api,),
        {"routes": routes, "seen": [], "status": 200, "pad": 0, "auth": auth, "slow": {}},
    )
    srv = HTTPServer((LOOP, 0), cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, cls


@pytest.fixture
def pve():
    srv, cls = start(pve_routes(), f"PVEAPIToken={PVE_TOK}")
    yield cls, srv.server_address[1]
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def pbs():
    srv, cls = start(pve_routes(), f"PBSAPIToken={PBS_TOK}")
    yield cls, srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def dead_port():
    with socket.socket() as sk:
        sk.bind((LOOP, 0))
        return sk.getsockname()[1]


def token_file(tmp_path, value, name):
    p = tmp_path / name
    p.write_text(value + "\n")
    p.chmod(0o600)
    return str(p)


def ep(tmp_path, port, name, tok):
    return Endpoint(
        name,
        f"http://{LOOP}:{port}",
        token_file(tmp_path, tok, f"{name}.tok"),
        allow_plain_http=True,
    )


def svc(tmp_path, pve_port=None, pbs_port=None, **kw):
    nodes = (ep(tmp_path, pve_port, "alpha", PVE_TOK),) if pve_port else ()
    pbss = (ep(tmp_path, pbs_port, "vault", PBS_TOK),) if pbs_port else ()
    s = Settings(nodes, pbss, LOOP, 9300, **kw)
    return BackupOutcomes(s, now=lambda: NOW), s


def call(b, name, args=None):
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": args or {}},
    }
    res = handle_message(b, msg)["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def verdicts(out):
    return {g["vmid"]: g["verdict"] for g in out["guests"]}


def test_schema_pins_the_tools_the_enum_and_read_only(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1])
    tools = {
        t["name"]: t
        for t in handle_message(b, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"][
            "tools"
        ]
    }
    assert set(tools) == {"backup_outcomes", "list_recovery_points", "list_targets"}
    assert all(t["annotations"] == {"readOnlyHint": True} for t in tools.values())
    assert tools["list_recovery_points"]["inputSchema"]["properties"]["node"]["enum"] == ["alpha"]
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools.values())


def test_verdict_buckets_from_the_correlation(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1], ignore_vmids=(900,))
    err, out = call(b, "backup_outcomes")
    assert not err
    v = verdicts(out)
    assert v[100] == "protected"  # newest point 5 h old
    assert v[101] == "stale"  # newest point 100 h old, over the 48 h default
    assert v[102] == "never"  # in a job, no recovery point anywhere
    assert v[103] == "protected"  # the newer point is on the first storage; the local copy is older
    assert v[104] == "unprotected"  # only a DISABLED job names it, even though a point exists
    assert v[105] == "template"
    assert v[106] == "protected"  # named through its pool
    assert v[900] == "ignored"
    assert 107 not in v  # another node's guest is that node's entry to report
    notes = {g["vmid"]: g.get("note") for g in out["guests"]}
    assert "disabled job" in notes[104]
    s = out["summary"]
    assert (s["protected"], s["stale"], s["never"], s["unprotected"]) == (3, 1, 1, 1)
    assert out["overall"] == "attention" and s["bad"] >= 4
    # the newest recovery point wins across storages
    row = next(g for g in out["guests"] if g["vmid"] == 103)
    assert row["age_hours"] == 1.0 and row["jobs"] == ["j1"]


def test_failed_runs_and_whether_a_later_run_succeeded(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1])
    runs = call(b, "backup_outcomes")[1]["job_runs"]["alpha"]
    by = {(f["vmid"], f["start"]): f["later_success"] for f in runs["failed_runs"]}
    assert len(by) == 3
    assert by[(None, "2027-01-09T16:00:00Z")] is True  # the job-wide run 20 h ago, redone at 10 h
    assert by[(101, "2027-01-09T06:00:00Z")] is True  # a job-wide success came later
    assert by[(102, "2027-01-10T04:00:00Z")] is False  # only another guest ran OK after it
    assert runs["failed_without_later_success"] == 1
    assert runs["last_run_failed"] is False


def test_a_failed_run_with_no_later_success_is_a_finding(tmp_path):
    routes = pve_routes(**{"/api2/json/nodes/alpha/tasks": [run(102, 8, "ERROR: x"), run(103, 6)]})
    srv, cls = start(routes, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        runs = call(b, "backup_outcomes")[1]["job_runs"]["alpha"]
        assert runs["failed_without_later_success"] == 1
        assert runs["failed_runs"][0]["later_success"] is False
        seen = next(q for _, p, q, _a in cls.seen if p.endswith("/tasks"))
        assert seen["typefilter"] == ["vzdump"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_backup_server_failed_tasks_and_datastore_fill(tmp_path, pbs):
    b, _ = svc(tmp_path, pbs_port=pbs[1])
    err, out = call(b, "backup_outcomes", {"hours": 24})
    assert not err and out["window_hours"] == 24
    (server,) = out["backup_servers"]
    full = {d["datastore"]: d for d in server["datastores"]}
    assert full["main"]["used_pct"] == 95.0 and full["main"]["nearly_full"] is True
    assert full["spare"]["nearly_full"] is False
    assert server["failed_tasks_total"] == 1  # the prune; a reader hangup is not a failure
    assert server["failed_tasks"][0]["type"] == "prune"
    assert server["task_outcomes"]["garbage_collection"]["running"] == 1
    assert "reader" not in server["task_outcomes"]
    drill, node = server["reader_tasks"]
    assert (drill["user"], drill["failed"], drill["ok"]) == ("drill@pbs!drill", 2, 0)
    assert drill["newest_what"] == "main:vm/100/AAAA" and drill["newest_start"]
    assert (node["user"], node["failed"], node["ok"]) == ("node@pbs!node", 0, 1)
    assert out["overall"] == "attention" and out["summary"]["backup_server_findings"] == 2
    q = next(q for _, p, q, _a in pbs[0].seen if p.endswith("/nodes/localhost/tasks"))
    assert q["since"] == [str(NOW_S - 24 * H)]
    assert {a for *_, a in pbs[0].seen} == {f"PBSAPIToken={PBS_TOK}"}


def test_hours_is_bounded(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1])
    for bad in (0, -1, 169, "3", 1.5, True, None):
        assert call(b, "backup_outcomes", {"hours": bad})[0]
    assert not pve[0].seen
    assert call(b, "backup_outcomes", {"bogus": 1})[0]


def test_an_unreachable_node_is_no_data_never_healthy(tmp_path, pve):
    b, s = svc(tmp_path, pve[1])
    dead = ep(tmp_path, dead_port(), "beta", PVE_TOK)
    b = BackupOutcomes(Settings((*s.pve_nodes, dead), (), LOOP, 9300, timeout_s=2), now=lambda: NOW)
    out = call(b, "backup_outcomes")[1]
    assert [u["name"] for u in out["unreachable_hosts"]] == ["beta"]
    assert out["measurement"]["measured_hosts"] == ["alpha"]
    assert {"kind": "hypervisor", "name": "beta"}.items() <= out["measurement"][
        "could_not_measure"
    ][0].items()
    assert out["measurement"]["complete"] is False
    assert all(g["node"] == "alpha" for g in out["guests"])


def test_nothing_measured_is_no_data_not_ok(tmp_path):
    nodes = (ep(tmp_path, dead_port(), "beta", PVE_TOK),)
    pbss = (ep(tmp_path, dead_port(), "vault", PBS_TOK),)
    out = call(BackupOutcomes(Settings(nodes, pbss, LOOP, 9300, timeout_s=2)), "backup_outcomes")[1]
    assert out["overall"] == "no_data" and out["summary"]["guests_total"] == 0
    assert [u["name"] for u in out["unreachable_backup_servers"]] == ["vault"]
    assert len(out["measurement"]["could_not_measure"]) == 2


def test_a_refused_token_is_could_not_measure(tmp_path, pve):
    _, s = svc(tmp_path, pve[1])
    bad = Endpoint(
        "alpha",
        s.pve_nodes[0].url,
        token_file(tmp_path, "u@pve!t=" + "z" * 24, "bad.tok"),
        allow_plain_http=True,
    )
    out = call(BackupOutcomes(Settings((bad,), (), LOOP, 9300)), "backup_outcomes")[1]
    assert out["unreachable_hosts"] == [{"name": "alpha", "error": "alpha answered HTTP 401"}]
    assert "z" * 24 not in json.dumps(out)


def test_a_storage_that_cannot_be_read_makes_absence_unknown_not_never(tmp_path):
    routes = pve_routes()
    del routes["/api2/json/nodes/alpha/storage/local/content"]  # 404
    srv, _ = start(routes, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        out = call(b, "backup_outcomes")[1]
        assert verdicts(out)[102] == "unknown"  # not "never": a store was unread
        assert verdicts(out)[100] == "protected"
        gaps = out["measurement"]["could_not_measure"]
        assert gaps[0]["what"] == "storage local" and out["overall"] == "attention"
    finally:
        srv.shutdown()
        srv.server_close()


def test_known_offline_is_listed_never_polled_and_not_a_failure(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1], known_offline=(("gamma", "powered down for a move"),))
    out = call(b, "backup_outcomes")[1]
    assert out["known_offline"] == [
        {"name": "gamma", "reason": "powered down for a move", "polled": False}
    ]
    assert out["unreachable_hosts"] == [] and out["measurement"]["complete"] is True
    assert all("gamma" not in p for _, p, *_ in pve[0].seen)
    assert call(b, "list_targets")[1]["known_offline"][0]["name"] == "gamma"


def test_recovery_points_for_one_guest(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1])
    err, out = call(b, "list_recovery_points", {"node": "alpha", "vmid": 103})
    assert not err and [p["storage"] for p in out["recovery_points"]] == ["pbs", "local"]
    assert out["recovery_points"][0]["created"] == "2027-01-10T11:00:00Z"
    assert all("ctime" not in p for p in out["recovery_points"])
    for bad in (
        {"node": "zz", "vmid": 1},
        {"node": "alpha", "vmid": "1"},
        {"node": "alpha", "vmid": 0},
        {"node": "alpha"},
    ):
        assert call(b, "list_recovery_points", bad)[0]


def test_only_get_and_never_a_token_in_the_url_or_result(tmp_path, pve):
    b, _ = svc(tmp_path, pve[1])
    blob = json.dumps([call(b, "backup_outcomes"), call(b, "list_targets")])
    assert {m for m, *_ in pve[0].seen} == {"GET"}
    assert "a" * 24 not in blob and "audit@pve" not in blob
    assert all("a" * 24 not in p and "token" not in str(q) for _, p, q, _a in pve[0].seen)


def test_a_redirect_and_an_oversized_answer_are_refused(tmp_path, pve):
    b, s = svc(tmp_path, pve[1])
    req = urllib.request.Request(f"{s.pve_nodes[0].url}/redirect")
    with pytest.raises(urllib.error.HTTPError) as exc:
        BackupOutcomes._opener(s.pve_nodes[0]).open(req, timeout=5)
    assert exc.value.code == 302
    pve[0].pad = 5000
    b2, _ = svc(tmp_path, pve[1], max_bytes=2048)
    out = call(b2, "backup_outcomes")[1]
    assert "over 2048 bytes" in out["unreachable_hosts"][0]["error"]
    pve[0].pad = 0
    pve[0].routes = {**pve[0].routes, "/api2/json/cluster/resources": {"not": "a list"}}
    out = call(b, "backup_outcomes")[1]
    assert "not a list" in out["unreachable_hosts"][0]["error"]


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "30",
            "-keyout",
            str(d / "k.pem"),
            "-out",
            str(d / "c.pem"),
            "-subj",
            f"/CN={NAME}",
            "-addext",
            f"subjectAltName=DNS:{NAME}",
            "-addext",
            "basicConstraints=CA:FALSE",
        ],
        check=True,
        capture_output=True,
    )
    return d / "c.pem", d / "k.pem"


def test_verified_tls_with_a_private_ca_and_an_untrusted_certificate_refused(tmp_path, cert):
    srv, _ = start(pve_routes(), f"PVEAPIToken={PVE_TOK}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert[0]), str(cert[1]))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    url = f"https://{LOOP}:{srv.server_address[1]}"
    tok = token_file(tmp_path, PVE_TOK, "t.tok")
    try:
        good = Endpoint("alpha", url, tok, str(cert[0]), NAME)
        out = call(
            BackupOutcomes(Settings((good,), (), LOOP, 9300), now=lambda: NOW), "backup_outcomes"
        )[1]
        assert out["measurement"]["measured_hosts"] == ["alpha"]
        plain = Endpoint("alpha", url, tok)
        out = call(BackupOutcomes(Settings((plain,), (), LOOP, 9300)), "backup_outcomes")[1]
        assert "certificate" in out["unreachable_hosts"][0]["error"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_token_files_must_be_private_one_token_and_the_right_shape(tmp_path, pve):
    _, s = svc(tmp_path, pve[1])
    tok = tmp_path / "alpha.tok"
    tok.chmod(0o640)
    with pytest.raises(SettingsError, match="0600"):
        BackupOutcomes(s)
    tok.chmod(0o600)
    for text, match in (
        ("two words", "one token"),
        ("", "empty"),
        ("justasecret", "USER@REALM!TOKENID=SECRET"),
        ("u@pve!t:secret", "USER@REALM!TOKENID=SECRET"),
    ):
        tok.write_text(text)
        with pytest.raises(SettingsError, match=match):
            BackupOutcomes(s)
    tok.unlink()
    with pytest.raises(SettingsError, match="cannot be read") as exc:
        BackupOutcomes(s)
    assert str(tmp_path) not in str(exc.value)
    pbs_s = Settings(
        (),
        (
            Endpoint(
                "v",
                s.pve_nodes[0].url,
                token_file(tmp_path, PVE_TOK, "p.tok"),
                allow_plain_http=True,
            ),
        ),
        LOOP,
        9300,
    )
    with pytest.raises(SettingsError, match="USER@REALM!TOKENID:SECRET"):
        BackupOutcomes(pbs_s)


def post(url, msg=None, headers=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(msg).encode(),
        method="POST",
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or "null")
    except urllib.error.HTTPError as e:
        return e.code, None


def test_the_listener_serves_a_call_and_refuses_a_browser(tmp_path, pve):
    b, s = svc(tmp_path, pve[1])
    srv = make_server(s, b)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://{LOOP}:{srv.server_address[1]}/mcp"
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_targets", "arguments": {}},
        }
        status, body = post(url, msg)
        assert status == 200 and not body["result"]["isError"]
        assert post(url, msg, {"Origin": "https://evil.example.internal"})[0] == 403
        assert post(url.replace("/mcp", "/x"), msg)[0] == 404
    finally:
        srv.shutdown()
        srv.server_close()


def write(tmp_path, **over):
    doc = {
        "pve_nodes": [{"name": "alpha", "url": f"https://{HOST}:8006", "token_file": "/x/t"}],
        "backup_servers": [{"name": "vault", "url": f"https://{HOST2}:8007", "token_file": "/x/u"}],
        "known_offline": [{"name": "gamma", "reason": "down for a move"}],
        "listen_host": LOOP,
        "listen_port": 9300,
    }
    doc.update(over)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    return str(p)


def test_settings_load_and_defaults(tmp_path):
    s = load_settings(write(tmp_path, max_age_hours=72, ignore_vmids=[900]))
    assert s.pve_nodes[0] == Endpoint("alpha", f"https://{HOST}:8006", "/x/t")
    assert s.backup_servers[0].name == "vault" and s.known_offline == (
        ("gamma", "down for a move"),
    )
    assert (s.max_age_hours, s.job_run_hours, s.max_window_hours, s.ignore_vmids) == (
        72,
        36,
        168,
        (900,),
    )


def _e(**kw):
    return {"name": "alpha", "url": f"https://{HOST}", "token_file": "/x/t", **kw}


@pytest.mark.parametrize(
    "over, msg",
    [
        ({"pve_nodes": [], "backup_servers": []}, "required"),
        ({"pve_nodes": "alpha"}, "are lists"),
        ({"pve_nodes": [_e(url=f"http://{HOST}:8006")]}, "https"),
        ({"pve_nodes": [_e(url=f"http://{NAME}", allow_plain_http=True)]}, "private address"),
        ({"pve_nodes": [_e(url=f"https://u:p@{HOST}")]}, "https"),
        ({"pve_nodes": [_e(url=f"https://{HOST}/x")]}, "https"),
        ({"pve_nodes": [_e(name="Alpha")]}, "name"),
        ({"pve_nodes": [_e(), _e()]}, "twice"),
        ({"pve_nodes": [_e(token="t")]}, "a pve node is"),
        ({"known_offline": [{"name": "alpha", "reason": "x"}]}, "polled host"),
        ({"known_offline": [{"name": "g"}]}, "name, reason"),
        ({"ignore_vmids": ["a"]}, "ignore_vmids"),
        ({"max_age_hours": 0}, "max_age_hours"),
        ({"listen_host": "0.0.0.0"}, "unspecified"),
        ({"surprise": 1}, "unknown setting"),
    ],
)
def test_settings_refuse(tmp_path, over, msg):
    with pytest.raises(SettingsError, match=msg):
        load_settings(write(tmp_path, **over))


def test_help_usage_and_check_exit_codes(tmp_path, pve, pbs, capsys):
    assert backups_mcp.main(["mcp", "--help"]) == 0
    assert backups_mcp.main([]) == 2
    assert backups_mcp.main(["mcp", "--config", "x", "--bogus"]) == 2
    capsys.readouterr()
    doc = {
        "pve_nodes": [
            {
                "name": "alpha",
                "url": f"http://{LOOP}:{pve[1]}",
                "allow_plain_http": True,
                "token_file": token_file(tmp_path, PVE_TOK, "a.tok"),
            }
        ],
        "backup_servers": [
            {
                "name": "vault",
                "url": f"http://{LOOP}:{pbs[1]}",
                "allow_plain_http": True,
                "token_file": token_file(tmp_path, PBS_TOK, "v.tok"),
            }
        ],
        "listen_host": LOOP,
        "listen_port": 9300,
    }
    s = tmp_path / "ok.yml"
    s.write_text(json.dumps(doc))
    assert backups_mcp.main(["mcp", "--config", str(s), "--check"]) == 0
    out = capsys.readouterr().out
    assert "alpha ok" in out and "vault ok" in out
    pbs[0].status = 503
    assert backups_mcp.main(["mcp", "--config", str(s), "--check"]) == 100
    cap = capsys.readouterr()
    assert "alpha ok" in cap.out and "vault could not be measured" in cap.err
    assert "b" * 24 not in cap.out + cap.err and "a" * 24 not in cap.out + cap.err
    assert backups_mcp.main(["mcp", "--config", str(tmp_path / "missing.yml"), "--check"]) == 2
    (tmp_path / "a.tok").chmod(0o644)
    assert backups_mcp.main(["mcp", "--config", str(s), "--check"]) == 2


# ---- recovery points come from the backup server; an audit token cannot list PVE backup volumes


def snap(kind, vmid, ago_h, finished=True):
    return {
        "backup-type": kind,
        "backup-id": str(vmid),
        "backup-time": NOW_S - ago_h * H,
        "files": [{"filename": "index.json.blob"}] if finished else [{"filename": "a.img.fidx"}],
    }


PBS_SNAPS = "/api2/json/admin/datastore/main/snapshots"
PBS_GROUPS = "/api2/json/admin/datastore/main/groups"
AUDIT_ONLY = {"/": {"Sys.Audit": 1, "Datastore.Audit": 1}}


def hidden_pve(storages, perms=None, jobs=None, **over):
    """A PVE whose backup volumes are hidden from the audit token: every listing is 200 and empty."""
    routes = pve_routes(
        **{
            "/api2/json/access/permissions": AUDIT_ONLY if perms is None else perms,
            "/api2/json/nodes/alpha/storage": storages,
            "/api2/json/cluster/resources": [guest(100), guest(101), guest(102)],
            "/api2/json/cluster/backup": jobs
            or [{"id": "j1", "enabled": 1, "vmid": "100,101,102", "storage": "pbs"}],
            "/api2/json/nodes/alpha/tasks": [],
            **{f"/api2/json/nodes/alpha/storage/{s['storage']}/content": [] for s in storages},
            **over,
        }
    )
    return routes


def group(kind, vmid, ago_h, count=1, finished=True):
    return {
        "files": ["index.json.blob"] if finished else [],
        "backup-type": kind,
        "backup-id": str(vmid),
        "last-backup": 0 if ago_h is None else NOW_S - ago_h * H,
        "backup-count": count,
    }


def pbs_routes(**over):
    return {
        "/api2/json/status/datastore-usage": [{"store": "main", "total": 1000, "used": 10}],
        "/api2/json/nodes/localhost/tasks": [],
        PBS_GROUPS: [
            group("vm", 100, 5, count=2),
            group("vm", 101, 100),
            group("host", 102, 1),  # not a guest
            group("vm", "abc", 0),
        ],
        PBS_SNAPS: [
            snap("vm", 100, 5),
            snap("vm", 100, 30),
            snap("vm", 101, 100),
            snap("host", 102, 1),  # not a guest
            {"backup-type": "vm", "backup-id": "abc", "backup-time": NOW_S},
        ],
        **over,
    }


def both(tmp_path, pve_routes_, pbs_routes_, spaces=(("alpha", "ns-a"),), **kw):
    ps, pc = start(pve_routes_, f"PVEAPIToken={PVE_TOK}")
    bs, bc = start(pbs_routes_, f"PBSAPIToken={PBS_TOK}")
    node = ep(tmp_path, ps.server_address[1], "alpha", PVE_TOK)
    srv = ep(tmp_path, bs.server_address[1], "vault", PBS_TOK)
    srv = Endpoint(**{**srv.__dict__, "namespaces": tuple(spaces)})
    b = BackupOutcomes(Settings((node,), (srv,), LOOP, 9300, **kw), now=lambda: NOW)
    return b, Settings((node,), (srv,), LOOP, 9300), (pc, bc), (ps, bs)


def stop(*servers):
    for s_ in servers:
        s_.shutdown()
        s_.server_close()


def test_empty_pve_listing_under_an_audit_token_is_not_never(tmp_path):
    """The live failure: PVE lists no backup volume to the audit token, the backup server has them."""
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs", "active": 1}])
    b, _, (pc, bc), servers = both(tmp_path, pve_r, pbs_routes())
    try:
        out = call(b, "backup_outcomes")[1]
        v = verdicts(out)
        assert v[100] == "protected" and v[101] == "stale"
        assert v[102] == "never"  # the namespace WAS read in full, and holds nothing for 102
        assert out["measurement"]["complete"] is True
        row = next(g for g in out["guests"] if g["vmid"] == 100)
        assert row["age_hours"] == 5.0
        assert row["copies"] == [{"where": "vault/main", "newest": "2027-01-10T07:00:00Z"}]
        assert out["backup_servers"][0]["namespaces"] == [
            {"datastore": "main", "namespace": "ns-a", "node": "alpha", "ok": True, "snapshots": 3}
        ]
        # a pbs-type storage is never listed on PVE
        assert not any(p.endswith("/content") for _, p, *_ in pc.seen)
        assert {m for m, *_ in pc.seen + bc.seen} == {"GET"}
        assert any(q.get("ns") == ["ns-a"] for _, p, q, _a in bc.seen if p == PBS_GROUPS)
    finally:
        stop(*servers)


def test_newest_snapshot_wins_across_datastores_and_copies_are_per_datastore(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    pbs_r = pbs_routes(
        **{
            "/api2/json/status/datastore-usage": [
                {"store": "main", "total": 1000, "used": 10},
                {"store": "spare", "total": 1000, "used": 10},
            ],
            "/api2/json/admin/datastore/spare/groups": [group("vm", 100, 2), group("ct", 101, 3)],
        }
    )
    b, _, _, servers = both(tmp_path, pve_r, pbs_r)
    try:
        out = call(b, "backup_outcomes")[1]
        v = {g["vmid"]: g for g in out["guests"]}
        assert v[100]["newest_recovery_point"] == "2027-01-10T10:00:00Z"
        assert [c["where"] for c in v[100]["copies"]] == ["vault/spare", "vault/main"]
        assert v[101]["verdict"] == "protected"  # a ct snapshot on the second datastore
    finally:
        stop(*servers)


def test_a_dir_storage_without_the_listing_privilege_is_could_not_measure(tmp_path):
    pve_r = hidden_pve(
        [{"storage": "bk", "type": "dir", "active": 1}],
        jobs=[{"id": "j1", "enabled": 1, "vmid": "100,101,102", "storage": "bk"}],
    )
    srv, cls = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}  # not never: emptiness proves nothing
        (gap,) = out["measurement"]["could_not_measure"]
        assert gap["what"] == "storage bk"
        assert gap["reason"] == (
            "the audit token cannot list backup volumes on bk: "
            "PVE requires write privileges to list them"
        )
        assert out["measurement"]["complete"] is False
        assert out["overall"] == "incomplete"  # never "attention" from an unmeasurable source
        assert not any(p.endswith("/content") for _, p, *_ in cls.seen)
        assert [p for _, p, *_ in cls.seen].count("/api2/json/access/permissions") == 1
    finally:
        stop(srv)


def test_allocate_space_alone_says_vm_backup_is_missing_for_the_guests(tmp_path):
    perms = {"/storage/bk": {"Datastore.AllocateSpace": 1}}
    pve_r = hidden_pve(
        [{"storage": "bk", "type": "dir"}],
        perms=perms,
        jobs=[{"id": "j1", "enabled": 1, "all": 1, "storage": "bk"}],
    )
    srv, _ = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        (gap,) = call(b, "backup_outcomes")[1]["measurement"]["could_not_measure"]
        assert "VM.Backup is missing for the guests" in gap["reason"]
    finally:
        stop(srv)


def test_a_listable_storage_is_trusted_and_a_guest_on_another_storage_is_still_judged(tmp_path):
    perms = {"/": {"Datastore.Allocate": 1}}
    pve_r = hidden_pve(
        [{"storage": "bk", "type": "dir"}, {"storage": "ro", "type": "dir"}],
        perms={"/storage/bk": {"Datastore.Allocate": 0}, **perms},
        jobs=[{"id": "j1", "enabled": 1, "all": 1, "storage": "bk"}],
        **{"/api2/json/nodes/alpha/storage/bk/content": [point(100, 2)]},
    )
    srv, _ = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        out = call(b, "backup_outcomes")[1]
        assert verdicts(out) == {100: "protected", 101: "never", 102: "never"}
        assert out["measurement"]["complete"] is True
    finally:
        stop(srv)


def test_permissions_that_cannot_be_read_distrust_every_empty_listing(tmp_path):
    routes = hidden_pve(
        [{"storage": "bk", "type": "dir"}],
        jobs=[{"id": "j1", "enabled": 1, "all": 1, "storage": "bk"}],
    )
    del routes["/api2/json/access/permissions"]
    srv, _ = start(routes, f"PVEAPIToken={PVE_TOK}")
    try:
        b, _ = svc(tmp_path, srv.server_address[1])
        out = call(b, "backup_outcomes")[1]
        assert "never" not in verdicts(out).values()
        assert "could not be verified" in out["measurement"]["could_not_measure"][0]["reason"]
    finally:
        stop(srv)


def test_a_namespace_that_cannot_be_read_makes_guests_unknown_not_never(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    pbs_r = pbs_routes()
    del pbs_r[PBS_GROUPS]  # 404
    b, _, _, servers = both(tmp_path, pve_r, pbs_r)
    try:
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}
        (gap,) = out["measurement"]["could_not_measure"]
        assert gap["kind"] == "backup-server-read" and gap["what"] == "namespace main/ns-a"
        assert out["measurement"]["complete"] is False and out["overall"] == "incomplete"
        assert out["summary"]["bad"] == 0
    finally:
        stop(*servers)


def test_an_unreachable_backup_server_with_namespaces_makes_guests_unknown(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    ps, _ = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        node = ep(tmp_path, ps.server_address[1], "alpha", PVE_TOK)
        dead = Endpoint(
            **{
                **ep(tmp_path, dead_port(), "vault", PBS_TOK).__dict__,
                "namespaces": (("alpha", "ns-a"),),
            }
        )
        b = BackupOutcomes(Settings((node,), (dead,), LOOP, 9300, timeout_s=2), now=lambda: NOW)
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}
        assert out["overall"] == "incomplete"
    finally:
        stop(ps)


def test_a_pbs_storage_without_a_namespace_mapping_is_could_not_measure_never_empty(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    b, _, (pc, _bc), servers = both(tmp_path, pve_r, pbs_routes(), spaces=())
    try:
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}
        gap = next(
            g for g in out["measurement"]["could_not_measure"] if g["kind"] == "hypervisor-read"
        )
        assert gap["what"] == "storage pbs" and "namespaces" in gap["reason"]
        assert out["backup_servers"][0]["namespaces"] == []
        assert not any(p.endswith(("/groups", "/snapshots")) for _, p, *_ in _bc.seen)
        assert not any(p.endswith("/content") for _, p, *_ in pc.seen)
    finally:
        stop(*servers)


def test_a_fresh_point_is_protected_even_when_another_source_was_unreadable(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}, {"storage": "bk", "type": "dir"}])
    pve_r["/api2/json/cluster/backup"] = [{"id": "j1", "enabled": 1, "all": 1}]
    b, _, _, servers = both(tmp_path, pve_r, pbs_routes())
    try:
        out = call(b, "backup_outcomes")[1]
        assert verdicts(out) == {100: "protected", 101: "unknown", 102: "unknown"}
        assert out["measurement"]["complete"] is False
    finally:
        stop(*servers)


def test_effective_privileges_are_read_from_the_permissions_map():
    held = backups_mcp._held
    perms = {
        "/": {"Sys.Audit": 1, "VM.Backup": 0},
        "/storage": {"Datastore.Allocate": 1},
        "/storage/x": {"Datastore.AllocateSpace": 0},
    }
    assert held(perms, "/storage/x", "Datastore.AllocateSpace")  # set on the path itself
    assert held(perms, "/storage/x", "Datastore.Allocate")  # propagated from /storage
    assert held(perms, "/storage/x", "Sys.Audit")  # propagated from /
    assert not held(perms, "/storage/x", "VM.Backup")  # a parent grant that does not propagate
    assert not held(perms, "/vms", "Datastore.Allocate")
    assert backups_mcp._cannot_list(perms, "x") is None
    assert backups_mcp._cannot_list({"/": {"Sys.Audit": 1}}, "x").startswith(
        "the audit token cannot list backup volumes on x:"
    )
    both_ = {"/storage/x": {"Datastore.AllocateSpace": 1}, "/vms": {"VM.Backup": 1}}
    assert backups_mcp._cannot_list(both_, "x") is None


def test_recovery_points_of_a_guest_include_the_backup_server_namespaces(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}, {"storage": "bk", "type": "dir"}])
    b, _, _, servers = both(tmp_path, pve_r, pbs_routes())
    try:
        err, out = call(b, "list_recovery_points", {"node": "alpha", "vmid": 100})
        assert not err
        assert [p["storage"] for p in out["recovery_points"]] == ["vault/main/ns-a"] * 2
        assert out["recovery_points"][0]["created"] == "2027-01-10T07:00:00Z"
        assert [g["storage"] for g in out["could_not_read"]] == ["bk"]
    finally:
        stop(*servers)


def test_check_prints_one_line_per_namespace_and_exits_100_when_one_fails(
    tmp_path, capsys, monkeypatch
):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    b, s, _, servers = both(tmp_path, pve_r, pbs_routes())
    try:
        assert backups_mcp.check(s, b) == 0
        out = capsys.readouterr().out
        assert "hnx backups mcp: vault main/ns-a ok (3 snapshots)" in out
        servers[1].RequestHandlerClass.routes = pbs_routes() | {}
        del servers[1].RequestHandlerClass.routes[PBS_GROUPS]
        assert backups_mcp.check(s, b) == 100
        cap = capsys.readouterr()
        assert "main/ns-a ok" not in cap.out and "vault could not be measured" in cap.err
        assert "b" * 24 not in cap.out + cap.err
    finally:
        stop(*servers)


def test_namespaces_settings_are_optional_validated_and_backup_servers_only(tmp_path):
    plain = load_settings(write(tmp_path))
    assert plain.backup_servers[0].namespaces == ()  # backward compatible
    spaces = {"namespaces": {"alpha": "ns-a/sub"}}
    doc = [{"name": "vault", "url": f"https://{HOST2}:8007", "token_file": "/x/u", **spaces}]
    got = load_settings(write(tmp_path, backup_servers=doc)).backup_servers[0]
    assert got.namespaces == (("alpha", "ns-a/sub"),)
    for bad, msg in (
        ({"namespaces": {"zeta": "ns"}}, "not a pve_nodes entry"),
        ({"namespaces": {"alpha": "../x"}}, "namespaces maps"),
        ({"namespaces": {"alpha": ""}}, "namespaces maps"),
        ({"namespaces": ["alpha"]}, "namespaces maps"),
    ):
        entry = [{**doc[0], **bad}]
        with pytest.raises(SettingsError, match=msg):
            load_settings(write(tmp_path, backup_servers=entry))
    node = [{"name": "alpha", "url": f"https://{HOST}:8006", "token_file": "/x/t", **spaces}]
    with pytest.raises(SettingsError, match="a pve node is"):
        load_settings(write(tmp_path, pve_nodes=node))


# ---- unmeasured_storages: storages that are deliberately not measured


def declared_node(tmp_path, port, *pairs):
    e = ep(tmp_path, port, "alpha", PVE_TOK)
    return Endpoint(**{**e.__dict__, "unmeasured": tuple(pairs)})


def with_vault(tmp_path, pve_r, pbs_port_routes, *pairs):
    """A node declaring ``pairs`` plus a backup server mapped to it."""
    ps, pc = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    bs, _ = start(pbs_port_routes, f"PBSAPIToken={PBS_TOK}")
    node = declared_node(tmp_path, ps.server_address[1], *pairs)
    srv = ep(tmp_path, bs.server_address[1], "vault", PBS_TOK)
    srv = Endpoint(**{**srv.__dict__, "namespaces": (("alpha", "ns-a"),)})
    s = Settings((node,), (srv,), LOOP, 9300)
    return s, BackupOutcomes(s, now=lambda: NOW), pc, (ps, bs)


def test_a_declared_local_storage_with_no_jobs_is_complete_and_check_exits_0(tmp_path, capsys):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}, {"storage": "local", "type": "dir"}])
    s, b, pc, servers = with_vault(tmp_path, pve_r, pbs_routes(), ("local", "holds no backups"))
    try:
        out = call(b, "backup_outcomes")[1]
        assert out["measurement"]["complete"] is True
        assert out["measurement"]["declared_unmeasured"] == [
            {"node": "alpha", "storage": "local", "reason": "holds no backups", "on_node": True}
        ]
        assert not any(p.endswith("/content") for _, p, *_ in pc.seen)
        assert backups_mcp.check(s, b) == 0
        cap = capsys.readouterr()
        line = "hnx backups mcp: alpha local not measured by declaration: holds no backups"
        assert line in cap.out and cap.err == ""
    finally:
        stop(*servers)


def test_a_guest_whose_only_job_targets_a_declared_storage_is_not_measured(tmp_path):
    pve_r = hidden_pve(
        [{"storage": "cfg", "type": "dir"}],
        jobs=[
            {"id": "j1", "enabled": 1, "vmid": "100", "storage": "cfg"},
            {"id": "j2", "enabled": 1, "vmid": "101", "storage": "other"},
        ],
    )
    srv, _ = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        e = declared_node(tmp_path, srv.server_address[1], ("cfg", "only the server's own config"))
        b = BackupOutcomes(Settings((e,), (), LOOP, 9300), now=lambda: NOW)
        out = call(b, "backup_outcomes")[1]
        rows = {g["vmid"]: g for g in out["guests"]}
        assert rows[100]["verdict"] == "not_measured"
        assert rows[100]["reason"] == "cfg: only the server's own config"
        assert out["summary"]["not_measured"] == 1
        assert rows[101]["verdict"] == "never"  # its job names an undeclared storage
        assert out["summary"]["bad"] == 2  # 101 and 102, never the not_measured guest
        assert rows[102]["verdict"] == "unprotected"
        assert out["measurement"]["complete"] is True
    finally:
        stop(srv)


def test_a_guest_with_jobs_on_pbs_and_a_declared_storage_is_judged_on_pbs(tmp_path):
    pve_r = hidden_pve(
        [{"storage": "pbs", "type": "pbs"}, {"storage": "cfg", "type": "dir"}],
        jobs=[
            {"id": "j1", "enabled": 1, "vmid": "100,101", "storage": "pbs"},
            {"id": "j2", "enabled": 1, "vmid": "100,101", "storage": "cfg"},
        ],
    )
    _s, b, _pc, servers = with_vault(tmp_path, pve_r, pbs_routes(), ("cfg", "config only"))
    try:
        out = call(b, "backup_outcomes")[1]
        assert verdicts(out)[100] == "protected" and verdicts(out)[101] == "stale"
        assert out["measurement"]["complete"] is True
    finally:
        stop(*servers)


def test_an_undeclared_denied_storage_is_still_a_gap_next_to_a_declared_one(tmp_path):
    pve_r = hidden_pve(
        [{"storage": "cfg", "type": "dir"}, {"storage": "bk", "type": "dir"}],
        jobs=[{"id": "j1", "enabled": 1, "vmid": "100,101", "storage": "bk"}],
    )
    srv, _ = start(pve_r, f"PVEAPIToken={PVE_TOK}")
    try:
        e = declared_node(tmp_path, srv.server_address[1], ("cfg", "config only"))
        b = BackupOutcomes(Settings((e,), (), LOOP, 9300), now=lambda: NOW)
        out = call(b, "backup_outcomes")[1]
        (gap,) = out["measurement"]["could_not_measure"]
        assert gap["what"] == "storage bk"
        assert verdicts(out)[100] == "unknown" and out["measurement"]["complete"] is False
    finally:
        stop(srv)


def test_declaring_a_pbs_storage_is_a_settings_error_gap_and_does_not_hide_points(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    s, b, _pc, servers = with_vault(tmp_path, pve_r, pbs_routes(), ("pbs", "mistaken"))
    try:
        out = call(b, "backup_outcomes")[1]
        (gap,) = out["measurement"]["could_not_measure"]
        assert gap["what"] == "storage pbs" and "settings error" in gap["reason"]
        assert out["measurement"]["complete"] is False
        assert verdicts(out)[100] == "protected"  # the backup server's points still count
        assert backups_mcp.check(s, b) == 100
    finally:
        stop(*servers)


def test_a_declared_storage_the_node_does_not_have_is_informational_not_a_gap(tmp_path, capsys):
    ps, _ = start(hidden_pve([{"storage": "bk", "type": "dir"}]), f"PVEAPIToken={PVE_TOK}")
    try:
        pairs = (("ghost", "was removed"), ("bk", "unused"))
        e = declared_node(tmp_path, ps.server_address[1], *pairs)
        s = Settings((e,), (), LOOP, 9300)
        b = BackupOutcomes(s, now=lambda: NOW)
        out = call(b, "backup_outcomes")[1]
        assert out["measurement"]["complete"] is True
        assert [d["on_node"] for d in out["measurement"]["declared_unmeasured"]] == [False, True]
        assert backups_mcp.check(s, b) == 0
        cap = capsys.readouterr()
        assert "alpha ghost is declared in unmeasured_storages but the node has no such" in cap.out
        assert "alpha bk not measured by declaration: unused" in cap.out
    finally:
        stop(ps)


def test_unmeasured_storages_settings_are_optional_and_validated(tmp_path):
    assert load_settings(write(tmp_path)).pve_nodes[0].unmeasured == ()
    node = {"name": "alpha", "url": f"https://{HOST}:8006", "token_file": "/x/t"}
    ok = [{"storage": "local", "reason": "no job targets it"}]
    got = load_settings(write(tmp_path, pve_nodes=[{**node, "unmeasured_storages": ok}]))
    assert got.pve_nodes[0].unmeasured == (("local", "no job targets it"),)
    for bad, msg in (
        ("local", "list of"),
        ([{"storage": "local"}], "list of"),
        ([{"storage": "local", "reason": "x", "more": 1}], "list of"),
        ([{"storage": "bad/id", "reason": "x"}], "storage id"),
        ([{"storage": "", "reason": "x"}], "storage id"),
        ([{"storage": "local", "reason": ""}], "needs a reason"),
        ([{"storage": "local", "reason": "  "}], "needs a reason"),
        ([{"storage": "local", "reason": 3}], "needs a reason"),
        ([{"storage": "dir1", "reason": "a"}, {"storage": "dir1", "reason": "b"}], "twice"),
    ):
        with pytest.raises(SettingsError, match=msg):
            load_settings(write(tmp_path, pve_nodes=[{**node, "unmeasured_storages": bad}]))
    entry = {
        "name": "vault",
        "url": f"https://{HOST2}:8007",
        "token_file": "/x/u",
        "unmeasured_storages": ok,
    }
    with pytest.raises(SettingsError, match="a backup server is"):
        load_settings(write(tmp_path, backup_servers=[entry]))


def test_a_slow_snapshot_listing_does_not_slow_the_outcomes(tmp_path):
    """A busy datastore opens every snapshot far slower than one per group."""
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    b, _, (_pc, bc), servers = both(tmp_path, pve_r, pbs_routes(), timeout_s=1)
    bc.slow[PBS_SNAPS] = 3
    try:
        out = call(b, "backup_outcomes")[1]
        assert out["measurement"]["complete"] is True
        assert verdicts(out)[100] == "protected"
        assert PBS_SNAPS not in [p for _, p, *_ in bc.seen]
    finally:
        stop(*servers)


def test_a_group_listing_over_the_timeout_is_could_not_measure_never_empty(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    b, _, (_pc, bc), servers = both(tmp_path, pve_r, pbs_routes(), timeout_s=1)
    bc.slow[PBS_GROUPS] = 3
    try:
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}
        assert out["measurement"]["complete"] is False
        assert out["collected_at"] == "2027-01-10T12:00:00Z"
    finally:
        stop(*servers)


@pytest.mark.parametrize("ago_h", [None, 1])  # 0, or the only snapshot's own time
def test_a_group_with_no_finished_snapshot_is_no_recovery_point(tmp_path, ago_h):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    b, _, _, servers = both(
        tmp_path, pve_r, pbs_routes(**{PBS_GROUPS: [group("vm", 100, ago_h, finished=False)]})
    )
    try:
        out = call(b, "backup_outcomes")[1]
        assert verdicts(out)[100] == "never"
        assert out["backup_servers"][0]["namespaces"][0]["snapshots"] == 1
    finally:
        stop(*servers)


def test_recovery_points_leave_out_an_unfinished_snapshot(tmp_path):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    listing = [snap("vm", 100, 1, finished=False), snap("vm", 100, 30)]
    b, _, _, servers = both(tmp_path, pve_r, pbs_routes(**{PBS_SNAPS: listing}))
    try:
        out = call(b, "list_recovery_points", {"node": "alpha", "vmid": 100})[1]
        assert [p["created"] for p in out["recovery_points"]] == ["2027-01-09T06:00:00Z"]
    finally:
        stop(*servers)


@pytest.mark.parametrize("missing", ["last-backup", "files"])
def test_a_group_row_that_cannot_be_read_is_could_not_measure(tmp_path, missing):
    pve_r = hidden_pve([{"storage": "pbs", "type": "pbs"}])
    row = group("vm", 100, 5)
    del row[missing]
    b, _, _, servers = both(tmp_path, pve_r, pbs_routes(**{PBS_GROUPS: [row]}))
    try:
        out = call(b, "backup_outcomes")[1]
        assert set(verdicts(out).values()) == {"unknown"}
        assert out["measurement"]["complete"] is False
    finally:
        stop(*servers)
