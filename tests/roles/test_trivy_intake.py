# SPDX-License-Identifier: Apache-2.0
"""The trivy role's sender (``trivy_intake_url``): off by default, installed and configured root-only when
set, never failing the scan; the sender script itself against a real receiver handler and against a server
that misbehaves (synthetic scans only, no outside address)."""

from __future__ import annotations

import ast
import gzip
import http.server
import importlib.machinery
import importlib.util
import json
import os
import socket
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

import pytest
from rolerun import last_run_vars, logging_fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "ansible" / "roles" / "trivy"
SENDER = ROLE / "files" / "trivy-intake-send.py"
RECEIVER = (
    ROOT
    / "modules/vulnerability-intake/roles/vulnerability_intake/files/hnx_vulnerability_intake.py"
)
LOOPBACK = socket.gethostbyname("localhost")
KEY = "k-example-0123456789abcdef"
URL = "https://intake.example.com/api/v1/vulnerability/ingest"
HOST = "host-01.example.com"


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


send = _load("trivy_intake_send", SENDER)
receiver = _load("hnx_vulnerability_intake", RECEIVER)


# ------------------------------------------------------------------ the role


def role_vars(tmp_path: Path, **more) -> dict:
    (tmp_path / "units").mkdir(exist_ok=True)
    v = {
        "trivy_unit_dir": str(tmp_path / "units"),
        "trivy_script": str(tmp_path / "bin" / "scan"),
        "trivy_state_dir": str(tmp_path / "state"),
        "trivy_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "trivy_severity": "HIGH",
        "trivy_intake_script": str(tmp_path / "bin" / "intake-send"),
        "trivy_intake_config": str(tmp_path / "etc" / "trivy-intake.conf"),
        **last_run_vars(tmp_path, "trivy"),
    }
    v.update(more)
    return v


SECRET = {"HNX_SECRET_TRIVY_INTAKE_KEY": KEY}
ON = {"trivy_intake_url": URL, "trivy_intake_key_ref": "secret:trivy/intake-key"}


def test_the_sender_is_off_by_default_no_script_no_file_no_unit_line(tmp_path):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path), env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "bin" / "intake-send").exists()
    assert not (tmp_path / "etc" / "trivy-intake.conf").exists()
    assert "ExecStartPost" not in (tmp_path / "units" / "hnx-trivy.service").read_text()


def test_set_it_installs_the_sender_a_root_only_file_and_the_unit_line_without_the_key_in_them(
    tmp_path,
):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path, **ON), env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert KEY not in r.stdout + r.stderr
    conf = tmp_path / "etc" / "trivy-intake.conf"
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    assert f"url={URL}\n" in conf.read_text() and f"key={KEY}\n" in conf.read_text()
    script = tmp_path / "bin" / "intake-send"
    assert oct(script.stat().st_mode & 0o777) == "0o750"
    assert script.read_text() == SENDER.read_text()
    unit = (tmp_path / "units" / "hnx-trivy.service").read_text()
    assert f"ExecStartPost=-{script} --config {conf} --state {tmp_path}/state\n" in unit
    assert unit.index("ExecStart=") < unit.index("ExecStartPost=") < unit.index("ExecStopPost=")
    assert KEY not in unit


def test_a_second_run_changes_nothing_and_turning_it_off_removes_the_sender(tmp_path):
    v = role_vars(tmp_path, **ON)
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    again = run_role(tmp_path, "trivy", "config", v, env=SECRET)
    assert again.returncode == 0, again.stdout
    # the role's own timer task reports a change against the fake systemctl; the sender's tasks do not
    changed = [x for x in again.stdout.splitlines() if x.startswith("changed:")]
    assert len(changed) == 1 and "enable --now" in changed[0], again.stdout
    off = run_role(tmp_path, "trivy", "config", role_vars(tmp_path), env=SECRET)
    assert off.returncode == 0, off.stdout + off.stderr
    assert not (tmp_path / "bin" / "intake-send").exists()
    assert not (tmp_path / "etc" / "trivy-intake.conf").exists()
    assert "ExecStartPost" not in (tmp_path / "units" / "hnx-trivy.service").read_text()


@pytest.mark.parametrize(
    "over",
    [
        {"trivy_intake_url": "http://intake.example.com/x", "trivy_intake_key_ref": "secret:t/k"},
        {"trivy_intake_url": URL},  # no key
        {"trivy_intake_key_ref": "secret:trivy/intake-key"},  # no address
        {"trivy_intake_url": URL, "trivy_intake_key_ref": "trivy/intake-key"},
        {**ON, "trivy_intake_config": "/etc/../x"},
        {"trivy_intake_url": URL + "\nExecStartPost=/bin/x", "trivy_intake_key_ref": "secret:t/k"},
    ],
)
def test_a_bad_intake_setting_is_refused_and_writes_nothing(tmp_path, over):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path, **over), env=SECRET)
    assert r.returncode != 0 and "trivy:" in r.stdout + r.stderr
    assert not (tmp_path / "bin" / "intake-send").exists()
    assert not (tmp_path / "etc" / "trivy-intake.conf").exists()
    assert KEY not in r.stdout + r.stderr


# ------------------------------------------------------------------ the sender script


def vuln(cve, pkg, version, severity="HIGH", **more):
    v = {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": version, "Severity": severity}
    v.update(more)
    return v


def write_scan(state: Path, rootfs=None, images=None, last_run="0"):
    state.mkdir(parents=True, exist_ok=True)
    (state / "images").mkdir(exist_ok=True)
    if rootfs is not None:
        (state / "rootfs.json").write_text(json.dumps({"Results": [{"Vulnerabilities": rootfs}]}))
    for i, (name, vulns) in enumerate((images or {}).items()):
        report = {"ArtifactName": name, "Results": [{"Vulnerabilities": vulns}]}
        (state / "images" / f"image-{i}.json").write_text(json.dumps(report))
    if last_run is not None:
        (state / "last-run").write_text(last_run + "\n")


def config(tmp_path, url, key=KEY) -> Path:
    path = tmp_path / "intake.conf"
    path.write_text(f"# managed\nurl={url}\nkey={key}\n")
    return path


class Capture(http.server.BaseHTTPRequestHandler):
    status = 202
    seen: ClassVar[list] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
        self.send_response(type(self).status)
        self.send_header("Content-Length", "2")
        if type(self).status in (301, 302):
            self.send_header("Location", "https://elsewhere.example.com/x")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture
def capture():
    handler = type("H", (Capture,), {"seen": [], "status": 202})
    srv = http.server.ThreadingHTTPServer((LOOPBACK, 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv, handler
    srv.shutdown()
    srv.server_close()
    t.join(timeout=5)


def url_of(srv) -> str:
    return f"http://{LOOPBACK}:{srv.server_address[1]}/api/v1/vulnerability/ingest"


def run_sender(tmp_path, conf, state=None, capsys=None):
    return send.main(
        ["--config", str(conf), "--state", str(state or tmp_path / "state"), "--host", HOST]
    )


def test_no_configuration_file_is_a_no_op_that_reaches_nothing(tmp_path, capture, capsys):
    _srv, h = capture
    write_scan(tmp_path / "state", rootfs=[vuln("CVE-2099-0001", "p", "1")])
    assert run_sender(tmp_path, tmp_path / "absent.conf") == 0
    out = capsys.readouterr()
    assert out.out == "" and out.err == "" and h.seen == []


def test_the_snapshot_is_the_whole_scan_the_host_and_every_image(tmp_path, capture, capsys):
    srv, h = capture
    write_scan(
        tmp_path / "state",
        rootfs=[
            vuln("CVE-2099-0001", "libexample", "1.0", FixedVersion="1.1", Title="a flaw",
                 CVSS={"nvd": {"V3Score": 7.5, "V2Score": 5.0}, "redhat": {"V3Score": 8.1}}),
            {"VulnerabilityID": "", "PkgName": "x"},  # no id: left out
        ],
        images={"registry.example.com/team/web:1.4": [vuln("CVE-2099-0002", "web-lib", "2", "CRITICAL")]},
    )  # fmt: skip
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    printed = capsys.readouterr().out
    assert "sent 2 findings" in printed and KEY not in printed
    ((path, headers, body),) = h.seen
    assert path == "/api/v1/vulnerability/ingest" and headers["x-api-key"] == KEY
    assert headers["content-encoding"] == "gzip"
    doc = json.loads(gzip.decompress(body))
    assert (doc["schema_version"], doc["host"]) == (1, HOST)
    assert doc["scanned_at"].endswith("Z") and "T" in doc["scanned_at"]
    assert doc["findings"] == [
        {"cve": "CVE-2099-0001", "package": "libexample", "version": "1.0", "severity": "HIGH",
         "fixed_version": "1.1", "title": "a flaw", "cvss": 8.1},
        {"cve": "CVE-2099-0002", "package": "web-lib", "version": "2", "severity": "CRITICAL",
         "image": "registry.example.com/team/web:1.4"},
    ]  # fmt: skip


def test_a_clean_scan_is_sent_as_a_snapshot_with_no_findings(tmp_path, capture):
    srv, h = capture
    write_scan(tmp_path / "state", rootfs=[])
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    assert json.loads(gzip.decompress(h.seen[0][2]))["findings"] == []


def test_what_the_sender_posts_is_what_the_receiver_accepts(tmp_path, capsys):
    """The two halves together: the real receiver handler answers 202 and the rows are the findings."""
    from conformance.fakes.object_store import FakeObjectStore

    store = FakeObjectStore()
    store.create_bucket("soc-staging")
    spool = receiver.make_spool(
        tmp_path / "spool", store, bucket="soc-staging", prefix="p/", tlp="amber", flush_rows=100,
    )  # fmt: skip
    records = receiver.ScanRecords(tmp_path / "scans")
    fixed = datetime(2026, 12, 1, 8, tzinfo=UTC)
    srv = http.server.ThreadingHTTPServer(
        (LOOPBACK, 0), receiver._handler(spool, records, KEY, clock=lambda: fixed)
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        write_scan(
            tmp_path / "state",
            rootfs=[vuln("CVE-2099-0001", "p", "1"), vuln("CVE-2099-0001", "p", "1")],
            images={"registry.example.com/x:1": [vuln("CVE-2099-0001", "p", "1")]},
        )
        scanned = fixed.timestamp() - 3600  # the receiver's clock is fixed: the scan is an hour old
        os.utime(tmp_path / "state" / "rootfs.json", (scanned, scanned))
        assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
        assert "HTTP 202" in capsys.readouterr().out
        rows = [
            json.loads(x) for x in (tmp_path / "spool" / "current.ndjson").read_text().splitlines()
        ]
        assert sorted(r["image"] for r in rows) == ["registry.example.com/x:1", "rootfs"]
        assert json.loads((tmp_path / "scans" / f"{HOST}.json").read_text())["findings"] == 2
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


@pytest.mark.parametrize("status", [401, 400, 500, 503, 301])
def test_a_receiver_that_refuses_never_fails_the_scan_or_prints_the_key(
    tmp_path, capture, capsys, status
):
    srv, h = capture
    h.status = status
    write_scan(tmp_path / "state", rootfs=[vuln("CVE-2099-0001", "p", "1")])
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    seen = capsys.readouterr()
    assert f"HTTP {status}" in seen.err and KEY not in seen.out + seen.err
    assert len(h.seen) == 1  # a redirect is not followed with the key


def test_an_unreachable_receiver_a_bad_address_and_a_garbled_config_never_fail_the_scan(
    tmp_path, capsys
):
    write_scan(tmp_path / "state", rootfs=[vuln("CVE-2099-0001", "p", "1")])
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        dead = f"http://{LOOPBACK}:{s.getsockname()[1]}/x"
    assert run_sender(tmp_path, config(tmp_path, dead)) == 0
    assert "failed" in capsys.readouterr().err
    assert run_sender(tmp_path, config(tmp_path, "http://intake.example.com/x")) == 0  # not https
    assert "https" in capsys.readouterr().err
    assert run_sender(tmp_path, config(tmp_path, "not a url")) == 0
    bad = tmp_path / "bad.conf"
    bad.write_bytes(b"\xff\xfe\x00 garbage")
    assert run_sender(tmp_path, bad) == 0
    empty = tmp_path / "empty.conf"
    empty.write_text("url=\n")
    assert run_sender(tmp_path, empty) == 0
    assert "needs url= and key=" in capsys.readouterr().err
    assert send.main(["--no-such-flag"]) == 0


@pytest.mark.parametrize(
    "case", ["no-last-run", "failed-run", "no-rootfs", "damaged-rootfs", "damaged-image"]
)
def test_a_scan_that_was_not_whole_is_never_sent(tmp_path, capture, capsys, case):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(
        state,
        rootfs=None if case == "no-rootfs" else [vuln("CVE-2099-0001", "p", "1")],
        images={"registry.example.com/x:1": []},
        last_run=None if case == "no-last-run" else ("1" if case == "failed-run" else "0"),
    )
    if case == "damaged-rootfs":
        (state / "rootfs.json").write_text("{not json")
    if case == "damaged-image":
        (state / "images" / "image-0.json").write_text("{not json")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    assert h.seen == [] and "nothing sent" in capsys.readouterr().err


def test_the_sender_uses_the_standard_library_only_and_reads_no_proxy():
    tree = ast.parse(SENDER.read_text())
    roots = {
        (n.module or "").split(".")[0] if isinstance(n, ast.ImportFrom) else a.name.split(".")[0]
        for n in ast.walk(tree)
        for a in (n.names if isinstance(n, ast.Import | ast.ImportFrom) else [])
    }
    assert roots <= set(sys.stdlib_module_names), roots - set(sys.stdlib_module_names)
    assert "ProxyHandler({})" in SENDER.read_text()
    assert os.access(SENDER, os.R_OK)
