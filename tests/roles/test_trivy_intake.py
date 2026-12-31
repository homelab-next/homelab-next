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
import re
import shlex
import socket
import subprocess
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
        "trivy_delta_script": str(tmp_path / "bin" / "sbom-delta"),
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
    assert "intake-send" not in (tmp_path / "units" / "hnx-trivy.service").read_text()


def test_set_it_installs_the_sender_a_root_only_file_and_the_unit_line_without_the_key_in_them(
    tmp_path,
):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path, **ON), env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    assert KEY not in r.stdout + r.stderr
    conf = tmp_path / "etc" / "trivy-intake.conf"
    assert oct(conf.stat().st_mode & 0o777) == "0o600"
    assert f"url={URL}\n" in conf.read_text() and f"key={KEY}\n" in conf.read_text()
    assert (
        "host=localhost\n" in conf.read_text()
    )  # no host facts in the test: the inventory's short name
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
    assert "intake-send" not in (tmp_path / "units" / "hnx-trivy.service").read_text()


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
        # written after the scan (test_trivy_running_kernel.py): here a kernel with no flaw
        kernel = {"Results": [], "RunningKernel": "linux-image-6.12.9-amd64 6.12.9-1"}
        (state / "running-kernel.json").write_text(json.dumps(kernel))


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


def test_no_last_run_means_the_scan_did_not_finish_and_nothing_is_sent(tmp_path, capture, capsys):
    _srv, h = capture
    write_scan(tmp_path / "state", rootfs=[vuln("CVE-2099-0001", "p", "1")], last_run=None)
    assert run_sender(tmp_path, config(tmp_path, url_of(_srv))) == 0
    assert h.seen == [] and "nothing sent" in capsys.readouterr().err


def sent(h) -> dict:
    return json.loads(gzip.decompress(h.seen[-1][2]))


def test_one_failed_image_still_sends_the_rest_and_names_the_image(tmp_path, capture):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(
        state,
        rootfs=[vuln("CVE-2099-0001", "p", "1")],
        images={"registry.example.com/ok:1": [vuln("CVE-2099-0002", "q", "2")]},
        last_run="1",  # the scan reported a failure: one image
    )
    (state / "images" / "failed").write_text("registry.example.com/big:9\n")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    doc = sent(h)
    assert sorted(f["cve"] for f in doc["findings"]) == ["CVE-2099-0001", "CVE-2099-0002"]
    assert doc["not_scanned"] == ["registry.example.com/big:9"]


def test_a_failed_rootfs_scan_with_an_old_report_is_not_sent_as_todays(tmp_path, capture):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(
        state,
        rootfs=[vuln("CVE-2099-0001", "old", "1")],
        images={"registry.example.com/ok:1": [vuln("CVE-2099-0002", "q", "2")]},
        last_run="1",
    )
    (state / "images" / "failed").write_text("rootfs\n")
    old = datetime(2026, 11, 1, 3, 0, tzinfo=UTC).timestamp()
    new = datetime(2026, 12, 1, 3, 20, tzinfo=UTC).timestamp()
    os.utime(state / "rootfs.json", (old, old))  # last night's, or older
    os.utime(state / "last-run", (new, new))
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    doc = sent(h)
    assert [f["cve"] for f in doc["findings"]] == [
        "CVE-2099-0002"
    ]  # the old rootfs findings are out
    assert doc["not_scanned"] == ["rootfs"]
    assert doc["scanned_at"] == "2026-12-01T03:20:00Z"  # last-run's time, not the old report's


def test_an_engine_that_did_not_list_its_containers_is_named_as_not_scanned(tmp_path, capture):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(state, rootfs=[vuln("CVE-2099-0001", "p", "1")], last_run="1")
    (state / "images" / "unlisted").write_text("docker\n")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    doc = sent(h)  # without the entry the receiver would read every image's flaws as fixed
    assert doc["not_scanned"] == ["containers: docker could not list them"]
    assert len(doc["findings"]) == 1


def test_nothing_scanned_at_all_is_still_sent_with_the_list(tmp_path, capture):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(state, rootfs=None, last_run="1")
    (state / "images" / "failed").write_text("rootfs\nregistry.example.com/big:9\nrootfs\n")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    doc = sent(h)
    assert doc["findings"] == [] and doc["not_scanned"] == ["rootfs", "registry.example.com/big:9"]


def test_a_nonzero_last_run_with_no_failed_file_sends_and_lists_nothing(tmp_path, capture):
    srv, h = capture
    write_scan(tmp_path / "state", rootfs=[vuln("CVE-2099-0001", "p", "1")], last_run="1")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0  # e.g. only the SBOM failed
    assert sent(h)["not_scanned"] == [] and len(sent(h)["findings"]) == 1


@pytest.mark.parametrize("which", ["rootfs", "image"])
def test_an_unreadable_report_is_listed_not_scanned_and_the_rest_is_sent(tmp_path, capture, which):
    srv, h = capture
    state = tmp_path / "state"
    write_scan(
        state,
        rootfs=[vuln("CVE-2099-0001", "p", "1")],
        images={"registry.example.com/x:1": [vuln("CVE-2099-0002", "q", "2")]},
    )
    path = state / ("rootfs.json" if which == "rootfs" else "images/image-0.json")
    path.write_text("{not json")
    assert run_sender(tmp_path, config(tmp_path, url_of(srv))) == 0
    doc = sent(h)
    assert doc["not_scanned"] == ["rootfs" if which == "rootfs" else "image-0"]
    assert len(doc["findings"]) == 1


def test_the_host_is_the_configured_one_else_the_short_name(tmp_path, capture, monkeypatch):
    srv, h = capture
    write_scan(tmp_path / "state", rootfs=[])
    conf = tmp_path / "c.conf"
    conf.write_text(f"url={url_of(srv)}\nkey={KEY}\nhost=short-01\n")
    assert send.main(["--config", str(conf), "--state", str(tmp_path / "state")]) == 0
    assert sent(h)["host"] == "short-01"
    conf.write_text(f"url={url_of(srv)}\nkey={KEY}\n")
    monkeypatch.setattr(send.socket, "gethostname", lambda: "short-02.example.com")
    assert send.main(["--config", str(conf), "--state", str(tmp_path / "state")]) == 0
    assert sent(h)["host"] == "short-02"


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


def test_the_host_in_the_configuration_is_the_variable(tmp_path):
    v = role_vars(tmp_path, **ON, trivy_intake_host="short-01")
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    assert "host=short-01\n" in (tmp_path / "etc" / "trivy-intake.conf").read_text()
    bad = run_role(tmp_path, "trivy", "config", {**v, "trivy_intake_host": "a b"}, env=SECRET)
    assert bad.returncode != 0


def test_every_trivy_call_carries_the_timeout_and_the_unit_has_no_start_limit(tmp_path):
    v = role_vars(tmp_path, trivy_timeout="1h30m", trivy_scan_containers=True)
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    script = (tmp_path / "bin" / "scan").read_text()
    calls = [x for x in script.splitlines() if re.match(r"\s*(trivy image|scan_machine) ", x)]
    assert "--timeout 1h30m" in script.split("OPTS=")[1].splitlines()[0]
    assert len(calls) == 3 and all("$OPTS" in x for x in calls)  # scan, SBOM, image
    rootfs = [x for x in script.splitlines() if re.match(r"\s*trivy rootfs ", x)]
    assert len(rootfs) == 1 and 'rootfs "$@" ' in rootfs[0]  # what scan_machine was given
    assert "TimeoutStartSec=infinity" in (tmp_path / "units" / "hnx-trivy.service").read_text()
    (tmp_path / "d").mkdir()
    default = role_vars(tmp_path / "d")
    assert run_role(tmp_path / "d", "trivy", "config", default, env=SECRET).returncode == 0
    assert "--timeout 30m" in (tmp_path / "d" / "bin" / "scan").read_text()


@pytest.mark.parametrize("value", ["", "30", "30 m", "1d", "30m; rm -rf /", "-5m"])
def test_a_timeout_that_is_not_a_go_duration_is_refused(tmp_path, value):
    r = run_role(tmp_path, "trivy", "config", role_vars(tmp_path, trivy_timeout=value), env=SECRET)
    assert r.returncode != 0 and "trivy:" in r.stdout + r.stderr


def test_a_failed_rootfs_scan_is_written_to_the_failed_list_but_a_failed_sbom_is_not(tmp_path):
    fake_cli = tmp_path / "trivy-cli"
    fake_cli.write_text(
        '#!/bin/sh\ncase "$*" in *cyclonedx*) exit 4;; *--scanners*) [ -e "$FAIL_ROOTFS" ] && exit 5;; esac\n'
        'out=""; while [ $# -gt 0 ]; do [ "$1" = --output ] && out="$2"; shift; done\n'
        '[ -n "$out" ] && echo \'{}\' > "$out"; exit 0\n'
    )
    fake_cli.chmod(0o755)
    v = role_vars(tmp_path, trivy_cli=str(fake_cli), trivy_skip_db_update=True)
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    state = tmp_path / "state"
    fail = tmp_path / "fail-rootfs"
    env = {**os.environ, "FAIL_ROOTFS": str(fail)}
    subprocess.run(["sh", str(tmp_path / "bin" / "scan")], check=True, capture_output=True, env=env)
    assert (state / "last-run").read_text().strip() == "4"  # the SBOM failed: not a partial scan
    assert not (state / "images" / "failed").exists()
    (state / "rootfs.json").write_text('{"old": true}')
    fail.write_text("")
    subprocess.run(["sh", str(tmp_path / "bin" / "scan")], check=True, capture_output=True, env=env)
    assert (state / "images" / "failed").read_text().splitlines() == ["rootfs"]
    assert (state / "rootfs.json").read_text() == '{"old": true}'  # still the old report on disk


def run_unit(unit: str, env: dict, installed: dict[str, str]) -> tuple[list[str], bool]:
    """The unit's ExecStart=/ExecStartPost= lines as systemd runs a oneshot's: in order, stopping at the first
    failure of a line without the ``-`` prefix.  ``installed`` maps the unit's fixed program paths to the test's
    copies.  Returns the programs that ran and whether the unit failed."""
    ran = []
    for line in unit.splitlines():
        m = re.match(r"ExecStart(?:Post)?=(-?)(.*)", line)
        if not m:
            continue
        argv = shlex.split(m.group(2))
        argv[0] = installed.get(argv[0], argv[0])
        ran.append(Path(argv[0]).name)
        if subprocess.run(argv, env=env, capture_output=True).returncode != 0 and not m.group(1):
            return ran, True
    return ran, False


@pytest.mark.parametrize(("scanner_exit", "unit_fails"), [(0, False), (1, True)])
def test_a_failed_scan_fails_the_job_after_the_files_are_written_and_sent(
    tmp_path, scanner_exit, unit_fails
):
    fake_cli = tmp_path / "trivy-cli"
    fake_cli.write_text(
        '#!/bin/sh\nout=""; while [ $# -gt 0 ]; do [ "$1" = --output ] && out="$2"; shift; done\n'
        f'[ -n "$out" ] && echo \'{{}}\' > "$out"; exit {scanner_exit}\n'
    )
    fake_cli.chmod(0o755)
    v = role_vars(tmp_path, trivy_cli=str(fake_cli), trivy_skip_db_update=True, **ON)
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    # stands in for the installed sender: what matters here is that the unit still runs it
    (tmp_path / "bin" / "intake-send").write_text("#!/bin/sh\nexit 0\n")
    unit = (tmp_path / "units" / "hnx-trivy.service").read_text()
    installed = {"/usr/local/libexec/homelabnext/trivy-scan": str(tmp_path / "bin" / "scan")}
    ran, failed = run_unit(unit, dict(os.environ), installed)
    assert failed is unit_fails
    # all three get a partial scan too
    assert ran == ["scan", "sbom-delta", "trivy-running-kernel", "intake-send", "grep"]
    assert (tmp_path / "state" / "last-run").read_text().strip() == str(scanner_exit)
    assert (tmp_path / "state" / "rootfs.json").exists()


def test_a_last_run_that_cannot_be_written_fails_the_scan_script(tmp_path):
    """A full disk would otherwise leave the previous run's 0 for the unit to read."""
    v = role_vars(tmp_path, trivy_cli="true", trivy_skip_db_update=True)
    assert run_role(tmp_path, "trivy", "config", v, env=SECRET).returncode == 0
    (tmp_path / "state" / "last-run.tmp").mkdir(parents=True)  # the write is refused
    r = subprocess.run(["sh", str(tmp_path / "bin" / "scan")], capture_output=True)
    assert r.returncode == 1
