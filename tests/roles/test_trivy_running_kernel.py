# SPDX-License-Identifier: Apache-2.0
"""The trivy role's running kernel check: the flaws of the kernel that runs, asked from the scan's own database
(fake dpkg and Trivy, invented flaws), what it cannot judge, and what the sender makes of the answer."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest
from rolerun import fake, run_role
from test_trivy_intake import ON, SECRET, role_vars, send, vuln, write_scan

from homelabnext.vulnerability_intake import parse_snapshot, rows_from_snapshot, scan_record

ROLE = Path(__file__).resolve().parents[2] / "ansible" / "roles" / "trivy"
#: flaws of the source package linux: id -> (severity, fixed version or "")
FLAWS = {
    "CVE-2099-0001": ("CRITICAL", ""),  # no fix yet
    "CVE-2099-0002": ("HIGH", "6.12.20-1"),
    "CVE-2099-0003": ("HIGH", "6.12.30-1"),
    "CVE-2099-0004": ("MEDIUM", ""),
}
OLD, MID = "6.12.10+deb13-cloud-amd64", "6.12.20+deb13-cloud-amd64"
SIGNED = "linux-signed-amd64"

# looks a package up by its source name as Trivy does: linux-image from linux-signed-amd64 finds nothing
TRIVY = """
import json, re, sys
args = sys.argv[1:]
open(LOG, "a").write(json.dumps(args) + "\\n")
num = lambda v: [int(n) for n in re.findall(r"\\d+", v)]
if args[0] != "sbom":
    doc = {"Results": [{"Packages": [{"Name": "x", "Version": "1"}]}]}
    json.dump(doc, open(args[args.index("--output") + 1], "w"))
    sys.exit()
system, package = json.load(open(args[-1]))["components"]
source = {p["name"]: p["value"] for p in package["properties"]}["aquasecurity:trivy:SrcName"]
found = []
for cve, (severity, fixed) in FLAWS.items():
    listed = (system["name"], system["version"], source) == ("debian", "13", "linux")
    if listed and (not fixed or num(package["version"]) < num(fixed)):
        v = {"VulnerabilityID": cve, "PkgName": package["name"], "Severity": severity, "Title": "a flaw",
             "InstalledVersion": package["version"]}
        found.append({**v, "FixedVersion": fixed} if fixed else v)
print(json.dumps({"Results": [{"Vulnerabilities": found}]}))
"""
DPKG = """
import re, sys
num = lambda v: [int(n) for n in re.findall(r"\\d+", v)]
_, a, _, b = sys.argv[1:]
sys.exit(0 if num(a) > num(b) else 1)
"""


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A Debian 13 guest: ``machine(release, stated version, packages...)`` sets what runs and what is installed."""
    loader = importlib.machinery.SourceFileLoader(
        "trivy_running_kernel", str(ROLE / "files" / "trivy-running-kernel.py")
    )
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    path, state = tmp_path / "path", tmp_path / "state"
    path.mkdir()
    state.mkdir()
    fake(path / "dpkg", DPKG)
    log = f"LOG, FLAWS = {str(tmp_path / 'trivy.log')!r}, {FLAWS!r}\n"
    cli = fake(tmp_path / "trivy-cli", log + TRIVY)
    monkeypatch.setenv("PATH", f"{path}:{os.environ['PATH']}")
    os_release = tmp_path / "os-release"
    os_release.write_text('NAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n')
    monkeypatch.setattr(mod, "OS_RELEASE", os_release)

    def setup(release: str, stated: str, *packages: tuple[str, ...]):
        rows = "".join("\t".join(p) + "\n" for p in packages)
        fake(path / "dpkg-query", f"import sys\nsys.stdout.write({rows!r})\n")
        text = f"#1 SMP PREEMPT_DYNAMIC {stated} (2099-01-01)"
        monkeypatch.setattr(mod.os, "uname", lambda: SimpleNamespace(release=release, version=text))
        mod.newer.cache_clear()

    def check(*more: str) -> dict:
        assert mod.main(["--state", str(state), "--trivy", cli, *more]) == 0
        return json.loads((state / "running-kernel.json").read_text())

    return SimpleNamespace(
        set=setup, check=check, state=state, os_release=os_release, cli=cli, mod=mod
    )


def package(release: str, version: str, source: str = SIGNED, status: str = "installed"):
    return (f"linux-image-{release}", version, source, status)


def found(doc: dict) -> dict[str, dict]:
    return {v["VulnerabilityID"]: v for r in doc["Results"] for v in r["Vulnerabilities"]}


# ------------------------------------------------------------------ what runs


def test_a_kernel_with_every_fix_reports_the_flaws_that_have_none(machine, tmp_path):
    release = "6.12.30+deb13-cloud-amd64"
    machine.set(release, "Debian 6.12.30-1", package(release, "6.12.30-1"))
    flaws = found(machine.check())
    assert list(flaws) == ["CVE-2099-0001"]  # MEDIUM is below the limit
    assert flaws["CVE-2099-0001"]["PkgName"] == f"linux-image-{release}"
    assert flaws["CVE-2099-0001"]["InstalledVersion"] == "6.12.30-1"
    assert "FixedVersion" not in flaws["CVE-2099-0001"]
    (args,) = map(json.loads, (tmp_path / "trivy.log").read_text().splitlines())
    assert "--skip-db-update" in args  # the scan's own database, no second download


def test_a_kernel_older_than_the_fix_reports_it_with_the_fixed_version(machine):
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"))
    flaws = found(machine.check())
    assert {k: v.get("FixedVersion") for k, v in flaws.items()} == {
        "CVE-2099-0001": None,
        "CVE-2099-0002": "6.12.20-1",
        "CVE-2099-0003": "6.12.30-1",
    }
    assert {v["Title"] for v in flaws.values()} == {"a flaw"}  # nothing newer waits


@pytest.mark.parametrize(
    "newer",
    [package(MID, "6.12.20-1"), package(OLD, "6.12.20-1")],
    ids=["another release", "the same release name, a newer package"],
)
def test_the_running_kernel_counts_and_a_fix_already_installed_says_restart(machine, newer):
    rows = {p[0]: p for p in (package(OLD, "6.12.10-1"), newer)}
    machine.set(OLD, "Debian 6.12.10-1", *rows.values())
    flaws = found(machine.check())
    assert {v["InstalledVersion"] for v in flaws.values()} == {"6.12.10-1"}
    mark = "Restart missing (6.12.20-1 is installed, 6.12.10-1 runs): a flaw"
    assert {k: v["Title"] for k, v in flaws.items()} == {
        "CVE-2099-0001": "a flaw",  # no fix
        "CVE-2099-0002": mark,
        "CVE-2099-0003": "a flaw",  # the installed one lacks it too
    }


@pytest.mark.parametrize(
    "other",
    [
        package("6.12.20+deb13-amd64", "6.12.20-1"),  # a restart does not pick another flavour
        package("6.12.20+deb13-cloud-amd64-dbg", "6.12.20-1", "linux"),
        package("6.17.8+deb13-cloud-amd64", "6.17.8-1~bpo13+1"),
        package(MID, "6.12.20-1", status="config-files"),
    ],
)
def test_what_no_restart_would_start_is_no_missing_restart(machine, other):
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"), other)
    assert found(machine.check())["CVE-2099-0002"]["Title"] == "a flaw"


def test_the_severity_limit_is_the_scans_own(machine):
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"))
    assert "CVE-2099-0004" in found(machine.check("--severity", "MEDIUM,HIGH,CRITICAL"))
    assert list(found(machine.check("--severity", "CRITICAL"))) == ["CVE-2099-0001"]


# ------------------------------------------------------------------ what it cannot judge

BPO = "6.17.8+deb13-cloud-amd64"


@pytest.mark.parametrize(
    ("release", "stated", "packages", "why"),
    [
        ("6.8.12-4-pve", "PMX 6.8.12-4", [], "no installed Debian package holds"),
        (OLD, "Debian 6.12.10-1", [], "no installed Debian package holds"),  # a container
        (OLD, "Debian 6.12.10-1", [package(OLD, "6.12.10-1", status="config-files")], "no installed"),
        ("6.12.10-own", "me", [package("6.12.10-own", "1", "linux-upstream")], "not the Debian release's own"),
        (OLD, "me", [package(OLD, "6.12.10-1")], "not the Debian release's own"),
        (OLD, "Debian 6.12.10-1", [package(OLD, "6.12.10-1", "other")], "not the Debian release's own"),
        (OLD, "Debian 6.12.10-1", [package(OLD, "6.12.10-1", "linux-signed-6.12-amd64")], "not the Debian release's own"),
        (BPO, "Debian 6.17.8-1~bpo13+1", [package(BPO, "6.17.8-1~bpo13+1")], "not the Debian release's own"),
    ],
)  # fmt: skip
def test_a_kernel_it_cannot_judge_is_not_scanned_with_the_reason(
    machine, release, stated, packages, why
):
    machine.set(release, stated, *packages)
    doc = machine.check()
    assert doc["Results"] == [] and why in doc["NotScanned"]


@pytest.mark.parametrize(
    ("system", "why"),
    [
        ('ID=ubuntu\nVERSION_ID="24.04"\n', "not a numbered Debian release"),
        ("ID=debian\n", "not a numbered Debian release"),  # testing
        ('ID=debian\nVERSION_ID="99"\n', "no list of kernel flaws for Debian 99"),
    ],
)
def test_a_system_without_a_flaw_list_is_not_scanned_never_clean(machine, system, why):
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"))
    machine.os_release.write_text(system)
    assert why in machine.check()["NotScanned"]


def test_a_failing_scanner_is_not_scanned_and_leaves_no_older_answer(machine, capsys):
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"))
    assert found(machine.check())
    fake(Path(machine.cli), "import sys\nsys.exit('database error')\n")
    assert machine.check() == {"Results": [], "NotScanned": "the scanner failed (exit 1)"}
    assert "database error" in capsys.readouterr().err
    fake(Path(machine.cli), "print('no json')\n")
    assert machine.mod.main(["--state", str(machine.state), "--trivy", machine.cli]) == 0
    assert not (machine.state / "running-kernel.json").exists()
    assert machine.mod.main(["--no-such-flag"]) == 0


# ------------------------------------------------------------------ the sender


def test_the_findings_are_the_hosts_own_and_the_receiver_takes_them(machine):
    write_scan(machine.state, rootfs=[vuln("CVE-2099-0009", "p", "1")])
    machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"), package(MID, "6.12.20-1"))
    machine.check()
    doc = send.snapshot(machine.state, "host-01")
    assert doc["not_scanned"] == []
    assert doc["running_kernel"] == f"linux-image-{OLD} 6.12.10-1"
    rows = {r["cve_uid"]: r for r in rows_from_snapshot(parse_snapshot(doc))}
    assert set(rows) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0009"}
    unfixed, waits = rows["CVE-2099-0001"], rows["CVE-2099-0002"]
    assert unfixed["fix_available"] is False and waits["fix_available"] is True
    assert (waits["image"], waits["package_name"]) == ("rootfs", f"linux-image-{OLD}")
    assert (waits["package_version"], waits["fixed_version"]) == ("6.12.10-1", "6.12.20-1")
    assert waits["message"].startswith("Restart missing (6.12.20-1 is installed")


def test_a_flaw_in_both_reports_is_one_row_the_kernel_parts(machine):
    """An unsigned kernel's source is linux: the root filesystem scan names it as well."""
    name = f"{OLD}-unsigned"
    write_scan(machine.state, rootfs=[vuln("CVE-2099-0002", f"linux-image-{name}", "6.12.10-1")])
    machine.set(
        OLD, "Debian 6.12.10-1", package(name, "6.12.10-1", "linux"), package(MID, "6.12.20-1")
    )
    machine.check()
    rows = rows_from_snapshot(parse_snapshot(send.snapshot(machine.state, "host-01")))
    (row,) = [r for r in rows if r["cve_uid"] == "CVE-2099-0002"]
    assert row["message"].startswith("Restart missing")


@pytest.mark.parametrize("case", ["unknown", "absent", "older", "broken"])
def test_no_answer_is_listed_and_changes_nothing_else_of_the_scan(machine, case):
    state = machine.state
    write_scan(state, rootfs=[vuln("CVE-2099-0009", "p", "1")])
    os.utime(state / "rootfs.json", (4070908800, 4070908800))
    report = state / "running-kernel.json"
    machine.set("6.8.12-4-pve", "PMX 6.8.12-4")
    machine.check()
    if case == "absent":
        report.unlink()
    elif case == "older":  # last night's
        report.write_text(
            json.dumps({"Results": [{"Vulnerabilities": [vuln("CVE-2099-0001", "k", "1")]}]})
        )
        os.utime(report, (1, 1))
    elif case == "broken":
        report.write_text('{"Results": [')
    doc = send.snapshot(state, "host-01")
    why = "no installed Debian package holds the running kernel 6.8.12-4-pve"
    assert doc["not_scanned"] == [
        f"running-kernel: {why if case == 'unknown' else 'its check left no result'}"
    ]
    assert doc["running_kernel"] == ""
    assert [f["cve"] for f in doc["findings"]] == ["CVE-2099-0009"]
    assert doc["scanned_at"] == "2099-01-01T00:00:00Z"


def test_a_scanned_kernel_without_a_flaw_is_told_from_one_never_scanned(machine):
    write_scan(machine.state, rootfs=[])
    release = "6.12.30+deb13-cloud-amd64"
    machine.set(release, "Debian 6.12.30-1", package(release, "6.12.30-1"))
    machine.check("--severity", "HIGH")  # its one open flaw is CRITICAL
    snap = parse_snapshot(send.snapshot(machine.state, "host-01"))
    record = scan_record(snap, snap.scanned_at)
    assert (record["findings"], record["not_scanned"]) == (0, [])
    assert record["running_kernel"] == f"linux-image-{release} 6.12.30-1"


# ------------------------------------------------------------------ the role


def test_the_unit_runs_it_after_the_scan_and_before_the_sender_with_the_scans_settings(tmp_path):
    v = role_vars(
        tmp_path, trivy_severity="MEDIUM", trivy_timeout="1h", trivy_cli="/opt/x/trivy", **ON
    )
    r = run_role(tmp_path, "trivy", "config", v, env=SECRET)
    assert r.returncode == 0, r.stdout + r.stderr
    script = tmp_path / "bin" / "trivy-running-kernel"
    assert script.stat().st_mode & 0o777 == 0o750
    lines = (tmp_path / "units" / "hnx-trivy.service").read_text().splitlines()
    (line,) = [x for x in lines if str(script) in x]
    assert line.startswith("ExecStartPost=-")  # its failure never fails the scan
    assert shlex.split(line)[1:] == [
        "--state", str(tmp_path / "state"), "--trivy", "/opt/x/trivy",
        "--severity", "MEDIUM,HIGH,CRITICAL", "--timeout", "1h",
    ]  # fmt: skip
    sender = next(i for i, x in enumerate(lines) if "intake-send" in x)
    scan = next(i for i, x in enumerate(lines) if x.startswith("ExecStart="))
    assert scan < lines.index(line) < sender


@pytest.mark.parametrize("judged", [True, False])
def test_health_counts_the_kernels_findings_and_accepts_a_kernel_it_cannot_judge(
    machine, tmp_path, judged
):
    write_scan(machine.state, rootfs=[])
    if judged:
        machine.set(OLD, "Debian 6.12.10-1", package(OLD, "6.12.10-1"))
    else:
        machine.set("6.8.12-4-pve", "PMX 6.8.12-4")
    machine.check()
    v = role_vars(tmp_path, trivy_max_findings=0)
    r = run_role(tmp_path, "trivy", "health", v, env={"PATH": os.environ["PATH"], **SECRET})
    assert (r.returncode != 0) is judged, r.stdout + r.stderr
    assert ("3 finding(s) (at most 0)" in r.stdout) is judged
