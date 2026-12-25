#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: trivy-running-kernel
#   kind: job
#   purpose: After the nightly Trivy scan, report the flaws of the kernel that runs, which the root filesystem scan never names on Debian, from the same database; never fail the scan.
#   owner: platform
#   trigger: [role:trivy]
#   inputs: the running kernel (uname), /etc/os-release, dpkg's list of installed linux-image packages, and the vulnerability database the scan just used (never updated here)
#   outputs: running-kernel.json under the role's state directory (a Trivy report with RunningKernel, the package and version that was scanned, or NotScanned with the reason) and one journal line
#   installs_to: /usr/local/libexec/homelabnext/trivy-running-kernel
#   exit:
#     "0": always (a problem here never fails the scan; the report or its absence says so)
"""The flaws of the running kernel (role ``trivy``).

Debian builds the installed ``linux-image`` packages from the source package ``linux-signed-<arch>``, and
its flaw list names the source ``linux``.  Trivy looks a package up by its source, so the root filesystem
scan names no flaw of an installed kernel.  This asks the same Trivy, with the database the scan just used,
about one package given as a small CycloneDX file: the running kernel's, from the source ``linux``.

What runs counts, not what is installed: the version is the one the kernel itself states (``uname -v``).  A
flaw that an installed, newer kernel of the same flavour fixes says so at the start of its title; this sends
no alert for the restart (that is the patch policy's, or the control ``restart-required`` with ``alert_reboot``).

A kernel this cannot judge is ``NotScanned`` with the reason, never a clean result: no package of it here, or
not the Debian release's own (another build, a backport, a second kernel series such as ``linux-6.12`` on
Debian 12, which has a flaw list of its own).  So is a database without one flaw of that release's kernel: there
are always some, so none means that the list was not found.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

OS_RELEASE = Path("/etc/os-release")
FIELDS = ("Package", "Version", "source:Package", "db:Status-Status")
#: the source packages of a Debian release's own kernel: signed, and the unsigned build
SOURCE = re.compile(r"linux(-signed-[a-z0-9]+)?")
#: what follows the version in a release: cloud-amd64 in 6.12.9+deb13-cloud-amd64
FLAVOUR = re.compile(r"\d[^-]*(?:-\d[^-]*)*-([a-z].*)")


class NotScanned(Exception):
    """The running kernel's flaws cannot be told, for the reason given."""


class Kernel(NamedTuple):
    package: str
    version: str
    source: str

    @property
    def release(self) -> str:
        return self.package.removeprefix("linux-image-").removesuffix("-unsigned")

    @property
    def flavour(self) -> str:
        found = FLAVOUR.fullmatch(self.release)
        return found[1] if found else ""


def installed() -> list[Kernel]:
    """The installed ``linux-image`` packages, the metapackages left out."""
    form = "\t".join(f"${{{field}}}" for field in FIELDS) + "\n"
    argv = ["dpkg-query", "--show", f"--showformat={form}", "linux-image-[0-9]*"]
    try:  # exit 1: no such package
        out = subprocess.run(argv, capture_output=True, text=True).stdout
    except OSError:
        raise NotScanned("no dpkg here") from None
    rows = [line.split("\t") for line in out.splitlines()]
    return [Kernel(*row[:3]) for row in rows if row[3:] == ["installed"]]


@functools.cache
def newer(version: str, than: str) -> bool:
    argv = ["dpkg", "--compare-versions", version, "gt", than]
    return subprocess.run(argv, capture_output=True).returncode == 0


def running(kernels: list[Kernel]) -> tuple[Kernel, str]:
    """The kernel that runs, and the newer version of its flavour that waits for a restart (or "")."""
    release, stated = os.uname().release, os.uname().version
    own = next((k for k in kernels if k.release == release), None)
    if own is None:
        raise NotScanned(f"no installed Debian package holds the running kernel {release}")
    built = re.search(r"\bDebian (\S+) ", stated)
    if not built or not SOURCE.fullmatch(own.source) or "~bpo" in built[1]:
        raise NotScanned(f"the running kernel {release} is not the Debian release's own")
    runs = own._replace(version=built[1])
    newest = runs.version
    for k in kernels:
        own_list = SOURCE.fullmatch(k.source) and "~bpo" not in k.version
        if own_list and k.flavour == runs.flavour and newer(k.version, newest):
            newest = k.version
    return runs, "" if newest == runs.version else newest


def debian_release() -> str:
    lines = OS_RELEASE.read_text(encoding="utf-8").splitlines() if OS_RELEASE.exists() else []
    system = {k: v.strip("\"'") for k, _, v in (line.partition("=") for line in lines)}
    if system.get("ID") != "debian" or not system.get("VERSION_ID"):
        raise NotScanned("not a numbered Debian release")
    return system["VERSION_ID"]


def bill_of_materials(kernel: Kernel, debian: str) -> dict[str, Any]:
    """One operating system with one package, as Trivy reads it back from its own CycloneDX files."""
    purl = f"pkg:deb/debian/{kernel.package}@{kernel.version}".replace("+", "%2B")
    package = {
        "bom-ref": "kernel",
        "type": "library",
        "name": kernel.package,
        "version": kernel.version,
        "purl": purl,
        "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "linux"}],
    }
    system = {"bom-ref": "os", "type": "operating-system", "name": "debian", "version": debian}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [system, package],
        "dependencies": [{"ref": "os", "dependsOn": ["kernel"]}],
    }


def ask_trivy(cli: str, timeout: str, bom: dict[str, Any]) -> dict[str, Any]:
    """Trivy's report on the bill of materials, every severity.  Nothing is fetched."""
    offline = ["--skip-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry"]
    with tempfile.TemporaryDirectory(prefix="trivy-running-kernel-") as folder:
        path = Path(folder) / "kernel.cdx.json"
        path.write_text(json.dumps(bom), encoding="utf-8")
        argv = [cli, "sbom", "--quiet", *offline, "--timeout", timeout, "--scanners", "vuln"]
        run = subprocess.run([*argv, "--format", "json", str(path)], capture_output=True, text=True)
    if run.returncode != 0:
        print(f"trivy-running-kernel: {run.stderr.strip()[-500:]}", file=sys.stderr)
        raise NotScanned(f"the scanner failed (exit {run.returncode})")
    return json.loads(run.stdout)


def report(cli: str, timeout: str, severities: list[str]) -> dict[str, Any]:
    debian = debian_release()
    kernel, waits = running(installed())
    doc = ask_trivy(cli, timeout, bill_of_materials(kernel, debian))
    results = doc.get("Results") or []
    if not any(r.get("Vulnerabilities") for r in results):
        raise NotScanned(f"the database has no list of kernel flaws for Debian {debian}")
    kept: list[dict[str, Any]] = []
    for r in results:
        found = r.get("Vulnerabilities") or []
        r["Vulnerabilities"] = [v for v in found if v.get("Severity") in severities]
        kept += r["Vulnerabilities"]
    restart = 0
    for v in kept:
        if waits and v.get("FixedVersion") and not newer(v["FixedVersion"], waits):
            restart += 1
            mark = f"Restart missing ({waits} is installed, {kernel.version} runs)"
            v["Title"] = f"{mark}: {v['Title']}" if v.get("Title") else mark
    doc["RunningKernel"] = f"{kernel.package} {kernel.version}"  # what says that it was scanned
    fixable = sum(1 for v in kept if v.get("FixedVersion"))
    print(
        f"trivy-running-kernel: {doc['RunningKernel']}: {len(kept)} findings,"
        f" {fixable} with a fix, {restart} of them only miss a restart"
    )
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--state", type=Path, default=Path("/var/lib/homelabnext/trivy"))
    ap.add_argument("--trivy", default="trivy")
    ap.add_argument("--severity", default="HIGH,CRITICAL")
    ap.add_argument("--timeout", default="30m")
    try:
        args = ap.parse_args(argv)
        out = args.state / "running-kernel.json"
        out.unlink(missing_ok=True)  # an earlier night's answer must not stand for this one
        try:
            doc = report(args.trivy, args.timeout, args.severity.split(","))
        except NotScanned as exc:
            print(f"trivy-running-kernel: not scanned: {exc}")
            doc = {"Results": [], "NotScanned": str(exc)}
        out.write_text(json.dumps(doc), encoding="utf-8")
    except SystemExit:
        print("trivy-running-kernel: bad arguments", file=sys.stderr)
    except Exception as exc:  # whatever happens, the scan is not failed by this part
        print(f"trivy-running-kernel: failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
