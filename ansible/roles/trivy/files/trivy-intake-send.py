#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: trivy-intake-send
#   kind: job
#   purpose: After the nightly Trivy scan, post the host's whole scan (the root filesystem, the running kernel and every container image) as one snapshot to the vulnerability-intake receiver; never fail the scan, and do nothing when no configuration file exists.
#   owner: platform
#   trigger: [role:trivy]
#   inputs: the root-only configuration file (url= and key=), the scan's reports (rootfs.json, running-kernel.json, images/*.json) and its last-run status under the role's state directory
#   outputs: one HTTPS POST (gzip JSON, X-API-Key) to the receiver and one journal line; no file is written
#   installs_to: /usr/local/libexec/homelabnext/trivy-intake-send
#   exit:
#     "0": always (a sender problem never fails the scan; the reason is on stderr)
"""Send the Trivy scan to the vulnerability-intake receiver (role ``trivy``, ``trivy_intake_url``).

Standard library only.  The configuration file is ``url=<https address of the receiver's ingest path>`` and
``key=<the ingest key>`` and ``host=<the short host name>`` (one per line, ``#`` comments), root-only.  No file: the sender is off and exits 0.

One POST is the host's whole scan, a snapshot ``{schema_version, host, scanned_at, findings[]}``: a finding
absent from a later snapshot is read as fixed, but only for what the scan covered.  A partial scan is
sent with ``not_scanned``: the images the scan wrote to ``images/failed``, ``rootfs`` when the root
filesystem scan failed (its old report on disk is then not read, and ``scanned_at`` is the time of
``last-run``), any report that cannot be read, and ``containers: `` with the engine that could not list
its containers (which images run is then unknown).  The running kernel's flaws (``trivy-running-kernel``)
are findings of the host itself, and ``running_kernel`` names the package and version that was scanned, also
with no finding.  When they could not be told it is empty and ``not_scanned`` holds ``running-kernel: `` and
the reason.  Only a missing
``last-run`` (the scan did not finish) sends nothing.  A clean scan (no findings) is sent: it is the
proof the host was scanned.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


class Skip(Exception):
    """Nothing to send, for the reason given (not an error of the scan)."""


def read_config(path: Path) -> dict[str, str]:
    conf: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        conf[name.strip()] = value.strip()
    return conf


def _score(cvss: Any) -> float | None:
    """The highest V3 score the sources give, else the highest V2 one."""
    if not isinstance(cvss, dict):
        return None
    for field in ("V3Score", "V2Score"):
        scores = [
            s[field]
            for s in cvss.values()
            if isinstance(s, dict) and isinstance(s.get(field), int | float)
        ]
        if scores:
            return max(scores)
    return None


def findings_of(report: dict[str, Any], image: str) -> list[dict[str, Any]]:
    out = []
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            if not (v.get("VulnerabilityID") and v.get("PkgName") and v.get("InstalledVersion")):
                continue
            f: dict[str, Any] = {
                "cve": v["VulnerabilityID"],
                "package": v["PkgName"],
                "version": v["InstalledVersion"],
                "severity": str(v.get("Severity") or "UNKNOWN").upper(),
            }
            if image:
                f["image"] = image
            if v.get("FixedVersion"):
                f["fixed_version"] = v["FixedVersion"]
            if v.get("Title"):
                f["title"] = str(v["Title"])[:300]
            score = _score(v.get("CVSS"))
            if score is not None:
                f["cvss"] = score
            out.append(f)
    return out


def load(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Skip(f"{path.name} cannot be read ({type(exc).__name__})") from None
    if not isinstance(doc, dict):
        raise Skip(f"{path.name} is not a Trivy report")
    return doc


def kernel_findings(state: Path, finished: float) -> tuple[str, list[dict[str, Any]], str]:
    """The running kernel that was scanned (package and version) and its findings; or "", none and the
    reason.  The report is written after ``last-run``: an older one is another night's."""
    path = state / "running-kernel.json"
    try:
        if path.stat().st_mtime < finished:
            raise Skip("older than the scan")
        doc = load(path)
    except (Skip, OSError):
        doc = {}
    if doc.get("RunningKernel"):
        return str(doc["RunningKernel"]), findings_of(doc, ""), ""
    return "", [], str(doc.get("NotScanned") or "its check left no result")


def lines_of(path: Path) -> list[str]:
    try:
        return [x.strip() for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    except OSError:
        return []


def failed_names(state: Path) -> list[str]:
    """What the scan could not cover: ``images/failed`` (the images it could not scan, and ``rootfs``) and,
    as ``containers: <reason>``, every engine of ``images/unlisted`` that did not list its containers."""
    images = state / "images"
    unlisted = [f"containers: {e} could not list them" for e in lines_of(images / "unlisted")]
    return lines_of(images / "failed") + unlisted


def snapshot(state: Path, host: str, images_only: bool = False) -> dict[str, Any]:
    """What the scan covered, as one snapshot, with ``not_scanned`` naming what it did not (an image
    that failed, a report that cannot be read, ``rootfs``).  Only a scan that left no ``last-run`` is
    :class:`Skip`: it did not finish, there is nothing to say.  ``images_only``: the scan of pinned
    images, which has no root filesystem and no kernel, so neither is missing from it."""
    last_run = state / "last-run"
    try:
        last_run.read_text(encoding="utf-8")
        finished = last_run.stat().st_mtime
    except OSError:
        raise Skip("no last-run record: the scan did not finish") from None
    not_scanned = failed_names(state)
    findings: list[dict[str, Any]] = []
    rootfs = state / "rootfs.json"
    scanned = (
        finished  # when rootfs failed, its report on disk is an older run's: not read, not dated
    )
    if not images_only and "rootfs" not in not_scanned:
        try:
            findings = findings_of(load(rootfs), "")
            scanned = rootfs.stat().st_mtime
        except (Skip, OSError):
            not_scanned.append("rootfs")
    kernel, of_kernel, reason = ("", [], "") if images_only else kernel_findings(state, finished)
    if not kernel and not images_only:
        not_scanned.append(f"running-kernel: {reason}"[:300])
    # first: an unsigned kernel is in both reports, the receiver keeps the first, and this title may say more
    findings = of_kernel + findings
    for path in sorted((state / "images").glob("*.json")):
        try:
            report = load(path)
        except Skip:
            not_scanned.append(path.stem)
            continue
        findings += findings_of(report, str(report.get("ArtifactName") or path.stem))
    stamp = datetime.fromtimestamp(scanned, UTC).replace(microsecond=0)
    return {
        "schema_version": SCHEMA_VERSION,
        "host": host,
        "scanned_at": stamp.isoformat().replace("+00:00", "Z"),
        "findings": findings,
        "not_scanned": list(dict.fromkeys(not_scanned)),
        "running_kernel": kernel,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # the key is never replayed to another address


def _is_loopback(name: str | None) -> bool:
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name or "").is_loopback
    except ValueError:
        return False


def post(url: str, key: str, doc: dict[str, Any], timeout: int) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and _is_loopback(parts.hostname)):
        raise Skip("the receiver's address must be https")
    body = gzip.compress(json.dumps(doc, separators=(",", ":")).encode("utf-8"), mtime=0)
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "X-API-Key": key,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return f"HTTP {response.status} {response.read(512).decode('utf-8', 'replace')}"
    except urllib.error.HTTPError as exc:
        raise Skip(f"the receiver answered HTTP {exc.code}") from None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", type=Path, default=Path("/etc/homelabnext/trivy-intake.conf"))
    ap.add_argument("--state", type=Path, default=Path("/var/lib/homelabnext/trivy"))
    ap.add_argument("--host", default="")
    ap.add_argument("--images-only", action="store_true")
    ap.add_argument("--timeout", type=int, default=60)
    try:
        args = ap.parse_args(argv)
        if not args.config.exists():
            return 0  # off
        conf = read_config(args.config)
        if not conf.get("url") or not conf.get("key"):
            raise Skip("the configuration file needs url= and key=")
        host = args.host or conf.get("host") or socket.gethostname().split(".")[0]
        doc = snapshot(args.state, host, args.images_only)
        answer = post(conf["url"], conf["key"], doc, args.timeout)
        print(f"trivy-intake-send: sent {len(doc['findings'])} findings of {host}: {answer}")
    except Skip as exc:
        print(f"trivy-intake-send: nothing sent: {exc}", file=sys.stderr)
    except SystemExit:
        print("trivy-intake-send: bad arguments", file=sys.stderr)
    except Exception as exc:  # whatever happens, the scan is not failed by its sender
        print(f"trivy-intake-send: failed: {type(exc).__name__}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
