#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: trivy-sbom-delta
#   kind: job
#   purpose: After the nightly Trivy scan, say which packages are new, gone or at another version since the last scan, per host and container image; never fail the scan.
#   owner: platform
#   trigger: [role:trivy]
#   inputs: the scan's reports (rootfs.json, images/*.json, images/failed, images/unlisted) and the package list the last run kept (packages.json), all under the role's state directory
#   outputs: journal lines "sbom-delta {json}" (one per compared target, one per changed package), sbom-delta.json and packages.json under the state directory
#   installs_to: /usr/local/libexec/homelabnext/trivy-sbom-delta
#   exit:
#     "0": always (a problem here never fails the scan; the reason is on stderr)
"""What changed in the installed software since the last scan (role ``trivy``).

Trivy's JSON reports list every package it found, not only the vulnerable ones, and every scan
overwrites them.  This keeps that list and compares the next one with it.  A target is the root
filesystem (``rootfs``) or a container image by its repository (no tag, no digest), so an image
upgrade reads as changed packages.  A package is (type, name) with the set of its versions.

Every journal line starts ``sbom-delta `` and is one JSON object.  ``event`` is ``package`` (one
change: ``new``, ``gone`` or ``changed``), ``target`` (one per target, also when nothing changed:
``compared``, ``baseline`` for a first sight, ``gone`` for an image no longer running, ``not_scanned``
when the scan could not cover it, which keeps the earlier list) or ``error``.  More than
``MAX_LINES`` changes of one target are counted in its ``target`` line and written only to the file.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_LINES = 200
ROOTFS = "rootfs"
Packages = dict[str, list[str]]  # "type/name" -> sorted versions


def image_key(ref: str) -> str:
    """``repo:tag@digest`` as ``repo``; a bare ``sha256:...`` id stays itself."""
    name = ref.split("@", 1)[0]
    if name.startswith("sha256:"):
        return name
    head, _, last = name.rpartition("/")
    last = last.split(":", 1)[0]
    return f"{head}/{last}" if head else last


def packages_of(report: dict[str, Any]) -> Packages:
    found: dict[str, set[str]] = {}
    for result in report.get("Results") or []:
        kind = str(result.get("Type") or result.get("Class") or "unknown")
        for p in result.get("Packages") or []:
            name, version = p.get("Name"), p.get("Version")
            if not name or not version:
                continue
            if p.get("Release"):
                version = f"{version}-{p['Release']}"
            if p.get("Epoch"):
                version = f"{p['Epoch']}:{version}"
            found.setdefault(f"{kind}/{name}", set()).add(str(version))
    return {key: sorted(values) for key, values in found.items()}


def read_json(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    return doc


def scanned(state: Path) -> tuple[dict[str, Packages], set[str], bool]:
    """The packages of every target this scan covered, the targets it could not cover, and whether the
    list of images is incomplete (an engine that could not be asked, a report that cannot be read)."""
    try:
        lines = (state / "images" / "failed").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    failed = {ROOTFS if x == ROOTFS else image_key(x) for x in map(str.strip, lines) if x}
    incomplete = (state / "images" / "unlisted").exists()
    reports = [(ROOTFS, state / "rootfs.json")]
    reports += [("", path) for path in sorted((state / "images").glob("*.json"))]
    now: dict[str, Packages] = {}
    for target, path in reports:
        if target in failed:
            continue
        try:
            report = read_json(path)
            target = target or image_key(str(report.get("ArtifactName") or path.stem))
            packages = packages_of(report)
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            print(f"trivy-sbom-delta: {path.name}: {type(exc).__name__}", file=sys.stderr)
            if target:
                failed.add(target)
            else:
                incomplete = True  # which image it was is unknown: the file name is not the key
            continue
        if not packages:  # a report with no package list is not "everything was removed"
            failed.add(target)
            continue
        merged = now.setdefault(target, {})  # two tags of one repository are one target
        for key, versions in packages.items():
            merged[key] = sorted({*merged.get(key, []), *versions})
    for target in failed:  # one tag of a repository failed: the list would be short
        now.pop(target, None)
    return now, failed, incomplete


def changes(before: Packages, after: Packages) -> list[dict[str, Any]]:
    out = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key, []), after.get(key, [])
        if old == new:
            continue
        kind, _, name = key.partition("/")
        change = "new" if not old else "gone" if not new else "changed"
        out.append({"change": change, "type": kind, "package": name, "from": old, "to": new})
    return out


def compare(
    before: dict[str, Packages], now: dict[str, Packages], failed: set[str]
) -> tuple[list[dict[str, Any]], dict[str, Packages]]:
    """One record per target, and the list to keep for the next run."""
    records, keep = [], dict(now)
    for target in sorted(set(before) | set(now) | failed):
        record: dict[str, Any] = {"target": target}
        if target in failed:
            record["state"] = "not_scanned"
            if target in before:
                keep[target] = before[target]
        elif target not in now:
            record.update(state="gone", packages=len(before[target]))
        elif target not in before:
            record.update(state="baseline", packages=len(now[target]))
        else:
            diff = changes(before[target], now[target])
            record.update(state="compared", packages=len(now[target]), changes=diff)
        records.append(record)
    return records, keep


def lines_of(host: str, records: list[dict[str, Any]]) -> list[str]:
    out = []

    def line(doc: dict[str, Any]) -> None:
        out.append("sbom-delta " + json.dumps({"host": host, **doc}, separators=(",", ":")))

    for record in records:
        diff = record.get("changes", [])
        head = {k: v for k, v in record.items() if k != "changes"}
        if record["state"] == "compared":
            for change in ("new", "gone", "changed"):
                head[change] = sum(1 for c in diff if c["change"] == change)
        if len(diff) > MAX_LINES:
            head["not_listed"] = len(diff) - MAX_LINES
        line({"event": "target", **head})
        for c in diff[:MAX_LINES]:
            line({"event": "package", "target": record["target"], **c})
    return out


def replace(path: Path, doc: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def run(state: Path, host: str) -> None:
    if not (state / "last-run").exists():
        raise ValueError("no last-run record: the scan did not finish")
    now, failed, incomplete = scanned(state)
    kept = state / "packages.json"
    try:
        before = read_json(kept)
    except FileNotFoundError:
        before = {}
    except (OSError, ValueError):
        error = "the kept package list cannot be read; this run is a new baseline"
        print("sbom-delta " + json.dumps({"host": host, "event": "error", "error": error}))
        before = {}
    if incomplete:  # no earlier image without a report may be called gone
        failed |= set(before) - set(now) - {ROOTFS}
    records, keep = compare(before, now, failed)
    for text in lines_of(host, records):
        print(text)
    stamp = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    replace(state / "sbom-delta.json", {"host": host, "compared_at": stamp, "targets": records})
    replace(kept, keep)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--state", type=Path, default=Path("/var/lib/homelabnext/trivy"))
    ap.add_argument("--host", default="")
    try:
        args = ap.parse_args(argv)
        run(args.state, args.host or socket.gethostname().split(".")[0])
    except SystemExit:
        print("trivy-sbom-delta: bad arguments", file=sys.stderr)
    except Exception as exc:  # whatever happens, the scan is not failed by its comparison
        print(f"trivy-sbom-delta: failed: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
