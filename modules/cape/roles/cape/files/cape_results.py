#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: cape-results
#   kind: job
#   purpose: Turn each finished sample-analysis task's JSON report into a results tree and one summary record per task (task id, sha256, start and end in UTC, score, signature count), and snapshot, check and restore that tree.
#   owner: operator
#   trigger: [role:cape, timer:cape/cape-results]
#   installs_to: /usr/local/libexec/homelabnext/hnx-cape-results
#   inputs: the sandbox's analyses directory (storage/analyses/<task id>/reports/report.json), or a results snapshot
#   outputs: results/<task id>/report.json, results/summary/<task id>.json, results/summary.jsonl, and snapshots with a sha256 listing
#   exit:
#     "0": done
#     "2": a refusal (an unreadable or malformed report, a snapshot that does not match its listing, a key leaving the results root)
"""Export finished analyses as results (modules/cape README, "Results").

    cape_results.py export   <analyses dir> <results dir>
    cape_results.py snapshot <results dir> <snapshot root>
    cape_results.py check    <snapshot>
    cape_results.py restore  <snapshot> <results dir>

Only ``reports/report.json`` of a task is read. The submitted file, its dropped files, memory
dumps and screenshots stay where the sandbox put them: this program never opens them, so a
sample cannot leave the guest through it. A summary record is JSON with the keys ``task_id``,
``sha256`` (of the analysed file), ``started`` and ``ended`` (UTC, ISO 8601, or null),
``score`` (the report's malscore, or null), ``signatures`` (how many fired) and ``report_sha256``
(of the exported copy). A task whose report has not changed is not rewritten. Exit 0 on success,
2 on a refusal, with the reason on stderr.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path


def die(msg: str) -> None:
    print(f"cape_results: {msg}", file=sys.stderr)
    sys.exit(2)


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def utc(value) -> str | None:
    """A report time as ``YYYY-MM-DDTHH:MM:SSZ``; the sandbox keeps its clocks on UTC."""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        when = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is not None:
        when = when.astimezone(datetime.UTC).replace(tzinfo=None)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.part")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def summarise(task_id: str, report: dict, report_sha: str) -> dict:
    info = report.get("info") or {}
    file_ = (report.get("target") or {}).get("file") or {}
    score = report.get("malscore", info.get("score"))
    return {
        "task_id": int(task_id),
        "sha256": file_.get("sha256"),
        "started": utc(info.get("started")),
        "ended": utc(info.get("ended")),
        "score": score if isinstance(score, (int, float)) else None,
        "signatures": len(report.get("signatures") or []),
        "report_sha256": report_sha,
    }


def export(analyses: Path, results: Path) -> int:
    done = 0
    for entry in sorted(analyses.iterdir() if analyses.is_dir() else []):
        report_path = entry / "reports" / "report.json"
        if not entry.name.isdigit() or entry.is_symlink() or not report_path.is_file():
            continue
        if report_path.is_symlink():
            continue
        report_sha = sha256_of(report_path)
        summary_path = results / "summary" / f"{entry.name}.json"
        if summary_path.is_file():
            try:
                if json.loads(summary_path.read_text())["report_sha256"] == report_sha:
                    continue
            except (ValueError, KeyError):
                pass
        try:
            report = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
        except ValueError as exc:
            die(f"task {entry.name}: report.json is not JSON ({exc})")
        if not isinstance(report, dict):
            die(f"task {entry.name}: report.json is not an object")
        atomic_write(results / entry.name / "report.json", report_path.read_bytes())
        record = summarise(entry.name, report, report_sha)
        atomic_write(summary_path, (json.dumps(record, sort_keys=True) + "\n").encode())
        done += 1
    rows = []
    for path in sorted((results / "summary").glob("*.json"), key=lambda p: int(p.stem)):
        rows.append(json.dumps(json.loads(path.read_text()), sort_keys=True))
    if rows or (results / "summary").is_dir():
        atomic_write(results / "summary.jsonl", ("\n".join(rows) + ("\n" if rows else "")).encode())
    print(f"exported {done} new report(s), {len(rows)} in total")
    return 0


def tree(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())


def snapshot(results: Path, base: Path) -> int:
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    final = base / stamp
    stage = base / f".{stamp}.part"
    if final.exists():
        die(f"{final} exists; a snapshot is never overwritten")
    files = [p for p in tree(results) if not p.name.startswith(".")]
    if not files:
        die("nothing to snapshot: the results tree is empty")
    shutil.rmtree(stage, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)
    stage.mkdir(mode=0o700)  # owner-only from the start; it keeps the mode as the snapshot
    lines = []
    for src in files:
        key = src.relative_to(results).as_posix()
        dest = stage / "files" / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        lines.append(
            json.dumps({"key": key, "size": dest.stat().st_size, "sha256": sha256_of(dest)})
        )
    (stage / "listing.jsonl").write_text("\n".join(lines) + "\n")
    os.replace(stage, final)
    print(f"snapshot {final} ({len(files)} files)")
    return 0


def listing(snap: Path) -> list[dict]:
    path = snap / "listing.jsonl"
    if not path.is_file():
        die(f"{snap} has no listing.jsonl")
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if not rows:
        die("the listing is empty: a snapshot of nothing proves nothing")
    seen = set()
    for row in rows:
        key = row["key"]
        parts = Path(key).parts
        if key.startswith("/") or ".." in parts or not parts or key.lower() in seen:
            die(f"key {key!r} leaves the results root or repeats")
        seen.add(key.lower())
        file_ = snap / "files" / key
        if file_.is_symlink() or not file_.is_file():
            die(f"{key}: not a regular file in the snapshot")
        if file_.stat().st_size != row["size"] or sha256_of(file_) != row["sha256"]:
            die(f"{key}: size or sha256 differs from the listing")
    return rows


def restore(snap: Path, results: Path) -> int:
    """Write the snapshot's files into the results tree.  A snapshot is its owner's alone and the
    tree belongs to the sandbox user, who can put links into it: run as root, root reads and the
    tree's owner writes, never root."""
    rows = listing(snap)
    owner = results.stat() if results.is_dir() else None
    drop = owner is not None and os.geteuid() == 0 and owner.st_uid != 0
    if drop:
        os.setgroups([owner.st_gid])
    os.umask(0o022)  # the modes the export job leaves
    for row in rows:
        data = (snap / "files" / row["key"]).read_bytes()
        if drop:
            os.setegid(owner.st_gid)
            os.seteuid(owner.st_uid)
        try:
            atomic_write(results / row["key"], data)
        finally:
            if drop:
                os.seteuid(0)
                os.setegid(0)
    print(f"restored {len(rows)} files")
    return 0


def main(argv: list[str]) -> int:
    cmd, args = (argv[1], argv[2:]) if len(argv) > 1 else ("", [])
    if cmd == "export" and len(args) == 2:
        return export(Path(args[0]), Path(args[1]))
    if cmd == "snapshot" and len(args) == 2:
        return snapshot(Path(args[0]), Path(args[1]))
    if cmd == "check" and len(args) == 1:
        print(f"ok, {len(listing(Path(args[0])))} files")
        return 0
    if cmd == "restore" and len(args) == 2:
        return restore(Path(args[0]), Path(args[1]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
