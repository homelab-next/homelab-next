#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ghidra-analyze
#   kind: tool
#   purpose: Run Ghidra headless static analysis on each new file in the inbox (named by its sha256), write a JSON summary per file, and export, check and restore the results as an object tree.
#   owner: operator
#   trigger: [role:ghidra, timer:ghidra/hnx-ghidra-analyze]
#   inputs: the inbox directory (run), the results and projects directories (export), a snapshot directory (check, restore)
#   installs_to: /usr/local/libexec/homelabnext/hnx-ghidra-analyze
#   outputs: results/<sha256>.json and results/<sha256>/ (run), a snapshot directory with listing.jsonl (export), a restored tree (restore), a reason on stderr when something is refused
#   exit:
#     "0": done (a file whose analysis failed is an outcome in its summary, not a failure of the run)
#     "2": a refusal (bad arguments, a snapshot that does not check, a missing Ghidra install)
"""Static analysis of lab-owned files with Ghidra headless (modules/ghidra README).

    hnx_ghidra_analyze.py run     --inbox D --projects D --results D --rejected D --ghidra-dir D
                                  --scripts-dir D --home D --java-home D [--keep-dir D] [limits]
    hnx_ghidra_analyze.py export  <data root> <export root>
    hnx_ghidra_analyze.py check   <snapshot>
    hnx_ghidra_analyze.py restore <snapshot> <data root>

Ghidra parses and analyses a file; it never executes it. ``run`` takes each regular file of the
inbox whose name is its own sha256 (64 lowercase hex digits) and whose content hashes to that
name; anything else (a link, a directory, a wrong name or hash, too large) is moved to the
rejected directory and never opened by Ghidra. A hand-over sidecar ``<sha256>.json`` ({sid, sha256, submitted_utc, source}; the sender writes it
BEFORE the file) is read with its file, its sid is carried into the summary, and it is removed with
the file. A file younger than ``--settle-s`` is waited for, or left
for the next run when that takes long (a sender may still be writing). Each analysis runs under a hard timeout in its own
process group, with no shell and a minimal environment, and writes ``<sha256>.json`` (sha256,
size, format, arch, function, import and string counts, start and end in UTC, outcome) after its
output directory is complete. The analysed file is deleted afterwards (moved to ``--keep-dir``
when one is given). Outcomes: ok, timeout, error.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}\Z")
SIDECAR = re.compile(r"[0-9a-f]{64}\.json\Z")
SID = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
SIDECAR_MAX = 4096
# a run waits for a settling file at most this long at a time, this many times; then the sweep has it
SETTLE_WAIT_MAX_S = 60
SETTLE_PASSES = 10
DATASETS = {"results": "results", "projects": "projects"}
SCRIPT = "HnxExport.java"
FILES = ("meta.json", "functions.jsonl", "imports.jsonl", "strings.jsonl")


def now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write_json(path: Path, doc: dict) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def count_lines(path: Path) -> int:
    try:
        with path.open("rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def reject(path: Path, rejected: Path) -> None:
    """Move an unacceptable inbox entry (a link or directory is moved, never followed) aside."""
    rejected.mkdir(parents=True, exist_ok=True)
    os.replace(path, rejected / f"{int(time.time())}-{path.name[:80].replace('/', '_')}")


def read_sidecar(inbox: Path, sha: str) -> dict:
    """The hand-over sidecar ``<sha256>.json`` ({sid, sha256, submitted_utc, source}) as a dict of
    the three fields kept, or {} when it is absent or not in that form (the file is then analysed
    with no sid). A sidecar is read as at most SIDECAR_MAX bytes of JSON and never followed."""
    path = inbox / f"{sha}.json"
    try:
        if not stat.S_ISREG(path.lstat().st_mode) or path.lstat().st_size > SIDECAR_MAX:
            return {}
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(doc, dict) or doc.get("sha256") != sha:
        return {}
    sid, when, source = doc.get("sid"), doc.get("submitted_utc"), doc.get("source")
    if not (isinstance(sid, str) and SID.match(sid)):
        return {}
    return {
        "sid": sid,
        "submitted_utc": when if isinstance(when, str) and len(when) <= 40 else None,
        "source": source if isinstance(source, str) and SID.match(source) else None,
    }


def analyse(sha: str, src: Path, a: argparse.Namespace, size: int, hand_over: dict) -> dict:
    results = Path(a.results)
    out = results / f"{sha}.partial"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(mode=0o750, parents=True)
    tail = b""
    summary: dict = {"sha256": sha, "size": size, "analysis_start": now(), "outcome": "error",
                     "ghidra_dir": Path(a.ghidra_dir).resolve().name,
                     "sid": hand_over.get("sid"), "submitted_utc": hand_over.get("submitted_utc"),
                     "source": hand_over.get("source")}  # fmt: skip
    argv = [
        str(Path(a.ghidra_dir) / "support" / "analyzeHeadless"), a.projects, sha,
        "-import", str(src), "-overwrite",
        "-scriptPath", a.scripts_dir,
        "-postScript", SCRIPT, str(out), str(a.max_decompiled), str(a.decompile_timeout_s),
        str(a.max_strings),
        "-analysisTimeoutPerFile", str(a.ghidra_timeout_s),
        "-max-cpu", str(a.max_cpu),
    ]  # fmt: skip
    env = {"PATH": "/usr/bin:/bin", "HOME": a.home_dir, "JAVA_HOME": a.java_home, "LC_ALL": "C"}
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
        )  # fmt: skip
        try:
            tail = proc.communicate(timeout=a.timeout_s)[0]
            summary["outcome"] = "ok" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                summary["detail"] = f"analyzeHeadless exited {proc.returncode}"
                print(tail[-2000:].decode("utf-8", "replace"), file=sys.stderr)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            summary["outcome"] = "timeout"
            summary["detail"] = f"killed after {a.timeout_s} s"
    except OSError as exc:
        summary["detail"] = f"analyzeHeadless could not start ({type(exc).__name__})"
    summary["analysis_end"] = now()
    summary["duration_s"] = round(time.monotonic() - started, 1)
    try:
        meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = {}
    if summary["outcome"] == "ok" and not meta:
        summary["outcome"], summary["detail"] = "error", "the post-script wrote no meta.json"
        print(tail[-4000:].decode("utf-8", "replace"), file=sys.stderr)
    for key in ("format", "language_id", "arch", "bits", "endian", "compiler", "decompiled_count",
                "strings_truncated", "decompile_truncated"):  # fmt: skip
        summary[key] = meta.get(key)
    summary["function_count"] = count_lines(out / "functions.jsonl")
    summary["imports_count"] = count_lines(out / "imports.jsonl")
    summary["strings_count"] = count_lines(out / "strings.jsonl")
    final = results / sha
    shutil.rmtree(final, ignore_errors=True)
    os.replace(out, final)
    write_json(results / f"{sha}.json", summary)
    return summary


def run(a: argparse.Namespace) -> int:
    inbox, rejected = Path(a.inbox), Path(a.rejected)
    if not (Path(a.ghidra_dir) / "support" / "analyzeHeadless").is_file():
        print(f"ghidra: no analyzeHeadless under {a.ghidra_dir}", file=sys.stderr)
        return 2
    for d in (a.projects, a.results):
        Path(d).mkdir(parents=True, exist_ok=True)
    done = 0
    for _ in range(SETTLE_PASSES):
        analysed, wait = sweep(a, inbox, rejected)
        done += analysed
        if wait is None or wait > SETTLE_WAIT_MAX_S:
            break  # nothing is settling, or it takes so long that the next run is the better place
        time.sleep(wait)
    print(f"ghidra: {done} file(s) analysed")
    return 0


def sweep(a: argparse.Namespace, inbox: Path, rejected: Path) -> tuple[int, float | None]:
    """One pass over the inbox: how many files were analysed, and the seconds until the first file
    that is still settling may be read (None when there is none). The delivery itself starts the
    run, so without waiting here a new file would always be left for the timer's sweep."""
    done, wait = 0, None
    for entry in sorted(inbox.iterdir()):
        name = entry.name
        if name.startswith(".") or name.endswith(".part"):
            continue  # a sender still writing: it renames when done
        try:
            info = entry.lstat()
        except FileNotFoundError:
            continue  # consumed with its file earlier in this run
        if SIDECAR.match(name):
            if info.st_size > SIDECAR_MAX or not stat.S_ISREG(info.st_mode):
                reject(entry, rejected)
            elif (
                not (inbox / name[:-5]).exists() and time.time() - info.st_mtime > a.sidecar_wait_s
            ):
                reject(entry, rejected)  # a sidecar whose file never came
            continue  # otherwise it waits for, and is consumed with, its file
        if not stat.S_ISREG(info.st_mode) or not SHA.match(name) or info.st_size > a.max_file_bytes:
            reject(entry, rejected)
            print(f"ghidra: rejected {name[:80]!r}", file=sys.stderr)
            continue
        settling = info.st_mtime + a.settle_s - time.time()
        if settling > 0:
            wait = settling if wait is None else min(wait, settling)
            continue
        if sha256_of(entry) != name:
            reject(entry, rejected)
            print(f"ghidra: rejected {name}: content does not hash to its name", file=sys.stderr)
            continue
        prior = Path(a.results) / f"{name}.json"
        if prior.is_file() and json.loads(prior.read_text(encoding="utf-8")).get("outcome") == "ok":
            entry.unlink()  # the same bytes were analysed already
            (inbox / f"{name}.json").unlink(missing_ok=True)
            continue
        hand_over = read_sidecar(inbox, name)
        summary = analyse(name, entry, a, info.st_size, hand_over)
        print(f"ghidra: {name} {summary['outcome']} ({summary.get('function_count')} functions)")
        (inbox / f"{name}.json").unlink(missing_ok=True)
        if a.keep_dir:
            Path(a.keep_dir).mkdir(parents=True, exist_ok=True)
            os.replace(entry, Path(a.keep_dir) / name)
            os.chmod(Path(a.keep_dir) / name, 0o400)
        else:
            entry.unlink()
        done += 1
    return done, wait


# ----------------------------------------------------------------------------- the object tree


def walk(root: Path):
    """``(key, path)`` of every regular file under ``root`` (a link or special file is skipped)."""
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink())
        for f in sorted(files):
            p = Path(base) / f
            if stat.S_ISREG(p.lstat().st_mode) and not f.endswith(".tmp"):
                yield p.relative_to(root).as_posix(), p


def export(data_root: Path, export_root: Path) -> int:
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    final = export_root / stamp
    if final.exists():
        print(f"ghidra: snapshot {stamp} exists", file=sys.stderr)
        return 2
    stage = export_root / f".{stamp}.partial"
    shutil.rmtree(stage, ignore_errors=True)
    rows = []
    for dataset, sub in DATASETS.items():
        for key, path in walk(data_root / sub):
            dest = stage / "files" / dataset / key
            dest.parent.mkdir(parents=True, exist_ok=True)  # run-output: allow path is an argument
            shutil.copyfile(path, dest)  # run-output: allow path is an argument
            rows.append({"key": f"{dataset}/{key}", "size": dest.stat().st_size,
                         "sha256": sha256_of(dest), "dataset": dataset})  # fmt: skip
    if not rows:
        shutil.rmtree(stage, ignore_errors=True)
        print("ghidra: nothing to export (no results and no projects yet)")
        return 0
    listing_file = stage / "listing.jsonl"
    body = "".join(json.dumps(r) + "\n" for r in rows)
    listing_file.write_text(body)  # run-output: allow path is an argument
    os.replace(stage, final)  # run-output: allow path is an argument
    print(f"ghidra: exported {len(rows)} file(s) to {final}")
    return 0


def listing(snapshot: Path) -> list[dict]:
    """The snapshot's rows, refused (ValueError) unless every file is listed, regular, single-link
    and matches its size and sha256, and no key leaves its dataset."""
    try:
        rows = [json.loads(ln) for ln in (snapshot / "listing.jsonl").read_text().splitlines()]
    except (OSError, ValueError):
        raise ValueError("listing.jsonl cannot be read") from None
    if not rows:
        raise ValueError("the listing is empty")
    seen = set()
    for r in rows:
        key = r.get("key", "")
        parts = key.split("/")
        ok = (len(parts) >= 2 and parts[0] in DATASETS and all(p not in ("", ".", "..") for p in parts)
              and "\\" not in key and "\x00" not in key)  # fmt: skip
        if not ok or key.casefold() in seen:
            raise ValueError(f"bad key {key!r}")
        seen.add(key.casefold())
        path = snapshot / "files" / key
        info = path.lstat() if path.exists() or path.is_symlink() else None
        if info is None or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"{key}: not a regular single-link file")
        if info.st_size != r.get("size") or sha256_of(path) != r.get("sha256"):
            raise ValueError(f"{key}: size or sha256 differs")
    on_disk = {k for k, _ in walk(snapshot / "files")}
    if on_disk != {r["key"] for r in rows}:
        raise ValueError("files and listing differ")
    return rows


@contextlib.contextmanager
def as_owner(tree):
    """Root only: act as the owner of ``tree``, so that nothing inside it is written by root."""
    owner = os.stat(tree)
    if os.geteuid() != 0 or owner.st_uid == 0:
        yield
        return
    gid = os.getegid()
    os.setgroups([owner.st_gid])
    os.setegid(owner.st_gid)
    os.seteuid(owner.st_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(gid)


def restore(snapshot: Path, data_root: Path) -> int:
    """Write the snapshot's files into the two datasets.  The snapshot is root's alone and the
    datasets are the analysing user's: run as root, root reads and the dataset's owner writes."""
    rows = listing(snapshot)
    umask = os.umask(0o022)
    try:
        for r in rows:
            dataset, _, rest = r["key"].partition("/")
            tree = data_root / DATASETS[dataset]
            tree.mkdir(parents=True, exist_ok=True)  # run-output: allow path is an argument
            dest = tree / rest
            tmp = dest.with_name(f".{dest.name}.tmp")
            with open(snapshot / "files" / r["key"], "rb") as source, as_owner(tree):
                parent = dest.parent
                parent.mkdir(parents=True, exist_ok=True)  # run-output: allow path is an argument
                with open(tmp, "wb") as out:  # run-output: allow path is an argument
                    shutil.copyfileobj(source, out)
                os.replace(tmp, dest)  # run-output: allow path is an argument
    finally:
        os.umask(umask)
    print(f"ghidra: restored {len(rows)} file(s)")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx_ghidra_analyze.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    for flag in ("inbox", "projects", "results", "rejected", "ghidra-dir", "scripts-dir",
                 "java-home"):  # fmt: skip
        r.add_argument(f"--{flag}", required=True)
    r.add_argument("--home", dest="home_dir", required=True)
    r.add_argument("--keep-dir")
    for flag, default in (("timeout-s", 3600), ("ghidra-timeout-s", 1800), ("max-decompiled", 2000),
                          ("decompile-timeout-s", 30), ("max-strings", 50000), ("max-cpu", 4),
                          ("settle-s", 5), ("sidecar-wait-s", 86400), ("max-file-bytes", 268435456)):  # fmt: skip
        r.add_argument(f"--{flag}", type=int, default=default)
    for name in ("export", "restore"):
        p = sub.add_parser(name)
        p.add_argument("first")
        p.add_argument("second")
    sub.add_parser("check").add_argument("snapshot")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "run":
            return run(a)
        if a.cmd == "export":
            return export(Path(a.first), Path(a.second))
        if a.cmd == "check":
            print(f"ghidra: snapshot ok ({len(listing(Path(a.snapshot)))} file(s))")
            return 0
        return restore(Path(a.first), Path(a.second))
    except (ValueError, OSError) as exc:
        print(f"ghidra: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
