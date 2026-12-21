#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: art-run
#   kind: job
#   purpose: Run the reviewed scenario tests against this guest only and write one JSON record per run.
#   owner: platform
#   trigger: [timer:atomic_red_team/run, role:atomic_red_team]
#   inputs: "--settings, the JSON run settings (the pinned checkout, the runs directory, the timeout, the reviewed tests)"
#   outputs: <runs>/<stamp>.json, <stamp>.output.txt and last-run.json, one line on stdout
#   installs_to: /usr/local/libexec/homelabnext/hnx-art-run
#   exit:
#     "0": ran, at least one test ok and none failed
#     "1": a test failed or timed out, or nothing ran
"""Run the reviewed scenario tests against this guest and write one JSON record per run.

Reads a settings file (--settings) naming the pinned checkout, the runs directory, the timeout and the
reviewed list of {technique, test}. For each entry it loads atomics/<technique>/<technique>.yaml from the
checkout and runs that ONE test only when ALL of these hold; otherwise it records why it did not:

* the test's guid is in the reviewed list (nothing else is ever looked at),
* it supports linux, its executor is sh or bash, and it does not need elevation,
* its command does not call sudo,
* every prerequisite check passes (the prerequisite's install command is NEVER run).

Output is kept beside the record (a digest and size go in it); a test's cleanup command always runs.
Standard library plus PyYAML; no network.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime

SHELLS = {"sh": "/bin/sh", "bash": "/bin/bash"}


def now():
    return datetime.now(UTC)


def stamp(t):
    return t.strftime("%Y%m%dT%H%M%SZ")


def fill(text, args):
    return re.sub(
        r"#\{([A-Za-z0-9_]+)\}", lambda m: str(args.get(m.group(1), m.group(0))), text or ""
    )


def sh(kind, command, timeout, cwd):
    p = subprocess.run(
        [SHELLS[kind], "-c", command],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": cwd},
    )
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def find(doc, guid):
    return next(
        (t for t in doc.get("atomic_tests", []) if t.get("auto_generated_guid") == guid), None
    )


def run_one(cfg, entry, work):
    import yaml  # PyYAML (the distribution's python3-yaml)

    rec = {
        "technique": entry["technique"],
        "test": entry["test"],
        "status": "skipped",
        "reason": "",
    }
    path = os.path.join(cfg["src"], "atomics", entry["technique"], entry["technique"] + ".yaml")
    try:
        with open(path, encoding="utf-8") as fh:
            test = find(yaml.safe_load(fh), entry["test"])
    except OSError as exc:
        rec["reason"] = f"scenario file unreadable: {exc.strerror}"
        return rec, ""
    if test is None:
        rec["reason"] = "the reviewed guid is not in the pinned file"
        return rec, ""
    rec["name"] = test.get("name", "")
    ex = test.get("executor") or {}
    kind = ex.get("name")
    command = ex.get("command") or ""
    if "linux" not in (test.get("supported_platforms") or []):
        rec["reason"] = "not a linux test"
    elif kind not in SHELLS:
        rec["reason"] = f"executor {kind!r} is not sh or bash"
    elif ex.get("elevation_required"):
        rec["reason"] = "needs elevation"
    elif re.search(r"\bsudo\b", command + (ex.get("cleanup_command") or "")):
        rec["reason"] = "calls sudo"
    if rec["reason"]:
        return rec, ""
    args = {k: (v or {}).get("default", "") for k, v in (test.get("input_arguments") or {}).items()}
    for k, v in args.items():  # a file argument lands in the run's own directory
        if isinstance(v, str) and v.startswith("/tmp/"):
            args[k] = os.path.join(work, os.path.basename(v))
    dep_kind = test.get("dependency_executor_name") or kind
    for dep in test.get("dependencies") or []:
        if dep_kind in SHELLS:
            rc, _ = sh(dep_kind, fill(dep.get("prereq_command"), args), cfg["timeout"], work)
            if rc != 0:
                rec.update(
                    status="prereq-missing",
                    reason="a prerequisite check failed (never installed here)",
                )
                return rec, ""
    t0 = now()
    try:
        rc, out = sh(kind, fill(command, args), cfg["timeout"], work)
        rec.update(status="ok" if rc == 0 else "failed", reason="", exit_code=rc)
    except subprocess.TimeoutExpired:
        rc, out = -1, ""
        rec.update(status="timeout", reason=f"over {cfg['timeout']} s", exit_code=rc)
    if ex.get("cleanup_command"):
        try:
            crc, _ = sh(kind, fill(ex["cleanup_command"], args), cfg["timeout"], work)
            rec["cleanup_exit_code"] = crc
        except subprocess.TimeoutExpired:
            rec["cleanup_exit_code"] = -1
    t1 = now()
    rec.update(
        start=t0.isoformat(),
        end=t1.isoformat(),
        output_sha256=hashlib.sha256(out.encode()).hexdigest(),
        output_bytes=len(out.encode()),
    )
    return rec, out


def replace_file(name, text):
    """Write beside, then rename into place: a reader never sees half a record."""
    tmp = name + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, name)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--settings", required=True)
    a = ap.parse_args(argv)
    with open(a.settings, encoding="utf-8") as fh:
        cfg = json.load(fh)
    started = now()
    run_id = stamp(started)
    records, outputs = [], {}
    os.makedirs(cfg["runs"], exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="art-", dir=cfg["runs"]) as work:
        for entry in cfg["techniques"]:
            rec, out = run_one(cfg, entry, work)
            records.append(rec)
            outputs[entry["test"]] = out
    ok = all(r["status"] in ("ok", "skipped", "prereq-missing") for r in records) and any(
        r["status"] == "ok" for r in records
    )
    doc = {
        "run_id": run_id,
        "start": started.isoformat(),
        "end": now().isoformat(),
        "commit": cfg["commit"],
        "ok": ok,
        "tests": records,
    }
    base = os.path.join(cfg["runs"], run_id)
    with open(base + ".output.txt", "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(
                f"=== {rec['technique']} {rec['test']} {rec['status']}\n{outputs.get(rec['test'], '')}\n"
            )
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    for name in (base + ".json", os.path.join(cfg["runs"], "last-run.json")):
        replace_file(name, text)
    print(json.dumps({"run_id": run_id, "ok": ok, "tests": len(records)}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
