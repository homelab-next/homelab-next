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
* its command, its cleanup and its prerequisite checks do not call sudo,
* every prerequisite check passes (the prerequisite's install command is NEVER run).

Output is kept beside the record (a digest and size go in it); a test's cleanup command always runs.
Standard library plus PyYAML; no network.
"""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from datetime import UTC, datetime

SHELLS = {"sh": "/bin/sh", "bash": "/bin/bash"}
ENV_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# A refusal the design expects (the test is not for this guest) and a refusal that means the reviewed list
# and the pinned library disagree (a defect to fix). Only the first kind may sit in an ok run.
EXPECTED_SKIPS = {
    "not-linux",
    "executor-unsupported",
    "needs-elevation",
    "command-needs-sudo",
    "prereq-needs-sudo",
}
DEFECT_SKIPS = {"scenario-file-unreadable", "guid-not-in-file", "yaml-parse-error"}
# statuses that make the run a failure
FAILED = {"failed", "timeout", "prereq-timeout", "cleanup-failed"}
SUDO = re.compile(r"\bsudo\b")


def now():
    return datetime.now(UTC)


def stamp(t):
    return t.strftime("%Y%m%dT%H%M%SZ")


def fill(text, args):
    return re.sub(
        r"#\{([A-Za-z0-9_]+)\}", lambda m: str(args.get(m.group(1), m.group(0))), text or ""
    )


def decode(data):
    return (data or b"").decode("utf-8", errors="replace")


def sh(kind, command, timeout, cwd):
    """Run one command in its own session; on a timeout kill the whole group (grandchildren too) and raise
    TimeoutExpired carrying what was printed so far (bytes in .output)."""
    p = subprocess.Popen(
        [SHELLS[kind], "-c", command],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        env={"PATH": ENV_PATH, "LC_ALL": "C", "HOME": cwd},
    )
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            p.kill()
        out, _ = p.communicate()
        raise subprocess.TimeoutExpired(
            exc.cmd, timeout, output=(exc.output or b"") + (out or b"")
        ) from None
    return p.returncode, decode(out)


def head_of(src):
    """The checkout's HEAD, or None. safe.directory: the checkout is root's, the runner is not."""
    try:
        p = subprocess.run(
            ["git", "-c", f"safe.directory={src}", "-C", src, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            env={"PATH": ENV_PATH, "LC_ALL": "C", "HOME": "/nonexistent"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def find(doc, guid):
    return next(
        (t for t in doc.get("atomic_tests", []) if t.get("auto_generated_guid") == guid), None
    )


def skip(rec, code, reason):
    rec.update(status="skipped", reason_code=code, reason=reason)
    return rec, ""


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
    except (OSError, UnicodeDecodeError) as exc:
        return skip(
            rec,
            "scenario-file-unreadable",
            f"scenario file unreadable: {getattr(exc, 'strerror', None) or type(exc).__name__}",
        )
    except (yaml.YAMLError, AttributeError, TypeError) as exc:
        return skip(
            rec, "yaml-parse-error", f"scenario file is not usable YAML: {type(exc).__name__}"
        )
    if test is None:
        return skip(rec, "guid-not-in-file", "the reviewed guid is not in the pinned file")
    rec["name"] = test.get("name", "")
    ex = test.get("executor") or {}
    kind = ex.get("name")
    command = ex.get("command") or ""
    deps = [d for d in (test.get("dependencies") or []) if isinstance(d, dict)]
    if "linux" not in (test.get("supported_platforms") or []):
        return skip(rec, "not-linux", "not a linux test")
    if kind not in SHELLS:
        return skip(rec, "executor-unsupported", f"executor {kind!r} is not sh or bash")
    if ex.get("elevation_required"):
        return skip(rec, "needs-elevation", "needs elevation")
    if SUDO.search(command + " " + (ex.get("cleanup_command") or "")):
        return skip(rec, "command-needs-sudo", "calls sudo")
    if any(SUDO.search(d.get("prereq_command") or "") for d in deps):
        return skip(rec, "prereq-needs-sudo", "a prerequisite check calls sudo")
    args = {k: (v or {}).get("default", "") for k, v in (test.get("input_arguments") or {}).items()}
    for k, v in args.items():  # a file argument lands in the run's own directory
        if isinstance(v, str) and v.startswith("/tmp/"):
            args[k] = os.path.join(work, os.path.basename(v))
    dep_kind = test.get("dependency_executor_name") or kind
    for dep in deps:
        if dep_kind in SHELLS:
            try:
                rc, _ = sh(dep_kind, fill(dep.get("prereq_command"), args), cfg["timeout"], work)
            except subprocess.TimeoutExpired:
                rec.update(
                    status="prereq-timeout",
                    reason=f"a prerequisite check ran over {cfg['timeout']} s",
                )
                return rec, ""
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
    except subprocess.TimeoutExpired as exc:
        rc, out = -1, decode(exc.output)
        rec.update(status="timeout", reason=f"over {cfg['timeout']} s", exit_code=rc)
    if ex.get("cleanup_command"):
        try:
            crc, cout = sh(kind, fill(ex["cleanup_command"], args), cfg["timeout"], work)
        except subprocess.TimeoutExpired as exc:
            crc, cout = -1, decode(exc.output)
        rec["cleanup_exit_code"] = crc
        out += f"\n--- cleanup (exit {crc})\n{cout}"
        if crc != 0:
            if rec["status"] == "ok":
                rec["status"] = "cleanup-failed"
            rec["reason"] = (rec["reason"] + "; " if rec["reason"] else "") + "the cleanup failed"
    t1 = now()
    raw = out.encode("utf-8", errors="replace")
    rec.update(
        start=t0.isoformat(),
        end=t1.isoformat(),
        output_sha256=hashlib.sha256(raw).hexdigest(),
        output_bytes=len(raw),
    )
    return rec, out


def replace_file(name, text):
    """Write beside, then rename into place: a reader never sees half a record."""
    tmp = name + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, name)


def verdict(records):
    """(status, ok): ok only when every reviewed test passed or was refused for an expected reason."""
    if any(r["status"] in FAILED for r in records):
        return "failed", False
    if any(r["status"] == "skipped" and r.get("reason_code") in DEFECT_SKIPS for r in records):
        return "degraded", False
    if not any(r["status"] == "ok" for r in records):
        return "nothing-ran", False
    return "ok", True


def run(cfg):
    started = now()
    run_id = stamp(started)
    records, outputs = [], {}
    os.makedirs(cfg["runs"], exist_ok=True)
    head = head_of(cfg["src"])
    extra = {}
    if head != cfg["commit"]:
        # a checkout that is not the pinned commit is never read: no test runs from it
        status, ok = "commit-mismatch", False
        extra = {"checkout_commit": head, "pinned_commit": cfg["commit"]}
    else:
        with tempfile.TemporaryDirectory(prefix="art-", dir=cfg["runs"]) as work:
            for entry in cfg["techniques"]:
                rec, out = run_one(cfg, entry, work)
                records.append(rec)
                outputs[entry["test"]] = out
        status, ok = verdict(records)
    doc = {
        "run_id": run_id,
        "start": started.isoformat(),
        "end": now().isoformat(),
        "commit": cfg["commit"],
        "ok": ok,
        "status": status,
        "tests": records,
        **extra,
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
    print(json.dumps({"run_id": run_id, "ok": ok, "status": status, "tests": len(records)}))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--settings", required=True)
    a = ap.parse_args(argv)
    with open(a.settings, encoding="utf-8") as fh:
        cfg = json.load(fh)
    try:
        return run(cfg)
    except Exception as exc:
        # never leave last-run.json stale: record the crash, then fail the unit by re-raising
        try:
            t = now()
            replace_file(
                os.path.join(cfg["runs"], "last-run.json"),
                json.dumps(
                    {
                        "run_id": stamp(t),
                        "end": t.isoformat(),
                        "commit": cfg.get("commit"),
                        "ok": False,
                        "status": "crashed",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                        "tests": [],
                    },
                    indent=1,
                    sort_keys=True,
                )
                + "\n",
            )
        except Exception:  # the original exception is the one to surface
            pass
        raise


if __name__ == "__main__":
    sys.exit(main())
