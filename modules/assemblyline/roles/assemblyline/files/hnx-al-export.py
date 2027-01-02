#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: assemblyline-export
#   kind: tool
#   purpose: On the file-triage guest, write one JSON summary per completed submission, hand selected files to the static-analysis inbox, and write and restore the results' exit copy.
#   owner: operator
#   installs_to: /usr/local/libexec/homelabnext/hnx-al-export
#   trigger: [role:assemblyline, timer:assemblyline/hnx-assemblyline-handoff, timer:assemblyline/hnx-assemblyline-results]
#   inputs: the appliance's datastore (queries through its ui container), the script's JSON configuration, a snapshot directory (restore)
#   outputs: results/<sid>.json files, the triage log and its state file (when configured), files and sidecars pushed by rsync over ssh, export/<stamp>/ with a listing, a line on stdout
#   exit:
#     "0": done
#     "1": the push to the inbox failed
#     "2": a refusal (an empty or mismatching snapshot, or the query in the appliance failed)
"""Results export, static-analysis handoff and exit copy for the file-triage appliance.

A standalone stdlib script installed on the appliance's guest (modules/assemblyline README). It asks
the appliance's own datastore, through one ``docker compose exec`` into the ``ui`` container, and
writes only on the guest:

* ``results``  one JSON summary per completed submission, ``<sid>.json``: sid, sha256, max score,
  verdict, services run, start and end in UTC. A summary that already exists is never rewritten.
  With ``triage_log.path`` set it also appends one JSON line per submission first seen running and one
  when it is finished, built from eight checked fields only; nothing else the appliance says is written.
  Where the CAPE service is on, a new summary and a finished line also carry ``sandbox``: how many
  files ran in it and how many did not, as numbers and words of this script's own. For a file that
  "did not execute" it also reads the CAPE report's analysis log for the mark that it was opened.
* ``handoff``  pushes the files a submission's score and file type select to the static-analysis
  guest's inbox: ``<sha256>.json`` (sid, sha256, submitted_utc, source) and then ``<sha256>``, by
  rsync over ssh with the dedicated key. A file already sent is recorded and not sent again.
* ``restore``  checks a snapshot against its listing and writes the summaries not already present.
* ``copy-out`` copies the results directory into a fresh ``<export>/<stamp>/`` with a
  ``listing.jsonl`` (key, size, sha256).

Configuration is one JSON file (``--config``); it holds paths and numbers, never a credential.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

# Run inside the ui container (python3 -, script on stdin). Reads its parameters from the
# environment, prints one JSON object per line.
QUERY_RESULTS = r"""
import json, os
from assemblyline.common import forge
ds = forge.get_datastore()
days = int(os.environ["HNX_LOOKBACK_DAYS"])
query = "state:completed AND times.completed:[now-%dd TO *]" % days
for sub in ds.submission.stream_search(query, fl="*", as_obj=False):
    files = [f.get("sha256") for f in sub.get("files", []) if f.get("sha256")]
    services = sorted({k.split(".")[1] for k in sub.get("results", []) if k.count(".") >= 2})
    times = sub.get("times", {})
    params = sub.get("params", {})
    print(json.dumps({
        "sid": sub.get("sid"), "sha256": files[0] if files else "", "files": files,
        "max_score": sub.get("max_score", 0), "services": services,
        "started": times.get("submitted"), "ended": times.get("completed"),
        "submitter": params.get("submitter"),
    }))
"""

# The triage log's running submissions not yet logged. stream_search takes no row limit: the loop
# stops itself, and does not count a sid already logged or a skipped account, so later ones are
# reached.
QUERY_RUNNING = r"""
import json, os
from assemblyline.common import forge
ds = forge.get_datastore()
query = "state:submitted AND times.submitted:[now-1d TO *]"
skip = set(json.loads(os.environ["HNX_SKIP"]))
skip_accounts = set(json.loads(os.environ.get("HNX_SKIP_ACCOUNTS", "[]")))
rows = 0
for sub in ds.submission.stream_search(query, fl="*", as_obj=False, item_buffer_size=50):
    params = sub.get("params") or {}
    if sub.get("sid") in skip or params.get("submitter") in skip_accounts:
        continue
    files = [f.get("sha256") for f in sub.get("files", []) if f.get("sha256")]
    times = sub.get("times", {})
    print(json.dumps({
        "sid": sub.get("sid"),
        "sha256": files[0] if files else "",
        "max_score": sub.get("max_score", 0),
        "submitted": times.get("submitted"),
        "submitter": params.get("submitter"),
    }))
    rows += 1
    if rows >= 50:
        break
"""

# What the sandbox (the CAPE service) did with each file of the submissions in HNX_SIDS. It prints
# numbers and words of its own only; "sandbox" is null without the service, "unknown" when it cannot
# tell. A file ran only when its result lists processes: the service also gives a clean or an empty
# result when no analysis took place.
QUERY_SANDBOX = r"""
import json, os, re
from assemblyline.common import forge
ds = forge.get_datastore()
PROGRAMS = {
    "winword": "word", "wordview": "word", "excel": "excel", "powerpnt": "powerpoint",
    "onenote": "onenote", "acrobat": "pdf-reader", "acrord32": "pdf-reader",
}
ABSENT = re.compile(r"unable to find any ([\w.-]+?)\.exe executable", re.IGNORECASE)
UNMENTIONED = re.compile(r"(image|metadata)/|(text/plain|empty|document/email|document/office/email)\Z")
# The mark of the sandbox's document packages in the analysis log: a reader's window named the
# document. The log comes from a machine that ran a hostile file, and the sample can write this very
# line itself. So only a whole line of exactly this form counts, nothing of the log is passed on, and
# all the mark does is call a file that "did not execute" opened: never run, never a score.
OPENED = re.compile(
    r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2},[0-9]{3} \[hnx\] INFO: )?"
    r"hnx-open: window=yes from=[0-9]{1,6}s(?: to=[0-9]{1,6}s)?\r?$",
    re.MULTILINE,
)
REPORT = re.compile(r"[0-9]{1,12}_report\.json\Z")
REPORT_MAX_BYTES = 32 * 1024 * 1024

def opened(result):
    # whether the report of this CAPE result has the mark; anything that cannot be read is no
    try:
        for extra in result["response"]["supplementary"]:
            if not REPORT.match(extra["name"]):
                continue
            if ds.file.get_if_exists(extra["sha256"], as_obj=False)["size"] > REPORT_MAX_BYTES:
                continue
            log = json.loads(forge.get_filestore().get(extra["sha256"]))["debug"]["log"]
            if OPENED.search(log):
                return True
    except Exception:  # not there, not JSON, another form: nothing is known
        pass
    return False

def sandbox(sid, accepts, rejects):
    sub = ds.submission.get_if_exists(sid, as_obj=False)
    files = {f["sha256"] for f in sub.get("files", [])}
    results, errors = {}, set()
    for key in sub.get("results", []):
        sha, service = key.split(".")[:2]
        files.add(sha)
        if service == "CAPE":
            results.setdefault(sha, []).append(key)
    for key in sub.get("errors", []):
        sha, service = key.split(".")[:2]
        files.add(sha)
        if service == "CAPE":
            errors.add(sha)
    count = dict.fromkeys(("ran", "not_run", "no_program", "not_taken", "not_sent"), 0)
    missing = set()
    for sha in files:
        if sha in results:
            ran, absent, silent = False, set(), []
            for key in results[sha]:
                if key.endswith(".e"):  # an empty result: no section, and no document to read
                    continue
                sections = ds.result.get_if_exists(key, as_obj=False)["result"]["sections"]
                titles = {s["title_text"] for s in sections}
                if "Processes" in titles and "Sample Did Not Execute" not in titles:
                    ran = True
                    continue
                if "Sample Did Not Execute" in titles:
                    silent.append(key)
                for s in sections:
                    if s["title_text"] == "Analysis Errors":
                        names = ABSENT.findall(str(s.get("body")))
                        absent.update(PROGRAMS.get(n.lower(), "other") for n in names)
            count["ran" if ran else "not_run"] += 1
            if not ran and any(opened(ds.result.get_if_exists(k, as_obj=False)) for k in silent):
                count["opened"] = count.get("opened", 0) + 1  # a part of not_run
            elif absent and not ran:
                count["no_program"] += 1
                missing |= absent
        elif sha in errors:
            count["not_run"] += 1
        else:
            kind = ds.file.get_if_exists(sha, as_obj=False)["type"]
            if re.match(accepts, kind) and not (rejects and re.match(rejects, kind)):
                count["not_sent"] += 1
            elif not UNMENTIONED.match(kind):
                count["not_taken"] += 1
    return {**count, "missing": sorted(missing)}

try:
    cape = ds.get_service_with_delta("CAPE", as_obj=False)
except Exception:
    cape = None
for sid in json.loads(os.environ["HNX_SIDS"]):
    block = None
    if cape and cape.get("enabled"):
        try:
            block = sandbox(sid, cape["accepts"], cape.get("rejects"))
        except Exception:  # a document is gone or has another form: say so, never guess
            block = "unknown"
    print(json.dumps({"sid": sid, "sandbox": block}))
"""

QUERY_FILES = r"""
import base64, json, os
from assemblyline.common import forge
ds = forge.get_datastore()
fs = forge.get_filestore()
days = int(os.environ["HNX_LOOKBACK_DAYS"])
min_score = int(os.environ["HNX_MIN_SCORE"])
max_bytes = int(os.environ["HNX_MAX_BYTES"])
types = set(json.loads(os.environ["HNX_FILE_TYPES"]))
skip = set(json.loads(os.environ["HNX_SKIP"]))
query = "state:completed AND max_score:[%d TO *] AND times.completed:[now-%dd TO *]" % (min_score, days)
for sub in ds.submission.stream_search(query, fl="*", as_obj=False):
    for f in sub.get("files", []):
        sha = f.get("sha256")
        if not sha or sha in skip:
            continue
        meta = ds.file.get_if_exists(sha, as_obj=False) or {}
        if meta.get("type") not in types or int(meta.get("size", 0)) > max_bytes:
            continue
        data = fs.get(sha)
        if data is None:
            continue
        print(json.dumps({
            "sid": sub.get("sid"), "sha256": sha, "submitted": sub.get("times", {}).get("submitted"),
            "b64": base64.b64encode(data).decode(),
        }))
        skip.add(sha)
"""

SID = re.compile(r"^[A-Za-z0-9]{1,64}\Z")
SHA = re.compile(r"^[0-9a-f]{64}\Z")
TRIAGE_SID = re.compile(r"[A-Za-z0-9]{16,32}")
TRIAGE_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
TRIAGE_ACCOUNT = re.compile(r"[a-z][a-z0-9_-]{0,31}")  # the role's assemblyline_account_pattern
TRIAGE_MAX_LINES = 50
# hard limit of the state's running sids; past it the oldest is forgotten and may be logged again. They
# reach the appliance in one environment variable, which Linux caps at 128 KiB
TRIAGE_MAX_RUNNING_KEPT = 2000
TRIAGE_MAX_SCORE = 1_000_000
# the state file's form. A state of an older one keeps its running sids and forgets the finished ones,
# so that the look-back window is logged once more (form 2: finished lines carry ``sandbox``)
TRIAGE_STATE_FORM = 2
SANDBOX_PART = 500  # sids a query, well inside one environment variable
SANDBOX_COUNTS = ("ran", "not_run", "no_program", "not_taken", "not_sent")
SANDBOX_MAX_COUNT = 100_000
SANDBOX_PROGRAMS = {"word", "excel", "powerpoint", "onenote", "pdf-reader", "other"}


def utc(value: str | None) -> str | None:
    """An AssemblyLine timestamp as UTC with a trailing Z (it stores UTC already)."""
    if not value:
        return None
    text = value.replace("+00:00", "").rstrip("Z")
    return text + "Z"


def verdict(score: int, cfg: dict) -> str:
    for name, key in (
        ("malicious", "malicious"),
        ("highly_suspicious", "highly_suspicious"),
        ("suspicious", "suspicious"),
    ):
        if score >= cfg[key]:
            return name
    return "safe" if score < 0 else "informative"


def ui_exec(compose: str, env: dict[str, str], quiet: bool = False) -> subprocess.Popen:
    argv = ["docker", "compose", "-f", compose, "exec", "-T"]
    for name in sorted(env):
        argv += ["-e", name]
    argv += ["ui", "python3", "-"]
    return subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL if quiet else None,
        text=True,
        env={**os.environ, **env},
    )


def stream(compose: str, code: str, env: dict[str, str], quiet: bool = False):
    proc = ui_exec(compose, env, quiet)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(code)
    proc.stdin.close()
    for line in proc.stdout:
        line = line.strip()
        if line.startswith("{"):
            yield json.loads(line)
    if proc.wait() != 0:
        raise SystemExit(
            f"hnx-al-export: the query in the ui container failed (exit {proc.returncode})"
        )


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class BadField(ValueError):
    """A field of a triage line that fails its form; it carries the field's name, never its value."""


def triage_stamp(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise BadField(field)
    text = re.sub(r"\.[0-9]{1,9}Z\Z", "Z", utc(value) or "")
    if not TRIAGE_STAMP.fullmatch(text):
        raise BadField(field)
    try:
        datetime.fromisoformat(text)  # the form alone lets 02-30 through
    except ValueError:
        raise BadField(field) from None
    return text


def whole_score(value: object) -> int:
    """A summary's score; BadField unless it is a whole number (1200.0 is one, True is not)."""
    if type(value) is int or (type(value) is float and value.is_integer()):
        return int(value)
    raise BadField("max_score")


def sandbox_ok(block: object) -> bool:
    """Whether a ``sandbox`` block has exactly its form."""
    if not isinstance(block, dict) or set(block) - {"opened"} != {*SANDBOX_COUNTS, "missing"}:
        return False
    if any(
        type(v) is not int or not 0 <= v <= SANDBOX_MAX_COUNT
        for k, v in block.items()
        if k != "missing"
    ):
        return False
    missing = block["missing"]
    if not isinstance(missing, list) or not all(isinstance(m, str) for m in missing):
        return False
    if not set(missing) <= SANDBOX_PROGRAMS or missing != sorted(set(missing)):
        return False
    if block["no_program"] + block.get("opened", 0) > block["not_run"]:
        return False
    return bool(missing) == bool(block["no_program"])


def sandbox_blocks(compose: str, sids: list[str]) -> dict[str, dict | None]:
    """What the sandbox did, by sid: its block, or None when that cannot be told. Without a sandbox
    there is no entry. A failure costs the blocks and nothing else."""
    blocks: dict[str, dict | None] = {}
    bad = 0
    try:
        for at in range(0, len(sids), SANDBOX_PART):
            env = {"HNX_SIDS": json.dumps(sids[at : at + SANDBOX_PART])}
            for row in stream(compose, QUERY_SANDBOX, env, quiet=True):
                block = row.get("sandbox")
                if block is None:
                    continue
                good = sandbox_ok(block)
                blocks[str(row.get("sid"))] = block if good else None
                bad += not good
    except (SystemExit, OSError, ValueError):  # never the exception's text: it may quote a file
        print("sandbox: the query failed; written as not known", file=sys.stderr)
        return dict.fromkeys(sids)
    if bad:
        print(f"sandbox: {bad} submission(s) written as not known", file=sys.stderr)
    return blocks


def triage_line(row: dict, running: bool, cfg: dict) -> str:
    """One log line built from the checked fields alone; BadField when any of them fails."""
    sid, sha, account = row.get("sid"), row.get("sha256"), row.get("submitter")
    score = row.get("max_score")
    if running and score is None:
        score = 0  # not scored yet: reads as informative
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise BadField("sha12")
    if not isinstance(sid, str) or not TRIAGE_SID.fullmatch(sid):
        raise BadField("sid")
    if type(score) is not int or not -TRIAGE_MAX_SCORE <= score <= TRIAGE_MAX_SCORE:
        raise BadField("score")
    submitted = triage_stamp(row.get("started" if not running else "submitted"), "submitted_utc")
    completed = None
    if not running:
        completed = triage_stamp(row.get("ended"), "completed_utc")
    elif row.get("ended") is not None:
        raise BadField("completed_utc")
    if type(running) is not bool:
        raise BadField("running")
    if not isinstance(account, str) or not TRIAGE_ACCOUNT.fullmatch(account):
        raise BadField("account")
    payload = {
        "sha12": sha[:12],
        "sid": sid,
        "score": score,
        "verdict": verdict(score, cfg["verdict"]),
        "submitted_utc": submitted,
        "completed_utc": completed,
        "running": running,
        "account": account if account in cfg["triage_log"]["accounts"] else "other",
    }
    if not running and "sandbox" in row:
        payload["sandbox"] = row["sandbox"]  # checked by sandbox_blocks
    return json.dumps({"hnx_triage": payload}, sort_keys=False) + "\n"


def triage_state(path: Path, say: bool = True) -> dict[str, list[str]]:
    """The sids already logged. A lost or unreadable file is an empty one (lines may repeat)."""
    empty: dict[str, list[str]] = {"running": [], "finished": []}
    if not path.exists():
        return empty
    try:
        doc = json.loads(path.read_text())
        state = {key: [s for s in doc[key] if isinstance(s, str)] for key in empty}
        if doc.get("form") != TRIAGE_STATE_FORM:
            state["finished"] = []  # logged once more, in the new form
        return state
    # any other OSError fails the run here, before a line is appended that the state could not record
    except (PermissionError, ValueError, KeyError, TypeError, RecursionError) as exc:
        if say:
            cause = type(exc).__name__
            print(
                f"triage-log: the state file is unreadable ({cause}), starting empty",
                file=sys.stderr,
            )
        return empty


def triage_skip_accounts(cfg: dict) -> set[str]:
    """Accounts whose submissions are left out of the triage log."""
    return set(cfg["triage_log"].get("skip_accounts", []))


def triage_log(
    cfg: dict, finished_rows: list[dict], running_rows: list[dict], state: dict[str, list[str]]
) -> tuple[int, int]:
    """Append the new lines, at most TRIAGE_MAX_LINES; returns (dropped, deferred to a later run)."""
    logged = {key: set(sids) for key, sids in state.items()}
    skip_accounts = triage_skip_accounts(cfg)
    finished_now = {r["sid"] for r in finished_rows if isinstance(r.get("sid"), str)}
    lines: list[str] = []
    new: dict[str, list[str]] = {"running": [], "finished": []}
    dropped: dict[str, int] = {}
    deferred = 0
    # running first: it is only true now, while a finished one stays in the look-back window
    for key, rows in (("running", running_rows), ("finished", finished_rows)):
        for row in rows:
            submitter = row.get("submitter")
            if isinstance(submitter, str) and submitter in skip_accounts:
                continue
            sid = row.get("sid")
            if isinstance(sid, str):
                if sid in logged[key] or sid in logged["finished"]:
                    continue
                if key == "running" and sid in finished_now:
                    continue  # it finished between the two queries
            try:
                line = triage_line(row, key == "running", cfg)
            except BadField as bad:
                dropped[str(bad)] = dropped.get(str(bad), 0) + 1
                continue
            if len(lines) >= TRIAGE_MAX_LINES:
                deferred += 1
                continue
            lines.append(line)
            new[key].append(sid)
            logged[key].add(sid)

    fd = os.open(cfg["triage_log"]["path"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    with os.fdopen(fd, "a", buffering=1) as fh:
        if os.fstat(fd).st_mode & 0o7777 != 0o640:
            os.fchmod(fd, 0o640)
        fh.writelines(lines)
    # finished sids are kept as long as the look-back query returns them: a fixed cap below the
    # window's size would log the same submissions again on every run
    state = {
        "form": TRIAGE_STATE_FORM,
        "running": ([s for s in state["running"] if s not in finished_now] + new["running"])[
            -TRIAGE_MAX_RUNNING_KEPT:
        ],
        "finished": [s for s in state["finished"] if s in finished_now] + new["finished"],
    }
    atomic_write(Path(cfg["triage_log"]["state_file"]), (json.dumps(state) + "\n").encode(), 0o600)
    for field, count in sorted(dropped.items()):
        print(f"triage-log: {count} line(s) dropped (field={field}, bad form)", file=sys.stderr)
    return sum(dropped.values()), deferred


def lines_to_write(cfg: dict, finished_rows: list[dict]) -> set[str]:
    """The finished submissions that have no line in the triage log yet."""
    try:
        done = set(triage_state(Path(cfg["triage_log"]["state_file"]), say=False)["finished"])
    except OSError:
        return set()  # triage_run fails on it, loudly
    skip_accounts = triage_skip_accounts(cfg)
    sids = set()
    for row in finished_rows:
        submitter = row.get("submitter")
        if isinstance(submitter, str) and submitter in skip_accounts:
            continue
        try:
            triage_line(row, False, cfg)  # one of a bad form never gets a line
        except BadField:
            continue
        if row["sid"] not in done:
            sids.add(row["sid"])
    return sids


def triage_run(cfg: dict, finished_rows: list[dict]) -> tuple[int, int]:
    """Ask for the running submissions and log, one run at a time (the export pass runs results too)."""
    state_path = Path(cfg["triage_log"]["state_file"])
    with open(f"{state_path}.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = triage_state(state_path)
        env = {
            "HNX_SKIP": json.dumps(state["running"]),
            "HNX_SKIP_ACCOUNTS": json.dumps(sorted(triage_skip_accounts(cfg))),
        }
        # quiet: a traceback from the appliance could quote what a submission holds
        running = list(stream(cfg["compose"], QUERY_RUNNING, env, quiet=True))
        return triage_log(cfg, finished_rows, running, state)


def cmd_results(cfg: dict) -> int:
    out = Path(cfg["results_dir"])
    out.mkdir(parents=True, exist_ok=True)
    written = skipped = left_out = 0
    env = {"HNX_LOOKBACK_DAYS": str(int(cfg["lookback_days"]))}
    logging = bool(cfg.get("triage_log", {}).get("path", ""))
    rows = list(stream(cfg["compose"], QUERY_RESULTS, env))
    finished: list[dict] = []
    if logging:
        keys = ("sid", "sha256", "max_score", "started", "ended", "submitter")
        finished = [{k: row.get(k) for k in keys} for row in rows]
    # the sandbox is asked only about what this run writes
    new = {s for row in rows if SID.match(s := str(row.get("sid") or ""))}
    new = {s for s in new if not (out / f"{s}.json").exists()}
    if logging:
        new |= lines_to_write(cfg, finished)
    blocks = sandbox_blocks(cfg["compose"], sorted(new)) if new else {}
    for line_row in finished:
        if (sid := str(line_row["sid"])) in blocks:
            line_row["sandbox"] = blocks[sid]
    for row in rows:
        sid = str(row.get("sid") or "")
        if not SID.match(sid):
            continue
        target = out / f"{sid}.json"
        if target.exists():
            skipped += 1
            continue
        try:  # counted, never quoted: the value comes from what was submitted
            score = whole_score(row.get("max_score"))
        except BadField:
            left_out += 1
            continue
        doc = {
            "sid": sid,
            "sha256": row["sha256"],
            "files": row["files"],
            "max_score": score,
            "verdict": verdict(score, cfg["verdict"]),
            "services_run": row["services"],
            "started_utc": utc(row["started"]),
            "ended_utc": utc(row["ended"]),
            "source": "assemblyline",
        }
        if sid in blocks:
            doc["sandbox"] = blocks[sid]
        atomic_write(target, (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode(), 0o600)
        written += 1
    if left_out:
        print(f"{left_out} rows left out: max_score is no whole number", file=sys.stderr)
    summary = f"results: {written} written, {skipped} already present"
    if logging:
        dropped, deferred = triage_run(cfg, finished)
        summary += f", {dropped} dropped" + (f", {deferred} deferred" if deferred else "")
    print(summary)
    return 0


def rsync(cfg: dict, src: Path, dest_name: str) -> None:
    ssh = (
        f"ssh -i {cfg['key_file']} -p {int(cfg['port'])} -o BatchMode=yes -o IdentitiesOnly=yes "
        f"-o StrictHostKeyChecking=yes -o UserKnownHostsFile={cfg['known_hosts']}"
    )
    target = f"{cfg['user']}@{cfg['host']}:{cfg['inbox'].rstrip('/')}/{dest_name}"
    subprocess.run(["rsync", "--quiet", "--chmod=F640", "-e", ssh, str(src), target], check=True)


def cmd_handoff(cfg: dict) -> int:
    state_path = Path(cfg["state_file"])
    sent: list[str] = json.loads(state_path.read_text()) if state_path.exists() else []
    env = {
        "HNX_LOOKBACK_DAYS": str(int(cfg["lookback_days"])),
        "HNX_MIN_SCORE": str(int(cfg["min_score"])),
        "HNX_MAX_BYTES": str(int(cfg["max_file_mb"]) * 1024 * 1024),
        "HNX_FILE_TYPES": json.dumps(cfg["file_types"]),
        "HNX_SKIP": json.dumps(sent),
    }
    count = 0
    stage = Path(tempfile.mkdtemp(dir=cfg["stage_dir"]))
    try:
        for row in stream(cfg["compose"], QUERY_FILES, env):
            sha = row["sha256"]
            if not SHA.match(sha):
                continue
            blob = base64.b64decode(row["b64"])
            if hashlib.sha256(blob).hexdigest() != sha:
                print(f"handoff: {sha} does not hash to its name, not sent", file=sys.stderr)
                continue
            body = stage / sha
            body.write_bytes(blob)
            sidecar = stage / f"{sha}.json"
            sidecar.write_text(
                json.dumps(
                    {
                        "sid": row["sid"],
                        "sha256": sha,
                        "submitted_utc": utc(row["submitted"]),
                        "source": "assemblyline",
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            # the sidecar first: the file's arrival starts its analysis, which reads the sidecar
            # (rsync writes under a temporary name and renames, so a file there is complete)
            rsync(cfg, sidecar, f"{sha}.json")
            rsync(cfg, body, sha)
            body.unlink()
            sidecar.unlink()
            sent.append(sha)
            atomic_write(state_path, (json.dumps(sorted(set(sent))) + "\n").encode(), 0o600)
            count += 1
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    print(f"handoff: {count} sent")
    return 0


def cmd_copy_out(cfg: dict) -> int:
    src = Path(cfg["results_dir"])
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    dest = Path(cfg["export_dir"]) / stamp
    stage = Path(cfg["export_dir"]) / f".{stamp}.partial"
    stage.mkdir(mode=0o700, parents=True)  # owner-only before the first summary is copied in
    (stage / "results").mkdir()
    rows = []
    for path in sorted(src.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        blob = path.read_bytes()
        (stage / "results" / path.name).write_bytes(blob)
        rows.append(
            {
                "key": f"results/{path.name}",
                "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
            }
        )
    (stage / "listing.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
    )
    os.chmod(stage, 0o700)
    stage.rename(dest)
    print(f"copy-out: {len(rows)} files to {dest}")
    return 0


def cmd_restore(cfg: dict) -> int:
    """Check a snapshot against its listing, then write the summaries not already present."""
    src = Path(cfg["restore_source"])
    rows = [json.loads(ln) for ln in (src / "listing.jsonl").read_text().splitlines() if ln.strip()]
    if not rows:
        raise SystemExit("hnx-al-export: the snapshot's listing is empty")
    root = (src / "results").resolve()
    checked = []
    for row in rows:
        key = row["key"]
        path = (src / key).resolve()
        if not key.startswith("results/") or path.parent != root or (src / key).is_symlink():
            raise SystemExit(f"hnx-al-export: {key} is not a file directly in results/")
        blob = path.read_bytes()
        if len(blob) != row["size"] or hashlib.sha256(blob).hexdigest() != row["sha256"]:
            raise SystemExit(f"hnx-al-export: {key} does not match its listing")
        checked.append((path.name, blob))
    out = Path(cfg["results_dir"])
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for name, blob in checked:
        if not (out / name).exists():
            atomic_write(out / name, blob, 0o600)
            written += 1
    print(f"restore: {written} written, {len(checked) - written} already present")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["results", "handoff", "copy-out", "restore"])
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--source", type=Path, help="restore: the snapshot directory")
    args = ap.parse_args()
    cfg = json.loads(args.config.read_text())
    if args.source:
        cfg["restore_source"] = str(args.source)
    handlers = {
        "results": cmd_results, "handoff": cmd_handoff, "copy-out": cmd_copy_out, "restore": cmd_restore,
    }  # fmt: skip
    return handlers[args.command](cfg)


if __name__ == "__main__":
    sys.exit(main())
