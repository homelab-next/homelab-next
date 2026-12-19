# SPDX-License-Identifier: Apache-2.0
"""``hnx drift``: role drift is a non-empty check-mode diff (ADR-0004 decision 5).

    hnx drift check -i INVENTORY [--out FILE] [--limit PATTERN] [--timeout S] PLAYBOOK...
    hnx drift verdict FILE [--max-age-s N]

``check`` runs each playbook as ``ansible-playbook --check --diff`` (nothing is changed on any host)
and writes one results document: per playbook, ``unchanged``, ``changed`` (the names of the tasks
that would change something) or ``failed``.  The diff itself is read and dropped, never stored: it
can hold file contents.  Exit 0 when every playbook is unchanged, 1 when one is changed, 100 when
none is changed but one could not be run (a failed check is never a pass).

``verdict`` is what a lab criterion calls: the same exits over the last results document, and 100
for a missing, unreadable or stale one (a checker that stopped is not green).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

SCHEMA = "hnx-drift-check/1"
CHANGED, UNCHANGED, FAILED = "changed", "unchanged", "failed"
MAX_TASKS = 20
RECAP = re.compile(r"^\S+\s*:\s*ok=\d+\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)\b")
TASK = re.compile(r"^(?:TASK|RUNNING HANDLER) \[(.*)\]")
CHANGED_LINE = re.compile(r"^changed: \[")
Runner = Callable[[list[str], int], tuple[int, str]]


def _run(argv: list[str], timeout: int) -> tuple[int, str]:
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return 124, ""
    return p.returncode, p.stdout


def judge(rc: int, out: str) -> dict:
    """One playbook's row from ansible's exit code and standard output."""
    task, names, changed, bad, recap = "", [], 0, 0, False
    for line in out.splitlines():
        if m := TASK.match(line):
            task = m.group(1)
        elif CHANGED_LINE.match(line) and task and task not in names:
            names.append(task)
        elif m := RECAP.match(line):
            recap = True
            changed += int(m.group(1))
            bad += int(m.group(2)) + int(m.group(3))
    if rc != 0 or bad or not recap:
        return {
            "status": FAILED,
            "detail": f"exit {rc}" if rc else "no play recap or a failed host",
        }
    if changed or names:
        return {"status": CHANGED, "changed_tasks": names[:MAX_TASKS], "changed": changed}
    return {"status": UNCHANGED}


def check(
    playbooks: list[str],
    inventory: str,
    *,
    ansible_cli: str = "ansible-playbook",
    limit: str = "",
    timeout: int = 3600,
    run: Runner = _run,
    now: dt.datetime | None = None,
) -> dict:
    """Run every playbook in check mode and return the results document."""
    roles: dict[str, dict] = {}
    for pb in playbooks:
        argv = [ansible_cli, "-i", inventory, "--check", "--diff"]
        argv += ["--limit", limit] if limit else []
        rc, out = run([*argv, pb], timeout)
        roles[Path(pb).stem] = judge(rc, out)
    when = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)
    count = {s: sum(r["status"] == s for r in roles.values()) for s in (CHANGED, UNCHANGED, FAILED)}
    return {"schema": SCHEMA, "checked_at": when.isoformat(), "summary": count, "roles": roles}


def exit_code(doc: dict) -> int:
    count = doc["summary"]
    return 1 if count[CHANGED] else 100 if count[FAILED] or not doc["roles"] else 0


def write(doc: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".drift-")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def verdict(path: Path, max_age_s: int, now: dt.datetime | None = None) -> tuple[int, str]:
    try:
        doc = json.loads(path.read_text())
        age = (
            (now or dt.datetime.now(dt.UTC)) - dt.datetime.fromisoformat(doc["checked_at"])
        ).total_seconds()
        code = exit_code(doc)
        roles = doc["roles"]
    except (OSError, ValueError, KeyError, TypeError):
        return 100, f"no readable drift results at {path}"
    if age > max_age_s:
        return (
            100,
            f"drift results are {int(age)}s old (more than {max_age_s}s): the check stopped running",
        )
    names = sorted(
        n for n, r in roles.items() if r.get("status") == (CHANGED if code == 1 else FAILED)
    )
    if code == 0:
        return 0, f"{len(roles)} role playbooks unchanged in check mode"
    word = "would change" if code == 1 else "could not be checked"
    return code, f"{word}: {', '.join(names) or 'no playbook ran'}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx drift", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="run playbooks in check mode and write the results")
    c.add_argument("playbooks", nargs="+")
    c.add_argument("-i", "--inventory", required=True)
    c.add_argument("--out", help="write the results document here (always printed too)")
    c.add_argument("--ansible-playbook", default="ansible-playbook")
    c.add_argument("--limit", default="")
    c.add_argument("--timeout", type=int, default=3600, help="seconds per playbook")
    v = sub.add_parser("verdict", help="exit 0, 1 or 100 over the last results document")
    v.add_argument("file", type=Path)
    v.add_argument("--max-age-s", type=int, default=129600)
    args = ap.parse_args(argv)
    if args.cmd == "verdict":
        code, text = verdict(args.file, args.max_age_s)
        print(text)
        return code
    doc = check(
        args.playbooks,
        args.inventory,
        ansible_cli=args.ansible_playbook,
        limit=args.limit,
        timeout=args.timeout,
    )
    if args.out:
        write(doc, Path(args.out))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return exit_code(doc)


if __name__ == "__main__":
    sys.exit(main())
