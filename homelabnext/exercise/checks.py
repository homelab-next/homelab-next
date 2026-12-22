# SPDX-License-Identifier: Apache-2.0
"""Detection checks: one harmless technique on one listed test guest, then did the SIEM alert?

The catalogue (:data:`CHECKS`) is closed: the commands are here, not in a settings file, and each
one removes what it made.  The site's checks file says only *where* (``targets``, empty by
default) and *which engine rules* it claims for each check (``expect``; an empty list claims none,
so the check must come out ``missed``: the negative control).

This is not the chain guard of :mod:`.guard`: a chain runs abilities that a file names, so it
needs an isolated range guest; a check can only be one of the entries below.  It still refuses
(:func:`assert_listed`) a target that is not on the list, not a live guest record with that
address, without a test tag, or with any protected tag.

Every run is marked: the file name or DNS name it uses is ``hnx-validation-<run id>``, so the
alert shows that it is a test.  Nothing is suppressed; the rules see the same event.  Scoring is
:func:`~.score.score` over the alerts read from the SIEM manager's alert file.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import shlex
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from homelabnext._yaml import UniqueKeyStrDateLoader
from homelabnext.state import atomic_write_text

from . import guard
from .record import RunRecord, StepRecord, write_record
from .score import Finding, Findings, Telemetry, score

__all__ = [
    "CHECKS",
    "SCHEMA",
    "TEST_TAGS",
    "CheckError",
    "ChecksFile",
    "assert_listed",
    "load_checks",
    "report",
    "run_check",
]  # fmt: skip

SCHEMA = "hnx-detection-checks/v1"
#: a listed guest must also carry one of these, so a production guest cannot be listed by mistake
TEST_TAGS = frozenset({"staging", guard.LAB_TAG})
WINDOW_MINUTES = 60
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_SSH = re.compile(r"[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.-]*\Z")
_PATH = re.compile(r"/[A-Za-z0-9_./-]+\Z")
#: a read that never gets past the window's end is given up this long after it
_GIVE_UP = timedelta(minutes=15)
#: the job's clock against the manager's: the marker is unique, so an earlier start admits nothing else
_SKEW = timedelta(seconds=60)


class CheckError(Exception):
    """The run is refused, or could not be set up.  Nothing was executed."""


@dataclass(frozen=True)
class Check:
    technique: str
    tactic: str
    path: str  # the file it creates and removes ("" for none); ``{m}`` is the marker


CHECKS: dict[str, Check] = {
    "cron-file": Check("T1053.003", "persistence", "/etc/cron.d/{m}"),
    "systemd-unit": Check("T1543.002", "persistence", "/etc/systemd/system/{m}.service"),
    "profile-script": Check("T1546.004", "persistence", "/etc/profile.d/{m}.sh"),
    "dns-reserved": Check("T1071.004", "command-and-control", ""),
}


def script(name: str, marker: str, host: str) -> str:
    """The shell text run on the target as root.  It first checks that it is on ``host``.  A file
    it makes holds one comment line, is never enabled or reloaded, and is removed on any exit."""
    head = f'set -eu\n[ "$(hostname -s)" = {shlex.quote(host)} ] || exit 64\n'
    path = CHECKS[name].path.format(m=marker)
    if not path:  # .invalid is reserved (RFC 2606): the lookup can only fail
        return head + f"getent hosts {marker}.invalid >/dev/null 2>&1 || true\n"
    q = shlex.quote(path)
    return head + (
        f"set -C\nprintf '# hnx detection check {marker}: removes itself\\n' > {q}\n"
        f"trap 'rm -f -- {q}' EXIT\ntrap 'exit 1' INT TERM HUP\nsleep 5\n"
    )


#: run on the manager: the alerts of one agent appended to the alert file since ``offset``; only
#: ids, times and rule ids leave the host, never the event text
READER = r"""
import json, os, sys
path, inode, offset, agent, marker = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
with open(path, "rb") as f:
    st = os.fstat(f.fileno())
    rotated = offset >= 0 and (st.st_ino != inode or st.st_size < offset)
    pos = st.st_size if offset < 0 else 0 if rotated else offset
    f.seek(pos)
    alerts, last = [], None
    for line in f:
        if not line.endswith(b"\n"):
            break
        pos += len(line)
        last = line
        if agent.encode() not in line:
            continue
        try:
            d = json.loads(line)
            if d["agent"]["name"] != agent:
                continue
            alerts.append({"id": str(d["id"]), "t": d["timestamp"], "rule": str(d["rule"]["id"]),
                           "marker": marker.encode() in line})
        except (ValueError, KeyError, TypeError):
            continue
    try:
        newest = json.loads(last)["timestamp"] if last else None
    except (ValueError, KeyError, TypeError):
        newest = None
print(json.dumps({"inode": st.st_ino, "offset": pos, "rotated": rotated, "newest": newest, "alerts": alerts}))
"""


@dataclass(frozen=True)
class ChecksFile:
    targets: dict[str, str]  # guest name -> address
    expect: dict[str, tuple[str, ...]]  # check -> engine rule ids
    manager: str  # user@host of the SIEM manager
    alerts_file: str


def load_checks(path: str | Path) -> ChecksFile:
    try:
        doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=UniqueKeyStrDateLoader)
        if set(doc) != {"schema", "targets", "expect", "manager"} or doc["schema"] != SCHEMA:
            raise CheckError(f"checks file: keys are schema ({SCHEMA}), targets, expect, manager")
        targets = {str(t["name"]): str(t["address"]) for t in doc["targets"]}
        expect = {str(k): tuple(str(r) for r in v) for k, v in doc["expect"].items()}
        ssh, alerts = str(doc["manager"]["ssh"]), str(doc["manager"]["alerts_file"])
    except (OSError, UnicodeDecodeError, yaml.YAMLError, TypeError, KeyError, AttributeError) as e:
        raise CheckError(f"checks file unreadable: {type(e).__name__}: {e}") from None
    if len(targets) != len(doc["targets"]) or not all(_NAME.match(n) for n in targets):
        raise CheckError("checks file: a target name is repeated or not a host name")
    unknown = sorted(set(expect) - set(CHECKS))
    if unknown or not all(r.isdigit() for rules in expect.values() for r in rules):
        raise CheckError(f"checks file: expect maps a known check to rule ids; unknown: {unknown}")
    if not _SSH.match(ssh) or not _PATH.match(alerts):
        raise CheckError("checks file: manager.ssh is user@host and alerts_file an absolute path")
    return ChecksFile(targets, expect, ssh, alerts)


def assert_listed(name: str, checks: ChecksFile, inventory: guard.Inventory) -> str:
    """The address to connect to, or :class:`CheckError`.  No option weakens this."""
    address = checks.targets.get(name)
    if address is None:
        raise CheckError(f"{name} is not on the target list")
    found = [g for g in inventory.guests if g.name == name]
    if len(found) != 1:
        raise CheckError(f"{name} is not one guest record")
    g = found[0]
    tags = {t.lower() for t in g.tags}
    if g.raw.get("status", "live") != "live" or address not in g.addresses:
        raise CheckError(f"{name}: not live, or the listed address is not the guest's")
    if not tags & TEST_TAGS:
        raise CheckError(f"{name}: carries no test tag ({', '.join(sorted(TEST_TAGS))})")
    bad = tags & guard.protected_tags(inventory.extra_protected)
    if bad:
        raise CheckError(f"{name}: carries the protected tag {', '.join(sorted(bad))}")
    ip = ipaddress.ip_address(address)
    if any(ip.version == n.version and ip in n for n in inventory.exclusions or ()):
        raise CheckError(f"{name}: {address} is inside scope.exclude.offensive")
    return address


#: ``(destination, command, stdin text) -> (exit code, stdout)``
Remote = Callable[[str, str, str], tuple[int, str]]


def ssh_remote(options: Sequence[str] = ()) -> Remote:
    def run(dest: str, command: str, text: str) -> tuple[int, str]:
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", *options, dest, command]
        try:
            p = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return 255, ""
        return p.returncode, p.stdout

    return run


def _now() -> datetime:
    return datetime.now(UTC)


def run_check(
    name: str,
    target: str,
    checks: ChecksFile,
    inventory: guard.Inventory,
    state: str | Path,
    *,
    started_by: str,
    window: timedelta = timedelta(minutes=WINDOW_MINUTES),
    poll: float = 60.0,
    remote: Remote | None = None,
    now: Callable[[], datetime] = _now,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run one check and wait up to ``window`` for its alert.  Returns (and stores) the result."""
    if name not in CHECKS:
        raise CheckError(f"no such check: {name}")
    if name not in checks.expect:
        raise CheckError(f"the checks file says nothing of {name} (an empty list claims no rule)")
    if window <= timedelta(0):
        raise CheckError("the window is longer than nothing")
    address = assert_listed(target, checks, inventory)
    remote = remote or ssh_remote()
    check, expect = CHECKS[name], set(checks.expect[name])
    run_id = f"{now():%Y%m%dt%H%M%S}-{secrets.token_hex(3)}"
    marker = f"hnx-validation-{run_id}"
    where = {"inode": 0, "offset": -1}

    def read() -> dict[str, Any] | None:
        args = [checks.alerts_file, str(where["inode"]), str(where["offset"]), target, marker]
        code, out = remote(
            checks.manager, shlex.join(["sudo", "-n", "python3", "-", *args]), READER
        )
        try:
            got = json.loads(out) if code == 0 else None
        except ValueError:
            got = None
        if got:
            where.update(inode=got["inode"], offset=got["offset"])
        return got

    if read() is None:  # no way to see the answer: do not ask the question
        raise CheckError("cannot read the manager's alert file: nothing was run")

    dest = f"ansible@{address}"
    text = script(name, marker, target)
    path = check.path.format(m=marker)
    runs = Path(state) / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    started = now()

    def record(status: str, exec_status: str, finished: datetime) -> RunRecord:
        step = StepRecord(1, check.tactic, check.technique, name, name, target, started - _SKEW, finished,
                          exec_status, command=text)  # fmt: skip
        rec = RunRecord(run_id, f"check:{name}", hashlib.sha256(text.encode()).hexdigest(), "", "",
                        started_by, started, finished, (f"guest:{target}",), "passed", (), status,
                        1, (step,))  # fmt: skip
        write_record(rec, runs / f"{run_id}.json")
        return rec

    record("stopped", "not_run", started)  # on disk before anything happens on the target
    code, cleanup = 255, "none"
    try:
        code, _ = remote(dest, "sudo -n sh -s", text)
    finally:
        if path:  # again, whatever happened, and then look: the script's own trap is not trusted
            q = shlex.quote(path)
            gone, _ = remote(dest, f"sudo -n rm -f -- {q} && sudo -n test ! -e {q}", "")
            cleanup = "clean" if gone == 0 else "NOT VERIFIED: look for " + path
    finished = now()
    rec = record(*(("finished", "success") if code == 0 else ("failed", "not_run")), finished)

    def at(a: dict[str, Any]) -> datetime:
        return datetime.fromisoformat(a["t"]).astimezone(UTC)

    alerts: dict[str, dict[str, Any]] = {}
    newest: datetime | None = None
    lost = False
    end = finished + window
    while code == 0:
        sleep(poll)
        got = read()
        if got:
            lost |= got["rotated"]  # the old file's last lines were never read
            alerts.update({a["id"]: a for a in got["alerts"]})
            if got["newest"]:
                seen = datetime.fromisoformat(got["newest"]).astimezone(UTC)
                newest = seen if newest is None else max(newest, seen)
        if any(a["marker"] and a["rule"] in expect and at(a) <= end for a in alerts.values()):
            break
        if (newest is not None and newest >= end) or now() >= end + _GIVE_UP:
            break

    # only an alert that names our marker is ours; the site's claim says which rule covers the
    # technique, whatever MITRE ids the rule itself carries
    rows = tuple(
        Finding(
            a["id"], a["rule"], target, at(a), (check.technique,) if a["rule"] in expect else ()
        )
        for a in alerts.values()
        if a["marker"]
    )
    hits = [r.time for r in rows if r.detection_id in expect and r.time <= end]
    grace = window
    if hits:  # caught: the window can close at the alert, no need to wait it out
        grace = max(timedelta(0), min(hits) - finished)
        newest = max(newest or finished, finished + grace)
    elif lost:
        newest = None  # the file rotated: the alert may be in the old one, so no miss
    sent = sum(1 for a in alerts.values() if started - _SKEW <= at(a) <= end)
    scored = rec
    if hits and min(hits) < rec.steps[0].started_at:  # a slow manager clock; the marker is ours
        scored = replace(rec, steps=(replace(rec.steps[0], started_at=min(hits)),))
    telemetry = Telemetry({(target, 1): sent})
    step = score(scored, Findings(rows, newest), telemetry, grace=grace).steps[0]
    seconds = None
    if step.verdict == "caught":
        seconds = max(0.0, (min(hits) - started).total_seconds())
    result = {
        "run_id": run_id,
        "check": name,
        "technique": check.technique,
        "target": target,
        "claimed_rules": sorted(expect),
        "started_at": started.isoformat(timespec="seconds"),
        "scored_at": now().isoformat(timespec="seconds"),
        "window_minutes": window.total_seconds() / 60,
        "verdict": step.verdict,
        "rules_seen": list(step.detection_ids),
        "seconds_to_alert": seconds,
        "cleanup": cleanup,
        "marker": marker,
    }
    atomic_write_text(runs / f"{run_id}.result.json", json.dumps(result, indent=2) + "\n")
    return result


#: verdicts that are an answer; the others could not measure and count neither way
_SCORED = ("caught", "seen_other", "missed")


def report(state: str | Path) -> dict[str, Any]:
    """The newest answer per check and target, the score, and each miss as a gap entry.  A later
    catch closes a gap; a run that could not measure changes nothing.  Writes ``gaps.json``."""
    results = []
    for p in Path(state).glob("runs/*.result.json"):
        results.append(json.loads(p.read_text(encoding="utf-8")))
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in sorted(results, key=lambda r: r["run_id"]):
        key = (r["check"], r["target"])
        if r["verdict"] in _SCORED or key not in rows or rows[key]["verdict"] not in _SCORED:
            rows[key] = r
    table = [rows[k] for k in sorted(rows)]
    gaps = [
        {k: r[k] for k in ("technique", "check", "target", "claimed_rules", "started_at", "run_id")}
        | {"why": "no rule claimed" if not r["claimed_rules"] else "the claimed rule did not alert"}
        for r in table
        if r["verdict"] in ("missed", "seen_other")
    ]
    out = {
        "caught": sum(r["verdict"] == "caught" for r in table),
        "scored": sum(r["verdict"] in _SCORED for r in table),
        "rows": table,
        "gaps": gaps,
    }
    Path(state).mkdir(parents=True, exist_ok=True)
    atomic_write_text(Path(state) / "gaps.json", json.dumps(gaps, indent=2) + "\n")
    return out
