#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: runtime-release-procs
#   kind: tool
#   purpose: Find the processes that still run from a runtime release other than the current one, restart the services among them, and say which releases a live process still uses.
#   owner: platform
#   trigger: [role:hnx_runtime]
#   inputs: "scan | restart, with --prefix DIR [--current ID] [--proc DIR] [--systemctl CLI] [--exclude UNIT_GLOB]... [--dry-run]; reads /proc/<pid>/{exe,cwd,cmdline,maps,cgroup,ns/pid} and `systemctl show`"
#   outputs: one JSON document on stdout
#   installs_to: /opt/hnx/bin/hnx-release-procs
#   exit:
#     "0": scanned (and, for restart, every service that had to restart did and left the old release)
#     "1": restart only, a service could not be restarted or still runs from an old release afterwards
#     "2": bad arguments, or the current release could not be read
"""Managed by homelabnext (role hnx_runtime); local changes are overwritten.

A runtime release is ``<prefix>/releases/<id>`` and the running one is the target of
``<prefix>/current``.  A long-running service started before the link moved keeps executing the old
release, and once that directory is pruned it runs from files that are gone: imports made later
fail, and whatever the service handles then is dropped.  Nothing shows it: the unit is active, its
executable is the system interpreter, its working directory is ``/``.

A process *uses* a release when its executable, its working directory, an argument of its command
line or a file it has mapped lies under ``<prefix>/releases/<id>/``.  It is *stale* when one of
those releases is not the current one.  Each stale process is put in one of four groups by the
control group it runs in:

``restart``      a system service (``<name>.service``) that is neither a oneshot nor started by
                 a timer: ``restart`` restarts it
``left``         a oneshot service, or one a timer starts, in the middle of a run: it is left to
                 finish, its next run starts from the current release
``excluded``     a service matched by ``--exclude`` (a shell pattern), or the service this very
                 process runs in: never restarted, reported
``interactive``  anything not in a system service's control group (a login session's scope, a
                 user manager's unit, a container's scope or PID namespace): never signalled,
                 reported

A process in another PID namespace is a container's, with one exception: its control group ends at
a unit (``.../<name>.service``), and systemd says that unit has ``PrivatePIDs=yes`` (systemd 257; an
older one has no such property and nothing changes) and that this very group is the unit's
``ControlGroup``.  The first is the unit's own declaration that systemd made the namespace; the
second keeps out a guest's unit of the same name (``/lxc.payload.*/system.slice/<name>.service``).
Docker runs a container in a scope, a podman quadlet in ``libpod-payload-*`` below the unit, nspawn
in ``payload`` below it.
"The unit's main process or its child is in the namespace" was not taken: a runtime's main process
can be the container's own.

``scan`` prints the groups, the current release and ``in_use`` (every release a live process
uses, the current one included: the role keeps those when it prunes).  ``restart`` restarts the
``restart`` group, scans again and exits 1 when a restart failed or a restarted service is still
stale; with ``--dry-run`` it restarts nothing and prints what it would do.  A second ``restart``
finds nothing stale and restarts nothing.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

TIMEOUT = 120
UNIT = re.compile(r"[A-Za-z0-9@_.:\\-]{1,247}\.service")
USER_MANAGER = re.compile(r"user@\d+\.service")
RELEASE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def read(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(4 * 1048576)
    except OSError:  # the process ended, or the file is not ours to read
        return b""


def link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def current_release(prefix: str) -> str | None:
    """The release ``<prefix>/current`` points into, or None when there is none."""
    releases = os.path.join(os.path.realpath(prefix), "releases") + os.sep
    target = os.path.realpath(os.path.join(prefix, "current"))
    if not target.startswith(releases):
        return None
    return target[len(releases) :].split(os.sep)[0] or None


def releases_of(proc: str, pid: str, pattern: re.Pattern[bytes]) -> set[str]:
    """Every release the process uses (see the module's text)."""
    base = os.path.join(proc, pid)
    seen = b"\0".join(
        [
            link(os.path.join(base, "exe")).encode() + b"/",
            link(os.path.join(base, "cwd")).encode() + b"/",
            read(os.path.join(base, "cmdline")),
            read(os.path.join(base, "maps")),
        ]
    )
    return {m.decode() for m in pattern.findall(seen)}


def unit_of(proc: str, pid: str) -> tuple[str, str]:
    """``("service", <unit>)`` for a process in a system service's control group, else
    ``("other", <the control group, or what is known of it>)``; ``("private", <the control group>)``
    for another PID namespace in a unit's own control group, which only systemd can tell apart."""
    ours, theirs = link(os.path.join(proc, "self/ns/pid")), link(os.path.join(proc, pid, "ns/pid"))
    foreign = bool(ours and theirs and ours != theirs)
    group = ""
    for line in read(os.path.join(proc, pid, "cgroup")).decode("utf-8", "replace").splitlines():
        hierarchy, _, path = line.split(":", 2) if line.count(":") >= 2 else ("", "", "")
        if hierarchy == "0" or not group:
            group = path
    parts = [p for p in group.split("/") if p]
    for n, part in enumerate(parts, 1):
        if USER_MANAGER.fullmatch(part):
            break  # a user manager's units are that user's, not the system's to restart
        if part.endswith(".scope"):
            break
        if UNIT.fullmatch(part):
            if not foreign:
                return "service", part
            if n == len(parts):
                return "private", group
            break  # a group below the unit: a container's payload, or what runs inside it
    return "other", group or "unknown"


def name_of(proc: str, pid: str) -> str:
    """The command's first two words, for the report (never the whole line: it can name a secret)."""
    words = [w for w in read(os.path.join(proc, pid, "cmdline")).split(b"\0") if w][:2]
    return " ".join(os.path.basename(w.decode("utf-8", "replace")) for w in words)[:80]


def unit_kind(systemctl: str, unit: str) -> tuple[str, bool]:
    """systemd's ``Type=`` of the unit (``unknown`` when it cannot be asked), and whether a timer
    starts it."""
    try:
        r = subprocess.run(
            [systemctl, "show", "--property=Type", "--property=TriggeredBy", unit],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown", False
    props = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln)
    timed = any(t.endswith(".timer") for t in props.get("TriggeredBy", "").split())
    return (props.get("Type") or "unknown") if r.returncode == 0 else "unknown", timed


def private_pids(systemctl: str, group: str) -> bool:
    """Whether ``group`` is the control group of a unit of this host that systemd gives its own PID
    namespace (``PrivatePIDs=``, systemd 257).  No answer, or no such property, is no."""
    try:
        r = subprocess.run(
            [
                systemctl,
                "show",
                "--property=PrivatePIDs",
                "--property=ControlGroup",
                group.rsplit("/", 1)[-1],
            ],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    said = r.stdout.splitlines()
    return r.returncode == 0 and "PrivatePIDs=yes" in said and f"ControlGroup={group}" in said


def scan(prefix: str, current: str, proc: str, systemctl: str, exclude: list[str]) -> dict:
    releases = os.path.join(os.path.realpath(prefix), "releases")
    pattern = re.compile(re.escape(releases.encode()) + rb"/([A-Za-z0-9._-]{1,64})/")
    me = str(os.getpid())
    own_kind, own_unit = unit_of(proc, "self")
    in_use: set[str] = set()
    services: dict[str, dict] = {}
    interactive = []
    private: dict[str, bool] = {}
    try:
        pids = sorted((p for p in os.listdir(proc) if p.isdigit()), key=int)
    except OSError as e:
        raise SystemExit(f"hnx-release-procs: cannot list {proc}: {type(e).__name__}") from None
    for pid in pids:
        if pid == me:
            continue
        used = releases_of(proc, pid, pattern)
        in_use |= used
        stale = sorted(used - {current})
        if not stale:
            continue
        kind, where = unit_of(proc, pid)
        if kind == "private":
            if where not in private:  # by group: a guest's unit and the host's can share a name
                private[where] = private_pids(systemctl, where)
            kind, where = (
                ("service", where.rsplit("/", 1)[-1]) if private[where] else ("other", where)
            )
        entry = {"pid": int(pid), "command": name_of(proc, pid), "releases": stale}
        if kind == "service":
            svc = services.setdefault(where, {"unit": where, "releases": set(), "pids": []})
            svc["releases"] |= set(stale)
            svc["pids"].append(int(pid))
        else:
            interactive.append({**entry, "cgroup": where})
    out: dict = {"restart": [], "left": [], "excluded": [], "interactive": interactive}
    for unit, svc in sorted(services.items()):
        row = {"unit": unit, "releases": sorted(svc["releases"]), "pids": svc["pids"]}
        if own_kind == "service" and unit == own_unit:
            out["excluded"].append({**row, "why": "this run's own service"})
        elif any(fnmatch.fnmatchcase(unit, g) for g in exclude):
            out["excluded"].append({**row, "why": "excluded by the site"})
        elif (kind := unit_kind(systemctl, unit))[0] == "oneshot" or kind[1]:
            why = "a timer's job" if kind[1] else "a oneshot"
            out["left"].append({**row, "why": why + " in the middle of a run"})
        else:
            out["restart"].append({**row, "type": kind[0]})
    return {
        "prefix": prefix,
        "current": current,
        "in_use": sorted(in_use),
        "stale": bool(services or interactive),
        **out,
    }


def restart(doc: dict, systemctl: str) -> tuple[list[str], list[dict]]:
    done, failed = [], []
    for svc in doc["restart"]:
        try:
            r = subprocess.run(
                [systemctl, "restart", svc["unit"]],
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
            )
            why = "" if r.returncode == 0 else f"systemctl restart exited {r.returncode}"
        except (OSError, subprocess.TimeoutExpired) as e:
            why = type(e).__name__
        if why:
            failed.append({"unit": svc["unit"], "why": why})
        else:
            done.append(svc["unit"])
    return done, failed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx-release-procs", description=__doc__.splitlines()[2])
    ap.add_argument("cmd", choices=["scan", "restart"])
    ap.add_argument("--prefix", required=True)
    ap.add_argument(
        "--current", help="the current release's id (default: where <prefix>/current points)"
    )
    ap.add_argument("--proc", default="/proc")
    ap.add_argument("--systemctl", default="systemctl")
    ap.add_argument("--exclude", action="append", default=[])
    ap.add_argument("--dry-run", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    current = a.current or current_release(a.prefix)
    if not current or not RELEASE.fullmatch(current):
        print(f"hnx-release-procs: {a.prefix}/current names no release", file=sys.stderr)
        return 2
    doc = scan(a.prefix, current, a.proc, a.systemctl, a.exclude)
    if a.cmd == "scan":
        print(json.dumps(doc, sort_keys=True))
        return 0
    doc["dry_run"] = a.dry_run
    doc["restarted"], doc["failed"], doc["still_stale"] = [], [], []
    if not a.dry_run and doc["restart"]:
        doc["restarted"], doc["failed"] = restart(doc, a.systemctl)
        after = scan(a.prefix, current, a.proc, a.systemctl, a.exclude)
        doc["still_stale"] = [s["unit"] for s in after["restart"] if s["unit"] in doc["restarted"]]
        doc["in_use"] = after["in_use"]
    print(json.dumps(doc, sort_keys=True))
    return 1 if doc["failed"] or doc["still_stale"] else 0


if __name__ == "__main__":
    sys.exit(main())
