# SPDX-License-Identifier: Apache-2.0
"""Render systemd service+timer units from a declarative list.

Rules enforced at render time (a violation raises ``FleetUnitsError``):

* Timers are ``OnCalendar=`` only. ``OnBootSec``, ``OnUnitActiveSec``,
  ``OnUnitInactiveSec``, ``OnActiveSec`` and ``OnStartupSec`` are refused. The
  pair ``OnBootSec`` + ``OnUnitActiveSec`` is refused with a dedicated message: if
  the boot trigger point is missed the unit-active anchor never starts, so the
  timer reports ``active`` forever and never fires again.
* Every calendar expression carries an explicit trailing ``UTC`` token. Missing
  or any other time zone is refused, and so are the shorthands (``daily``,
  ``hourly`` ...) because they resolve in the host's local zone.
* Output is deterministic: entries are sorted by name, line endings are ``\\n``,
  and there are no timestamps, so goldens are byte-identical.
* Every value is one line: control characters (a newline would add directives) and a
  trailing backslash (systemd joins the next line onto it) are refused in every field.
* Least privilege by default: a unit without ``user`` runs with ``DynamicUser=yes``;
  ``user: root`` needs ``run_as_root: true``. Every service carries the :data:`HARDENING`
  block; ``hardening_opt_out`` drops named directives for one unit, and
  ``read_write_paths`` opens holes in ``ProtectSystem=strict``.
* A retired unit (``replaced_by``) keeps its files for the record but runs nothing:
  ``ExecStart=/bin/false``.

Spec entry (YAML list item)::

    name: lake-compact              # [a-z0-9-]+, becomes hnx-<name>.service/.timer
    description: Compact lake tables
    exec: /usr/local/bin/lake-compact --all   # absolute path
    on_calendar: "*-*-* 02:30:00 UTC"         # string or list of strings
    user: svc-lake                  # optional; absent = DynamicUser=yes; root needs run_as_root
    run_as_root: false              # optional; must be true for user: root
    read_write_paths: [/var/lib/lake]   # optional; writable under ProtectSystem=strict
    hardening_opt_out: [ProtectHome]    # optional; directive names from HARDENING
    persistent: true                # optional, default true
    randomized_delay_sec: 0         # optional
    timeout_start_sec: 3600         # optional
    success_exit_status: [1]        # optional; exit codes (1-255) that are not a unit failure
    private_users: true             # optional; a wall to other units that run as the same user
    pages_directly: false           # optional; true adds OnFailure=hnx-page@%n.service
    replaced_by: "st2:pack.workflow"  # optional; unit is rendered DISABLED and marked retired
    umask: "0027"                   # optional; UMask= (files the unit writes)
    last_run: {dir: /var/lib/x, group: g, job: "timer:role/name", delay: 300}   # optional; the shared
                                    # last-run writer runs on start and stop (privileged, whatever the outcome)
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

PREFIX = "hnx-"
MONOTONIC = {
    "on_boot_sec": "OnBootSec",
    "on_unit_active_sec": "OnUnitActiveSec",
    "on_unit_inactive_sec": "OnUnitInactiveSec",
    "on_active_sec": "OnActiveSec",
    "on_startup_sec": "OnStartupSec",
}
ALLOWED = {
    "name",
    "description",
    "exec",
    "on_calendar",
    "user",
    "persistent",
    "randomized_delay_sec",
    "timeout_start_sec",
    "success_exit_status",
    "private_users",
    "pages_directly",
    "replaced_by",
    "run_as_root",
    "read_write_paths",
    "hardening_opt_out",
    "umask",
    "last_run",
}
#: the shared last-run writer (role last_run) a ``last_run`` entry calls on start and on stop
LAST_RUN_WRITER = "/usr/local/libexec/homelabnext/hnx-last-run"
LAST_RUN_KEYS = {"dir", "group", "job", "delay"}
UMASK_RE = re.compile(r"0[0-7]{3}")
JOB_RE = re.compile(r"timer:[a-z0-9_-]+/[a-z0-9][a-z0-9_.-]*")
GROUP_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
# patterns are applied with fullmatch: ``$`` would also match before a trailing newline
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
PATH_RE = re.compile(r"/[A-Za-z0-9._/@:+-]*")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]")
ROOT_USERS = {"root", "0"}
RETIRED_EXEC = "/bin/false"
#: The default sandbox for every rendered service (directive, value), in output order.
HARDENING: tuple[tuple[str, str], ...] = (
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    ("CapabilityBoundingSet", ""),
)
SHORTHANDS = {
    "minutely",
    "hourly",
    "daily",
    "weekly",
    "monthly",
    "quarterly",
    "semiannually",
    "yearly",
    "annually",
}
CAL_RE = re.compile(r"[\w*,.:/\- ]+")
# a timezone token at the end of the expression: UTC, or something zone-like
TZ_TOKEN = re.compile(r"\s(\S+)$")


class FleetUnitsError(ValueError):
    """The spec violates a fleet_units rule."""


def _single_line(where: str, value: Any) -> None:
    """Refuse any string in ``value`` (recursively) that could span or join lines."""
    if isinstance(value, str):
        m = CONTROL_RE.search(value)
        if m:
            raise FleetUnitsError(
                f"{where}: control character {m.group()!r} refused; values must be a single line"
            )
        if value.endswith("\\"):
            raise FleetUnitsError(f"{where}: trailing backslash refused (systemd joins lines)")
    elif isinstance(value, list):
        for v in value:
            _single_line(where, v)


def _check_calendar(name: str, cal: Any) -> str:
    if not isinstance(cal, str) or not cal.strip():
        raise FleetUnitsError(f"{name}: on_calendar entries must be non-empty strings")
    cal = cal.strip()
    if cal.lower() in SHORTHANDS:
        raise FleetUnitsError(
            f"{name}: calendar shorthand '{cal}' resolves in the host time zone; write an explicit expression ending in ' UTC'"
        )
    if not CAL_RE.fullmatch(cal):
        raise FleetUnitsError(f"{name}: calendar '{cal}' contains unsupported characters")
    if cal.upper() == "UTC":
        raise FleetUnitsError(f"{name}: calendar '{cal}' has no time expression")
    m = TZ_TOKEN.search(cal)
    if not m:
        raise FleetUnitsError(f"{name}: calendar '{cal}' has no time zone; append ' UTC'")
    tz = m.group(1)
    if not re.fullmatch(r"[A-Za-z][A-Za-z_+\-/0-9]*", tz):
        raise FleetUnitsError(f"{name}: calendar '{cal}' has no time zone; append ' UTC'")
    if tz != "UTC":
        raise FleetUnitsError(
            f"{name}: calendar '{cal}' uses time zone '{tz}'; only UTC is allowed"
        )
    if tz == cal:
        raise FleetUnitsError(f"{name}: calendar '{cal}' has no time expression")
    return cal


def validate(entries: Any) -> list[dict[str, Any]]:
    if not isinstance(entries, list) or not entries:
        raise FleetUnitsError("spec must be a non-empty list of unit entries")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            raise FleetUnitsError(f"entry {i}: must be a mapping")
        name = e.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise FleetUnitsError(f"entry {i}: name must match {NAME_RE.pattern}")
        for k, v in e.items():
            _single_line(f"{name}: {k}", v)
        mono = [k for k in MONOTONIC if k in e]
        if "on_boot_sec" in e and "on_unit_active_sec" in e:
            raise FleetUnitsError(
                f"{name}: OnBootSec + OnUnitActiveSec is refused: a missed boot trigger leaves the timer "
                "active forever and never firing; use on_calendar"
            )
        if mono:
            raise FleetUnitsError(
                f"{name}: {', '.join(MONOTONIC[k] for k in mono)} refused; fleet_units is OnCalendar-only"
            )
        unknown = set(e) - ALLOWED
        if unknown:
            raise FleetUnitsError(f"{name}: unknown key(s) {sorted(unknown)}")
        if name in seen:
            raise FleetUnitsError(f"duplicate unit name '{name}'")
        seen.add(name)
        ex = e.get("exec")
        if not isinstance(ex, str) or not ex.startswith("/"):
            raise FleetUnitsError(f"{name}: exec must be a string starting with an absolute path")
        if "on_calendar" not in e:
            raise FleetUnitsError(f"{name}: on_calendar is required")
        cals = e["on_calendar"] if isinstance(e["on_calendar"], list) else [e["on_calendar"]]
        if not cals:
            raise FleetUnitsError(f"{name}: on_calendar is empty")
        item = dict(e)
        item["on_calendar"] = [_check_calendar(name, c) for c in cals]
        for k in ("persistent", "pages_directly", "private_users"):
            if k in item and not isinstance(item[k], bool):
                raise FleetUnitsError(f"{name}: {k} must be a boolean")
        for k in ("randomized_delay_sec", "timeout_start_sec"):
            if k in item and (
                not isinstance(item[k], int) or isinstance(item[k], bool) or item[k] < 0
            ):
                raise FleetUnitsError(f"{name}: {k} must be a non-negative integer")
        codes = item.get("success_exit_status", [])
        if not isinstance(codes, list) or not all(
            isinstance(c, int) and not isinstance(c, bool) and 1 <= c <= 255 for c in codes
        ):
            raise FleetUnitsError(
                f"{name}: success_exit_status must be a list of exit codes from 1 to 255"
            )
        if "replaced_by" in item and not (
            isinstance(item["replaced_by"], str) and item["replaced_by"].strip()
        ):
            raise FleetUnitsError(f"{name}: replaced_by must be a non-empty string")
        if "description" in item and not isinstance(item["description"], str):
            raise FleetUnitsError(f"{name}: description must be a single-line string")
        if "run_as_root" in item and not isinstance(item["run_as_root"], bool):
            raise FleetUnitsError(f"{name}: run_as_root must be a boolean")
        user = item.get("user")
        if user is not None and (not isinstance(user, str) or not USER_RE.fullmatch(user)):
            raise FleetUnitsError(f"{name}: user must match {USER_RE.pattern}")
        if user in ROOT_USERS and item.get("run_as_root") is not True:
            raise FleetUnitsError(
                f"{name}: user {user} runs the job as root; set run_as_root: true to mean it"
            )
        if item.get("run_as_root") and user not in ROOT_USERS:
            raise FleetUnitsError(f"{name}: run_as_root: true requires user: root")
        if "umask" in item and not (
            isinstance(item["umask"], str) and UMASK_RE.fullmatch(item["umask"])
        ):
            raise FleetUnitsError(f"{name}: umask must be four octal digits such as 0027")
        if "last_run" in item:
            lr = item["last_run"]
            if (
                not isinstance(lr, dict)
                or not {"dir", "group", "job"} <= set(lr)
                or set(lr) - LAST_RUN_KEYS
            ):
                raise FleetUnitsError(f"{name}: last_run is {{dir, group, job[, delay]}}")
            if not (isinstance(lr["dir"], str) and PATH_RE.fullmatch(lr["dir"])):
                raise FleetUnitsError(f"{name}: last_run dir must be an absolute path")
            if not (isinstance(lr["group"], str) and GROUP_RE.fullmatch(lr["group"])):
                raise FleetUnitsError(f"{name}: last_run group must be a group name")
            if not (isinstance(lr["job"], str) and JOB_RE.fullmatch(lr["job"])):
                raise FleetUnitsError(f"{name}: last_run job must look like timer:<role>/<job>")
            d = lr.get("delay", 0)
            if not isinstance(d, int) or isinstance(d, bool) or d < 0:
                raise FleetUnitsError(f"{name}: last_run delay must be a non-negative integer")
        rw = item.get("read_write_paths", [])
        if not isinstance(rw, list) or not all(
            isinstance(p, str) and PATH_RE.fullmatch(p) for p in rw
        ):
            raise FleetUnitsError(
                f"{name}: read_write_paths must be a list of absolute paths ({PATH_RE.pattern})"
            )
        opt_out = item.get("hardening_opt_out", [])
        known = {d for d, _ in HARDENING}
        if not isinstance(opt_out, list) or not all(isinstance(d, str) for d in opt_out):
            raise FleetUnitsError(f"{name}: hardening_opt_out must be a list of directive names")
        unknown_d = sorted(set(opt_out) - known)
        if unknown_d:
            raise FleetUnitsError(
                f"{name}: hardening_opt_out names unknown directive(s) {unknown_d}; known: "
                f"{', '.join(d for d, _ in HARDENING)}"
            )
        out.append(item)
    return sorted(out, key=lambda x: x["name"])


def _last_run(e: dict[str, Any], verb: str) -> str:
    lr = e["last_run"]
    return (
        f"{LAST_RUN_WRITER} {verb} --dir {lr['dir']} --group {lr['group']} --job {lr['job']}"
        f' --unit %n --calendar "{e["on_calendar"][0]}" --delay {lr.get("delay", 0)}'
    )


def _service(e: dict[str, Any]) -> str:
    name = e["name"]
    lines = ["# Managed by fleet_units. Do not edit."]
    if e.get("replaced_by"):
        lines.append(f"# RETIRED: replaced by {e['replaced_by']}. Timer is not enabled.")
    lines += ["[Unit]", f"Description={e.get('description', name)}"]
    if e.get("pages_directly"):
        lines.append("OnFailure=hnx-page@%n.service")
    exec_line = RETIRED_EXEC if e.get("replaced_by") else e["exec"]
    lines += ["", "[Service]", "Type=oneshot"]
    if e.get("last_run") and not e.get("replaced_by"):
        lines.append("ExecStartPre=-+" + _last_run(e, "start"))
    lines.append(f"ExecStart={exec_line}")
    if e.get("last_run") and not e.get("replaced_by"):
        lines.append("ExecStopPost=-+" + _last_run(e, "finish"))
    if e.get("umask"):
        lines.append(f"UMask={e['umask']}")
    if e.get("user"):
        lines.append(f"User={e['user']}")
    else:
        lines.append("DynamicUser=yes")
    if "timeout_start_sec" in e:
        lines.append(f"TimeoutStartSec={e['timeout_start_sec']}")
    if e.get("success_exit_status"):
        lines.append("SuccessExitStatus=" + " ".join(str(c) for c in e["success_exit_status"]))
    skip = set(e.get("hardening_opt_out", []))
    lines += [f"{d}={v}" for d, v in HARDENING if d not in skip]
    if e.get("private_users"):
        lines.append("PrivateUsers=yes")
    if e.get("read_write_paths"):
        lines.append("ReadWritePaths=" + " ".join(e["read_write_paths"]))
    return "\n".join(lines) + "\n"


def _timer(e: dict[str, Any]) -> str:
    name = e["name"]
    lines = ["# Managed by fleet_units. Do not edit."]
    if e.get("replaced_by"):
        lines.append(f"# RETIRED: replaced by {e['replaced_by']}. Timer is not enabled.")
    lines += ["[Unit]", f"Description=Timer for {PREFIX}{name}.service", "", "[Timer]"]
    lines += [f"OnCalendar={c}" for c in e["on_calendar"]]
    lines.append(f"Persistent={'true' if e.get('persistent', True) else 'false'}")
    if e.get("randomized_delay_sec"):
        lines.append(f"RandomizedDelaySec={e['randomized_delay_sec']}")
    lines.append(f"Unit={PREFIX}{name}.service")
    if not e.get("replaced_by"):
        lines += ["", "[Install]", "WantedBy=timers.target"]
    return "\n".join(lines) + "\n"


def render(entries: Any) -> dict[str, str]:
    """Return {filename: content}, including ``fleet-units.manifest`` listing enabled/retired timers."""
    items = validate(entries)
    files: dict[str, str] = {}
    manifest = ["# fleet_units manifest: <state> <timer>"]
    for e in items:
        files[f"{PREFIX}{e['name']}.service"] = _service(e)
        files[f"{PREFIX}{e['name']}.timer"] = _timer(e)
        state = "retired" if e.get("replaced_by") else "enabled"
        manifest.append(f"{state} {PREFIX}{e['name']}.timer")
    files["fleet-units.manifest"] = "\n".join(manifest) + "\n"
    return dict(sorted(files.items()))


def render_file(spec_path: Path) -> dict[str, str]:
    return render(yaml.safe_load(Path(spec_path).read_text(encoding="utf-8")))


def write(files: dict[str, str], out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for fname, content in files.items():
        p = out_dir / fname
        p.write_bytes(content.encode("utf-8"))
        written.append(p)
    return written


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render systemd units from a fleet_units spec")
    ap.add_argument("spec")
    ap.add_argument("out_dir")
    args = ap.parse_args(list(argv) if argv is not None else None)
    try:
        files = render_file(Path(args.spec))
    except FleetUnitsError as exc:
        print(f"fleet_units: {exc}", file=sys.stderr)
        return 1
    except (OSError, yaml.YAMLError) as exc:
        print(f"fleet_units: cannot read spec: {exc}", file=sys.stderr)
        return 2
    write(files, Path(args.out_dir))
    print(f"wrote {len(files)} files to {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
