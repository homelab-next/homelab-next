#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: last-run-writer
#   kind: job
#   purpose: Write a scheduled job's last-run record (schemas/status/last_run.schema.json) when its service starts and again when it stops, whatever the outcome.
#   owner: platform
#   trigger:
#     - role:last_run
#     - timer:agent_ops/agent-ops
#     - timer:agent_watch/agent-watch
#     - timer:aide/scan
#     - timer:assemblyline/hnx-assemblyline-handoff
#     - timer:assemblyline/hnx-assemblyline-results
#     - timer:atomic_red_team/run
#     - timer:broker/hnx-broker-gate-metrics
#     - timer:caddy/acme-renew
#     - timer:cape/cape-results
#     - timer:clamav/scan
#     - timer:compose_app/export
#     - timer:compose_app/export-watch-load
#     - timer:compose_app/export-watch-report
#     - timer:context/reindex
#     - timer:core_recovery/recovery-checks
#     - timer:daily_brief/daily-brief-run
#     - timer:drift_check/hnx-drift-check
#     - timer:garage/hnx-garage-scrub-metrics
#     - timer:ghidra/hnx-ghidra-analyze
#     - timer:github_audit/github-audit
#     - timer:gpu_watchdog/hnx-gpu-watchdog
#     - timer:hardware_metrics/hnx-hardware-metrics
#     - timer:honeypot/lake
#     - timer:honeypot/report
#     - timer:host_backup/backup
#     - timer:identity_roster/identity-roster
#     - timer:intel_ingest/intel-ingest
#     - timer:kernel_module_options/hnx-module-options-check
#     - timer:lab_checks/lab-checks
#     - timer:lake_writer/lake-writer
#     - timer:lake_writer/lake-writer-health
#     - timer:lynis/scan
#     - timer:media/hnx-media-leftover-streams
#     - timer:media/hnx-media-new-files
#     - timer:media_automation/cleanup-downloads
#     - timer:media_automation/gap-search
#     - timer:media_automation/qbittorrent-ban-reset
#     - timer:media_automation/rename-cleanup
#     - timer:media_automation/stalled-repair
#     - timer:media_automation/tunnel-check
#     - timer:misp/hnx-misp-audit-export
#     - timer:misp/hnx-misp-indicators
#     - timer:needrestart/check
#     - timer:needrestart/reboot
#     - timer:ntfy/deadman
#     - timer:nut_ups/hnx-nut-ups-check
#     - timer:openbao/acme-renew
#     - timer:orchestration/memory-consolidate
#     - timer:pci_reset_method/hnx-pci-reset-check
#     - timer:prometheus/alerts
#     - timer:prometheus/incidents
#     - timer:prowler/scan
#     - timer:restore_drill/drill
#     - timer:retro_hunt/retro-hunt-run
#     - timer:risk_score/risk-score-run
#     - timer:rkhunter/scan
#     - timer:searxng/canary
#     - timer:source_census/source-census-run
#     - timer:stackstorm/hnx-st2-failed-runs
#     - timer:status_hub/hnx-hub-collect
#     - timer:status_hub/hnx-hub-login-token
#     - timer:status_hub/hnx-hub-pull
#     - timer:suricata/hnx-suricata-metrics
#     - timer:suricata/hnx-suricata-rules
#     - timer:thermal_guard/hnx-thermal-guard
#     - timer:trino/lake-maintenance
#     - timer:trivy/pinned-images
#     - timer:trivy/scan
#     - timer:vector/hnx-vector-liveness
#     - timer:velociraptor_server/cycle
#     - timer:velociraptor_server/lake
#     - timer:vulnerability_scanner/export
#     - timer:vulnerability_scanner/feeds
#     - timer:vulnerability_scanner/scan
#     - timer:wazuh/hnx-wazuh-liveness
#     - timer:wazuh/hnx-wazuh-software
#   inputs: the job's id, unit, schedule and record directory (arguments); systemd's SERVICE_RESULT, EXIT_CODE and EXIT_STATUS (finish)
#   outputs: <dir>/<job id as a file name>.json, mode 0640, group-readable by --group
#   installs_to: /usr/local/libexec/homelabnext/hnx-last-run
#   exit:
#     "0": the record was written
#     "1": it could not be written (the units ignore it, with the - prefix)
#     "2": bad arguments
"""Managed by homelabnext (role last_run); local changes are overwritten.

A timer's service runs this twice (docs/role-interface.md section 8):

    ExecStartPre=-hnx-last-run start  --dir D --group G --job timer:<role>/<unit> --unit %n --calendar "<OnCalendar>" --delay <s>
    ExecStopPost=-hnx-last-run finish (the same arguments)

``start`` writes the record with ``running: true``; ``finish`` (systemd runs ExecStopPost after
a success, a failure, a timeout or a kill alike) adds the end time and systemd's own verdict.
``--replaces <job>`` names the id this job was recorded under before: once the new record is
written, the old one is removed if it is this unit's or a removed unit's (another installed unit's
stays until that unit writes its own), so a renamed job is never without a record and leaves no stale one behind.

The record carries the schedule the host actually runs, so the status hub's ``job-last-run``
mapping (docs/status.md) judges lateness without the repository.  The write is atomic (a
temporary file renamed over the record), mode 0640, group ``--group``, so a shipping account in
that group can read it and nobody else can."""

import argparse
import datetime
import grp
import json
import os
import re
import socket
import sys
import tempfile

SCHEMA = "homelabnext.status.last-run/1"
UNIT_DIR = "/etc/systemd/system"
JOB = re.compile(r"^(?:timer|fleet-unit):[A-Za-z0-9_.-]{1,64}(?:/[A-Za-z0-9_.-]{1,64})?\Z")
CALENDAR = re.compile(r"^[A-Za-z0-9*:,./~ -]{1,128}\Z")


def now():
    # timezone.utc, not datetime.UTC (3.11+): the writer runs on the guest's own Python 3
    utc = datetime.timezone.utc  # noqa: UP017
    return datetime.datetime.now(utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_path(directory, job):
    # injective: JOB allows only [A-Za-z0-9_.-:/] and no '%', so percent-encoding ':' and '/'
    # keeps `timer:lynis/scan` and `timer:lynis-scan` apart (a '-' for both made them one file)
    return os.path.join(directory, job.replace(":", "%3A").replace("/", "%2F") + ".json")


def env(name, pattern):
    value = os.environ.get(name, "")
    return value if re.fullmatch(pattern, value) else None


def build(args, previous):
    host = socket.gethostname().split(".")[0][:63] or "unknown"
    at = now()  # read once: a run dated by its end has one time, not two around a full second
    rec = {
        "schema": SCHEMA,
        "job": args.job,
        "unit": args.unit,
        "host": host,
        "on_calendar": args.calendar,
        "started_at": at,
        "finished_at": None,
        "running": True,
        "result": None,
        "exit_code": None,
        "exit_status": None,
    }
    if args.delay:
        rec["randomized_delay_s"] = args.delay
    if args.action == "finish":
        # the start time is the one start wrote; without it (start never ran) the run is dated
        # by its end
        started = previous.get("started_at") if previous.get("running") else None
        rec.update(
            started_at=started or at,
            finished_at=at,
            running=False,
            result=env("SERVICE_RESULT", r"[a-z][a-z-]{0,31}") or "unknown",
            exit_code=env("EXIT_CODE", r"[a-z]{1,16}"),
            exit_status=env("EXIT_STATUS", r"[A-Z0-9]{1,16}"),
        )
    return rec


def write(path, rec, gid):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".last-run.")
    try:
        os.fchmod(fd, 0o640)
        if gid is not None:
            os.fchown(fd, -1, gid)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def forget(path, unit):
    """Remove the record at ``path`` if it is ``unit``'s, or a unit's this host no longer has."""
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f)
        owner = old.get("unit") if isinstance(old, dict) else None
        gone = isinstance(owner, str) and not os.path.exists(
            os.path.join(UNIT_DIR, os.path.basename(owner))
        )
        if owner == unit or gone:
            os.unlink(path)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        print(f"hnx-last-run: {path} stays: {type(exc).__name__}", file=sys.stderr)


def main(argv=None):
    p = argparse.ArgumentParser(prog="hnx-last-run")
    p.add_argument("action", choices=["start", "finish"])
    p.add_argument("--dir", required=True)
    p.add_argument("--group", required=True)
    p.add_argument("--job", required=True)
    p.add_argument("--unit", required=True)
    p.add_argument("--calendar", required=True)
    p.add_argument("--delay", type=int, default=0)
    p.add_argument("--replaces")
    args = p.parse_args(argv)
    bad_old = args.replaces is not None and not JOB.match(args.replaces)
    if bad_old or not JOB.match(args.job) or not CALENDAR.match(args.calendar) or args.delay < 0:
        print("hnx-last-run: bad --job, --replaces, --calendar or --delay", file=sys.stderr)
        return 2
    path = record_path(args.dir, args.job)
    try:
        with open(path, encoding="utf-8") as f:
            previous = json.load(f)
        previous = previous if isinstance(previous, dict) else {}
    except (OSError, ValueError):
        previous = {}
    try:
        gid = grp.getgrnam(args.group).gr_gid
    except KeyError:
        print(
            f"hnx-last-run: no group {args.group}; the record keeps its default group",
            file=sys.stderr,
        )
        gid = None
    try:
        write(path, build(args, previous), gid)
    except OSError as exc:
        print(f"hnx-last-run: {path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    if args.replaces and args.replaces != args.job:
        forget(record_path(args.dir, args.replaces), args.unit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
