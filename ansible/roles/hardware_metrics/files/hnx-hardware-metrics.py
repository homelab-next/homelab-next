#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hardware-metrics
#   kind: job
#   purpose: Write a host's hardware state (pool health and capacity, board sensors and event log, GPU temperature, power and load, guest run state, container restarts and health, scheduled jobs' last runs, services still running a replaced runtime release, an event bridge's dropped events) as node-exporter textfile metrics.
#   owner: platform
#   trigger: [timer:hardware_metrics/hnx-hardware-metrics, role:hardware_metrics]
#   inputs: the role's JSON configuration (the collectors and the commands and paths each reads), and those commands' read-only output (the container collector reads the container runtime's inspect output for a fixed set of fields, never a container's environment, command or mounts), the scheduled jobs' last-run records and timer units
#   outputs: hardware_metrics.prom in the textfile directory, written atomically
#   installs_to: /usr/local/libexec/homelabnext/hnx-hardware-metrics
#   exit:
#     "0": metrics written (a collector that failed says so in hw_collector_up, it does not fail the run)
#     "2": the configuration could not be read or the metrics could not be written
"""Managed by homelabnext (role hardware_metrics, control hardware-metrics); local changes are overwritten.

Every collector only reads: the pool tool's list and status, the board controller's sensor list
and event log (in-band, through the local device), the GPU tool's query, the GPU driver's sysfs
files, and the hypervisor's guest list. A collector that fails or times out is reported as
``hw_collector_up{collector="x"} 0`` and its families are left out; the others are still written.

Families (the metrics service's hardware rules read them):
  hw_collector_up{collector}                       1 when the collector read its source
  hw_collector_last_run_timestamp_seconds          when this run wrote the file (a stale value alerts)
  pools:   hw_zfs_pool_{size,allocated,free}_bytes, hw_zfs_pool_capacity_percent, hw_zfs_pool_healthy,
           hw_zfs_pool_health_info{health}, hw_zfs_pool_device_errors{kind=read|write|checksum},
           hw_zfs_pool_data_errors
  smart (every disk smartctl --scan lists; labels device, model, serial): the LEADING indicators, so an
           alert can fire on an increase long before the pool faults the disk (LL-717):
           hw_smart_up (1 when the disk's SMART data was read), hw_smart_passed (the drive's own overall
           verdict), hw_smart_reallocated_sectors, hw_smart_pending_sectors, hw_smart_offline_uncorrectable
           (ATA raw values of attributes 5, 197, 198), hw_smart_nvme_media_errors,
           hw_smart_nvme_critical_warning (NVMe health log; critical_warning is a bit field, 0 is healthy)
  board:   hw_ipmi_sensor_state{sensor,kind} (0 ok, 1 non-critical, 2 critical, 3 non-recoverable),
           hw_ipmi_temperature_celsius, hw_ipmi_fan_rpm, hw_ipmi_voltage_volts, hw_ipmi_power_watts,
           hw_ipmi_sel_entries, hw_ipmi_sel_critical_events_total, hw_ipmi_sel_last_critical_info{sensor,event}
           (nvidia: once this boot's kernel log shows a lost card, nvidia-smi is not run again until a
           reboot; only the counts and hw_gpu_driver_errors_total are written, from the kernel log)
  gpus:    hw_gpu_temperature_celsius, hw_gpu_power_watts, hw_gpu_power_limit_watts,
           hw_gpu_energy_joules_total, hw_gpu_utilization_percent, hw_gpu_idle_residency_seconds_total{gt},
           hw_gpu_memory_{used,total}_bytes, hw_gpu_fan_percent, hw_gpu_fan_rpm  (labels gpu, bus, driver)
  guests:  hw_guest_running{vmid,name,type}, hw_guest_onboot{vmid,name,type}
  containers (labels container, and project/service/app/privilege when the container carries those
           Docker labels):
           hw_container_restarts_total (the runtime's restart count), hw_container_running,
           hw_container_restarting, hw_container_oom_killed, hw_container_exit_code (of the last run),
           hw_container_healthy (1 healthy, 0 unhealthy; absent without a healthcheck or while it is
           starting), hw_container_uptime_seconds (since the last start), hw_container_should_run (1 when
           the restart policy is not "no"). A host without the container tool exports nothing of these
           and no hw_collector_up for it; the collector reads a fixed set of fields, so a container's
           environment, command and mounts (which hold secrets) never enter this process.
  last_runs (one series per record of role last_run's directory; labels job and unit):
           hw_job_last_run_timestamp_seconds (when the last run ended; while it runs, when it
           started), hw_job_last_run_age_seconds, hw_job_last_run_running, hw_job_last_run_ok (1 when
           systemd's SERVICE_RESULT is success, else 0; absent while running, the record then holds no
           result), hw_job_last_run_duration_seconds (finished runs), hw_job_next_run_due_timestamp_seconds
           (finished runs whose record's calendar is the installed timer's: the next elapse after the
           end plus the randomized delay), hw_job_never_ran (an enabled timer whose job has no record:
           1 once its first run was due), hw_job_last_run_unreadable_total (files skipped by this run).
           A job that never ran has no record and so no series. A host without the directory exports
           nothing of these and no hw_collector_up for it.
  runtime_release (role hnx_runtime's scan, <runtime prefix>/bin/hnx-release-procs):
           hw_runtime_release_stale_units{kind} (how many units run a release other than the current
           one: kind service, a long-running service, which should have been restarted; excluded, a
           service the site told the role not to restart; oneshot, a job in the middle of a run;
           session, processes outside any system service), hw_runtime_release_stale_unit{unit,kind,release}
           (1 per such service, so an alert can name it). A host without the runtime's scan tool or
           current link exports nothing of these and no hw_collector_up for it.
  event_bridge (each file of event_bridge_stats_files, the JSON an event bridge writes; label bridge):
           hw_event_bridge_quarantined_total (events the bridge refused to forward and will not
           retry), hw_event_bridge_dead_lettered_total, hw_event_bridge_state (0 ok, 1 warn, 2 fail),
           hw_event_bridge_stats_age_seconds. No file named: nothing is exported; a named file that
           cannot be read is a failed collector.
  slices (each <cgroup dir>/hnx.slice/<module>.slice/<role>.slice, the module slices of limits.py; label slice):
           hw_slice_memory_high_events_total (memory.events "high": how often the kernel throttled the
           slice at its MemoryHigh; a counter), hw_slice_memory_current_bytes, hw_slice_memory_high_bytes
           (absent while the limit is "max"), hw_slice_memory_pressure_some_avg300 (percent of the last five
           minutes some task waited for memory; absent without pressure accounting). A host without
           hnx.slice exports nothing of these and no hw_collector_up for it.
"""

from __future__ import annotations

import argparse
import calendar
import datetime
import glob
import itertools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

COLLECTORS = (
    "zfs", "smart", "ipmi", "nvidia", "xe", "hypervisor", "containers", "last_runs", "runtime_release", "event_bridge", "slices",
)  # fmt: skip
TIMEOUT = 25


class Out:
    """Prometheus text format, one HELP/TYPE per family, families in first-seen order."""

    def __init__(self):
        self.fams: dict[str, tuple[str, str, list[str]]] = {}

    def add(self, name, value, labels=None, help_="", type_="gauge"):
        if value is None:
            return
        fam = self.fams.setdefault(name, (help_ or name, type_, []))
        lbl = ""
        if labels:
            lbl = "{" + ",".join(f'{k}="{esc(v)}"' for k, v in labels.items()) + "}"
        fam[2].append(f"{name}{lbl} {fmt(value)}")

    def text(self):
        lines = []
        for name, (help_, type_, samples) in self.fams.items():
            lines += [f"# HELP {name} {help_}", f"# TYPE {name} {type_}", *samples]
        return "\n".join(lines) + "\n"


def esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def fmt(v):
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    v = float(v)
    return str(int(v)) if v.is_integer() and abs(v) < 2**63 else repr(v)


def run(argv, tolerant=False):
    """-> stdout, or raise RuntimeError (never a shell; a bounded wait). ``tolerant``: a non-zero
    exit still returns what was printed (a GPU tool that lists the cards it can reach and fails
    on the one it cannot), stdout and stderr together."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"{argv[0]}: {type(e).__name__}") from None
    if tolerant:
        return r.stdout + "\n" + r.stderr
    if r.returncode != 0:
        raise RuntimeError(f"{argv[0]}: exit {r.returncode}")
    return r.stdout


def num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------------- pools

ROW = re.compile(r"^\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)(\s.*)?$")


def parse_zpool_list(text):
    pools = {}
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) != 6:
            continue
        name, size, alloc, free, cap, health = f
        pools[name] = {
            "size": num(size),
            "alloc": num(alloc),
            "free": num(free),
            "cap": num(cap.rstrip("%")),
            "health": health,
        }
    return pools


def parse_zpool_status(text):
    """-> {pool: {"read": n, "write": n, "checksum": n, "data_errors": n}} summed over every row
    of the pool's config table (the pool row, its vdevs and their devices)."""
    out, pool, in_cfg = {}, None, False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("pool:"):
            pool = s.split(":", 1)[1].strip()
            out[pool] = {"read": 0, "write": 0, "checksum": 0, "data_errors": 0}
            in_cfg = False
        elif pool is None:
            continue
        elif s.startswith("NAME") and "CKSUM" in s:
            in_cfg = True
        elif s.startswith("errors:"):
            in_cfg = False
            m = re.match(r"errors:\s+(\d+) data errors", s)
            out[pool]["data_errors"] = int(m.group(1)) if m else 0
        elif in_cfg:
            m = ROW.match(line)
            if m:
                out[pool]["read"] += int(m.group(3))
                out[pool]["write"] += int(m.group(4))
                out[pool]["checksum"] += int(m.group(5))
    return out


def collect_zfs(cfg, o):
    zpool = cfg.get("zpool_cli", "zpool")
    pools = parse_zpool_list(run([zpool, "list", "-Hp", "-o", "name,size,alloc,free,cap,health"]))
    status = parse_zpool_status(run([zpool, "status", "-p"]))
    for name, p in pools.items():
        lb = {"pool": name}
        o.add("hw_zfs_pool_size_bytes", p["size"], lb, "pool size")
        o.add("hw_zfs_pool_allocated_bytes", p["alloc"], lb, "pool space allocated")
        o.add("hw_zfs_pool_free_bytes", p["free"], lb, "pool space free")
        o.add("hw_zfs_pool_capacity_percent", p["cap"], lb, "pool capacity used, percent")
        o.add(
            "hw_zfs_pool_healthy", p["health"] == "ONLINE", lb, "1 when the pool's health is ONLINE"
        )
        o.add("hw_zfs_pool_health_info", 1, {**lb, "health": p["health"]}, "the pool's health word")
        st = status.get(name)
        if st:
            for kind in ("read", "write", "checksum"):
                o.add(
                    "hw_zfs_pool_device_errors",
                    st[kind],
                    {**lb, "kind": kind},
                    "error counters of the pool's devices since the last clear, summed",
                )
            o.add(
                "hw_zfs_pool_data_errors", st["data_errors"], lb, "files with permanent data errors"
            )


# ---------------------------------------------------------------------------------- disks (SMART)

ATA_ATTRS = {
    5: ("hw_smart_reallocated_sectors", "Reallocated_Sector_Ct raw value"),
    197: ("hw_smart_pending_sectors", "Current_Pending_Sector raw value"),
    198: ("hw_smart_offline_uncorrectable", "Offline_Uncorrectable raw value"),
}
NVME_FIELDS = {
    "media_errors": ("hw_smart_nvme_media_errors", "NVMe media and data integrity errors"),
    "critical_warning": (
        "hw_smart_nvme_critical_warning",
        "NVMe critical warning bit field (0 is healthy)",
    ),
}


def parse_smart_scan(text):
    """`smartctl --scan`: -> [(device, type)]; a line is '/dev/sda -d scsi # comment'."""
    out = []
    for line in text.splitlines():
        f = line.split("#", 1)[0].split()
        if not f or not f[0].startswith("/dev/"):
            continue
        t = f[f.index("-d") + 1] if "-d" in f and f.index("-d") + 1 < len(f) else None
        out.append((f[0], t))
    return out


def parse_smart_json(doc):
    """One `smartctl -a --json` document -> {"labels", "passed", "metrics": {family: (help, value)}}, or None
    when the document holds no SMART data (the disk does not support it, or smartctl could not open it)."""
    if not isinstance(doc, dict):
        return None
    labels = {
        "model": str(doc.get("model_name", ""))[:64],
        "serial": str(doc.get("serial_number", ""))[:64],
    }
    metrics = {}
    for a in (doc.get("ata_smart_attributes") or {}).get("table", []):
        if a.get("id") in ATA_ATTRS:
            name, h = ATA_ATTRS[a["id"]]
            raw = (a.get("raw") or {}).get("value")
            # these raw values are a plain count in the low 32 bits (some vendors pack flags above it)
            if isinstance(raw, int):
                metrics[name] = (h, raw & 0xFFFFFFFF)
    log = doc.get("nvme_smart_health_information_log")
    if isinstance(log, dict):
        for key, (name, h) in NVME_FIELDS.items():
            if isinstance(log.get(key), int):
                metrics[name] = (h, log[key])
    passed = (doc.get("smart_status") or {}).get("passed")
    if not metrics and passed is None:
        return None
    return {"labels": labels, "passed": passed, "metrics": metrics}


def collect_smart(cfg, o):
    """smartctl only reads. Its exit status is a bit mask of findings (a failing disk is a non-zero
    exit with perfectly good JSON), so the document, not the exit code, says whether it was read."""
    cli = cfg.get("smartctl_cli", "smartctl")
    devices = parse_smart_scan(run([cli, "--scan"]))
    if not devices:
        raise Skip  # no disk smartctl can see (a VM without passthrough)
    for dev, typ in devices:
        # `--scan` says "-d scsi" for a SATA disk; forcing it hides the ATA attributes, so a plain SCSI/ATA
        # device is left to smartctl's own detection (SAT) and only other transports (nvme, megaraid,...) are named
        argv = (
            [cli, "-a", "--json=c"]
            + (["-d", typ] if typ and typ not in ("scsi", "ata", "sat") else [])
            + [dev]
        )
        base = {"device": dev}
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT)
            info = parse_smart_json(json.loads(r.stdout))
        except (OSError, subprocess.TimeoutExpired, ValueError):
            info = None
        if info is None:
            o.add("hw_smart_up", 0, base, "1 when the disk's SMART data was read")
            continue
        lb = {**base, **info["labels"]}
        o.add("hw_smart_up", 1, lb, "1 when the disk's SMART data was read")
        if info["passed"] is not None:
            o.add(
                "hw_smart_passed",
                info["passed"],
                lb,
                "1 when the drive's own SMART overall assessment is PASSED",
            )
        for name, (h, v) in info["metrics"].items():
            o.add(name, v, lb, h)


# ---------------------------------------------------------------------------------- board

STATE = {
    "ok": 0,
    "nc": 1,
    "lnc": 1,
    "unc": 1,
    "cr": 2,
    "lcr": 2,
    "ucr": 2,
    "nr": 3,
    "lnr": 3,
    "unr": 3,
}
UNITS = {
    "degrees C": ("temperature", "hw_ipmi_temperature_celsius", "board temperature sensor"),
    "RPM": ("fan", "hw_ipmi_fan_rpm", "board fan speed"),
    "Volts": ("voltage", "hw_ipmi_voltage_volts", "board voltage sensor"),
    "Watts": ("power", "hw_ipmi_power_watts", "board power sensor"),
}
# a discrete sensor (power supply, processor, ...) whose asserted state names a fault
FAULT = re.compile(
    r"failure|fault|predictive|ac lost|non-recoverable|thermal trip|(?<!non-)critical", re.I
)
SEL_CRITICAL = re.compile(
    r"(?<!non-)critical|non-recoverable|thermal trip|failure detected|uncorrectable|ac lost|predictive failure",
    re.I,
)


def parse_sdr(text):
    """`ipmitool sdr elist` rows: name | id | status | entity | reading. 'ns' (no reading) is left out."""
    rows = []
    for line in text.splitlines():
        f = [x.strip() for x in line.split("|")]
        if len(f) != 5:
            continue
        name, _id, status, _ent, reading = f
        status = status.lower()
        if status == "ns" or status not in STATE:
            continue
        kind, metric, value = "discrete", None, None
        for unit, (k, m, _h) in UNITS.items():
            if reading.endswith(" " + unit):
                kind, metric, value = k, m, num(reading[: -len(unit)].strip())
                break
        state = STATE[status]
        if kind == "discrete" and FAULT.search(reading):
            state = max(state, 2)
        rows.append(
            {"sensor": name, "kind": kind, "state": state, "metric": metric, "value": value}
        )
    return rows


def parse_sel(text):
    """`ipmitool sel elist`: -> (entries, critical asserted events, (sensor, event) of the last one)."""
    entries, crit, last = 0, 0, None
    for line in text.splitlines():
        f = [x.strip() for x in line.split("|")]
        if len(f) < 5:
            continue
        entries += 1
        sensor, event = f[3], f[4]
        asserted = len(f) < 6 or f[5].lower().startswith("asserted")
        if asserted and SEL_CRITICAL.search(event):
            crit += 1
            last = (sensor, event)
    return entries, crit, last


def collect_ipmi(cfg, o):
    ipmitool = cfg.get("ipmitool_cli", "ipmitool")
    for r in parse_sdr(run([ipmitool, "sdr", "elist"])):
        lb = {"sensor": r["sensor"]}
        o.add(
            "hw_ipmi_sensor_state",
            r["state"],
            {**lb, "kind": r["kind"]},
            "board sensor state: 0 ok, 1 non-critical, 2 critical, 3 non-recoverable",
        )
        if r["metric"] and r["value"] is not None:
            o.add(r["metric"], r["value"], lb, UNITS_HELP[r["metric"]])
    entries, crit, last = parse_sel(run([ipmitool, "sel", "elist"]))
    o.add("hw_ipmi_sel_entries", entries, None, "entries in the board's event log")
    o.add(
        "hw_ipmi_sel_critical_events_total",
        crit,
        None,
        "critical, non-recoverable or failure events asserted in the board's event log",
        "counter",
    )
    if last:
        o.add(
            "hw_ipmi_sel_last_critical_info",
            1,
            {"sensor": last[0], "event": last[1]},
            "the newest critical event in the board's event log",
        )


UNITS_HELP = {m: h for (_k, m, h) in UNITS.values()}


# ---------------------------------------------------------------------------------- GPUs

NV_FIELDS = "index,pci.bus_id,temperature.gpu,power.draw,power.limit,utilization.gpu,memory.used,memory.total,fan.speed"
# a card the tool cannot reach (fallen off the bus, needs a reset, lost its firmware link)
NV_LOST = re.compile(
    r"unable to determine the device handle|unknown error|requires reset|gpu is lost", re.I
)
# the kernel driver's own error reports (Xid: a fault the driver recorded for a card)
KERNEL_ERRORS = {
    "nvidia": r"NVRM: Xid ",
    "xe": r"xe [0-9a-f:.]+: .*(wedged|reset failed|\*ERROR\*|GuC .*(fail|timed out))",
}
# kernel lines that mean a card is gone or unsafe to touch: Xid 79 (fallen off the bus), Xid 154 (the
# driver's recovery action), and the same without an Xid number. After one of them nvidia-smi is not run
# again until the next boot: any access to a fallen-off card can hard-reset the host.
KERNEL_LOST = r"NVRM: Xid \([^)]*\): (79|154),|fallen off the bus|GPU lost from the bus"
LOST_ADDRESS = re.compile(r"(?:PCI:|GPU )([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})")
# the unit's RuntimeDirectory: kept between runs, gone at the next boot
STATE_DIR = "/run/homelabnext-hardware-metrics"
# a process holding at least this much device memory is computing on the card (not merely probing it)
PROCESS_MIN_BYTES = 64 * 1048576


def parse_nvidia(text):
    """-> (rows, lost): the cards the tool listed, and how many it reported it could not reach."""
    gpus, lost = [], 0
    for line in text.splitlines():
        if NV_LOST.search(line):
            lost += 1
            continue
        f = [x.strip() for x in line.split(",")]
        if len(f) != 9 or not f[0].isdigit():
            continue
        g = dict(
            zip(
                ["index", "bus", "temp", "power", "limit", "util", "mused", "mtotal", "fan"],
                [f[0], f[1].lower(), *map(num, f[2:])],
                strict=True,
            )
        )
        if g["temp"] is None and g["power"] is None:
            lost += 1  # listed, but every reading is an error word
            continue
        gpus.append(g)
    return gpus, lost


def parse_compute_apps(text):
    """`--query-compute-apps=gpu_bus_id,pid,used_memory`: -> {bus: (processes over the floor, bytes)}."""
    out = {}
    for line in text.splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) != 3:
            continue
        mib = num(f[2])
        if mib is None:
            continue
        n, b = out.get(f[0].lower(), (0, 0))
        out[f[0].lower()] = (n + (mib * 1048576 >= PROCESS_MIN_BYTES), b + mib * 1048576)
    return out


def pci_gpus(cfg, vendor):
    """Display-class PCI functions of a vendor, whatever driver holds them (or none): what the
    host was given, to compare with what the driver can still reach. -> (counted, ignored): a
    function whose vendor:device is in gpu_ignore_pci_ids (a display adapter the compute driver
    never lists, e.g. a legacy console card) is not counted but is reported as ignored."""
    ignore = {i.lower() for i in cfg.get("gpu_ignore_pci_ids", [])}
    n = skipped = 0
    for d in glob.glob(os.path.join(cfg.get("pci_dir", "/sys/bus/pci/devices"), "*")):
        if read_or(os.path.join(d, "vendor")) == vendor and (
            read_or(os.path.join(d, "class")) or ""
        ).startswith("0x03"):
            device = (read_or(os.path.join(d, "device")) or "").lower()
            if f"{vendor}:{device}".lower() in ignore:
                skipped += 1
            else:
                n += 1
    return n, skipped


def kernel_errors(cfg, driver):
    """Driver error lines in the kernel log of this boot (a count since boot: alerts use its increase)."""
    text = run(
        [
            cfg.get("journal_cli", "journalctl"),
            "-k",
            "-b",
            "-o",
            "cat",
            "--no-pager",
            "--grep",
            KERNEL_ERRORS[driver],
        ],
        tolerant=True,
    )  # no match exits 1: that is zero
    return sum(1 for ln in text.splitlines() if re.search(KERNEL_ERRORS[driver], ln))


def gpu_common(cfg, o, driver, listed, lost, pci_vendor):
    lb = {"driver": driver}
    o.add("hw_gpu_count", listed, lb, "GPUs the driver can reach")
    o.add("hw_gpu_lost", lost, lb, "GPUs the driver reports it cannot reach")
    pci_n, pci_skipped = pci_gpus(cfg, pci_vendor)
    o.add(
        "hw_gpu_pci_devices",
        pci_n,
        lb,
        "display-class PCI functions of the GPU vendor on this host (less the ignored ids)",
    )
    o.add(
        "hw_gpu_pci_ignored",
        pci_skipped,
        lb,
        "display-class PCI functions left out of hw_gpu_pci_devices (gpu_ignore_pci_ids)",
    )
    try:
        o.add(
            "hw_gpu_driver_errors_total",
            kernel_errors(cfg, driver),
            lb,
            "GPU driver error reports in the kernel log since boot",
            "counter",
        )
    except RuntimeError as e:
        print(f"hardware-metrics: kernel log: {e}", file=sys.stderr)
    if cfg.get("expect_gpu_processes"):
        o.add(
            "hw_gpu_processes_expected",
            1,
            lb,
            "1 when a workload is expected to compute on this host's GPUs",
        )


def kernel_lost_lines(cfg):
    """This boot's kernel log lines that name a lost card. Raises when the log cannot be read."""
    argv = [
        cfg.get("journal_cli", "journalctl"),
        "-k",
        "-b",
        "-o",
        "cat",
        "--no-pager",
        "--grep",
        KERNEL_LOST,
    ]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"{argv[0]}: {type(e).__name__}") from None
    # 1 with nothing printed is "no match"; 1 with a message is a failure to read
    if r.returncode != 0 and (r.returncode != 1 or r.stderr.strip()):
        raise RuntimeError(f"{argv[0]}: exit {r.returncode}")
    return [ln for ln in r.stdout.splitlines() if re.search(KERNEL_LOST, ln)]


def lost_cards(cfg):
    """-> how many cards were lost in this boot (0: none). Remembered in the state directory, so it
    stays when the kernel log rotates the line away or cannot be read."""
    state = os.path.join(cfg.get("state_dir", STATE_DIR), "gpu-lost.json")
    known = read_or(state)
    try:
        lines = kernel_lost_lines(cfg)
    except RuntimeError as e:
        if known is None:
            raise RuntimeError(f"kernel log unreadable, so nvidia-smi was not run: {e}") from None
        lines = []
    if known is None and not lines:
        return 0
    try:
        seen = json.loads(known or "{}")
        addresses, count = set(seen.get("addresses", [])), int(seen.get("count", 0))
    except (ValueError, TypeError, AttributeError):
        addresses, count = set(), 0  # a damaged record still means a card was lost
    # Xid 154 is also raised for healthy neighbours: only the other lines say which card is gone
    addresses |= {m.group(1).lower() for ln in lines if "Xid" not in ln or "): 79," in ln
                  for m in [LOST_ADDRESS.search(ln)] if m}  # fmt: skip
    count = max(len(addresses), count, 1)
    try:
        os.makedirs(os.path.dirname(state), exist_ok=True)
        with open(state + ".tmp", "w") as f:
            json.dump({"addresses": sorted(addresses), "count": count}, f)
        os.replace(state + ".tmp", state)
    except OSError as e:
        print(f"hardware-metrics: cannot record the lost card in {state}: {e}", file=sys.stderr)
    return count


def collect_nvidia(cfg, o):
    lost = lost_cards(cfg)
    if lost:
        # no nvidia-smi and so no per-card readings until the next boot; the PCI ids are cached by
        # the kernel, reading them does not touch a card
        print(
            "hardware-metrics: a GPU was lost in this boot: nvidia-smi is not run", file=sys.stderr
        )
        gpu_common(cfg, o, "nvidia", max(pci_gpus(cfg, "0x10de")[0] - lost, 0), lost, "0x10de")
        return
    smi = cfg.get("nvidia_smi_cli", "nvidia-smi")
    gpus, lost = parse_nvidia(
        run([smi, f"--query-gpu={NV_FIELDS}", "--format=csv,noheader,nounits"], tolerant=True)
    )
    if not gpus and not lost:
        raise RuntimeError("no GPU listed")
    # the query may itself be the access that made the driver log the loss: look again before a second one
    logged = lost_cards(cfg)
    lost = max(lost, logged)
    apps = (
        parse_compute_apps(
            run(
                [
                    smi,
                    "--query-compute-apps=gpu_bus_id,pid,used_memory",
                    "--format=csv,noheader,nounits",
                ],
                tolerant=True,
            )
        )
        if gpus and not lost
        else None
    )
    for g in gpus:
        lb = {"gpu": g["index"], "bus": g["bus"], "driver": "nvidia"}
        o.add("hw_gpu_temperature_celsius", g["temp"], lb, "GPU core temperature")
        o.add("hw_gpu_power_watts", g["power"], lb, "GPU board power draw")
        o.add("hw_gpu_power_limit_watts", g["limit"], lb, "GPU power limit in force")
        o.add("hw_gpu_utilization_percent", g["util"], lb, "GPU busy, percent")
        if g["mused"] is not None:
            o.add("hw_gpu_memory_used_bytes", g["mused"] * 1048576, lb, "GPU memory used")
        if g["mtotal"] is not None:
            o.add("hw_gpu_memory_total_bytes", g["mtotal"] * 1048576, lb, "GPU memory total")
        o.add("hw_gpu_fan_percent", g["fan"], lb, "GPU fan duty, percent")
        if apps is None:
            continue  # not asked: a card is lost
        n, b = apps.get(g["bus"], (0, 0))
        o.add(
            "hw_gpu_compute_processes",
            n,
            lb,
            "processes holding at least 64 MiB of the GPU's memory",
        )
        o.add("hw_gpu_process_memory_bytes", b, lb, "GPU memory held by processes")
    gpu_common(cfg, o, "nvidia", len(gpus), lost, "0x10de")


def read(path):
    with open(path) as f:
        return f.read().strip()


def collect_xe(cfg, o):
    drm = cfg.get("drm_dir", "/sys/class/drm")
    found = 0
    for card in sorted(glob.glob(os.path.join(drm, "card[0-9]*"))):
        if "-" in os.path.basename(card):
            continue  # a connector (card0-DP-1), not a card
        dev = os.path.join(card, "device")
        hw = [
            h
            for h in glob.glob(os.path.join(dev, "hwmon", "hwmon*"))
            if read_or(h + "/name") == "xe"
        ]
        if not hw:
            continue
        found += 1
        h = hw[0]
        bus = os.path.basename(os.path.realpath(dev)).lower()
        lb = {"gpu": os.path.basename(card).removeprefix("card"), "bus": bus, "driver": "xe"}
        for t in glob.glob(os.path.join(h, "temp*_label")):
            if read_or(t) == "pkg":
                v = num(read_or(t.replace("_label", "_input")))
                o.add(
                    "hw_gpu_temperature_celsius",
                    None if v is None else v / 1000,
                    lb,
                    "GPU core temperature",
                )
        cap = num(read_or(os.path.join(h, "power1_cap")))
        o.add(
            "hw_gpu_power_limit_watts",
            None if cap is None else cap / 1e6,
            lb,
            "GPU power limit in force",
        )
        for e in glob.glob(os.path.join(h, "energy*_label")):
            if read_or(e) == "card":
                v = num(read_or(e.replace("_label", "_input")))
                o.add(
                    "hw_gpu_energy_joules_total",
                    None if v is None else v / 1e6,
                    lb,
                    "GPU board energy used",
                    "counter",
                )
        fan = num(read_or(os.path.join(h, "fan1_input")))
        o.add("hw_gpu_fan_rpm", fan, lb, "GPU fan speed")
        for idle in sorted(
            glob.glob(os.path.join(dev, "tile*", "gt*", "gtidle", "idle_residency_ms"))
        ):
            gt = os.path.basename(os.path.dirname(os.path.dirname(idle)))
            v = num(read_or(idle))
            o.add(
                "hw_gpu_idle_residency_seconds_total",
                None if v is None else v / 1000,
                {**lb, "gt": gt},
                "time the GPU's engine group spent idle",
                "counter",
            )
        n, b = xe_clients(cfg, bus)
        o.add(
            "hw_gpu_compute_processes",
            n,
            lb,
            "processes holding at least 64 MiB of the GPU's memory",
        )
        o.add("hw_gpu_process_memory_bytes", b, lb, "GPU memory held by processes")
    lost = max(0, pci_gpus(cfg, "0x8086")[0] - found)
    if not found and not lost:
        raise RuntimeError("no xe GPU found")
    gpu_common(cfg, o, "xe", found, lost, "0x8086")


def xe_clients(cfg, bus):
    """The DRM clients of the card (/proc/<pid>/fdinfo, one per client id): -> (processes whose
    clients hold at least the floor of device memory, bytes held)."""
    per_pid, seen = {}, set()
    for fd in glob.glob(os.path.join(cfg.get("proc_dir", "/proc"), "[0-9]*", "fdinfo", "*")):
        try:
            with open(fd) as f:
                info = dict(ln.rstrip("\n").split(":\t", 1) for ln in f if ":\t" in ln)
        except OSError:
            continue
        if info.get("drm-driver") != "xe" or info.get("drm-pdev", "").lower() != bus:
            continue
        pid = fd.split(os.sep)[-3]
        if (pid, info.get("drm-client-id")) in seen:
            continue
        seen.add((pid, info.get("drm-client-id")))
        b = 0
        for k, v in info.items():
            if k.startswith("drm-total-vram"):
                parts = v.split()
                val = num(parts[0]) or 0
                b += val * {"KiB": 1024, "MiB": 1048576, "GiB": 1073741824}.get(
                    parts[1] if len(parts) > 1 else "", 1
                )
        per_pid[pid] = per_pid.get(pid, 0) + b
    return sum(1 for b in per_pid.values() if b >= PROCESS_MIN_BYTES), sum(per_pid.values())


def read_or(path):
    try:
        return read(path)
    except OSError:
        return None


# ---------------------------------------------------------------------------------- guests


def onboot(conf_dirs, vmid):
    for d in conf_dirs:
        p = os.path.join(d, f"{vmid}.conf")
        try:
            with open(p) as f:
                for line in f:
                    if line.startswith("["):
                        break  # a snapshot section: the live config ends here
                    if re.match(r"^onboot:\s*1\s*$", line):
                        return 1
            return 0
        except OSError:
            continue
    return 0


def collect_hypervisor(cfg, o):
    pvesh = cfg.get("guests_cli", "pvesh")
    node = cfg.get("node") or os.uname().nodename
    conf_dirs = cfg.get("guest_conf_dirs", ["/etc/pve/qemu-server", "/etc/pve/lxc"])
    rows = json.loads(
        run([pvesh, "get", "/cluster/resources", "--type", "vm", "--output-format", "json"])
    )
    for r in rows:
        if r.get("node") != node or r.get("template"):
            continue
        lb = {
            "vmid": str(r.get("vmid")),
            "name": str(r.get("name", "")),
            "type": str(r.get("type", "")),
        }
        o.add("hw_guest_running", r.get("status") == "running", lb, "1 when the guest is running")
        o.add(
            "hw_guest_onboot",
            onboot(conf_dirs, r.get("vmid")),
            lb,
            "1 when the guest is set to start at boot",
        )


class Skip(Exception):
    """The collector has nothing to read on this host (not a failure, not a success: nothing is reported)."""


# Only these fields are read from the runtime (a Go template of docker inspect): the environment,
# the command and the mounts of a container hold secrets and are never asked for.
CONTAINER_FORMAT = (
    '{"Name":{{json .Name}},"RestartCount":{{json .RestartCount}},"State":{{json .State}},'
    '"HostConfig":{"RestartPolicy":{{json .HostConfig.RestartPolicy}}},'
    '"Config":{"Labels":{{json .Config.Labels}}}}'
)
# Docker labels that become metric labels (each a short, fixed vocabulary: low cardinality). `app` and
# `privilege` are the lab's own labels; AssemblyLine's scaler starts its service containers (cape,
# badlist ...) outside Compose with app=assemblyline, privilege=service and no compose project, and
# stops them when idle, so the alert rules tell them apart by these (LL-770).
COMPOSE_LABELS = {
    "project": "com.docker.compose.project",
    "service": "com.docker.compose.service",
    "app": "app",
    "privilege": "privilege",
}
# one inspect call per this many containers (each call is bounded by TIMEOUT)
CONTAINER_BATCH = 50


def parse_time(s):
    """-> epoch seconds of an RFC 3339 instant (the runtime's nanoseconds cut to the second), or None
    for a container that never started (year 1)."""
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", str(s or ""))
    if not m or m.group(1) == "0001":
        return None
    y, mo, d, h, mi, sec = (int(x) for x in m.groups())
    return calendar.timegm((y, mo, d, h, mi, sec))


def container_metrics(rows, now, o):
    """Add the hw_container_* families for a list of inspect records (only the fields read here are
    looked at, so a full `docker inspect` and the fixed-format one give the same output)."""
    for r in rows:
        name = str(r.get("Name", "")).lstrip("/")
        if not name:
            continue
        st = r.get("State") or {}
        lb = {"container": name}
        labels = (r.get("Config") or {}).get("Labels") or {}
        for key, src in COMPOSE_LABELS.items():
            if labels.get(src):
                lb[key] = labels[src]
        policy = ((r.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or ""
        o.add("hw_container_restarts_total", int(r.get("RestartCount") or 0), lb,
              "restarts of the container by its restart policy (the runtime's RestartCount)", "counter")  # fmt: skip
        o.add(
            "hw_container_running", bool(st.get("Running")), lb, "1 when the container is running"
        )
        o.add("hw_container_restarting", bool(st.get("Restarting")), lb, "1 while the runtime is restarting the container")  # fmt: skip
        o.add("hw_container_oom_killed", bool(st.get("OOMKilled")), lb, "1 when the kernel's OOM killer killed the container's last run")  # fmt: skip
        o.add("hw_container_exit_code", int(st.get("ExitCode") or 0), lb, "exit code of the container's last run")  # fmt: skip
        o.add("hw_container_should_run", policy in ("always", "unless-stopped"), lb, "1 when the restart policy is always or unless-stopped (the container is meant to keep running; on-failure and no may stop for good)")  # fmt: skip
        health = (st.get("Health") or {}).get("Status")
        if health in ("healthy", "unhealthy"):
            o.add("hw_container_healthy", health == "healthy", lb, "1 healthy, 0 unhealthy (absent without a healthcheck or while it starts)")  # fmt: skip
        started = parse_time(st.get("StartedAt"))
        if started is not None:
            o.add("hw_container_uptime_seconds", max(0, int(now - started)), lb, "seconds since the container's last start")  # fmt: skip


def collect_containers(cfg, o):
    docker = cfg.get("docker_cli", "docker")
    if shutil.which(docker) is None:
        raise Skip  # a host without the container runtime exports nothing
    ids = run([docker, "ps", "--all", "--quiet", "--no-trunc"]).split()
    rows = []
    for i in range(0, len(ids), CONTAINER_BATCH):
        out = run([docker, "inspect", "--format", CONTAINER_FORMAT, *ids[i : i + CONTAINER_BATCH]])
        rows += [json.loads(line) for line in out.splitlines() if line.strip()]
    container_metrics(rows, time.time(), o)


# ------------------------------------------------------------------------------ last runs

# role last_run's record (schemas/status/last_run.schema.json); each value that becomes a label or
# an argument is checked against the schema's own pattern
LAST_RUN_SCHEMA = "homelabnext.status.last-run/1"
LAST_RUN_JOB = re.compile(r"(?:timer|fleet-unit):[A-Za-z0-9_.-]{1,64}(?:/[A-Za-z0-9_.-]{1,64})?")
LAST_RUN_UNIT = re.compile(r"[A-Za-z0-9@_.:-]{1,247}\.service")
LAST_RUN_CALENDAR = re.compile(r"[A-Za-z0-9*:,./~ -]{1,128}")
LAST_RUN_RESULT = re.compile(r"[a-z][a-z-]{0,31}")
LAST_RUN_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)")
# cardinality and size guards: a host has a few dozen jobs, a record is a few hundred bytes
LAST_RUN_MAX_RECORDS = 256
LAST_RUN_MAX_BYTES = 65536
LAST_RUN_MAX_DELAY = 31 * 86400


def record_time(value):
    if not isinstance(value, str) or not LAST_RUN_TIME.fullmatch(value):
        raise ValueError("bad time")
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def read_record(path):
    """-> the record of one file, or raise OSError/ValueError: a regular file only (never a link
    or a pipe), a bounded read, the schema's fields, and the file named after its job (so two files
    can never write the same series, which would make the exporter refuse the whole file)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("not a regular file")
        raw = f.read(LAST_RUN_MAX_BYTES + 1)
    if len(raw) > LAST_RUN_MAX_BYTES:
        raise ValueError("too large")
    try:
        rec = json.loads(raw.decode("utf-8"))
    except RecursionError:
        raise ValueError("nested too deeply") from None
    if not isinstance(rec, dict) or rec.get("schema") != LAST_RUN_SCHEMA:
        raise ValueError("not a last-run record")
    for key, pattern in (
        ("job", LAST_RUN_JOB),
        ("unit", LAST_RUN_UNIT),
        ("on_calendar", LAST_RUN_CALENDAR),
    ):
        if not isinstance(rec.get(key), str) or not pattern.fullmatch(rec[key]):
            raise ValueError(f"bad {key}")
    if os.path.basename(path) != rec["job"].replace(":", "%3A").replace("/", "%2F") + ".json":
        raise ValueError("not named after its job")
    if not isinstance(rec.get("running"), bool):
        raise ValueError("bad running")
    out = {k: rec[k] for k in ("job", "unit", "on_calendar", "running")}
    out["started"] = record_time(rec.get("started_at"))
    delay = rec.get("randomized_delay_s", 0)
    if type(delay) is not int or not 0 <= delay <= LAST_RUN_MAX_DELAY:
        raise ValueError("bad randomized_delay_s")
    out["delay"] = delay
    if not out["running"]:
        out["finished"] = record_time(rec.get("finished_at"))
        result = rec.get("result")
        if not isinstance(result, str) or not LAST_RUN_RESULT.fullmatch(result):
            raise ValueError("bad result")
        out["ok"] = result == "success"
    return out


def timer_calendars(systemd_dir, unit):
    """-> the OnCalendar values of the timer that starts ``unit`` (an instance's own timer, else
    its template's), or None when this host has no such timer file."""
    stem = unit.removesuffix(".service")
    names = [stem] + ([stem.split("@", 1)[0] + "@"] if "@" in stem else [])
    for name in names:
        try:
            with open(os.path.join(systemd_dir, name + ".timer"), encoding="utf-8") as f:
                lines = [ln.strip() for ln in f]
        except (OSError, ValueError):
            continue
        return [ln.split("=", 1)[1].strip() for ln in lines if ln.startswith("OnCalendar=")]
    return None


ELAPSE = (
    # printed when the host's zone is not UTC; otherwise the first line itself is in UTC
    re.compile(r"^\s*\(in UTC\): \w{3} (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", re.M),
    re.compile(r"^\s*Next elapse: \w{3} (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC\s*$", re.M),
)


def next_due(cfg, rec):
    """-> when the run after this finished one should have started at the latest, or None when it
    cannot be known exactly: the timer is gone, its schedule is not the record's (changed since
    the run), or systemd cannot evaluate it. systemd's own calendar parser does the arithmetic."""
    systemd_dir = cfg.get("systemd_dir", "/etc/systemd/system")
    if timer_calendars(systemd_dir, rec["unit"]) != [rec["on_calendar"]]:
        return None
    return elapse(cfg, rec["job"], rec["on_calendar"], rec["finished"], rec["delay"])


def elapse(cfg, job, calendar, base, delay):
    """-> the first time ``calendar`` names after ``base``, plus ``delay``; None when unreadable."""
    try:
        text = run(
            [
                cfg.get("systemd_analyze_cli", "systemd-analyze"),
                "calendar",
                "--iterations=1",
                f"--base-time=@{int(base)}",
                "--",
                calendar,
            ]
        )
    except RuntimeError as e:
        print(f"hardware-metrics: {job}: schedule not evaluated: {e}", file=sys.stderr)
        return None
    for pattern in ELAPSE:
        m = pattern.search(text)
        if m:
            utc = datetime.datetime.fromisoformat(m.group(1) + "+00:00")
            return int(utc.timestamp()) + delay
    return None


def unit_lines(systemd_dir, name):
    """-> (the unit file's path, its lines) for ``name``, or for its template when it is an
    instance without a file of its own; (None, []) when there is neither."""
    stem, _, kind = name.rpartition(".")
    for candidate in [name] + ([f"{stem.split('@', 1)[0]}@.{kind}"] if "@" in stem else []):
        path = os.path.join(systemd_dir, candidate)
        try:
            with open(path, encoding="utf-8") as f:
                return path, [ln.strip() for ln in f]
        except (OSError, ValueError):
            continue
    return None, []


def expected_jobs(cfg, directory):
    """The jobs this host should have a record of, read from what installs them: every enabled
    timer whose service runs the last-run writer with ``directory``.  -> dicts of job, unit,
    calendar, delay and ``since``, when the job was last enabled or rewritten."""
    systemd_dir = cfg.get("systemd_dir", "/etc/systemd/system")
    wants = os.path.join(systemd_dir, "timers.target.wants")
    try:
        enabled = sorted(n for n in os.listdir(wants) if n.endswith(".timer"))
    except OSError:
        return []
    out = {}
    for name in enabled[:LAST_RUN_MAX_RECORDS]:
        stem = name.removesuffix(".timer")
        timer_path, timer = unit_lines(systemd_dir, name)
        instance = stem.partition("@")[2]
        unit = next((ln[5:].strip() for ln in timer if ln.startswith("Unit=")), stem + ".service")
        unit = unit.replace("%i", instance)  # a template timer names its instance's service
        service_path, service = unit_lines(systemd_dir, unit)
        for line in service:
            if not (line.startswith("ExecStartPre=") and "hnx-last-run start " in line):
                continue
            try:
                argv = shlex.split(line.split("=", 1)[1])
                opts = {
                    a: b.replace("%n", unit).replace("%i", instance)
                    for a, b in itertools.pairwise(argv)
                    if a.startswith("--")
                }
                job, calendar = opts["--job"], opts["--calendar"]
                delay = int(opts.get("--delay", 0))
                since = max(
                    os.lstat(p).st_mtime
                    for p in (os.path.join(wants, name), timer_path, service_path)
                )
            except (ValueError, KeyError, OSError, TypeError):
                print(
                    f"hardware-metrics: last-run: {unit}: its writer line is not read",
                    file=sys.stderr,
                )
                continue
            if (
                os.path.normpath(opts.get("--dir", "")) == os.path.normpath(directory)
                and LAST_RUN_JOB.fullmatch(job)
                and LAST_RUN_UNIT.fullmatch(unit)
                and [ln.split("=", 1)[1].strip() for ln in timer if ln.startswith("OnCalendar=")]
                == [calendar]
            ):
                out[job, unit] = {
                    "job": job,
                    "unit": unit,
                    "calendar": calendar,
                    "delay": delay,
                    "since": since,
                }
    return list(out.values())


def collect_last_runs(cfg, o):
    directory = cfg.get("last_run_dir", "/var/lib/homelabnext/last-run")
    try:
        # the writer's temporary files start with a dot; subdirectories (other hosts' records
        # on the status hub) are not this host's
        names = sorted(
            n for n in os.listdir(directory) if n.endswith(".json") and not n.startswith(".")
        )
    except FileNotFoundError:
        names = None
    expected = expected_jobs(cfg, directory)
    if names is None:
        if not expected:
            raise Skip  # a host without records and without jobs exports nothing
        names = []
    unreadable = max(0, len(names) - LAST_RUN_MAX_RECORDS)
    if unreadable:
        print(
            f"hardware-metrics: last-run: {unreadable} records over the limit of "
            f"{LAST_RUN_MAX_RECORDS} left out",
            file=sys.stderr,
        )
    now = time.time()
    for name in names[:LAST_RUN_MAX_RECORDS]:
        try:
            rec = read_record(os.path.join(directory, name))
        except (OSError, ValueError, OverflowError) as e:
            unreadable += 1
            # the reason only, never the file's content
            print(
                f"hardware-metrics: last-run: {name!r} skipped: {type(e).__name__}", file=sys.stderr
            )
            continue
        lb = {"job": rec["job"], "unit": rec["unit"]}
        at = rec["started"] if rec["running"] else rec["finished"]
        o.add("hw_job_last_run_timestamp_seconds", int(at), lb,
              "when the job's last run ended (while it runs: when it started)")  # fmt: skip
        o.add("hw_job_last_run_age_seconds", max(0, int(now - at)), lb, "seconds since hw_job_last_run_timestamp_seconds")  # fmt: skip
        o.add("hw_job_last_run_running", rec["running"], lb, "1 while the job runs")
        if rec["running"]:
            continue
        o.add("hw_job_last_run_ok", rec["ok"], lb, "1 when systemd's result of the last run is success, else 0 (absent while it runs)")  # fmt: skip
        o.add("hw_job_last_run_duration_seconds", max(0, int(rec["finished"] - rec["started"])), lb, "how long the last run took")  # fmt: skip
        o.add("hw_job_next_run_due_timestamp_seconds", next_due(cfg, rec), lb,
              "when the next run should have started, from the timer's own calendar and randomized delay")  # fmt: skip
    present = set(names)
    for job in expected:
        if job["job"].replace(":", "%3A").replace("/", "%2F") + ".json" in present:
            continue
        due = elapse(cfg, job["job"], job["calendar"], job["since"], job["delay"])
        if due is not None:
            o.add("hw_job_never_ran", int(now > due), {"job": job["job"], "unit": job["unit"]},
                  "1 when an enabled job has no last-run record although its first run was due (0: not due yet)")  # fmt: skip
    o.add("hw_job_last_run_unreadable_total", unreadable, None,
          "last-run record files skipped by this run (corrupt, partial, unreadable or over the limit)", "counter")  # fmt: skip


# ---------------------------------------------------------------------------------- runtime release
STALE_KINDS = {"restart": "service", "excluded": "excluded", "left": "oneshot"}


def collect_runtime_release(cfg, o):
    """Which services still run a runtime release other than the current one (role hnx_runtime's
    own scan: one implementation decides for the deploy and for this metric)."""
    prefix = cfg.get("runtime_prefix", "/opt/hnx")
    cli = cfg.get("runtime_release_cli") or os.path.join(prefix, "bin", "hnx-release-procs")
    if not os.path.exists(cli) or not os.path.exists(os.path.join(prefix, "current")):
        raise Skip  # no runtime on this host
    argv = [cli, "scan", "--prefix", prefix, "--proc", cfg.get("proc_dir", "/proc")]
    doc = json.loads(run([*argv, "--systemctl", cfg.get("systemctl_cli", "systemctl")]))
    counts = dict.fromkeys(("service", "excluded", "oneshot", "session"), 0)
    counts["session"] = len(doc["interactive"])
    for group, kind in STALE_KINDS.items():
        for svc in doc[group]:
            counts[kind] += 1
            o.add("hw_runtime_release_stale_unit", 1,
                  {"unit": str(svc["unit"])[:256], "kind": kind, "release": ",".join(svc["releases"])[:128]},
                  "1 for a service with a process on a runtime release other than the current one")  # fmt: skip
    for kind, n in counts.items():
        o.add("hw_runtime_release_stale_units", n, {"kind": kind},
              "units (kind session: processes) running a runtime release other than the current one")  # fmt: skip


# ---------------------------------------------------------------------------------- event bridge
BRIDGE_STATES = {"ok": 0, "warn": 1, "fail": 2}
BRIDGE_MAX_BYTES = 1048576


def collect_event_bridge(cfg, o):
    files = cfg.get("event_bridge_stats_files") or []
    if not files:
        raise Skip
    now = time.time()
    for path in files:
        try:
            with open(path, "rb") as f:
                st = os.fstat(f.fileno())
                doc = json.loads(f.read(BRIDGE_MAX_BYTES + 1)[:BRIDGE_MAX_BYTES])
            lb = {"bridge": str(doc["bridge"])[:64]}
            counts = {k: int(doc[k]) for k in ("quarantined", "dead_lettered")}
            state = BRIDGE_STATES[doc["state"]]
        except (OSError, ValueError, KeyError, TypeError) as e:
            # the reason only, never the file's content
            raise RuntimeError(f"{path}: {type(e).__name__}") from None
        o.add("hw_event_bridge_quarantined_total", counts["quarantined"], lb,
              "events the bridge refused to forward and will not retry, since it started", "counter")  # fmt: skip
        o.add("hw_event_bridge_dead_lettered_total", counts["dead_lettered"], lb,
              "events the bridge gave up delivering, since it started", "counter")  # fmt: skip
        o.add("hw_event_bridge_state", state, lb, "the bridge's own state: 0 ok, 1 warn, 2 fail")
        o.add("hw_event_bridge_stats_age_seconds", max(0, int(now - st.st_mtime)), lb,
              "seconds since the bridge last wrote its statistics")  # fmt: skip


# ---------------------------------------------------------------------------------- module slices
SLICE_FILE_MAX = 4096


def _slice_file(path):
    try:
        with open(path, "rb") as f:
            return f.read(SLICE_FILE_MAX).decode("ascii", "replace")
    except OSError:
        return None


def parse_events(text):
    """memory.events: ``low 0\\nhigh 12\\nmax 0 ...`` as a dict of counts."""
    out = {}
    for line in (text or "").splitlines():
        k, _, v = line.partition(" ")
        if v.strip().isdigit():
            out[k] = int(v)
    return out


def parse_some_avg300(text):
    for line in (text or "").splitlines():
        if line.startswith("some "):
            for kv in line.split()[1:]:
                k, _, v = kv.partition("=")
                if k == "avg300":
                    try:
                        return float(v)
                    except ValueError:
                        return None
    return None


def collect_slices(cfg, o):
    top = os.path.join(cfg.get("cgroup_dir", "/sys/fs/cgroup"), "hnx.slice")
    if not os.path.isdir(top):
        raise Skip  # no module slices on this host
    for path in sorted(glob.glob(os.path.join(top, "*.slice", "*.slice"))):
        name = os.path.basename(path)
        lb = {"slice": name[: -len(".slice")][:128]}
        events = parse_events(_slice_file(os.path.join(path, "memory.events")))
        if "high" not in events:
            raise RuntimeError(f"{name}: memory.events unreadable")
        o.add("hw_slice_memory_high_events_total", events["high"], lb,
              "how often the kernel throttled the slice at its MemoryHigh, since it was created", "counter")  # fmt: skip
        for fname, metric, what in (
            ("memory.current", "hw_slice_memory_current_bytes", "memory the slice uses now"),
            ("memory.high", "hw_slice_memory_high_bytes", "the slice's MemoryHigh"),
        ):
            v = (_slice_file(os.path.join(path, fname)) or "").strip()
            o.add(metric, int(v) if v.isdigit() else None, lb, what)
        o.add("hw_slice_memory_pressure_some_avg300",
              parse_some_avg300(_slice_file(os.path.join(path, "memory.pressure"))), lb,
              "percent of the last five minutes some task of the slice waited for memory")  # fmt: skip


FUNCS = {
    "zfs": collect_zfs,
    "smart": collect_smart,
    "ipmi": collect_ipmi,
    "nvidia": collect_nvidia,
    "xe": collect_xe,
    "hypervisor": collect_hypervisor,
    "containers": collect_containers,
    "last_runs": collect_last_runs,
    "runtime_release": collect_runtime_release,
    "event_bridge": collect_event_bridge,
    "slices": collect_slices,
}


def build(cfg):
    o = Out()
    ups = []
    for c in cfg["collectors"]:
        part = Out()
        try:
            FUNCS[c](cfg, part)
            ok = 1
        except Skip:
            continue
        except Exception as e:
            print(f"hardware-metrics: collector {c} failed: {e}", file=sys.stderr)
            ok = 0
        if ok:
            for name, fam in part.fams.items():
                cur = o.fams.setdefault(name, (fam[0], fam[1], []))
                cur[2].extend(fam[2])
        ups.append((c, ok))
    for c, ok in ups:
        o.add("hw_collector_up", ok, {"collector": c}, "1 when the collector read its source")
    o.add(
        "hw_collector_last_run_timestamp_seconds",
        int(time.time()),
        None,
        "when the hardware metrics were written",
    )
    return o.text()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    try:
        with open(a.config) as f:
            cfg = json.load(f)
        bad = [c for c in cfg.get("collectors", []) if c not in COLLECTORS]
        if bad or not cfg.get("collectors") or not cfg.get("textfile_dir"):
            raise ValueError(
                f"collectors must be a non-empty list of {', '.join(COLLECTORS)}, with a textfile_dir"
            )
    except (OSError, ValueError) as e:
        print(f"hardware-metrics: configuration: {e}", file=sys.stderr)
        return 2
    text = build(cfg)
    out = os.path.join(cfg["textfile_dir"], "hardware_metrics.prom")
    tmp = out + ".tmp"
    # the exporter's own user reads the file: a world-readable file by the process mask (no secret in it)
    os.umask(0o022)
    try:
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, out)
    except OSError as e:
        print(f"hardware-metrics: cannot write {out}: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
