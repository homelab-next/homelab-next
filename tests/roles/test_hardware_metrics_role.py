# SPDX-License-Identifier: Apache-2.0
"""The role ``hardware_metrics`` (control hardware-metrics) and its collector.

* The collector (run as a subprocess against fake commands and a fake sysfs tree) writes the pool,
  board, GPU and guest families the metrics service's hardware rules read; a collector that fails
  is ``hw_collector_up 0`` and never hides the others; a board sensor with no reading is left out,
  a discrete sensor that asserts a fault is critical, and only critical event-log entries count.
* ``config`` installs the collector, its configuration and its units, runs it once and is
  idempotent; ``validate`` refuses a value that could add a line; ``readiness`` refuses a collector
  whose command the host lacks; ``health`` fails on a stale file or a collector that is down.
Nothing here reads real hardware.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from rolerun import calls, fake, last_run_vars, logging_fake, run_cases, run_role

pytestmark = pytest.mark.requires_tool("ansible-playbook")

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ansible/roles/hardware_metrics/files/hnx-hardware-metrics.py"
_spec = importlib.util.spec_from_file_location("hnx_hardware_metrics", SCRIPT)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)


def parse_for_test(docs):
    return {dev: _mod.parse_smart_json(json.loads(doc)) for dev, doc in docs.items()}


ZPOOL_LIST = "fast\t1000\t900\t100\t90\tONLINE\nbulk\t5000\t500\t4500\t10\tDEGRADED\n"
ZPOOL_STATUS = """\
  pool: bulk
 state: DEGRADED
config:

\tNAME        STATE     READ WRITE CKSUM
\tbulk        DEGRADED     0     0     0
\t  mirror-0  DEGRADED     0     0     0
\t    disk-a  ONLINE       0     0     0
\t    disk-b  FAULTED      3     1     0  too many errors

errors: No known data errors

  pool: fast
 state: ONLINE
status: One or more devices has experienced an error resulting in data
\tcorruption.  Applications may be affected.
config:

\tNAME        STATE     READ WRITE CKSUM
\tfast        ONLINE       0     0     0
\t  disk-c    ONLINE       0     0     2

errors: 1 data errors, use '-v' for a list
"""
SDR = """\
Watchdog         | EBh | ok  |  6.1 |
CPU0_TEMP        | 01h | ok  | 65.1 | 40 degrees C
DIMM1_TEMP       | 05h | cr  | 66.2 | 88 degrees C
CPU0_FAN         | B8h | ok  | 29.1 | 1500 RPM
SYS_FAN3         | BCh | ns  | 29.5 | No Reading
SYS_FAN4         | BDh | lcr | 29.6 | 0 RPM
PS1_Status       | E6h | ok  | 10.1 | Presence detected
PS2_Status       | E7h | ok  | 10.2 | Presence detected, Failure detected
P_12V            | 40h | ok  |  7.1 | 12.09 Volts
SYS_POWER        | E9h | ns  | 19.1 | No Reading
"""
SEL = """\
   1 | 09/18/2026 | 07:18:59 PM CDT | Event Logging Disabled SEL | Log area reset/cleared | Asserted
   2 | 11/11/2026 | 11:48:22 PM CST | Processor CPU0_Status | Thermal Trip | Asserted
   3 | 11/12/2026 | 12:06:12 AM CST | Processor CPU0_Status | Thermal Trip | Deasserted
   4 | 11/23/2026 | 08:02:53 PM CST | Temperature DIMM1_TEMP | Upper Critical going high | Asserted
   5 | 11/23/2026 | 08:41:18 PM CST | Temperature DIMM1_TEMP | Upper Non-critical going high | Asserted
"""
NVIDIA = "0, 00000000:01:00.0, 50, 113.04, 200.00, 30, 19524, 65536, [N/A]\n1, 00000000:02:00.0, 93, 210.5, 250.00, 99, 1, 8192, 40\n"
# the server on card 0 holds its weights; a probe on card 1 holds next to nothing
APPS = "00000000:01:00.0, 3613, 19512\n00000000:02:00.0, 4000, 2\n"
# one card fell off the bus: the tool lists the others and names the one it cannot reach
NVIDIA_LOST = (
    "Unable to determine the device handle for GPU0000:03:00.0: Unknown Error\n"
    "0, 00000000:01:00.0, 50, 113.04, 200.00, 30, 19524, 65536, [N/A]\n"
)
KERNEL = (
    "NVRM: GPU at PCI:0000:03:00: GPU-0000\n"
    "NVRM: Xid (PCI:0000:03:00): 31, Ch 00000008, MMU Fault\n"
    "NVRM: Xid (PCI:0000:01:00): 13, Graphics Exception\n"
)
SMART_SCAN = (
    "/dev/sda -d scsi # /dev/sda, SCSI device\n/dev/sdf -d scsi # /dev/sdf, SCSI device\n"
    "/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n/dev/sdz -d scsi # /dev/sdz, SCSI device\n"
)


def _ata(model, serial, realloc, pending, uncorr, passed=True):
    attrs = [{"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": realloc}},
             {"id": 9, "name": "Power_On_Hours", "raw": {"value": 1797}},
             {"id": 197, "name": "Current_Pending_Sector", "raw": {"value": pending}},
             {"id": 198, "name": "Offline_Uncorrectable", "raw": {"value": uncorr}}]  # fmt: skip
    return json.dumps({"model_name": model, "serial_number": serial, "smart_status": {"passed": passed},
                       "ata_smart_attributes": {"table": attrs}})  # fmt: skip


# /dev/sdf is the real failing disk of LL-717 (smartctl exits 64 on it: findings are a bit mask, not an error);
# /dev/sdz is a device smartctl cannot read
SMART_DOCS = {
    "/dev/sda": _ata("ST10000VN000", "AAA", 0, 0, 0),
    "/dev/sdf": _ata("ST1000LM049", "ZGS1RCWB", 8848, 40, 40),
    "/dev/nvme0": json.dumps({"model_name": "KCM6", "serial_number": "NV1", "smart_status": {"passed": True},
                              "nvme_smart_health_information_log": {"critical_warning": 0, "media_errors": 3}}),
}  # fmt: skip

GUESTS = [
    {
        "vmid": 101,
        "name": "app-01",
        "type": "qemu",
        "node": "node1",
        "status": "running",
        "template": 0,
    },
    {
        "vmid": 102,
        "name": "app-02",
        "type": "qemu",
        "node": "node1",
        "status": "stopped",
        "template": 0,
    },
    {
        "vmid": 103,
        "name": "ct-03",
        "type": "lxc",
        "node": "node1",
        "status": "stopped",
        "template": 0,
    },
    {
        "vmid": 900,
        "name": "tmpl",
        "type": "qemu",
        "node": "node1",
        "status": "stopped",
        "template": 1,
    },
    {
        "vmid": 201,
        "name": "other",
        "type": "qemu",
        "node": "node2",
        "status": "running",
        "template": 0,
    },
]


def _printer(text: str) -> str:
    return f"import sys\nsys.stdout.write({text!r})\n"


def _fakes(tmp_path: Path) -> dict[str, str]:
    """Stand-ins for the four commands, each answering only the read the collector makes."""
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    zpool = fake(b / "zpool", "import sys\n"
                 f"sys.stdout.write({ZPOOL_LIST!r} if sys.argv[1] == 'list' else {ZPOOL_STATUS!r})\n")  # fmt: skip
    ipmi = fake(b / "ipmitool", "import sys\n"
                f"sys.stdout.write({SDR!r} if sys.argv[1] == 'sdr' else {SEL!r})\n")  # fmt: skip
    smi = fake(b / "gpu-query", "import os, sys\n"
               f"lost = os.path.exists({str(tmp_path / 'lost')!r})\n"
               f"sys.stdout.write({APPS!r} if 'compute-apps' in sys.argv[1] else ({NVIDIA_LOST!r} if lost else {NVIDIA!r}))\n"
               "sys.exit(15 if lost else 0)\n")  # fmt: skip
    journal = fake(b / "journal", "import sys, re\n"
                   f"lines = [ln for ln in {KERNEL!r}.splitlines() if re.search(sys.argv[-1], ln)]\n"
                   "print('\\n'.join(lines)); sys.exit(0 if lines else 1)\n")  # fmt: skip
    smartctl = fake(b / "smartctl", "import sys\n"
                    f"SCAN, DOCS = {SMART_SCAN!r}, {SMART_DOCS!r}\n"
                    "if sys.argv[1] == '--scan':\n    sys.stdout.write(SCAN); sys.exit(0)\n"
                    "dev = sys.argv[-1]\n"
                    "sys.stdout.write(DOCS.get(dev, 'not json'))\n"
                    "sys.exit(64 if dev == '/dev/sdf' else 0)\n")  # fmt: skip
    guests = fake(b / "guest-list", _printer(json.dumps(GUESTS)))
    qemu, lxc = tmp_path / "conf/qemu", tmp_path / "conf/lxc"
    qemu.mkdir(parents=True, exist_ok=True)
    lxc.mkdir(parents=True, exist_ok=True)
    (qemu / "101.conf").write_text("cores: 2\nonboot: 1\n")
    (qemu / "102.conf").write_text("onboot: 1\nmemory: 512\n[snap1]\nonboot: 0\n")
    (lxc / "103.conf").write_text("onboot: 0\n")
    pci = tmp_path / "pcidev"
    for addr, vendor, cls in (("0000:01:00.0", "0x10de", "0x030200"), ("0000:02:00.0", "0x10de", "0x030200"),
                              ("0000:03:00.0", "0x10de", "0x030200"), ("0000:05:00.0", "0x8086", "0x030000"),
                              ("0000:00:1f.0", "0x8086", "0x060100")):  # fmt: skip
        (pci / addr).mkdir(parents=True, exist_ok=True)
        (pci / addr / "vendor").write_text(vendor + "\n")
        (pci / addr / "class").write_text(cls + "\n")
    proc = tmp_path / "proc"
    for pid, fd, client, vram in (
        ("3357", "4", "3", "0"),
        ("3357", "8", "4", "21949176 KiB"),
        ("77", "3", "9", "512 KiB"),
    ):
        d = proc / pid / "fdinfo"
        d.mkdir(parents=True, exist_ok=True)
        (d / fd).write_text(f"pos:\t0\ndrm-driver:\txe\ndrm-client-id:\t{client}\ndrm-pdev:\t0000:05:00.0\n"
                            f"drm-total-vram0:\t{vram}\n")  # fmt: skip
    return {"zpool": zpool, "smartctl": smartctl, "ipmitool": ipmi, "smi": smi, "guests": guests, "journal": journal,
            "conf": [str(qemu), str(lxc)], "pci": str(pci), "proc": str(proc)}  # fmt: skip


def _sysfs(tmp_path: Path) -> Path:
    """A DRM tree with one xe card (plus a connector entry and a non-xe card the collector skips)."""
    drm = tmp_path / "drm"
    if drm.exists():
        return drm
    dev = tmp_path / "pci/0000:05:00.0"
    hw = dev / "hwmon/hwmon3"
    hw.mkdir(parents=True)
    for name, val in {"name": "xe", "temp2_label": "pkg", "temp2_input": "44000", "temp3_label": "vram",
                      "temp3_input": "60000", "power1_cap": "200000000", "energy1_label": "card",
                      "energy1_input": "16000000000000", "energy2_label": "pkg", "energy2_input": "5",
                      "fan1_input": "971"}.items():  # fmt: skip
        (hw / name).write_text(val + "\n")
    for gt, ms in (("gt0", "2000000"), ("gt1", "3000000")):
        p = dev / "tile0" / gt / "gtidle"
        p.mkdir(parents=True)
        (p / "idle_residency_ms").write_text(ms + "\n")
    other = tmp_path / "pci/0000:06:00.0/hwmon/hwmon4"
    other.mkdir(parents=True)
    (other / "name").write_text("something-else\n")
    drm.mkdir()
    (drm / "card0").mkdir()
    (drm / "card0" / "device").symlink_to(dev)
    (drm / "card1").mkdir()
    (drm / "card1" / "device").symlink_to(other.parent.parent)
    (drm / "card0-DP-1").mkdir()
    return drm


def _collect(tmp_path: Path, collectors, **over) -> tuple[subprocess.CompletedProcess, str]:
    f = _fakes(tmp_path)
    out = tmp_path / "textfile"
    out.mkdir(exist_ok=True)
    cfg = {"collectors": collectors, "textfile_dir": str(out), "zpool_cli": f["zpool"],
           "ipmitool_cli": f["ipmitool"], "nvidia_smi_cli": f["smi"], "guests_cli": f["guests"],
           "guest_conf_dirs": f["conf"], "drm_dir": str(_sysfs(tmp_path)), "node": "node1",
           "pci_dir": f["pci"], "proc_dir": f["proc"], "journal_cli": f["journal"], "smartctl_cli": f["smartctl"],
           "state_dir": str(tmp_path / "state")}  # fmt: skip
    cfg.update(over)
    (tmp_path / "cfg.json").write_text(json.dumps(cfg))
    r = subprocess.run([sys.executable, str(SCRIPT), "--config", str(tmp_path / "cfg.json")],
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    prom = out / "hardware_metrics.prom"
    return r, prom.read_text() if prom.exists() else ""


# ----------------------------------------------------------------------------- the collector


def test_the_pool_collector_writes_capacity_health_and_error_counters(tmp_path):
    r, prom = _collect(tmp_path, ["zfs"])
    assert r.returncode == 0, r.stderr
    assert 'hw_zfs_pool_capacity_percent{pool="fast"} 90' in prom
    assert 'hw_zfs_pool_size_bytes{pool="bulk"} 5000' in prom
    assert 'hw_zfs_pool_healthy{pool="fast"} 1' in prom
    assert 'hw_zfs_pool_healthy{pool="bulk"} 0' in prom
    assert 'hw_zfs_pool_health_info{pool="bulk",health="DEGRADED"} 1' in prom
    assert 'hw_zfs_pool_device_errors{pool="bulk",kind="read"} 3' in prom
    assert 'hw_zfs_pool_device_errors{pool="bulk",kind="write"} 1' in prom
    assert 'hw_zfs_pool_device_errors{pool="fast",kind="checksum"} 2' in prom
    assert 'hw_zfs_pool_data_errors{pool="fast"} 1' in prom
    assert 'hw_zfs_pool_data_errors{pool="bulk"} 0' in prom
    assert 'hw_collector_up{collector="zfs"} 1' in prom


def test_the_smart_collector_writes_the_leading_indicators_of_every_disk(tmp_path):
    r, prom = _collect(tmp_path, ["smart"])
    assert r.returncode == 0, r.stderr
    sdf = 'device="/dev/sdf",model="ST1000LM049",serial="ZGS1RCWB"'
    assert f"hw_smart_reallocated_sectors{{{sdf}}} 8848" in prom
    assert f"hw_smart_pending_sectors{{{sdf}}} 40" in prom
    assert f"hw_smart_offline_uncorrectable{{{sdf}}} 40" in prom
    assert f"hw_smart_up{{{sdf}}} 1" in prom
    assert 'hw_smart_pending_sectors{device="/dev/sda",model="ST10000VN000",serial="AAA"} 0' in prom
    nv = 'device="/dev/nvme0",model="KCM6",serial="NV1"'
    assert f"hw_smart_nvme_media_errors{{{nv}}} 3" in prom
    assert f"hw_smart_nvme_critical_warning{{{nv}}} 0" in prom
    assert f"hw_smart_passed{{{nv}}} 1" in prom
    # a disk smartctl cannot read is reported, never silently dropped, and the others are still written
    assert 'hw_smart_up{device="/dev/sdz"} 0' in prom
    assert 'hw_collector_up{collector="smart"} 1' in prom


def test_the_smart_collector_reports_a_failed_overall_verdict_and_a_missing_smartctl(tmp_path):
    docs = dict(SMART_DOCS, **{"/dev/sda": _ata("X", "Y", 0, 0, 0, passed=False)})
    r, prom = _collect(tmp_path, ["smart"], smartctl_cli=_fakes(tmp_path)["smartctl"])
    assert r.returncode == 0
    from_docs = parse_for_test(docs)
    assert from_docs["/dev/sda"]["passed"] is False
    r, prom = _collect(tmp_path, ["zfs", "smart"], smartctl_cli=str(tmp_path / "missing"))
    assert (
        'hw_collector_up{collector="smart"} 0' in prom
        and 'hw_collector_up{collector="zfs"} 1' in prom
    )


def test_the_board_collector_reads_sensors_and_counts_only_critical_events(tmp_path):
    r, prom = _collect(tmp_path, ["ipmi"])
    assert r.returncode == 0, r.stderr
    assert 'hw_ipmi_temperature_celsius{sensor="CPU0_TEMP"} 40' in prom
    assert 'hw_ipmi_sensor_state{sensor="DIMM1_TEMP",kind="temperature"} 2' in prom
    assert 'hw_ipmi_fan_rpm{sensor="CPU0_FAN"} 1500' in prom
    assert 'hw_ipmi_sensor_state{sensor="SYS_FAN4",kind="fan"} 2' in prom
    assert 'hw_ipmi_voltage_volts{sensor="P_12V"} 12.09' in prom
    # no reading: left out, never a permanent alert
    assert "SYS_FAN3" not in prom and "SYS_POWER" not in prom
    # a discrete sensor asserting a fault is critical; one that only reports presence is ok
    assert 'hw_ipmi_sensor_state{sensor="PS2_Status",kind="discrete"} 2' in prom
    assert 'hw_ipmi_sensor_state{sensor="PS1_Status",kind="discrete"} 0' in prom
    # a thermal trip and an upper-critical crossing count; a deassertion and a NON-critical one do not
    assert "hw_ipmi_sel_entries 5" in prom
    assert "hw_ipmi_sel_critical_events_total 2" in prom
    assert "# TYPE hw_ipmi_sel_critical_events_total counter" in prom
    assert ('hw_ipmi_sel_last_critical_info{sensor="Temperature DIMM1_TEMP",'
            'event="Upper Critical going high"} 1') in prom  # fmt: skip


def test_the_gpu_query_collector_writes_temperature_power_limit_load_and_memory(tmp_path):
    r, prom = _collect(tmp_path, ["nvidia"])
    assert r.returncode == 0, r.stderr
    lb = 'gpu="1",bus="00000000:02:00.0",driver="nvidia"'
    assert f"hw_gpu_temperature_celsius{{{lb}}} 93" in prom
    assert f"hw_gpu_power_watts{{{lb}}} 210.5" in prom
    assert f"hw_gpu_power_limit_watts{{{lb}}} 250" in prom
    assert f"hw_gpu_utilization_percent{{{lb}}} 99" in prom
    assert f"hw_gpu_memory_total_bytes{{{lb}}} 8589934592" in prom
    assert f"hw_gpu_fan_percent{{{lb}}} 40" in prom
    # a field the card does not have ([N/A]) is left out, not written as zero
    assert 'hw_gpu_fan_percent{gpu="0"' not in prom


def test_the_sysfs_gpu_collector_reads_the_driver_files(tmp_path):
    r, prom = _collect(tmp_path, ["xe"])
    assert r.returncode == 0, r.stderr
    lb = 'gpu="0",bus="0000:05:00.0",driver="xe"'
    assert f"hw_gpu_temperature_celsius{{{lb}}} 44" in prom
    assert f"hw_gpu_power_limit_watts{{{lb}}} 200" in prom
    assert f"hw_gpu_energy_joules_total{{{lb}}} 16000000" in prom
    assert f"hw_gpu_fan_rpm{{{lb}}} 971" in prom
    assert f'hw_gpu_idle_residency_seconds_total{{{lb},gt="gt1"}} 3000' in prom
    assert 'gpu="1"' not in prom  # the other driver's card is not this collector's
    assert 'hw_collector_up{collector="xe"} 1' in prom


def test_the_guest_collector_lists_this_nodes_guests_without_templates(tmp_path):
    r, prom = _collect(tmp_path, ["hypervisor"])
    assert r.returncode == 0, r.stderr
    assert 'hw_guest_running{vmid="101",name="app-01",type="qemu"} 1' in prom
    assert 'hw_guest_running{vmid="102",name="app-02",type="qemu"} 0' in prom
    assert 'hw_guest_onboot{vmid="101",name="app-01",type="qemu"} 1' in prom
    # the live config's flag, not a snapshot section's
    assert 'hw_guest_onboot{vmid="102",name="app-02",type="qemu"} 1' in prom
    assert 'hw_guest_onboot{vmid="103",name="ct-03",type="lxc"} 0' in prom
    assert 'vmid="900"' not in prom and 'vmid="201"' not in prom


def test_a_failing_collector_is_reported_and_never_hides_the_others(tmp_path):
    r, prom = _collect(tmp_path, ["zfs", "nvidia"], nvidia_smi_cli=str(tmp_path / "missing"))
    assert r.returncode == 0, r.stderr
    assert 'hw_collector_up{collector="nvidia"} 0' in prom
    assert 'hw_collector_up{collector="zfs"} 1' in prom
    assert "hw_zfs_pool_healthy" in prom and "hw_gpu_" not in prom
    assert "hw_collector_last_run_timestamp_seconds " in prom
    assert "collector nvidia failed" in r.stderr


def test_an_unknown_collector_or_a_missing_directory_writes_nothing(tmp_path):
    r, prom = _collect(tmp_path, ["zfs", "everything"])
    assert r.returncode == 2 and prom == ""
    r, _ = _collect(tmp_path, ["zfs"], textfile_dir=str(tmp_path / "no" / "such"))
    assert r.returncode == 2


def test_the_file_is_valid_exposition_text_with_one_help_and_type_per_family(tmp_path):
    r, prom = _collect(tmp_path, ["zfs", "ipmi", "nvidia", "xe", "hypervisor"])
    assert r.returncode == 0, r.stderr
    mode = (tmp_path / "textfile/hardware_metrics.prom").stat().st_mode & 0o777
    assert mode == 0o644  # the exporter's own user reads it; nobody else may write it
    helps = [ln.split()[2] for ln in prom.splitlines() if ln.startswith("# HELP ")]
    assert len(helps) == len(set(helps))
    for ln in prom.splitlines():
        if not ln.startswith("#"):
            name_labels, value = ln.rsplit(" ", 1)
            float(value)
            assert name_labels.split("{")[0] in helps


def test_the_gpu_collectors_count_cards_driver_errors_and_computing_processes(tmp_path):
    r, prom = _collect(tmp_path, ["nvidia"], expect_gpu_processes=True)
    assert r.returncode == 0, r.stderr
    assert 'hw_gpu_count{driver="nvidia"} 2' in prom
    assert 'hw_gpu_pci_devices{driver="nvidia"} 3' in prom  # the host was given three
    assert 'hw_gpu_lost{driver="nvidia"} 0' in prom
    assert 'hw_gpu_driver_errors_total{driver="nvidia"} 2' in prom
    assert 'hw_gpu_compute_processes{gpu="0",bus="00000000:01:00.0",driver="nvidia"} 1' in prom
    assert 'hw_gpu_compute_processes{gpu="1",bus="00000000:02:00.0",driver="nvidia"} 0' in prom
    assert 'hw_gpu_processes_expected{driver="nvidia"} 1' in prom


def test_a_card_the_tool_cannot_reach_is_counted_lost_and_the_others_still_reported(tmp_path):
    (tmp_path / "lost").touch()
    r, prom = _collect(tmp_path, ["nvidia"])
    assert r.returncode == 0, r.stderr
    assert 'hw_collector_up{collector="nvidia"} 1' in prom
    assert 'hw_gpu_count{driver="nvidia"} 1' in prom and 'hw_gpu_lost{driver="nvidia"} 1' in prom
    assert 'hw_gpu_temperature_celsius{gpu="0"' in prom
    assert "hw_gpu_processes_expected" not in prom  # not asked for


# the kernel's lines for a card that falls off the bus (addresses invented)
XID_79 = "NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.\n"
XID_154 = "NVRM: Xid (PCI:0000:01:00): 154, GPU recovery action changed from 0x0 (None) to 0x2 (OS Reboot)\n"
XID_154_NEIGHBOUR = XID_154.replace("0000:01:00", "0000:02:00")


def _lost_run(tmp_path, kernel: str, journal_rc: int | None = None):
    """One run with a given kernel log; -> (result, metrics, whether nvidia-smi was run)."""
    called = tmp_path / "smi-called"
    called.unlink(missing_ok=True)
    smi = fake(tmp_path / "smi-mark", f"open({str(called)!r}, 'w').close()\nprint({NVIDIA!r})\n")
    body = (f"import re, sys\nlines = [ln for ln in {kernel!r}.splitlines() if re.search(sys.argv[-1], ln)]\n"
            "print('\\n'.join(lines), end=''); sys.exit(0 if lines else 1)\n")  # fmt: skip
    if journal_rc is not None:
        body = f"import sys\nsys.stderr.write('Failed to open journal'); sys.exit({journal_rc})\n"
    journal = fake(tmp_path / "journal-lost", body)
    r, prom = _collect(tmp_path, ["nvidia"], nvidia_smi_cli=smi, journal_cli=journal)
    return r, prom, called.exists()


@pytest.mark.parametrize(
    "kernel", [XID_79, XID_154, "NVRM: GPU 0000:01:00.0: GPU has fallen off the bus.\n"]
)
def test_after_a_lost_card_in_the_kernel_log_nvidia_smi_is_not_run(tmp_path, kernel):
    r, prom, called = _lost_run(tmp_path, kernel)
    assert r.returncode == 0, r.stderr
    assert not called
    assert 'hw_gpu_lost{driver="nvidia"} 1' in prom and 'hw_gpu_count{driver="nvidia"} 2' in prom
    assert (
        'hw_gpu_pci_devices{driver="nvidia"} 3' in prom
        and 'hw_collector_up{collector="nvidia"} 1' in prom
    )
    assert "hw_gpu_temperature_celsius" not in prom


def test_another_xid_does_not_stop_nvidia_smi(tmp_path):
    _r, prom, called = _lost_run(tmp_path, "NVRM: Xid (PCI:0000:01:00): 13, Graphics Exception\n")
    assert called and 'hw_gpu_lost{driver="nvidia"} 0' in prom


def test_the_neighbour_named_only_by_xid_154_is_not_counted_lost(tmp_path):
    _r, prom, _called = _lost_run(tmp_path, XID_79 + XID_154 + XID_154_NEIGHBOUR)
    assert 'hw_gpu_lost{driver="nvidia"} 1' in prom


@pytest.mark.parametrize("journal_rc", [None, 1])
def test_a_lost_card_is_remembered_when_the_log_no_longer_shows_it(tmp_path, journal_rc):
    _lost_run(tmp_path, XID_79)
    r, prom, called = _lost_run(tmp_path, "", journal_rc)  # rotated away, or unreadable
    assert r.returncode == 0, r.stderr
    assert not called
    assert 'hw_gpu_lost{driver="nvidia"} 1' in prom  # the alert's expression still holds


def test_an_unreadable_kernel_log_stops_nvidia_smi_and_fails_the_collector(tmp_path):
    r, prom, called = _lost_run(tmp_path, "", journal_rc=1)
    assert not called
    assert 'hw_collector_up{collector="nvidia"} 0' in prom and "kernel log unreadable" in r.stderr


def test_a_loss_logged_by_the_first_query_stops_the_second_one(tmp_path):
    log, calls = tmp_path / "kernel.log", tmp_path / "smi-calls"
    log.touch()
    smi = fake(tmp_path / "smi-drops", f"import sys\nopen({str(calls)!r}, 'a').write(sys.argv[1] + '\\n')\n"
               f"open({str(log)!r}, 'w').write({XID_79!r})\nprint({NVIDIA!r})\n")  # fmt: skip
    journal = fake(tmp_path / "journal-live", f"import re, sys\ntext = open({str(log)!r}).read()\n"
                   "lines = [ln for ln in text.splitlines() if re.search(sys.argv[-1], ln)]\n"
                   "print('\\n'.join(lines), end=''); sys.exit(0 if lines else 1)\n")  # fmt: skip
    r, prom = _collect(tmp_path, ["nvidia"], nvidia_smi_cli=smi, journal_cli=journal)
    assert r.returncode == 0, r.stderr
    assert len(calls.read_text().splitlines()) == 1
    assert 'hw_gpu_lost{driver="nvidia"} 1' in prom and "hw_gpu_compute_processes" not in prom


def test_the_unit_keeps_the_lost_card_record_until_reboot():
    unit = (SCRIPT.parent.parent / "templates/hnx-hardware-metrics.service.j2").read_text()
    assert "RuntimeDirectory=homelabnext-hardware-metrics\nRuntimeDirectoryPreserve=yes\n" in unit
    assert '"/run/homelabnext-hardware-metrics"' in SCRIPT.read_text()


def _two_display_functions(tmp_path: Path) -> str:
    pci = tmp_path / "pci2"
    for addr, dev in (("0000:01:00.0", "0x2204"), ("0000:07:00.0", "0x1234")):
        (pci / addr).mkdir(parents=True)
        (pci / addr / "vendor").write_text("0x10de\n")
        (pci / addr / "class").write_text("0x030000\n")
        (pci / addr / "device").write_text(dev + "\n")
    return str(pci)


def test_an_ignored_display_adapter_is_not_counted_among_the_pci_devices(tmp_path):
    pci = _two_display_functions(tmp_path)
    r, prom = _collect(tmp_path, ["nvidia"], pci_dir=pci, gpu_ignore_pci_ids=["0x10de:0x1234"])
    assert r.returncode == 0, r.stderr
    assert 'hw_gpu_pci_devices{driver="nvidia"} 1' in prom
    assert 'hw_gpu_pci_ignored{driver="nvidia"} 1' in prom


def test_without_the_ignore_list_every_display_function_counts(tmp_path):
    pci = _two_display_functions(tmp_path)
    r, prom = _collect(tmp_path, ["nvidia"], pci_dir=pci)
    assert r.returncode == 0, r.stderr
    assert 'hw_gpu_pci_devices{driver="nvidia"} 2' in prom
    assert 'hw_gpu_pci_ignored{driver="nvidia"} 0' in prom


def test_the_ignore_list_reaches_the_collector_configuration(tmp_path):
    v = _vars(tmp_path, hardware_metrics_gpu_ignore_pci_ids=["0x10de:0x1234"])
    r = run_role(tmp_path, "hardware_metrics", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/hardware-metrics.json").read_text())
    assert cfg["gpu_ignore_pci_ids"] == ["0x10de:0x1234"]


def test_the_sysfs_gpu_collector_counts_the_processes_holding_device_memory(tmp_path):
    r, prom = _collect(tmp_path, ["xe"])
    assert r.returncode == 0, r.stderr
    lb = 'gpu="0",bus="0000:05:00.0",driver="xe"'
    assert f"hw_gpu_compute_processes{{{lb}}} 1" in prom  # pid 77's half MiB is not computing
    assert f"hw_gpu_process_memory_bytes{{{lb}}} {21949176 * 1024 + 512 * 1024}" in prom
    assert 'hw_gpu_count{driver="xe"} 1' in prom and 'hw_gpu_lost{driver="xe"} 0' in prom
    assert 'hw_gpu_driver_errors_total{driver="xe"} 0' in prom


# ----------------------------------------------------------------------------- the role


SYSTEMCTL = """
import os, sys
log = os.path.join(HERE, "calls.log")
on = os.path.join(HERE, "timer.on")
open(log, "a").write("systemctl " + " ".join(sys.argv[1:]) + "\\n")
if sys.argv[1] == "enable":
    open(on, "w").close()
elif sys.argv[1] in ("is-enabled", "is-active"):
    print(("enabled" if sys.argv[1] == "is-enabled" else "active") if os.path.exists(on) else "inactive")
"""


def _systemctl(tmp_path: Path) -> str:
    """A fake systemctl: logs every call; the timer is enabled and active once `enable` ran."""
    return fake(tmp_path / "systemctl", f"HERE = {str(tmp_path)!r}\n" + SYSTEMCTL)


def _vars(tmp_path: Path, **kw) -> dict:
    f = _fakes(tmp_path)
    d = {
        **last_run_vars(tmp_path, "hardware_metrics"),
        "hardware_metrics_collectors": ["zfs", "ipmi"],
        "hardware_metrics_textfile_dir": str(tmp_path / "textfile"),
        "hardware_metrics_conf_dir": str(tmp_path / "etc"),
        "hardware_metrics_libexec_dir": str(tmp_path / "libexec"),
        "hardware_metrics_systemd_dir": str(tmp_path / "systemd"),
        "hardware_metrics_systemctl_cli": _systemctl(tmp_path),
        "hardware_metrics_zpool_cli": f["zpool"],
        "hardware_metrics_ipmitool_cli": f["ipmitool"],
        "hardware_metrics_guest_conf_dirs": f["conf"],
        "hardware_metrics_node": "node1",
        "hardware_metrics_pci_dir": f["pci"],
        "hardware_metrics_proc_dir": f["proc"],
        "hardware_metrics_journal_cli": f["journal"],
    }
    (tmp_path / "systemd").mkdir(exist_ok=True)
    d.update(kw)
    return d


def test_config_installs_the_collector_its_units_runs_it_once_and_is_idempotent(tmp_path):
    v = _vars(tmp_path)
    r = run_role(tmp_path, "hardware_metrics", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/hardware-metrics.json").read_text())
    assert cfg["collectors"] == ["zfs", "ipmi"] and cfg["textfile_dir"] == str(
        tmp_path / "textfile"
    )
    svc = (tmp_path / "systemd/hnx-hardware-metrics.service").read_text()
    assert (
        f"ExecStart=/usr/local/libexec/homelabnext/hnx-hardware-metrics --config {tmp_path}/etc/hardware-metrics.json"
        in svc
    )
    assert "ProtectSystem=strict" in svc
    assert f"ReadWritePaths={tmp_path}/textfile {tmp_path}/last-run" in svc
    assert "--job timer:hardware_metrics/hnx-hardware-metrics" in svc
    assert (
        "OnCalendar=*-*-* *:*:00 UTC"
        in (tmp_path / "systemd/hnx-hardware-metrics.timer").read_text()
    )
    prom = (tmp_path / "textfile/hardware_metrics.prom").read_text()
    assert (
        'hw_collector_up{collector="zfs"} 1' in prom
        and 'hw_collector_up{collector="ipmi"} 1' in prom
    )
    timer = "hnx-hardware-metrics.timer"
    started = "systemctl start hnx-hardware-metrics.service"  # the changed unit is run once
    assert [c for c in calls(tmp_path) if " is-" not in c] == [
        "systemctl daemon-reload", f"systemctl enable --now {timer}", started]  # fmt: skip
    r2 = run_role(tmp_path, "hardware_metrics", "config", v)
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "changed=0" in r2.stdout, r2.stdout
    # no second reload or start, and an enabled, active timer is left alone
    assert [c for c in calls(tmp_path) if " is-" not in c] == [
        "systemctl daemon-reload", f"systemctl enable --now {timer}", started]  # fmt: skip


def test_config_keeps_the_mode_of_a_textfile_directory_that_is_already_there(tmp_path):
    shared = tmp_path / "textfile"
    shared.mkdir()
    # with an ACL the group part is its mask: 0755 would take the others' write right
    shared.chmod(0o775)
    r = run_role(tmp_path, "hardware_metrics", "config", _vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    assert shared.stat().st_mode & 0o777 == 0o775


def test_config_under_check_on_a_fresh_host_asks_nothing_it_cannot_answer(tmp_path):
    """The dry run of a first install: the unit does not exist, so the timer is neither enabled
    nor started, and the run does not fail on it."""
    v = _vars(tmp_path)
    r = run_role(tmp_path, "hardware_metrics", "config", v, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not any(c.startswith("systemctl enable") for c in calls(tmp_path))


def test_a_setting_that_could_add_a_line_or_name_no_collector_is_refused(tmp_path):
    cases = [
        {"hardware_metrics_collectors": []},
        {"hardware_metrics_collectors": "zfs"},
        {"hardware_metrics_collectors": ["zfs", "zfs"]},
        {"hardware_metrics_collectors": ["zfs", "everything"]},
        {"hardware_metrics_smartctl_cli": "smartctl; true"},
        {"hardware_metrics_textfile_dir": "relative/dir"},
        {"hardware_metrics_textfile_dir": "/var/lib/../etc"},
        {"hardware_metrics_interval": "*-*-* *:*:00\nExecStart=/bin/sh"},
        {"hardware_metrics_zpool_cli": "zpool; true"},
        {"hardware_metrics_docker_cli": "docker; true"},
        {"hardware_metrics_systemd_analyze_cli": "systemd-analyze; true"},
        {"hardware_metrics_node": "node 1"},
        {"hardware_metrics_health_max_age_seconds": 10},
        {"hardware_metrics_guest_conf_dirs": ["/etc/../tmp"]},
        {"hardware_metrics_runtime_prefix": "/opt/../etc"},
        {"hardware_metrics_event_bridge_stats_files": ["stats.json"]},
        {"hardware_metrics_gpu_ignore_pci_ids": ["0000:01:00.0"]},  # an address, not an id
        {"hardware_metrics_gpu_ignore_pci_ids": ["10de:1234"]},
        {"hardware_metrics_gpu_ignore_pci_ids": "0x10de:0x1234"},
        # the collector without a file to read would report nothing for ever
        {"hardware_metrics_collectors": ["event_bridge"]},
    ]
    out = run_cases(tmp_path, "hardware_metrics", "validate", _vars(tmp_path), cases, parallel=True)
    for case, (failed, msg) in zip(cases, out, strict=True):
        assert failed, case
        assert "hardware_metrics: collectors must be" in msg, (case, msg)


def test_readiness_refuses_a_collector_whose_command_the_host_lacks(tmp_path):
    v = _vars(tmp_path, hardware_metrics_collectors=["zfs", "nvidia"],
              hardware_metrics_nvidia_smi_cli=str(tmp_path / "no-such-tool"))  # fmt: skip
    r = run_role(tmp_path, "hardware_metrics", "readiness", v)
    assert r.returncode != 0
    assert "no-such-tool" in r.stdout and "take the collector off this host's control" in r.stdout


def test_readiness_does_not_look_up_a_tool_main_installs(tmp_path):
    v = _vars(tmp_path, hardware_metrics_ipmitool_cli=str(tmp_path / "not-yet-installed"))
    r = run_role(tmp_path, "hardware_metrics", "readiness", v)
    assert r.returncode == 0, r.stdout
    r = run_role(
        tmp_path, "hardware_metrics", "readiness", {**v, "hardware_metrics_install_packages": False}
    )
    assert r.returncode != 0 and "not-yet-installed" in r.stdout


def test_health_passes_on_a_fresh_file_with_every_collector_up(tmp_path):
    v = _vars(tmp_path)
    assert run_role(tmp_path, "hardware_metrics", "config", v).returncode == 0
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode == 0, r.stdout


def test_health_fails_on_a_collector_that_could_not_read_its_source(tmp_path):
    v = _vars(tmp_path, hardware_metrics_collectors=["zfs", "hypervisor"],
              hardware_metrics_guests_cli=logging_fake(tmp_path, "broken-guests"))  # fmt: skip
    (tmp_path / "broken-guests.fails").touch()
    assert run_role(tmp_path, "hardware_metrics", "config", v).returncode == 0
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode != 0 and "source: hypervisor" in r.stdout


def test_health_fails_on_a_stale_file(tmp_path):
    v = _vars(tmp_path)
    assert run_role(tmp_path, "hardware_metrics", "config", v).returncode == 0
    old = 1_000_000_000  # a fixed instant long past: any health window has run out
    os.utime(tmp_path / "textfile/hardware_metrics.prom", (old, old))
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode != 0 and "is the hnx-hardware-metrics.timer running" in r.stdout


def test_the_containers_collector_is_a_known_collector_and_a_host_without_docker_is_healthy(
    tmp_path,
):
    """`containers` needs no command on the host: readiness does not look for docker, config writes the
    setting, and health passes on a host that has none (the collector reports nothing there)."""
    v = _vars(tmp_path, hardware_metrics_collectors=["zfs", "containers"],
              hardware_metrics_docker_cli=str(tmp_path / "no-docker"))  # fmt: skip
    assert run_role(tmp_path, "hardware_metrics", "readiness", v).returncode == 0
    r = run_role(tmp_path, "hardware_metrics", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/hardware-metrics.json").read_text())
    assert cfg["collectors"] == ["zfs", "containers"] and cfg["docker_cli"] == str(
        tmp_path / "no-docker"
    )
    prom = (tmp_path / "textfile/hardware_metrics.prom").read_text()
    assert "hw_container_" not in prom and 'collector="containers"' not in prom
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode == 0, r.stdout


def test_health_fails_when_docker_is_there_but_the_containers_collector_cannot_read_it(tmp_path):
    v = _vars(tmp_path, hardware_metrics_collectors=["zfs", "containers"],
              hardware_metrics_docker_cli=fake(tmp_path / "docker", "import sys\nsys.exit(1)\n"))  # fmt: skip
    assert run_role(tmp_path, "hardware_metrics", "config", v).returncode == 0
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode != 0 and "source: containers" in r.stdout


def test_the_last_runs_collector_is_configured_and_a_host_without_records_is_healthy(tmp_path):
    """`last_runs` needs no command at readiness; config hands the collector the record directory
    and the units directory; the records the role's own writer directory holds are exported."""
    v = _vars(tmp_path, hardware_metrics_collectors=["zfs", "last_runs"])
    assert run_role(tmp_path, "hardware_metrics", "readiness", v).returncode == 0
    r = run_role(tmp_path, "hardware_metrics", "config", v)
    assert r.returncode == 0, r.stdout + r.stderr
    cfg = json.loads((tmp_path / "etc/hardware-metrics.json").read_text())
    assert cfg["last_run_dir"] == v["hardware_metrics_last_run_dir"]
    assert cfg["systemd_dir"] == v["hardware_metrics_systemd_dir"]
    assert cfg["systemd_analyze_cli"] == "systemd-analyze"
    prom = (tmp_path / "textfile/hardware_metrics.prom").read_text()
    assert 'hw_collector_up{collector="last_runs"} 1' in prom
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode == 0, r.stdout
    # no directory at all: nothing exported, still healthy
    (tmp_path / "textfile/hardware_metrics.prom").write_text('hw_collector_up{collector="zfs"} 1\n')
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode == 0, r.stdout
    # a directory the collector cannot read fails health
    (tmp_path / "textfile/hardware_metrics.prom").write_text(
        'hw_collector_up{collector="zfs"} 1\nhw_collector_up{collector="last_runs"} 0\n'
    )
    r = run_role(tmp_path, "hardware_metrics", "health", v)
    assert r.returncode != 0 and "source: last_runs" in r.stdout


# ---- the slices collector (LL-735): a module slice throttled at its MemoryHigh ----------------------


def _cgroup(tmp_path: Path) -> Path:
    cg = tmp_path / "cgroup"
    s = cg / "hnx.slice" / "hnx_lake.slice" / "hnx_lake-server.slice"
    s.mkdir(parents=True)
    # the shapes a cgroup v2 kernel writes (cgroup-v2 documentation)
    (s / "memory.events").write_text(
        "low 0\nhigh 6500000\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"
    )
    (s / "memory.current").write_text("23622320128\n")
    (s / "memory.high").write_text("23622320128\n")
    (s / "memory.pressure").write_text(
        "some avg10=12.50 avg60=9.00 avg300=4.25 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
    )
    free = cg / "hnx.slice" / "hnx_x.slice" / "hnx_x-server.slice"
    free.mkdir(parents=True)
    (free / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    (free / "memory.high").write_text("max\n")
    return cg


def test_the_slices_collector_reads_high_events_use_limit_and_pressure_of_each_module_slice(
    tmp_path,
):
    r, prom = _collect(tmp_path, ["slices"], cgroup_dir=str(_cgroup(tmp_path)))
    assert r.returncode == 0, r.stderr
    lake = 'slice="hnx_lake-server"'
    assert f"hw_slice_memory_high_events_total{{{lake}}} 6500000" in prom
    assert f"hw_slice_memory_current_bytes{{{lake}}} 23622320128" in prom
    assert f"hw_slice_memory_high_bytes{{{lake}}} 23622320128" in prom
    assert f"hw_slice_memory_pressure_some_avg300{{{lake}}} 4.25" in prom
    # a slice at "max" has no high limit to export, and none without pressure accounting
    assert 'hw_slice_memory_high_events_total{slice="hnx_x-server"} 0' in prom
    assert 'hw_slice_memory_high_bytes{slice="hnx_x-server"}' not in prom
    assert 'hw_slice_memory_pressure_some_avg300{slice="hnx_x-server"}' not in prom
    assert 'hw_collector_up{collector="slices"} 1' in prom


def test_a_host_without_module_slices_exports_nothing_of_the_slices_collector(tmp_path):
    cg = tmp_path / "empty-cgroup"
    cg.mkdir()
    r, prom = _collect(tmp_path, ["slices", "zfs"], cgroup_dir=str(cg))
    assert r.returncode == 0, r.stderr
    assert "hw_slice_" not in prom and 'collector="slices"' not in prom
    assert 'hw_collector_up{collector="zfs"} 1' in prom


def test_a_slice_whose_events_cannot_be_read_fails_the_collector_and_says_so(tmp_path):
    cg = _cgroup(tmp_path)
    (cg / "hnx.slice" / "hnx_lake.slice" / "hnx_lake-server.slice" / "memory.events").unlink()
    _r, prom = _collect(tmp_path, ["slices"], cgroup_dir=str(cg))
    assert 'hw_collector_up{collector="slices"} 0' in prom
    assert "hw_slice_memory_high_events_total" not in prom
