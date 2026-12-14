#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: pci-reset-check
#   kind: job
#   purpose: Check that every PCI device of the configured vendor and device ids reports the configured reset method, and that each configured class has a device on the host, reading only the cached sysfs files vendor, device and reset_method.
#   owner: platform
#   trigger: [timer:pci_reset_method/hnx-pci-reset-check, role:pci_reset_method]
#   inputs: the role's JSON configuration and the cached vendor, device and reset_method files under /sys/bus/pci/devices/*/
#   outputs: a report on stdout, and a node-exporter textfile (hnx_pci_reset_method_ok, hnx_pci_reset_method_devices)
#   installs_to: /usr/local/libexec/homelabnext/hnx-pci-reset-check
#   exit:
#     "0": the check ran (the metrics say what it found); with --check, every class is present and every device reports the configured method
#     "1": with --check, a class has no device on the host, or a device reports another method
#     "2": the configuration could not be read
"""Managed by homelabnext (role pci_reset_method, control pci-reset-method); local changes are overwritten.

Reads three small cached sysfs files per device and nothing else. It never opens a device's ``config``
file and never runs lspci or any other command: reading the config space of some GPUs has crashed hosts,
and a check that can do that is not a check worth running every five minutes.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time


def cached(devdir, name):
    """One cached sysfs attribute, stripped, or None (absent or unreadable)."""
    try:
        with open(os.path.join(devdir, name), encoding="ascii") as f:
            return f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


def scan(sysfs_dir, devices):
    """Per configured class: ``{vendor, device, method, found, wrong}``; ``wrong`` names the devices
    (by directory name) whose reset_method is not the configured one."""
    try:
        names = sorted(os.listdir(sysfs_dir))
    except OSError:
        names = []
    seen = []
    for n in names:
        d = os.path.join(sysfs_dir, n)
        seen.append((n, cached(d, "vendor"), cached(d, "device"), cached(d, "reset_method")))
    out = []
    for want in devices:
        v, dev = want["vendor"].lower(), want["device"].lower()
        hits = [
            (n, m) for n, sv, sd, m in seen if (sv or "").lower() == v and (sd or "").lower() == dev
        ]
        wrong = [n for n, m in hits if m != want["method"]]
        out.append(
            {
                "vendor": v,
                "device": dev,
                "method": want["method"],
                "found": len(hits),
                "wrong": wrong,
                "got": dict(hits),
            }
        )
    return out


def read_config(path):
    """The JSON configuration; ValueError when it lacks the device directory or the classes."""
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    if not isinstance(cfg.get("devices"), list) or not isinstance(cfg.get("sysfs_dir"), str):
        raise ValueError("needs sysfs_dir and a devices list")
    return cfg


def report(results):
    lines = []
    for r in results:
        who = f"{r['vendor']}:{r['device']}"
        if r["found"] == 0:
            lines.append(
                f"{who}: no device on this host (a class with nothing to set is a red, not a pass)"
            )
        for n in r["wrong"]:
            got = r["got"][n]
            lines.append(
                f"{who}: {n} reports reset_method {got if got is not None else 'nothing'!r}, expected {r['method']!r}"
            )
    return lines


def write_metrics(cfg, results):
    d = cfg.get("textfile_dir")
    if not d or not os.path.isdir(d):
        return
    lines = ["# TYPE hnx_pci_reset_method_ok gauge"]
    for r in results:
        ok = int(r["found"] > 0 and not r["wrong"])
        lines.append(
            f'hnx_pci_reset_method_ok{{vendor="{r["vendor"]}",device="{r["device"]}"}} {ok}'
        )
    lines.append("# TYPE hnx_pci_reset_method_devices gauge")
    for r in results:
        lines.append(
            f'hnx_pci_reset_method_devices{{vendor="{r["vendor"]}",device="{r["device"]}"}} {r["found"]}'
        )
    lines += [
        "# TYPE hnx_pci_reset_method_last_check_timestamp_seconds gauge",
        f"hnx_pci_reset_method_last_check_timestamp_seconds {int(time.time())}",
    ]
    tmp = os.path.join(d, ".pci_reset_method.prom.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, os.path.join(d, "pci_reset_method.prom"))
    except OSError as e:
        print(f"[!] cannot write the textfile: {e}", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check PCI reset methods from cached sysfs files (read only)."
    )
    ap.add_argument(
        "--check", action="store_true", help="report only: no metrics file, exit 1 on a finding"
    )
    ap.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    try:
        cfg = read_config(a.config)
    except (OSError, ValueError) as e:
        print(f"[!] cannot read the configuration: {e}", file=sys.stderr)
        return 2
    results = scan(cfg["sysfs_dir"], cfg["devices"])
    findings = report(results)
    if findings:
        print("\n".join(findings))
    if a.check:
        return int(bool(findings))
    write_metrics(cfg, results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
