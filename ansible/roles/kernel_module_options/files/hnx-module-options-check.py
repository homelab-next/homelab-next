#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: module-options-check
#   kind: job
#   purpose: Check that each kernel module option file is in place with exactly the checked lines, and that the running module holds the values it is expected to (reporting "reload owed" when a file is right and the running module is not), reading files only; it never loads or unloads a module.
#   owner: platform
#   trigger: [timer:kernel_module_options/hnx-module-options-check, role:kernel_module_options]
#   inputs: the role's JSON configuration, the option files, and the running module's params file (a /proc/driver or /sys/module file)
#   outputs: a report on stdout, and a node-exporter textfile (hnx_module_option_in_place, hnx_module_option_running_match)
#   installs_to: /usr/local/libexec/homelabnext/hnx-module-options-check
#   exit:
#     "0": the check ran (the metrics say what it found); with --check, every file is in place and every running value matches
#     "1": with --check, a file is missing or differs, or a running value does not match
#     "2": the configuration could not be read
"""Managed by homelabnext (role kernel_module_options, control driver-options); local changes are overwritten.

Read only: it opens the option files and the running module's params file and nothing else. It never
runs modprobe, rmmod, insmod or an initramfs tool; "reload owed" means the file is right and the module
still runs with the old value until it is next loaded.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

MANAGED = "# Managed by homelabnext"


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def file_in_place(modprobe_dir, entry):
    """True when the file holds exactly the checked lines (the role's own header comment aside)."""
    text = read_text(os.path.join(modprobe_dir, entry["name"] + ".conf"))
    if text is None:
        return False
    got = [ln for ln in text.splitlines() if not ln.startswith(MANAGED)]
    return got == list(entry["lines"])


def running_value(path, key):
    """The value the running module reports for ``key``, or None when it cannot be read.

    A ``Key: value`` line of a params file (/proc/driver/<module>/params) names the key; a file
    under a ``parameters`` directory named ``key`` is that value whole (/sys/module/<m>/parameters/<key>).
    """
    text = read_text(path)
    if text is None:
        return None
    for ln in text.splitlines():
        m = re.match(r"^\s*([^:\s][^:]*?)\s*:\s*(.*?)\s*$", ln)
        if m and m.group(1) == key:
            return m.group(2)
    parent, base = os.path.split(path)
    if base == key and os.path.basename(parent) == "parameters":
        return text.strip()
    return None


def read_config(path):
    """The JSON configuration; ValueError when it lacks the files or the option directory."""
    text = read_text(path)
    if text is None:
        raise OSError(f"{path} is not readable")
    cfg = json.loads(text)
    if not isinstance(cfg.get("files"), list) or not isinstance(cfg.get("modprobe_dir"), str):
        raise ValueError("needs modprobe_dir and a files list")
    return cfg


def label(value):
    return re.sub(r'[\\"\n]', "_", str(value))


def check(cfg):
    """(report lines, file results, running results): everything read, nothing changed."""
    report, files, running = [], {}, {}
    for entry in cfg["files"]:
        ok = file_in_place(cfg["modprobe_dir"], entry)
        files[entry["name"]] = ok
        if not ok:
            report.append(f"{entry['name']}.conf is missing or differs from the checked lines")
    for exp in cfg.get("expect_running", []):
        got = running_value(exp["path"], exp["key"])
        match = got is not None and got == str(exp["value"])
        running[exp["key"]] = match
        if not match:
            seen = "unreadable" if got is None else f"running {got!r}"
            owed = all(files.values())  # every file right: the module only needs its next load
            report.append(
                f"{exp['key']}: {seen}, expected {str(exp['value'])!r}"
                + (
                    " (reload owed: the files are in place, the module has not been reloaded)"
                    if owed
                    else ""
                )
            )
    return report, files, running


def write_metrics(cfg, files, running):
    d = cfg.get("textfile_dir")
    if not d or not os.path.isdir(d):
        return
    lines = ["# TYPE hnx_module_option_in_place gauge"]
    lines += [
        f'hnx_module_option_in_place{{file="{label(n)}"}} {int(v)}'
        for n, v in sorted(files.items())
    ]
    lines.append("# TYPE hnx_module_option_running_match gauge")
    lines += [
        f'hnx_module_option_running_match{{key="{label(k)}"}} {int(v)}'
        for k, v in sorted(running.items())
    ]
    lines += [
        "# TYPE hnx_module_option_last_check_timestamp_seconds gauge",
        f"hnx_module_option_last_check_timestamp_seconds {int(time.time())}",
    ]
    tmp = os.path.join(d, ".module_options.prom.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, os.path.join(d, "module_options.prom"))
    except OSError as e:
        print(f"[!] cannot write the textfile: {e}", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check kernel module option files and running values (read only)."
    )
    ap.add_argument("--config", required=True)
    ap.add_argument(
        "--check", action="store_true", help="print findings, write no metrics, exit 1 on any"
    )
    a = ap.parse_args(argv)
    try:
        cfg = read_config(a.config)
    except (OSError, ValueError) as e:
        print(f"[!] cannot read the configuration: {e}", file=sys.stderr)
        return 2
    report, files, running = check(cfg)
    for ln in report:
        print(ln)
    if a.check:
        return 1 if report else 0
    write_metrics(cfg, files, running)
    return 0


if __name__ == "__main__":
    sys.exit(main())
