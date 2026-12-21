#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: suricata-metrics
#   kind: job
#   purpose: Write the sensor's own capture counters (packets, kernel drops, stream reassembly insert failures) as node-exporter textfile metrics, so the metrics service can alert on a drop ratio or on reassembly failures.
#   owner: platform
#   trigger: [timer:suricata/hnx-suricata-metrics, role:suricata]
#   inputs: suricatasc's dump-counters output (read-only, over the engine's unix socket)
#   outputs: hnx_suricata.prom in the textfile directory, written atomically
#   installs_to: /usr/local/libexec/homelabnext/hnx-suricata-metrics
#   exit:
#     "0": metrics written (hnx_network_sensor_up is 0 when the engine did not answer)
#     "2": the metrics could not be written
"""Managed by homelabnext (role suricata); local changes are overwritten.

Counters are the engine's own, cumulative since it started (they reset on a restart, which a
Prometheus rate()/increase() handles). Families:
  hnx_network_sensor_up                              1 when dump-counters answered
  hnx_network_sensor_capture_kernel_packets          packets the capture saw
  hnx_network_sensor_capture_kernel_drops            packets the kernel dropped before the engine
  hnx_network_sensor_tcp_insert_data_normal_fail     segments the reassembler could not insert (memcap, lost sequence state)
  hnx_network_sensor_rules_timestamp_seconds         when the rules file was last written (absent without a rules file)
  hnx_network_sensor_export_timestamp_seconds        when this run wrote the file
"""

import argparse
import json
import os
import subprocess
import sys
import time


def read(cli, timeout):
    out = subprocess.run(
        [cli, "-c", "dump-counters"], capture_output=True, text=True, timeout=timeout, check=True
    )
    msg = json.loads(out.stdout)["message"]
    cap, tcp = msg.get("capture", {}), msg.get("tcp", {})
    return {
        "kernel_packets": int(cap.get("kernel_packets", 0)),
        "kernel_drops": int(cap.get("kernel_drops", 0)),
        "insert_data_normal_fail": int(tcp.get("insert_data_normal_fail", 0)),
    }


def render(values, now, rules_mtime=None):
    lines = [
        "# HELP hnx_network_sensor_up 1 when the engine's dump-counters answered",
        "# TYPE hnx_network_sensor_up gauge",
    ]
    lines.append(f"hnx_network_sensor_up {1 if values else 0}")
    if values:
        for key in ("kernel_packets", "kernel_drops"):
            name = f"hnx_network_sensor_capture_{key}"
            lines += [f"# TYPE {name} counter", f"{name} {values[key]}"]
        name = "hnx_network_sensor_tcp_insert_data_normal_fail"
        lines += [f"# TYPE {name} counter", f"{name} {values['insert_data_normal_fail']}"]
    if rules_mtime is not None:
        name = "hnx_network_sensor_rules_timestamp_seconds"
        lines += [f"# TYPE {name} gauge", f"{name} {int(rules_mtime)}"]
    lines += [
        "# TYPE hnx_network_sensor_export_timestamp_seconds gauge",
        f"hnx_network_sensor_export_timestamp_seconds {int(now)}",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--suricatasc", default="suricatasc")
    ap.add_argument("--rules", default="/var/lib/suricata/rules/suricata.rules")
    ap.add_argument("--timeout", type=int, default=20)
    a = ap.parse_args(argv)
    try:
        values = read(a.suricatasc, a.timeout)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        values = None
    try:
        rules_mtime = os.stat(a.rules).st_mtime
    except OSError:
        rules_mtime = None
    try:
        tmp = a.out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(render(values, time.time(), rules_mtime))
        os.replace(tmp, a.out)
    except OSError as exc:
        print(f"hnx-suricata-metrics: cannot write {a.out}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
