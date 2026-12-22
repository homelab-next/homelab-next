#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: suricata-rules
#   kind: job
#   purpose: Fetch the sensor's upstream ruleset with suricata-update, which loads it with suricata -T before it keeps it, and have a running engine re-read it without a restart.
#   owner: platform
#   trigger: [timer:suricata/hnx-suricata-rules, role:suricata]
#   inputs: the enabled rule sources (fetched from their publishers) and the live suricata.yaml
#   outputs: rules/suricata.rules under the engine's data directory, rewritten on every successful run, so its modification time says when the rules were last fetched
#   installs_to: /usr/local/libexec/homelabnext/hnx-suricata-rules
#   exit:
#     "0": the rules were fetched and tested, and the running engine (if any) re-read them
#     "1": the fetch or the engine's test failed; the previous rules are still in place
#     "2": the new rules are on disk but the running engine did not re-read them
"""Managed by homelabnext (role suricata); local changes are overwritten.

--fail: a source that cannot be downloaded fails the run instead of falling back to the cached copy,
which would rewrite old rules as fresh ones. --force: the rules file is rewritten even when nothing
changed upstream, so its age is the age of the last good fetch.
"""

import argparse
import json
import subprocess
import sys


def run(argv, timeout):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def update(a):
    argv = [a.suricata_update, "--suricata-conf", a.suricata_conf, "--data-dir", a.data_dir]
    out = run([*argv, "--force", "--fail", "--no-reload"], a.timeout)
    sys.stdout.write(out.stdout)
    sys.stderr.write(out.stderr)
    return out.returncode == 0


def reload_engine(a):
    """True when no engine is running (it reads the rules at start) or the running one re-read them."""
    if run([a.systemctl, "is-active", "--quiet", "suricata.service"], 30).returncode != 0:
        print(
            "hnx-suricata-rules: suricata.service is not active; it reads the rules when it starts"
        )
        return True
    out = run([a.suricatasc, "-c", "reload-rules"], a.timeout)
    try:
        ok = out.returncode == 0 and json.loads(out.stdout)["return"] == "OK"
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        print(f"hnx-suricata-rules: reload-rules failed: {out.stdout}{out.stderr}", file=sys.stderr)
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--suricata-conf", default="/etc/suricata/suricata.yaml")
    ap.add_argument("--data-dir", default="/var/lib/suricata")
    ap.add_argument("--suricata-update", default="suricata-update")
    ap.add_argument("--suricatasc", default="suricatasc")
    ap.add_argument("--systemctl", default="systemctl")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args(argv)
    try:
        if not update(a):
            print("hnx-suricata-rules: the update failed; the previous rules stay", file=sys.stderr)
            return 1
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"hnx-suricata-rules: the update did not run: {exc}", file=sys.stderr)
        return 1
    try:
        return 0 if reload_engine(a) else 2
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"hnx-suricata-rules: reload-rules did not run: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
