# SPDX-License-Identifier: Apache-2.0
"""``hnx gen agent-units``: the unit launcher's host files, rendered from the compiled profiles
(ADR-0051 decision 7, implementation step 4).

    hnx gen agent-units --config CONTROLLER_YAML --out DIR [--check] [--controller BIN]

The render is the controller's own (``controller agent-units``), so the files a deploy installs
are the ones the controller checks a run against: for each profile its unit template
``etc/systemd/system/hnx-agent-<profile>@.service`` and its grants file
``etc/hnx-agent/<profile>/grants.json``, and the polkit rule
``etc/polkit-1/rules.d/50-hnx-agent-runs.rules`` that lets the controller's user start and stop
run units and nothing else. ``--check`` compares what is under ``--out`` with the render and
writes nothing (a deploy's drift check). The controller binary is ``--controller``, else
``$HNX_CONTROLLER_BIN``, else ``/usr/local/bin/controller`` (where the deploy installs it).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

DEFAULT_CONTROLLER = "/usr/local/bin/controller"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx gen agent-units", description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", required=True, help="the controller's configuration")
    ap.add_argument("--out", required=True, help="the directory the files go under, as under /")
    ap.add_argument("--check", action="store_true", help="compare with --out; write nothing")
    ap.add_argument("--controller", default="", help="the controller binary")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    binary = args.controller or os.environ.get("HNX_CONTROLLER_BIN") or DEFAULT_CONTROLLER
    if not os.path.isabs(binary):
        print(
            f"hnx gen agent-units: the controller binary {binary!r} must be an absolute path",
            file=sys.stderr,
        )
        return 2
    cmd = [binary, "agent-units", "--config", args.config, "--out", args.out]
    if args.check:
        cmd.append("--check")
    try:
        return subprocess.run(cmd, check=False).returncode
    except OSError as exc:
        print(f"hnx gen agent-units: cannot run the controller {binary}: {exc}", file=sys.stderr)
        return 2
