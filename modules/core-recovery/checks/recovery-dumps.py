#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: recovery-dumps
#   kind: check
#   purpose: Fail when a recovery entry of the registry has no current dump by its method (the recovery half of X-02).
#   owner: platform
#   trigger: [manual]
#   invariant: [core-recovery/dumps-current]
#   inputs: the service registry and the export manifests
#   outputs: one line per recovery entry
#   fixture_arg: --fixture
#   input_args: [--registry, --manifests]
#   exit:
#     "0": every entry has a dump by its method, younger than its rpo
#     "1": a dump is missing, too old or written by another method
#     "100": could not measure (a file is missing or cannot be read, no entry, or an entry nothing can judge)
"""``hnx recovery dumps check`` as an invariant criterion (ADR-0042 decision 2).

The command exits 1 for an entry it cannot judge; here that is 100 unless another entry is bad.
It judges the entries the registry has, not whether every stateful row has one, and no listener.
A folder under the manifests folder that is named like a registry host holds that host's manifests.
``--fixture DIR`` reads ``services.yml``, ``manifests/`` and ``now`` from a directory.
"""

from __future__ import annotations

import argparse
import datetime
import os
import sys
from pathlib import Path

from homelabnext.recovery import dumps
from homelabnext.registry import model

COULD_NOT_MEASURE = 100
CONFIG = "/etc/hnx-modules/core-recovery"
MANIFESTS = "/var/lib/homelabnext/recovery/manifests"
BAD = ("too-old", "missing", "wrong-method")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="recovery-dumps", description=__doc__.split("\n")[0])
    config = os.environ.get("HNX_RECOVERY_CONFIG") or CONFIG
    ap.add_argument("--registry", default=f"{config}/services.yml", type=Path)
    ap.add_argument(
        "--manifests", default=os.environ.get("HNX_DUMP_MANIFESTS") or MANIFESTS, type=Path
    )
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the lab's files")
    args = ap.parse_args(argv)
    try:
        now = datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017
        if args.fixture:
            args.registry = args.fixture / "services.yml"
            args.manifests = args.fixture / "manifests"
            text = (args.fixture / "now").read_text(encoding="utf-8").strip()
            now = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        registry = model.load(args.registry)
        # listing fails loudly here: a folder that cannot be read must not look like an empty one
        given = [
            (p.name if p.is_dir() and p.name in registry.hosts else None, p)
            for p in sorted(args.manifests.iterdir())
        ]
        manifests, errors = dumps.load_manifests(given)
        rows = dumps.check(registry, manifests, now)
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"recovery-dumps: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    for error in errors:
        print(f"unreadable manifest {error}")
    for r in rows:
        print(f"{r['state'].upper():12}  {r['row']}/{r['entry']}: {r['why']}")
    states = [r["state"] for r in rows]
    if any(s in BAD for s in states):
        return 1
    if not rows:
        print("recovery-dumps: could not measure: the registry has no recovery entry")
    unmeasured = not rows or errors or any(s != "ok" for s in states)
    return COULD_NOT_MEASURE if unmeasured else 0


if __name__ == "__main__":
    sys.exit(main())
