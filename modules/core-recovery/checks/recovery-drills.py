#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: recovery-drills
#   kind: check
#   purpose: Judge the restore drill records for one of F-10, F-14 or X-07, from the lab's records or a fixture.
#   owner: platform
#   trigger: [manual]
#   invariant: [core-recovery/exports-exercised, core-recovery/recovery-targets-met, core-recovery/restores-proven]
#   inputs: drills.json, the service registry and the list of guests that must have a drill
#   outputs: one line per judged row
#   fixture_arg: --fixture
#   input_args: [--records, --registry, --guests]
#   exit:
#     "0": every row passes
#     "1": a row fails
#     "100": could not measure (a file is missing or cannot be read, or nothing says what must be there)
"""``hnx recovery drills check`` as an invariant criterion (ADR-0042 decision 4).

The command exits 2 on a file it cannot read; the invariants runner would read that as a failed
check, so it is 100 here.  ``--fixture DIR`` reads ``drills.json``, ``services.yml``,
``required-guests.txt`` and ``now`` from a directory instead of the lab's files.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from homelabnext.recovery import drills

COULD_NOT_MEASURE = 100
RECORDS = "/var/lib/homelabnext/restore-drill/drills.json"
CONFIG = "/etc/hnx-modules/core-recovery"


def guests(path: Path) -> list[str]:
    """The guest ids that must have a drill: one per line, ``#`` comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [g for g in (ln.split("#", 1)[0].strip() for ln in lines) if g]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="recovery-drills", description=__doc__.split("\n")[0])
    ap.add_argument("--criterion", required=True, choices=["restores", "targets", "exports"])
    # the installed unit names its own copy of the records and the role's folder of site files
    records = os.environ.get("HNX_DRILL_RECORDS") or RECORDS
    config = os.environ.get("HNX_RECOVERY_CONFIG") or CONFIG
    ap.add_argument("--records", default=records, type=Path)
    ap.add_argument("--registry", default=f"{config}/services.yml", type=Path)
    ap.add_argument("--guests", default=f"{config}/required-guests.txt", type=Path)
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the lab's files")
    args = ap.parse_args(argv)
    now: list[str] = []
    try:
        if args.fixture:
            args.records = args.fixture / "drills.json"
            args.registry = args.fixture / "services.yml"
            args.guests = args.fixture / "required-guests.txt"
            now = ["--now", (args.fixture / "now").read_text(encoding="utf-8").strip()]
        # what the installed unit hands over in place of a records file that is not there
        with args.records.open("rb") as fh:
            head = fh.read(200).decode(errors="replace")
        if head.startswith("not read: "):
            raise ValueError(head)
        command = ["check", "--records", str(args.records), "--max-age", "90d", *now]
        if args.criterion == "restores":
            # without the list, a guest that was never drilled is simply absent and would pass
            required = guests(args.guests)
            if not required:
                raise ValueError(f"{args.guests} names no guest")
            command += ["--require", ",".join(required)]
        else:
            option = "--rto" if args.criterion == "targets" else "--exports"
            command += [option, str(args.registry)]
        rc = drills.main(command)
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"recovery-drills: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    return COULD_NOT_MEASURE if rc == 2 else rc


if __name__ == "__main__":
    sys.exit(main())
