#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-run-criteria
#   kind: check
#   purpose: Fail when a finished agent run has no whole trace, or used more than its budgets allow.
#   owner: platform
#   trigger: [manual]
#   invariant: [agent-ops/trace-complete, agent-ops/within-budget]
#   inputs: the module's settings, the span table and the records it names
#   outputs: one line per criterion
#   fixture_arg: --control
#   exit:
#     "0": the criterion holds
#     "1": a run or a call breaks it
#     "2": the settings are missing or refused
#     "100": could not measure
"""``hnx agent-ops check`` as an invariant criterion (ADR-0047 decisions 4 and 8).

``--control FILE`` judges a recorded input and reads no live system.
"""

from __future__ import annotations

import argparse
import sys

from homelabnext.agent_ops import cli


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-run-criteria", description=__doc__.split("\n")[0])
    ap.add_argument("--config")
    ap.add_argument("--criterion", choices=sorted(cli.CRITERIA))
    ap.add_argument("--control", help="a recorded input instead of the live system")
    args = ap.parse_args(argv)
    given = [(k, v) for k, v in vars(args).items() if v is not None]
    return cli.main(["check", *(word for k, v in given for word in (f"--{k}", v))])


if __name__ == "__main__":
    sys.exit(main())
