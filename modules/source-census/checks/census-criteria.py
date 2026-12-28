#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: census-criteria
#   kind: check
#   purpose: Fail when a source is quiet past its own cadence, or no event class arrives.
#   owner: platform
#   trigger: [manual]
#   invariant: [source-census/all-classes-dark, source-census/sources-flowing]
#   inputs: the census settings and the lake tables they name
#   outputs: the verdict of the criterion
#   fixture_arg: --control
#   exit:
#     "0": the criterion holds (a source still learning passes and the evidence says so)
#     "1": a source is flagged, or every class is dark
#     "2": the settings are missing or refused
#     "100": could not measure
"""``hnx lake source-census`` as an invariant criterion (ADR-0049 decision 9).

It never pages and keeps no paging state: the module's daily unit is what pages.
``--control FILE`` judges a recorded input and reads no live system.
"""

from __future__ import annotations

import argparse
import sys

from homelabnext.lake import cli


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="census-criteria", description=__doc__.split("\n")[0])
    ap.add_argument("--config")
    ap.add_argument("--criterion", required=True, choices=cli.CRITERIA)
    ap.add_argument("--control", help="a recorded input instead of the live system")
    args = ap.parse_args(argv)
    given = [(k, v) for k, v in vars(args).items() if v is not None]
    words = [word for k, v in given for word in (f"--{k}", v)]
    return cli.main(["source-census", "--no-notify", *words])


if __name__ == "__main__":
    sys.exit(main())
