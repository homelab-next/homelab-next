# SPDX-License-Identifier: Apache-2.0
"""``hnx governance check --rulesets``.

Exit codes: 0 live equals git and no ruleset has a bypass actor, 1 differences (one line each),
2 could not measure (an API error, an unreadable file; never green).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .rulesets import MeasureError, check


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx governance",
        description="Compare GitHub's governance settings with git (read-only).",
    )
    ap.add_argument("cmd", choices=["check"])
    ap.add_argument("--rulesets", action="store_true", help="compare the repository rulesets")
    ap.add_argument("--repo", default="homelab-next/homelab-next", help="OWNER/NAME")
    ap.add_argument("--dir", default=".github/rulesets", help="the rulesets kept in git")
    args = ap.parse_args(argv)
    if not args.rulesets:
        print("hnx governance check: nothing selected (use --rulesets)", file=sys.stderr)
        return 2
    try:
        lines = check(args.repo, Path(args.dir))
    except MeasureError as exc:
        print(f"could not measure: {exc}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    if lines:
        return 1
    print(f"rulesets of {args.repo} equal git, no bypass actor")
    return 0
