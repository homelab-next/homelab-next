# SPDX-License-Identifier: Apache-2.0
"""``hnx prompt-check``: ``scan`` reads a prompt on stdin and prints the record as JSON.

Exit 0 when the prompt is allowed (or observed), 3 when it is refused. A settings file that
cannot be read is a refusal too. Usage errors exit 2 (argparse).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from homelabnext import prompt_egress as pe

EXIT_REFUSED = 3


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hnx prompt-check", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="check the prompt on stdin; JSON record out")
    scan.add_argument("--settings", help="JSON settings file (default: the built-in settings)")
    scan.add_argument("--caller", default="", help="module and job making the call")
    scan.add_argument("--provider", default="", help="destination provider")
    scan.add_argument("--model", default="", help="destination model name")
    scan.add_argument("--release-id", default=None, help="release id when one was used")
    args = ap.parse_args(list(argv) if argv is not None else None)

    try:
        settings = pe.Settings.load(args.settings) if args.settings else pe.Settings()
        verdict = pe.check(sys.stdin.buffer.read(), settings)
    except Exception:  # fail closed
        verdict = pe.failed("error")
    record = verdict.record(
        caller=args.caller,
        provider=args.provider,
        model=args.model,
        release_id=args.release_id,
    )
    print(json.dumps(record, sort_keys=True))
    return EXIT_REFUSED if verdict.refused else 0


if __name__ == "__main__":
    sys.exit(main())
