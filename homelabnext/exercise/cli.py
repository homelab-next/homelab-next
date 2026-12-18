# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise``: the attack-the-lab loop.  This slice has one sub-command.

``check-targets --guests DIR [--site F] [--agents F] [--protect-tag TAG] [--json]`` reads the guest
records and says which guests the target guard would pass and why each other one would not.
``--protect-tag`` and the site can only add protected tags.  There is no option that lets a
target through; the guard has none.

Exit codes: 0 at least one guest would pass and no agent sits on a protected guest, 1 none would
pass, an agent sits on a protected guest, or the inventory is refused (missing, invalid, stale),
2 a usage error or an input that cannot be read."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import guard


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hnx exercise", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check-targets", help="who would pass the target guard, and why not")
    c.add_argument("--guests", required=True, help="directory of guest files (one <name>.yml each)")
    c.add_argument("--site", help="site selection file whose scope.exclude.offensive is checked")
    c.add_argument("--agents", help="JSON list of {host, address} Caldera agents to check")
    c.add_argument(
        "--protect-tag",
        action="append",
        default=[],
        help="one more protected tag (repeatable); it can add, never remove",
    )
    c.add_argument("--json", action="store_true", help="print JSON")
    return p


def _read_agents(path: str) -> list[guard.Agent]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, list) or not all(
        isinstance(a, dict) and isinstance(a.get("host"), str) and isinstance(a.get("address"), str)
        for a in doc
    ):
        raise ValueError("agents file: expected a JSON list of {host, address} strings")
    return [guard.Agent(a["host"], a["address"]) for a in doc]


def _check_targets(args: argparse.Namespace) -> int:
    try:
        agents = _read_agents(args.agents) if args.agents else []
    except (OSError, ValueError) as exc:
        print(f"hnx exercise: {exc}", file=sys.stderr)
        return 2
    try:
        inv = guard.load_inventory(args.guests, args.site, extra_protected=args.protect_tag)
    except guard.TargetRefused as exc:
        if args.json:
            print(json.dumps({"inventory": "refused", "reasons": [str(r) for r in exc.reasons]}))
        else:
            for r in exc.reasons:
                print(f"refused: {r}", file=sys.stderr)
        return 1
    scope_checked = inv.exclusions is not None
    rows = []
    for g in sorted(inv.guests, key=lambda g: g.id):
        reasons = [
            r
            for r in guard.evaluate([g.id], inv)
            if scope_checked or "no site read" not in r.detail
        ]
        rows.append({"guest": g.id, "pass": not reasons, "reasons": [str(r) for r in reasons]})
    findings = [str(r) for r in guard.agent_findings(agents, inv)]
    passing = [r["guest"] for r in rows if r["pass"]]
    if args.json:
        print(
            json.dumps(
                {
                    "scope_checked": scope_checked,
                    "would_pass": passing,
                    "guests": rows,
                    "agent_findings": findings,
                },
                indent=2,
            )
        )
    else:
        for r in rows:
            print(f"{'pass  ' if r['pass'] else 'refuse'} {r['guest']}")
            for text in r["reasons"]:
                print(f"         {text}")
        for text in findings:
            print(f"finding: {text} (refuses every run)")
        if not scope_checked:
            print("note: no --site given, scope.exclude.offensive was not checked")
    return 0 if passing and not findings else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(list(argv) if argv is not None else None)
    return _check_targets(args)


if __name__ == "__main__":
    sys.exit(main())
