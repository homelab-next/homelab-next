# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise``: the attack-the-lab loop.

``check-targets --guests DIR [--site F] [--agents F] [--protect-tag TAG] [--json]`` reads the guest
records and says which guests the target guard would pass and why each other one would not.
``--protect-tag`` and the site can only add protected tags.  There is no option that lets a
target through; the guard has none.

``run --chain C --target T [--target T ...] --guests DIR --site F --by NAME [--start]`` plans a
run (the guard on the live agents, nothing created) and, only with ``--start``, runs it.  A person
starts a run: ``--start`` and ``--by`` are the start command.  ``stop`` stops the run in progress,
or cleans what a dead one left.  The Caldera API address (``--url``, required), key file and state folder are options; the key is read from its file and never printed.

Exit codes: 0 at least one guest would pass and no agent sits on a protected guest (check-targets),
or a run finished and was cleaned up; 1 none would pass, an agent sits on a protected guest, the
inventory is refused, or a run was refused, failed, stopped, timed out or left work to clean;
2 a usage error or an input that cannot be read."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import chain as chain_mod
from . import guard

DEFAULT_KEY_FILE = "/var/lib/hnx-modules/caldera/seed/api_key_red"
DEFAULT_STATE_DIR = "/var/lib/hnx-exercise"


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

    r = sub.add_parser("run", help="plan a run, and with --start run it")
    r.add_argument("--chain", required=True, help="a shipped chain id or a chain file")
    r.add_argument("--target", action="append", default=[], help="a guest (repeatable)")
    r.add_argument("--guests", required=True, help="directory of guest files")
    r.add_argument("--site", required=True, help="site selection file (scope.exclude.offensive)")
    r.add_argument("--protect-tag", action="append", default=[], help="one more protected tag")
    r.add_argument("--by", required=True, help="the person starting the run")
    r.add_argument("--start", action="store_true", help="the start command; without it, plan only")
    r.add_argument("--max-steps", type=int, default=chain_mod.MAX_STEPS)
    r.add_argument("--max-minutes", type=float, default=30.0)
    _server_options(r)
    r.add_argument("--records-dir", help="where run records go (default: <state-dir>/records)")
    r.add_argument("--json", action="store_true", help="print JSON")

    s = sub.add_parser("stop", help="stop the run in progress, or clean what a dead one left")
    _server_options(s)
    return p


def _server_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--url", required=True, help="the Caldera API: http on loopback, else https")
    p.add_argument("--key-file", default=DEFAULT_KEY_FILE, help="API key file, mode 0600")
    p.add_argument("--ca-file", help="CA file for an https URL")
    p.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help="lock, journal and records")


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


def _client(args: argparse.Namespace) -> Any:
    from .caldera import CalderaClient

    return CalderaClient(args.url, args.key_file, ca_file=args.ca_file)


def _load_chain(text: str) -> chain_mod.Chain:
    p = Path(text)
    if p.suffix in (".yml", ".yaml") or p.exists():
        return chain_mod.load_chain(p)
    return chain_mod.load_shipped(text)


def _on_sigterm(signum: int, frame: object) -> None:
    raise KeyboardInterrupt


def _run(args: argparse.Namespace) -> int:
    from . import runner
    from .caldera import CalderaError

    try:
        chain = _load_chain(args.chain)
        client = _client(args)
        limits = runner.Limits(max_steps=args.max_steps, max_minutes=args.max_minutes)
    except (chain_mod.ChainRefused, CalderaError, runner.RunRefused, OSError) as exc:
        print(f"hnx exercise: {exc}", file=sys.stderr)
        return 2

    def inventory() -> guard.Inventory:
        return guard.load_inventory(args.guests, args.site, extra_protected=args.protect_tag)

    if not args.start:
        try:
            p = runner.plan(chain, args.target, inventory, client, limits)
        except (guard.TargetRefused, runner.RunFailed, CalderaError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 1
        rows = [{"guest": t.guest_id, "agent": t.paw, "host": t.host} for t in p.targets]
        if args.json:
            print(
                json.dumps(
                    {"plan": rows, "caldera_version": p.caldera_version, "steps": len(chain.steps)},
                    indent=2,
                )
            )
        else:
            for r in rows:
                print(
                    f"would run {chain.id} ({len(chain.steps)} steps) on {r['guest']} (agent {r['agent']})"
                )
            print("nothing was created; add --start to run it")
        return 0
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        res = runner.run(
            chain,
            args.target,
            start=runner.StartCommand(args.by),
            inventory=inventory,
            client=client,
            state_dir=args.state_dir,
            records_dir=args.records_dir,
            limits=limits,
        )
    except (runner.RunRefused, runner.RunBusy) as exc:
        print(f"hnx exercise: {exc}", file=sys.stderr)
        return 1
    rec = res.record
    if args.json:
        print(
            json.dumps(
                {
                    "record": str(res.record_path),
                    "status": rec.status,
                    "guard": rec.guard,
                    "reasons": list(rec.guard_reasons),
                    "cleanup_errors": list(res.cleanup_errors),
                    "warnings": list(res.warnings),
                },
                indent=2,
            )
        )
    else:
        print(f"run {rec.run_id}: {rec.status} (guard {rec.guard}); record {res.record_path}")
        for text in (*rec.guard_reasons, *res.cleanup_errors, *res.warnings):
            print(f"  {text}")
    return 0 if rec.status == "finished" and not res.cleanup_errors else 1


def _stop(args: argparse.Namespace) -> int:
    from . import runner
    from .caldera import CalderaError

    try:
        res = runner.stop(args.state_dir, _client(args))
    except CalderaError as exc:
        print(f"hnx exercise: {exc}", file=sys.stderr)
        return 2
    print(f"stop: {res.outcome}")
    for text in res.errors:
        print(f"  {text}", file=sys.stderr)
    return 1 if res.errors else 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(list(argv) if argv is not None else None)
    if args.cmd == "run":
        return _run(args)
    if args.cmd == "stop":
        return _stop(args)
    return _check_targets(args)


if __name__ == "__main__":
    sys.exit(main())
