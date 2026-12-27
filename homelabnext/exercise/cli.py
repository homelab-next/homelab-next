# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise``: the attack-the-lab loop.

``run --chain F --guests DIR --site F --state DIR --server URL --group G --target HOST`` runs one
reviewed chain through the emulation server (docs/detection-checks.md, "Running a chain").  The
API key is read from ``HNX_CALDERA_KEY`` or ``--key-file``.  Exit codes: 0 every step ran and
was cleaned up, 1 the run did not complete (cleanup confirmed), 2 refused or nothing could be started,
3 a cleanup could not be confirmed: the output names the machine and step.

``check --checks F --guests DIR --state DIR --check NAME --target HOST`` runs one harmless
technique on one listed test guest, waits (``--window-minutes``, 60) for the SIEM's alert and
records ``caught`` or ``missed`` (docs/detection-checks.md).  ``--entry ID`` takes one of several
``listed_dns`` entries; ``--allow-high-level`` runs a rule above ``max_level``.  Exit codes: 0 caught, 1 missed,
seen only by another rule, or blind, 2 refused (nothing was run), 3 the cleanup could not be
verified, 100 could not measure.  ``report --state DIR`` prints the score and the gaps.

``run --notify F`` also posts a notice when the run starts and when it ends (F: ``{domain, topic,
token_file, ceiling}``); with no start notice sent, nothing is run.

``score --config F --record R [--json]`` gives each step of a run record its verdict from the lake
and stores it; ``rule --config F --run ID --step N --verdict V --reason TEXT`` records a person's
verdict beside the scorer's; ``propose --config F --record R --out DIR`` writes a proposal for each
missed or blind step and loads nothing (docs/detection-checks.md, "Scoring a run").  Exit codes:
0 done, 2 bad input, 100 the lake could not be read or written (nothing is judged).

``check-targets --guests DIR [--site F] [--agents F] [--protect-tag TAG] [--json]`` reads the guest
records and says which guests the target guard would pass and why each other one would not.
``--protect-tag`` and the site can only add protected tags.  There is no option that lets a
target through; the guard has none.

``check-targets`` exit codes: 0 at least one guest would pass and no agent sits on a protected guest, 1 none would
pass, an agent sits on a protected guest, or the inventory is refused (missing, invalid, stale),
2 a usage error or an input that cannot be read."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from datetime import timedelta
from getpass import getuser
from pathlib import Path

from . import caldera, chain, checks, guard, propose, results, run
from .score import VERDICTS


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
    n = sub.add_parser("run", help="one reviewed chain on tagged range guests")
    n.add_argument("--chain", required=True, help="the reviewed chain file")
    n.add_argument("--guests", required=True, help="directory of guest files")
    n.add_argument("--site", required=True, help="site selection file (scope.exclude.offensive)")
    n.add_argument("--state", required=True, help="directory for run records")
    n.add_argument("--server", required=True, help="the emulation server, http(s)://host[:port]")
    n.add_argument("--group", required=True, help="the agent group the operation runs on")
    n.add_argument("--target", action="append", default=[], help="a range guest (repeatable)")
    n.add_argument("--key-file", help=f"file holding the API key (else ${caldera.KEY_ENV})")
    n.add_argument("--protect-tag", action="append", default=[], help="one more protected tag")
    n.add_argument("--notify", help="settings file of the start and end notice (default: none)")
    s = sub.add_parser("score", help="each step of a run: caught, seen, missed or blind")
    s.add_argument("--config", required=True, help="the lake settings file")
    s.add_argument("--record", required=True, help="the run record")
    s.add_argument("--json", action="store_true", help="print JSON")
    s.add_argument(
        "--replace-measured",
        action="store_true",
        help="also replace an earlier caught or missed by blind or not_yet",
    )
    u = sub.add_parser("rule", help="a person's verdict on one scored step")
    u.add_argument("--config", required=True, help="the lake settings file")
    u.add_argument("--run", required=True, help="the run id")
    u.add_argument("--step", required=True, type=int)
    u.add_argument("--verdict", required=True, choices=VERDICTS)
    u.add_argument("--reason", required=True)
    o = sub.add_parser("propose", help="a telemetry fix or a draft rule for each miss")
    o.add_argument("--config", required=True, help="the lake settings file")
    o.add_argument("--record", required=True, help="the run record")
    o.add_argument("--out", required=True, help="directory the proposals are written under")
    r = sub.add_parser("check", help="one technique on one listed test guest: caught or missed")
    r.add_argument("--checks", required=True, help="the site's checks file")
    r.add_argument("--guests", required=True, help="directory of guest files")
    r.add_argument("--state", required=True, help="directory for run records and results")
    r.add_argument("--check", required=True, choices=sorted(checks.CHECKS))
    r.add_argument("--target", required=True, help="a guest name from the checks file's list")
    r.add_argument("--entry", help=f"the id of one listed_dns entry ({checks.LISTED} only)")
    r.add_argument(
        "--allow-high-level",
        action="store_true",
        help="run although the entry's stated level is above max_level",
    )
    r.add_argument("--window-minutes", type=int, default=checks.WINDOW_MINUTES)
    r.add_argument("--poll-seconds", type=int, default=60)
    r.add_argument("--known-hosts", help="ssh known_hosts file")
    r.add_argument("--site", help="site selection file whose scope.exclude.offensive is refused")
    r.add_argument("--protect-tag", action="append", default=[], help="one more protected tag")
    t = sub.add_parser("report", help="the score and each miss as a gap entry")
    t.add_argument("--state", required=True)
    t.add_argument("--json", action="store_true", help="print JSON")
    return p


def _check(args: argparse.Namespace) -> int:
    options = ["-o", f"UserKnownHostsFile={args.known_hosts}"] if args.known_hosts else []
    try:
        result = checks.run_check(
            args.check,
            args.target,
            checks.load_checks(args.checks),
            guard.load_inventory(args.guests, args.site, extra_protected=args.protect_tag),
            args.state,
            started_by=getuser(),
            window=timedelta(minutes=args.window_minutes),
            poll=max(5, args.poll_seconds),
            remote=checks.ssh_remote(options),
            entry=args.entry,
            allow_high_level=args.allow_high_level,
        )
    except (checks.CheckError, guard.TargetRefused) as exc:
        print(f"hnx exercise: refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    if result["cleanup"].startswith("NOT VERIFIED"):
        return 3
    if result["verdict"] == "caught":
        return 0
    return 100 if result["verdict"] in ("not_run", "not_yet") else 1


def _notifier(path: str) -> Callable[[str, str], None]:
    """``notice(title, body)`` to the site's channel; a bad settings file raises here."""
    from homelabnext._cliargs import load_doc
    from homelabnext.lake.cli import _sender
    from homelabnext.notify.core import Message

    cfg = load_doc(path, ValueError)
    if not isinstance(cfg, dict):
        raise ValueError("notify settings are a mapping")
    sender = _sender(cfg, cfg.get("domain"))

    def notice(title: str, body: str) -> None:
        before = sender.withheld
        sender.send(Message("exercise-run", title, body, tlp="amber"))
        if sender.withheld > before:
            raise ValueError("the channel's ceiling withholds an amber notice")

    return notice


def _run(args: argparse.Namespace) -> int:
    notice = None
    if args.notify is not None:  # an empty value is a mistake, never "no notice"
        try:
            notice = _notifier(args.notify)
        except Exception as exc:  # whatever it is, no notice means no run
            print(f"hnx exercise: refused: notice settings: {exc}", file=sys.stderr)
            return 2
    ended = "state unknown, and steps may have run: look at the emulation server"
    said = False
    try:
        loaded = chain.load_chain(args.chain)
        inventory = guard.load_inventory(args.guests, args.site, extra_protected=args.protect_tag)
        try:
            if args.key_file:
                text = Path(args.key_file).read_text(encoding="utf-8")
            else:
                text = os.environ.get(caldera.KEY_ENV, "")
        except (OSError, UnicodeDecodeError) as exc:
            raise caldera.ServerError(f"cannot read the key file: {type(exc).__name__}") from None
        key = caldera.check_key(text)
        client = caldera.Caldera(caldera.http_transport(args.server, key))

        def report(text: str) -> None:
            line = text if text.startswith("NEEDS A HAND") else f"hnx exercise: {text}"
            print(line.replace(key, "[key]"), file=sys.stderr, flush=True)

        if caldera.unencrypted(args.server):
            report("warning: plain http: the API key crosses the network unencrypted")
        if notice:
            try:
                notice(
                    "exercise run starting",
                    f"chain {loaded.id} on {', '.join(args.target)}, started by {getuser()}. "
                    "Alerts from these guests until the end notice may be this drill.",
                )
            except Exception as exc:
                print(
                    f"hnx exercise: refused: the start notice was not sent "
                    f"({type(exc).__name__}: {exc}): nothing was run",
                    file=sys.stderr,
                )
                return 2
            said = True
        result = run.run_chain(
            loaded,
            args.target,
            args.group,
            inventory,
            client,
            args.state,
            started_by=getuser(),
            report=report,
        )
        ended = f"{result.record.status}, run {result.record.run_id}"
        if result.needs_hand:
            ended += f"; {len(result.needs_hand)} cleanup(s) need a hand"
    except (chain.ChainError, guard.TargetRefused, caldera.ServerError, run.RunRefused) as exc:
        ended = "refused or nothing could be started"
        print(f"hnx exercise: refused: {exc}", file=sys.stderr)
        return 2
    finally:
        if notice and said:
            try:
                notice("exercise run ended", f"{ended} (targets: {', '.join(args.target)})")
            except Exception as exc:
                print(
                    f"hnx exercise: the end notice was not sent ({type(exc).__name__})",
                    file=sys.stderr,
                )
    print(f"{result.record.status}: record {result.record_path}")
    return result.exit_code


def _report(args: argparse.Namespace) -> int:
    out = checks.report(args.state)
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print(f"caught {out['caught']} of {out['scored']} scored")
    for r in out["rows"]:
        check = "/".join(filter(None, (r["check"], r.get("entry"))))
        print(f"{r['verdict']:10} {r['technique']:10} {check:15} {r['target']}  {r['started_at']}")
    for g in out["gaps"]:
        print(f"gap: {g['technique']} on {g['target']}: {g['why']} (run {g['run_id']})")
    return 0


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
    commands = {
        "check-targets": _check_targets,
        "run": _run,
        "check": _check,
        "report": _report,
        "score": results.score_command,
        "rule": results.rule_command,
        "propose": propose.propose_command,
    }
    return commands[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
