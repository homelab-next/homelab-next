# SPDX-License-Identifier: Apache-2.0
"""``hnx evals``: task evals for agents (ADR-0047 decision 9).

``hnx evals run``    run every module agent's task suite and write the report: against the
                     scripted fake by default (no model is called), or live with ``--registry``
                     through the gateway.  A prompt for a role that leaves the lab goes through
                     the prompt check first (``--prompt-check``: its settings).  Exit 0 pass,
                     1 fail, 2 usage.
``hnx evals check``  fail when an agent has no suite, a consolidated profile's suite has no
                     memory arms, or the stored report is stale or does not pass;
                     ``--require-live`` also refuses a report from the fake.  A pass against the
                     fake proves the harness, not that an agent is good.  A memory gain,
                     negative or not, is reported and fails nothing.

Only the ``harness`` mode exists; ``--mode runner`` follows ADR-0047 step 7.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from homelabnext import paths
from homelabnext import prompt_egress as pe
from homelabnext.modules.rules import cloud_roles
from homelabnext.registry import load as load_registry
from homelabnext.registry.models import GatewayResolver, RoleTable

from . import cli as golden_cli
from . import evals
from .runner import client_completer

FAKE_NAME = "fake-scripted"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx evals", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run the task suites and write the report")
    chk = sub.add_parser("check", help="the stored report is current and passing")
    for p in (run, chk):
        p.add_argument("--modules", action="append", type=Path, help="module root (repeatable)")
        p.add_argument("--roles", type=Path, help="model role table (default: the example's)")
        p.add_argument("--report", type=Path, help="default: examples/agent_evals.json")
    chk.add_argument("--require-live", action="store_true", help="refuse a report from the fake")
    run.add_argument("--mode", choices=("harness", "runner"), default="harness")
    run.add_argument("--registry", help="run live: the service registry")
    run.add_argument("--prompt-check", type=Path, help="live: the prompt check's settings (JSON)")
    golden_cli._key_env(run, "the gateway key (live)")
    args = ap.parse_args(argv)
    if args.cmd == "run" and args.mode == "runner":
        print(
            "hnx evals: the runner mode is not built yet: it follows ADR-0047 step 7; "
            "use --mode harness",
            file=sys.stderr,
        )
        return 2
    try:
        return _run(args) if args.cmd == "run" else _check(args)
    except (evals.EvalError, pe.SettingsError, OSError) as exc:
        print(f"hnx evals: {exc}", file=sys.stderr)
        return 1


def checked(completer, settings: pe.Settings):
    """``completer`` behind the prompt check (:func:`homelabnext.prompt_egress.check`): a refused
    prompt is never sent, and the task fails naming the classes only."""

    def complete(messages: list[dict], params: dict) -> str:
        verdict = pe.check("\n".join(str(m["content"]) for m in messages), settings)
        if verdict.refused:
            classes = ", ".join(sorted(verdict.classes))
            raise evals.EvalError(f"the prompt check refused the prompt ({classes})")
        return completer(messages, params)

    return complete


def _load(args: argparse.Namespace):
    table = RoleTable.load(_roles_path(args))
    roles = json.loads(_roles_path(args).read_text(encoding="utf-8"))["roles"]
    agents, problems = evals.discover(args.modules or evals.default_roots(), roles)
    return agents, problems, table


def _roles_path(args: argparse.Namespace) -> Path:
    return args.roles or paths.example_file("model_roles.json")


def _report_path(args: argparse.Namespace, live: bool) -> Path:
    if args.report:
        return args.report
    if live:
        return Path("build/evals/report.json")
    return paths.examples_dir() / "agent_evals.json"


def _problems(problems: list[str]) -> int:
    for p in problems:
        print(f"hnx evals: {p}", file=sys.stderr)
    return 1


def _run(args: argparse.Namespace) -> int:
    agents, problems, table = _load(args)
    if problems:
        return _problems(problems)
    if args.registry:
        resolver = GatewayResolver(load_registry(args.registry), table)
        client = golden_cli._client(args)

        roles = json.loads(_roles_path(args).read_text(encoding="utf-8"))["roles"]
        leaving = cloud_roles(roles)
        settings = pe.Settings.load(args.prompt_check) if args.prompt_check else pe.Settings()

        def completer_for(agent, task, arm=None):
            completer = client_completer(resolver, agent.role, **client)[0]
            return checked(completer, settings) if "mdl:" + agent.role in leaving else completer

        name, fake = "live", False
    else:
        completer_for, name, fake = evals.fake_completers(), FAKE_NAME, True
    report = evals.run_evals(
        agents, table, completer_for, evals.default_corpus(), model_name=name, fake=fake
    )
    out = _report_path(args, not fake)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for key, a in report["agents"].items():
        for t in a["tasks"]:
            print(f"  {'PASS' if t['passed'] else 'FAIL'} {key}/{t['id']}  score {t['score']}")
            for g in t["graders"]:
                if g["passed"] is False:
                    print(f"       {g['grader']} ({g['level']}): {g['detail']}")
        for role, m in a.get("memory", {}).get("roles", {}).items():
            for arm, r in m["arms"].items():
                lost = f"  NOT MEASURED: {', '.join(r['unmeasured'])}" if r["unmeasured"] else ""
                print(f"  memory {key} on {role}: {arm}  score {r['score']}{lost}")
            for what, gain in m["gains"].items():
                print(f"  memory {key} on {role}: gain {what} {gain}")
    print(f"hnx evals: wrote {out} (model={name} ok={report['ok']})")
    return 0 if report["ok"] else 1


def _check(args: argparse.Namespace) -> int:
    agents, problems, table = _load(args)
    path = _report_path(args, False)
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _problems([*problems, f"cannot read {path}: {exc}"])
    problems += evals.check_report(
        stored, agents, table, evals.default_corpus(), require_live=args.require_live
    )
    known = {(n, a.key) for a in agents for n in a.known_reads}
    unknown = sorted(
        {
            n
            for a in agents
            for t in a.suite["tasks"]
            for n in t["world"].get("reads", {})
            if (evals.fold(n), a.key) not in known
        }
    )
    for name in unknown:
        print(f"hnx evals: {name}: declared a read by its suite, not known here")
    if problems:
        return _problems(problems)
    fake = stored["model"]["fake"]
    note = " (against the fake: the harness, not the agents)" if fake else ""
    print(f"hnx evals: {len(agents)} agent(s) current and passing{note}")
    return 0
