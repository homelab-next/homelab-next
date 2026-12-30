# SPDX-License-Identifier: Apache-2.0
"""``hnx broker``: validate a manifest, serve the broker, and talk to it from a shell.

``validate MANIFEST`` checks the manifest schema, every handler document and its pinned digest,
the lane configuration and the transport peers; ``--decision-table TABLE`` also refuses it where
it is less strict than ``TABLE`` (:func:`homelabnext.broker.decision_table_problems`).  With ``--data-root DIR`` (or
``$HNX_BROKER_DATA_ROOT``) it also prints what each lane directory holds against its quota and
warns at 80% (:func:`homelabnext.broker.lanes.usage`); ``serve`` logs the same at start.  A
warning does not fail validation: an agent writing there is about to be refused
``lane-quota-exceeded``, and this is how the operator hears it first.

``serve --socket PATH`` runs the broker on a Unix socket whose callers are authenticated by their
peer credentials (:mod:`homelabnext.broker.server`); with ``--notify-topic T`` and the channel's
``--notify-ceiling LABEL`` (its access token given by secret reference, ``--notify-token``) it
pages approval requests and lane-quota notices through ntfy (:func:`notifier_from_args`);
``mcp --socket PATH`` runs the agent-facing MCP tool server (stdio) against it
(:mod:`homelabnext.broker.mcp_tools`).

``serve --handler-sockets DIR`` runs no exec handler itself: each runs in its own unit, under its
own user, behind ``DIR/<action>.sock`` (:mod:`homelabnext.broker.isolated`); ``handler-exec`` is
what that unit runs.

``relay --state DIR --events-target FILE --stream S --subject-prefix P`` publishes the state
directory's outbox to the event bus, at least once and in order (:mod:`homelabnext.broker.relay`);
``--once`` publishes what is pending and exits (1 when something is still pending); ``--skip ID``
marks one event undeliverable by hand (the operator's escape for an event the bus will not take;
it takes the relay lock, so stop the relay first).

The request commands work two ways:

* with ``--socket PATH`` (or ``$HNX_BROKER_SOCKET``) they ask a running broker, which knows who
  this process is: no ``--as`` for an agent's commands, and ``approve``/``deny`` need this
  process to be an approval relay, with ``--as ISSUER:SUBJECT`` naming the human it vouches for;
* without it they open the state directory directly (``--manifest`` / ``$HNX_BROKER_MANIFEST``,
  ``--state`` / ``$HNX_BROKER_STATE``; lanes under ``--data-root`` / ``$HNX_BROKER_DATA_ROOT``,
  default ``<state>/lanes``) with an **asserted** ``--as`` identity.  That is the development
  path: it is refused unless the manifest sets ``dev_identity: true``.

    actions [--as ACTOR]
    call|submit ACTION [--as ACTOR] [--params JSON | --params-file FILE] [--target svc:NAME]
    status|run|cancel REQUEST_ID [--as ACTOR]
    approve|deny REQUEST_ID --as ISSUER:SUBJECT [--note TEXT]
    pending [--mine [--as ACTOR]]
    audit [--action A] [--caller C] [--request R] [--outcome O] [--operation P] [--tail N]
    agents
    gate eval ACTION --policy FILE [--declarations FILE | --attributes R B S X]
    gate emergency on|off|status --file FILE [--why TEXT]
    gate policy on|off|status [--state DIR] [--why TEXT]
    gate replay --audit PATH --policy FILE [--since WHEN] [--manifest FILE]
    gate status --audit PATH [--emergency-file FILE] [--check wired|enforcing]
    gate metrics --audit PATH [--out FILE]
    import-proposals DIR [--apply] [--action proposal.file] [--default-risk R]
                     [--default-rollback TEXT] [--as ACTOR]
    import-vault DIR --map FILE [--apply] [--incremental | --compare]
                     [--accept-not-imported N] [--accept-hold ID] [--default-risk R] [--default-rollback TEXT]

``import-proposals`` reads a directory of vault-style proposal Markdown files (front-matter) and
files each as a ``proposal.file`` lane record through the broker (dry run unless ``--apply``),
reporting what it could not map (:mod:`homelabnext.broker.importer`).

``import-vault`` brings a whole file vault's history into the records tree, offline as the broker
(dry run unless ``--apply``; ``--incremental`` brings an earlier import up to the vault and
``--compare`` reports where the two differ; :mod:`homelabnext.broker.importer_vault`).

``agents`` (an operator's: a peer the manifest lists in ``operators``, over ``--socket``) prints
the agent keys the running broker serves, one per line; without a socket it reads them from the
manifest.

``gate eval`` prints what a risk policy (:mod:`homelabnext.broker.risk`, ADR-0054) says about one
action: its tier, score and reasons.  It reads files only and asks no broker.

``serve --risk-mode shadow|enforce --risk-policy FILE [--risk-emergency-file FILE]`` puts that
policy in the decision path (:mod:`homelabnext.broker.gate`; default off).  ``gate emergency
on|off|status --file FILE`` is the emergency switch; ``gate replay`` judges the audit trail's past
requests under a policy and ``gate status`` counts what the gate said (both read only).
``gate status`` also says whether the gate is in the way at all, from the answers the test actions
(``gate.canary-*``) got: *wired* and *enforcing* (:func:`homelabnext.broker.gate.verdict`);
``--check`` turns one of them into the exit code.  ``gate metrics`` prints the same for the host
exporter's textfile collector, or writes it into a file that exists.

``--json`` prints machine-readable output.

Exit: 0 ok, 1 refused or failed (the reason is printed), 2 usage error or an invalid manifest.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from conformance.protocols.broker import BrokerError
from homelabnext.notify.ceiling import ceiling_arg

from .gate import CANARY_CALLER, RiskConfig
from .service import BrokerService, ManifestError, _reasoned, load_manifest, validate_manifest

_AGENT_CMDS = ("actions", "call", "submit", "status", "run", "cancel")


def _service_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--manifest", default=os.environ.get("HNX_BROKER_MANIFEST"))
    p.add_argument("--state", default=os.environ.get("HNX_BROKER_STATE"))
    p.add_argument("--data-root", default=os.environ.get("HNX_BROKER_DATA_ROOT"))
    p.add_argument(
        "--approvals-url",
        default=os.environ.get("HNX_BROKER_APPROVALS_URL"),
        help="the hub's Approvals page (https://.../approvals): linked from decision.requested",
    )
    p.add_argument(
        "--risk-policy",
        default=os.environ.get("HNX_BROKER_RISK_POLICY"),
        help="risk_policy: the risk gate's policy file (schemas/broker/risk_policy), re-read on "
        "every request",
    )
    p.add_argument(
        "--risk-mode",
        default=os.environ.get("HNX_BROKER_RISK_MODE") or "off",
        help="risk_mode: off (default), shadow (judge and record, change nothing) or enforce",
    )
    p.add_argument(
        "--risk-emergency-file",
        default=os.environ.get("HNX_BROKER_RISK_EMERGENCY_FILE"),
        help="risk_emergency_file: while this file exists the emergency switch is on",
    )
    p.add_argument(
        "--fleet-stop-file",
        default=os.environ.get("HNX_BROKER_FLEET_STOP_FILE"),
        help="the fleet stop's local switch: while anything is at this path, or its directory is "
        "missing, every agent request is refused fleet-stopped (docs/broker.md, 'Fleet stop')",
    )


def _common(p: argparse.ArgumentParser) -> None:
    _service_opts(p)
    p.add_argument(
        "--socket",
        default=os.environ.get("HNX_BROKER_SOCKET"),
        help="talk to the broker serving this socket instead of opening the state directly",
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")


def _params_opts(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--params", help="params as a JSON object")
    g.add_argument("--params-file", help="params from a JSON file")
    p.add_argument("--target", help="svc:NAME the action is about")


def _linked_opt(p: argparse.ArgumentParser) -> None:
    p.add_argument("--related", help="the approved records note the request carries out")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx broker", description="the reference broker service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate", help="check a manifest, its handler digests, lanes and peers")
    v.add_argument("path")
    v.add_argument("--json", action="store_true")
    v.add_argument(
        "--decision-table",
        action="append",
        default=[],
        metavar="MANIFEST",
        help="also refuse the manifest where it is less strict than this decision table "
        "(e.g. workflows/broker.manifest.json): a tier, approval or grant it widens; repeatable",
    )
    v.add_argument(
        "--risk-policy",
        metavar="FILE",
        help="also check the actions' risk declarations against this policy "
        "(schemas/broker/risk_policy)",
    )
    v.add_argument(
        "--data-root",
        default=os.environ.get("HNX_BROKER_DATA_ROOT"),
        help="also show each lane directory's usage against its quota (warn at 80%%)",
    )
    v.add_argument(
        "--state",
        default=os.environ.get("HNX_BROKER_STATE"),
        help="with --data-root: the broker's state directory, read for a shared files lane's "
        "owner index (each actor's share); never written",
    )
    srv = sub.add_parser("serve", help="serve the broker on a Unix socket (peer-authenticated)")
    _service_opts(srv)
    srv.add_argument(
        "--socket", required=True, help="socket path, e.g. /run/hnx-broker/broker.sock"
    )
    srv.add_argument(
        "--socket-mode", default="600", help="octal socket mode (default 600; 660 with a group)"
    )
    srv.add_argument("--socket-group", help="group owning the socket (the agents' group)")
    srv.add_argument("--max-request-bytes", type=int, default=None)
    srv.add_argument("--timeout", type=float, default=None, help="seconds to read one request")
    srv.add_argument(
        "--notify-topic",
        help="page the approver (approval requests) and the operator (lane quotas) on this ntfy "
        "topic (visible in ps: prefer $HNX_BROKER_NOTIFY_TOPIC or --notify-topic-file); the "
        "endpoint is the notify capability (--registry, else HNX_ENDPOINT_NOTIFY)",
    )
    srv.add_argument("--notify-topic-file", help="read the ntfy topic from this file's first line")
    srv.add_argument(
        "--notify-ceiling",
        default=os.environ.get("HNX_BROKER_NOTIFY_CEILING"),
        type=ceiling_arg,
        metavar="LABEL",
        help="the channel's TLP ceiling (ADR-0033), required with a notify topic (or "
        "$HNX_BROKER_NOTIFY_CEILING) unless --registry's notify row declares tlp_ceiling, and "
        "refused when it disagrees with the row: a message labelled above it (one claiming no "
        "label is red) is replaced by a content-free withheld notice; red only for a channel "
        "only the operators read",
    )
    srv.add_argument(
        "--notify-token",
        default=os.environ.get("HNX_BROKER_NOTIFY_TOKEN"),
        metavar="secret:NAME",
        help="the ntfy access token, as a secret reference: its value is read at send time "
        "from the environment variable it names (secret:broker/ntfy-token -> "
        "HNX_SECRET_BROKER_NTFY_TOKEN), never from the command line",
    )
    srv.add_argument("--registry", help="services.yml: resolve the notify capability through it")
    srv.add_argument(
        "--handler-sockets",
        default=os.environ.get("HNX_BROKER_HANDLER_SOCKETS"),
        metavar="DIR",
        help="run every exec handler through its own unit's socket, DIR/<action>.sock, under that "
        "unit's user; never in this process (docs/broker.md 'Handlers and their users')",
    )
    srv.add_argument(
        "--notify-pairs-dir",
        default=os.environ.get("HNX_NOTIFY_PAIRS_DIR"),
        metavar="DIR",
        help="write the notify pairs this broker holds to DIR/broker/pairs.json for the module census "
        "(an existing directory; the census reads /var/lib/homelabnext/notify-pairs)",
    )
    rel = sub.add_parser("relay", help="publish the outbox to the event bus (at least once)")
    rel.add_argument("--state", default=os.environ.get("HNX_BROKER_STATE"))
    rel.add_argument(
        "--events-target",
        help="a target file binding the events capability (adapter, config; no URL, no secret)",
    )
    rel.add_argument("--stream", help="the standing JetStream stream")
    rel.add_argument("--subject-prefix", help="the stream's subject prefix")
    rel.add_argument("--once", action="store_true", help="publish what is pending, then exit")
    rel.add_argument(
        "--skip",
        metavar="EVENT_ID",
        action="append",
        help="mark this outbox event undeliverable (never published) and exit; repeatable "
        "(takes the relay lock: stop the relay first)",
    )
    rel.add_argument(
        "--since",
        help="first start only: outbox events from before the relay older than this ISO time "
        "are marked superseded, never published",
    )
    rel.add_argument(
        "--max-attempts",
        type=int,
        default=5,
        help="permanent refusals of one event before it is undeliverable (default 5)",
    )
    rel.add_argument(
        "--retain-days",
        type=float,
        default=30.0,
        help="keep delivered markers this long after the broker pruned the event (default 30)",
    )
    rel.add_argument("--batch", type=int, default=100, help="events per pass (default 100)")
    rel.add_argument("--idle", type=float, default=1.0, help="seconds between idle passes")
    rel.add_argument("--backoff-max", type=float, default=60.0, help="longest retry wait (s)")
    rel.add_argument("--stats-file", help="write the relay's stats here (a poll-file source)")
    hx = sub.add_parser(
        "handler-exec", help="a handler unit's shim: answer the broker's one request on stdin"
    )
    hx.add_argument("--doc", required=True, help="the handler document")
    hx.add_argument("--program", required=True, help="the pinned handler program")
    hx.add_argument("--broker-user", required=True, help="the only user answered")
    m = sub.add_parser("mcp", help="the agent-facing MCP tool server (stdio) for a broker socket")
    m.add_argument("--socket", default=os.environ.get("HNX_BROKER_SOCKET"))
    for name in _AGENT_CMDS:
        p = sub.add_parser(name, help=f"{name} (as the authenticated caller)")
        if name in ("call", "submit"):
            p.add_argument("action")
            _params_opts(p)
            _linked_opt(p)
        elif name != "actions":
            p.add_argument("request_id")
        p.add_argument("--as", dest="who", help="the actor, profile:NAME (dev identity only)")
    for name in ("approve", "deny"):
        p = sub.add_parser(name, help=f"{name} a request")
        p.add_argument("request_id")
        p.add_argument("--as", dest="who", required=True, help="the approver, issuer:subject")
        p.add_argument("--note")
    pend = sub.add_parser("pending", help="requests awaiting approval (--mine: your own pending)")
    pend.add_argument("--mine", action="store_true")
    pend.add_argument("--as", dest="who", help="with --mine and no socket: the actor (dev only)")
    a = sub.add_parser("audit", help="print audit records (oldest first)")
    for f in ("action", "caller", "outcome", "operation"):
        a.add_argument(f"--{f}")
    a.add_argument("--request", dest="request_id")
    a.add_argument("--tail", type=int, help="only the last N records")
    sub.add_parser("agents", help="the agent keys the broker serves (an operator, over --socket)")
    imp = sub.add_parser(
        "import-proposals", help="file a directory of vault-style proposals through the broker"
    )
    imp.add_argument("directory")
    imp.add_argument("--apply", action="store_true", help="file them (default: dry run)")
    imp.add_argument("--action", default="proposal.file", help="the records-inbox lane action")
    imp.add_argument("--default-risk", choices=("low", "medium", "high"))
    imp.add_argument("--default-rollback", help="rollback text for proposals that have none")
    imp.add_argument("--as", dest="who", help="the importing actor (dev identity only)")
    vault = sub.add_parser(
        "import-vault",
        help="bring a file vault's history into the records tree (offline, as the broker)",
    )
    vault.add_argument("directory")
    vault.add_argument("--map", required=True, help="agents:, holds: and the rest (docs/broker.md)")
    vault.add_argument("--apply", action="store_true", help="write it (default: dry run)")
    vault.add_argument(
        "--incremental", action="store_true", help="bring an earlier import up to the vault"
    )
    vault.add_argument(
        "--compare", action="store_true", help="only report where the vault and the tree differ"
    )
    vault.add_argument(
        "--accept-not-imported",
        type=int,
        metavar="N",
        help="with --apply: write although N items cannot be imported (the dry run's number)",
    )
    vault.add_argument(
        "--accept-hold",
        action="append",
        default=[],
        metavar="ID",
        help="with --apply: this hold may stay out (and what it holds); once per hold",
    )
    vault.add_argument("--default-risk", choices=("low", "medium", "high"))
    vault.add_argument("--default-rollback", help="rollback text for proposals that have none")
    vault.add_argument("--json", action="store_true", help="machine-readable output")
    _service_opts(vault)
    gate = sub.add_parser("gate", help="the risk gate (ADR-0054)")
    gates = gate.add_subparsers(dest="gate_cmd", required=True)
    em = gates.add_parser("emergency", help="the emergency switch: its file exists = on")
    em.add_argument("state", choices=("on", "off", "status"))
    em.add_argument("--file", required=True, help="the broker's risk_emergency_file")
    em.add_argument("--why", default="", help="written into the file by on")
    pol = gates.add_parser(
        "policy", help="whether a written policy may approve (ADR-0069); off beats the manifest"
    )
    pol.add_argument("state", choices=("on", "off", "status"))
    pol.add_argument(
        "--state",
        dest="state_dir",
        default=os.environ.get("HNX_BROKER_STATE"),
        help="the broker's state directory (HNX_BROKER_STATE)",
    )
    pol.add_argument("--why", default="", help="written into the file by off")
    rp = gates.add_parser(
        "replay", help="judge the audit trail's past requests under a policy (reads only)"
    )
    rp.add_argument(
        "--audit",
        required=True,
        help="a state directory, its audit/ directory, or a file of records (JSON array or lines)",
    )
    rp.add_argument("--policy", required=True)
    rp.add_argument("--since", help="only requests at or after this ISO date or time (UTC)")
    rp.add_argument(
        "--manifest", help="judge with this manifest's declarations instead of the recorded ones"
    )
    rp.add_argument("--json", action="store_true", help="machine-readable output")
    st = gates.add_parser(
        "status",
        help="is the gate in the way (wired, enforcing), judged from the audit trail's test "
        "actions, and the trail's counters",
    )
    st.add_argument("--audit", required=True, help="as for replay")
    st.add_argument("--emergency-file", help="also say whether the emergency switch is on")
    st.add_argument(
        "--check", choices=("wired", "enforcing"), help="exit 1 when this verdict is not yes"
    )
    st.add_argument("--json", action="store_true", help="machine-readable output")
    mt = gates.add_parser(
        "metrics", help="the same verdicts as a page for the host exporter's textfile collector"
    )
    mt.add_argument("--audit", required=True, help="as for replay")
    mt.add_argument("--out", help="an existing file to write it into (default: print it)")
    for p in (st, mt):
        p.add_argument(
            "--canary-caller",
            default=CANARY_CALLER,
            help="the profile that asks for the test actions (default: %(default)s)",
        )
    ev = gates.add_parser(
        "eval", help="what a risk policy says about one action (reads two files, changes nothing)"
    )
    ev.add_argument("action")
    ev.add_argument(
        "--policy", required=True, help="a risk policy file (schemas/broker/risk_policy)"
    )
    how = ev.add_mutually_exclusive_group()
    how.add_argument("--declarations", help="a file declaring each action's risk")
    how.add_argument(
        "--attributes",
        nargs=4,
        type=int,
        metavar=("REVERSIBILITY", "BLAST_RADIUS", "SENSITIVITY", "REACH"),
    )
    ev.add_argument("--target", help="svc:NAME the action is about")
    ev.add_argument("--recent", type=int, default=0, help="unapproved runs in the last hour")
    ev.add_argument("--lockdown", choices=("off", "on", "unknown"), default="off")
    ev.add_argument("--lane-write", action="store_true", help="a built-in lane write")
    ev.add_argument("--json", action="store_true", help="machine-readable output")
    for p in sub.choices.values():
        if p.prog.split()[-1] not in (
            "validate",
            "serve",
            "mcp",
            "relay",
            "handler-exec",
            "gate",
            "import-vault",
        ):
            _common(p)
    return ap


def _out(args, payload: Any, text: str) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True) if args.json else text)


def _table_problems(manifest: dict, tables: list[str]) -> list[str]:
    """:func:`homelabnext.broker.decision_table_problems` against each ``--decision-table``; a
    table that does not read, or fails the manifest schema, is a problem too."""
    from homelabnext.agent.schemas import schema_errors

    from . import decision_table_problems
    from .service import _parse_errors, _read_doc

    if not tables or schema_errors("broker", "manifest", manifest):
        return []
    out = []
    for rel in tables:
        try:
            table = _read_doc(Path(rel))
        except _parse_errors() as exc:
            out.append(f"decision table {rel}: cannot be read ({type(exc).__name__})")
            continue
        errs = schema_errors("broker", "manifest", table) if isinstance(table, dict) else ["$"]
        if errs:
            out.append(f"decision table {rel}: not a valid manifest ({errs[0]})")
            continue
        out += decision_table_problems(manifest, table, table_name=rel)
    return out


def _validate(args) -> int:
    path = Path(args.path)
    from .preconditions import exemption_lines, unmarked_line
    from .service import _parse_errors, _read_doc

    try:
        manifest = _read_doc(path)
    except _parse_errors() as exc:  # malformed YAML too: a usage error, never a traceback
        print(f"hnx broker validate: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    warnings: list[str] = []
    if not isinstance(manifest, dict):
        problems = [f"{path}: not a mapping"]
    else:
        _, problems = validate_manifest(manifest, path.parent)
        problems += _table_problems(manifest, args.decision_table)
        more, warnings = _risk_problems(manifest, args.risk_policy)
        problems += more
    exempt = []
    if not problems:
        exempt = exemption_lines(manifest)
        warnings += [line for line in [unmarked_line(manifest)] if line]
    rows = []
    if args.data_root and not problems:
        ledger = Path(args.state) / "lanes-ledger" if args.state else None
        rows = lane_usage(manifest, args.data_root, ledger=ledger)
        more, stops = _records_findings(manifest, args.data_root, args.state)
        problems += more
        warnings += stops
    if args.json:
        doc = {"manifest": str(path), "ok": not problems, "problems": problems}
        doc["warnings"] = warnings
        if exempt:
            doc["exemptions"] = exempt
        if args.data_root:
            doc["lane_usage"] = rows
        print(json.dumps(doc, indent=2))
    elif problems:
        print("\n".join(f"{path}: {p}" for p in problems))
    else:
        actions = len(manifest["actions"])
        print(f"{path}: ok ({actions} actions, {len(manifest.get('lanes', []))} lanes)")
        for line in exempt:
            print(f"{path}: {line}")
        for row in rows:
            print(_usage_line(row))
    if not args.json:
        for warning in warnings:
            print(f"{path}: warning: {warning}", file=sys.stderr)
    return 1 if problems else 0


def _records_findings(manifest: dict, data_root: str, state_dir) -> tuple[list[str], list[str]]:
    """(problems, warnings) of the records tree of a manifest with a ``records`` lane: it is the
    broker's alone (problem), and a file in it that holds everything is named (warning).  The
    broker's user is the state directory's owner when ``--state`` names it, else the caller."""
    roots = [ld["root"] for ld in manifest.get("lanes", []) if ld["kind"] == "records"]
    if not roots:
        return [], []
    from datetime import UTC, datetime

    from homelabnext.records.state import fold, read_tree

    from .records_state import stopping_files, tree_problem

    tree = Path(data_root, roots[0])
    if not os.path.lexists(tree):
        return [], []  # the broker makes it, mode 0700
    owner = Path(state_dir).stat().st_uid if state_dir else os.geteuid()
    problem = tree_problem(tree, owner)
    if problem:
        return [problem], []
    folded = fold(read_tree(tree), now=datetime.now(UTC))  # hermetic: allow the check's own time
    return [], [f"records: {line}" for line in stopping_files(folded)]


def _risk_problems(manifest: dict, policy_file: str | None) -> tuple[list[str], list[str]]:
    """:func:`homelabnext.broker.risk.risk_findings` for a schema-valid manifest; a policy that
    does not load is a problem."""
    from homelabnext.agent.schemas import schema_errors

    from . import risk

    problems: list[str] = []
    policy = None
    if policy_file:
        try:
            policy = risk.load_policy(Path(policy_file))
        except risk.PolicyError as exc:
            problems += [f"risk policy {policy_file}: {p}" for p in exc.problems]
    if schema_errors("broker", "manifest", manifest):
        return problems, []
    more, warnings = risk.risk_findings(manifest, policy)
    return problems + more, warnings


def lane_usage(
    manifest: dict[str, Any], data_root: str | os.PathLike[str], *, ledger: Any = None
) -> list[dict]:
    """Every lane directory's usage row (:func:`homelabnext.broker.lanes.usage`); a shared
    inbox's files are attributed to the manifest's granted profiles by name (the broker's own
    ``serve`` verifies each name's tag)."""
    from . import lanes

    actors = tuple(sorted({g["profile"] for g in manifest.get("grants", [])}))
    return [
        r
        for ld in manifest.get("lanes", [])
        for r in lanes.usage(lanes.Lane.from_doc(ld), data_root, actors=actors, ledger=ledger)
    ]


def _usage_line(row: dict[str, Any]) -> str:
    files = (
        f"{row['files']}/{row['max_files']}" if row["max_files"] is not None else str(row["files"])
    )
    line = (
        f"lane {row['lane']} {row['dir']}: {files} files, "
        f"{row['bytes']}/{row['max_total_bytes']} bytes ({row['used']:.0%} of its quota)"
    )
    lines = [line + ("  WARNING: over 80% of its quota" if row["warn"] else "")]
    for actor, share in (row.get("actors") or {}).items():
        files = f"{share['files']}/{row['max_files_per_actor']}"
        lines.append(
            f"  {actor}: {files} files, {share['bytes']}/{row['max_bytes_per_actor']} bytes "
            f"({share['used']:.0%} of its share)"
            + ("  WARNING: over 80% of its share" if share["warn"] else "")
        )
    return "\n".join(lines)


#: what serve's notifier may send: per agent, and over all agents together (a loose backstop)
NOTIFY_PER_AGENT_PER_HOUR = 20
NOTIFY_ALL_AGENTS_PER_HOUR = 60


def _notify_topic(args) -> str | None:
    """The topic from ``--notify-topic`` (visible in ``ps``), else ``$HNX_BROKER_NOTIFY_TOPIC``,
    else the first line of ``--notify-topic-file`` (or ``$HNX_BROKER_NOTIFY_TOPIC_FILE``): the
    file keeps a topic that anonymous readers could subscribe to out of the process list."""
    topic = getattr(args, "notify_topic", None) or os.environ.get("HNX_BROKER_NOTIFY_TOPIC")
    path = getattr(args, "notify_topic_file", None) or os.environ.get(
        "HNX_BROKER_NOTIFY_TOPIC_FILE"
    )
    if not topic and path:
        try:
            topic = Path(path).read_text(encoding="utf-8").strip().splitlines()[0].strip()
        except (OSError, IndexError, UnicodeDecodeError):
            raise ValueError(f"--notify-topic-file {path}: no topic can be read") from None
    return topic or None


def notifier_from_args(args) -> Any:
    """The ntfy notifier ``serve`` pages through, or None without a topic: state-diffed
    (``<state>/notify.json``), :data:`NOTIFY_PER_AGENT_PER_HOUR` sends an hour per agent and
    :data:`NOTIFY_ALL_AGENTS_PER_HOUR` over all of them.  The token is a ``secret:`` reference
    resolved at send time; a literal is refused, so no token ever sits in a unit file, a shell
    history or ``ps``.  The endpoint is resolved now, and a plaintext one refused when a token
    would cross it, so a misconfigured notifier stops ``serve`` instead of failing every send.  The
    channel's TLP ceiling is a declaration (``--notify-ceiling``): a topic without one stops
    ``serve`` too, never defaulting to the most permissive ceiling (ADR-0033 decision 6)."""
    topic = _notify_topic(args)
    if not topic:
        return None
    from homelabnext._http import check_plaintext
    from homelabnext.notify import CeilingSender, Notifier, NtfySender, RateLimit
    from homelabnext.notify.ceiling import channel_ceiling
    from homelabnext.registry.model import secret_env_name
    from homelabnext.state import StateStore

    ref = getattr(args, "notify_token", None)
    auth = None
    if ref:
        if not ref.startswith("secret:") or len(ref) <= len("secret:"):
            raise ValueError("--notify-token takes a secret reference (secret:NAME), not a token")
        var = secret_env_name(ref)
        if not os.environ.get(var, "").strip():
            raise ValueError(f"--notify-token {ref}: {var} is not set")

        def auth() -> str | None:
            value = os.environ.get(var, "").strip()
            return f"Bearer {value}" if value else None

    resolver = registry = None
    if getattr(args, "registry", None):
        from homelabnext.registry import load
        from homelabnext.registry.resolver import Resolver

        registry = load(args.registry)
        resolver = Resolver(registry)
    declared = getattr(args, "notify_ceiling", None)
    row = registry.by_capability("notify") if registry is not None else None
    if declared is None and getattr(row, "tlp_ceiling", None) is None:
        # ADR-0033 decision 6: a reader with no declared ceiling is refused
        raise ValueError(
            "a notify channel needs a declared TLP ceiling: the registry's notify row "
            "tlp_ceiling, or --notify-ceiling LABEL (or HNX_BROKER_NOTIFY_CEILING); red only for "
            "a channel only the operators read"
        )
    ceiling = channel_ceiling(declared, registry)
    sender = NtfySender(default_topic=topic, auth=auth, resolver=resolver)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", topic):
        raise ValueError("the ntfy topic is 1 to 64 letters, digits, '_' or '-'")
    try:
        base = sender.base_url()
    except Exception as exc:
        raise ValueError(f"notify endpoint: {exc}") from None
    if auth is not None:
        check_plaintext(base, credentials=True, allow_plaintext=False)
    store = StateStore(Path(args.state) / "notify.json")
    limit = RateLimit(
        max_sends=NOTIFY_PER_AGENT_PER_HOUR,
        window_s=3600.0,
        max_sends_all_scopes=NOTIFY_ALL_AGENTS_PER_HOUR,
    )
    return Notifier(
        CeilingSender(sender, ceiling), store, rate_limit=limit, record=pairs_record(args, "broker")
    )


def pairs_record(args, owner: str) -> Any:
    """The notify pairs record ``--notify-pairs-dir`` names (``<dir>/<owner>/pairs.json``), or None."""
    from homelabnext.notify.record import record_in

    return record_in(getattr(args, "notify_pairs_dir", None), owner)


def _service(args) -> BrokerService:
    if not args.manifest or not args.state:
        raise SystemExit(
            "hnx broker: --manifest and --state (or HNX_BROKER_MANIFEST and HNX_BROKER_STATE) are required"
        )
    manifest, docs = load_manifest(args.manifest)
    data_root = args.data_root or Path(args.state) / "lanes"
    return BrokerService(
        args.state,
        manifest,
        handler_docs=docs,
        base_dir=Path(args.manifest).parent,
        data_root=data_root,
        approvals_url=args.approvals_url,
        risk=RiskConfig(
            policy=getattr(args, "risk_policy", None) or None,
            mode=getattr(args, "risk_mode", None) or "off",
            emergency_file=getattr(args, "risk_emergency_file", None) or None,
        ),
        handler_sockets=getattr(args, "handler_sockets", None),
        fleet_stop_file=getattr(args, "fleet_stop_file", None) or None,
        # only the long-running server pages: a local CLI command (pending, approve, audit, ...)
        # with the topic exported beside HNX_BROKER_STATE must neither page nor fail on it
        notifier=notifier_from_args(args) if getattr(args, "cmd", None) == "serve" else None,
    )


def _params(args) -> dict[str, Any]:
    raw = args.params
    if args.params_file:
        raw = Path(args.params_file).read_text(encoding="utf-8")
    value = json.loads(raw) if raw else {}
    if not isinstance(value, dict):
        raise ValueError("params must be a JSON object")
    return value


class _Local:
    """The request commands against the state directory, with the asserted ``--as``."""

    def __init__(self, args) -> None:
        self.svc = _service(args)
        self.args = args

    def _dev_only(self, message: str) -> None:
        """Refuse an asserted identity unless the manifest sets ``dev_identity: true``."""
        if self.svc.manifest.get("dev_identity") is not True:
            raise _reasoned(message, "dev-identity-disabled")

    def _who(self) -> str:
        self._dev_only(
            "this manifest does not accept an asserted --as identity (dev_identity is not "
            "true); use --socket against a running broker"
        )
        if not self.args.who:
            raise ValueError("--as is required without --socket")
        return self.args.who

    def actions(self):
        who = self._who()
        return {"caller": who, "actions": self.svc.actions_for(who)}

    def call(self, action, params, target, related=None):
        return self.svc.call(self._who(), action, params, target=target, related=related)

    def submit(self, action, params, target, related=None):
        rid = self.svc.submit(self._who(), action, params, target=target, related=related)
        waiting = self.svc.state.get_request(rid)["verdict"] == "needs-approval"
        return {"request_id": rid, "state": "pending", "awaiting_approval": waiting}

    def status(self, rid):
        return self.svc.detail(self._who(), rid)

    def run(self, rid):
        return self.svc.run(self._who(), rid)

    def cancel(self, rid):
        self.svc.cancel(self._who(), rid)

    def decide(self, cmd, rid, who, note):
        self._dev_only(
            "this manifest does not accept an asserted approver; approvals come from an "
            "approval relay over the socket"
        )
        fn = self.svc.approve if cmd == "approve" else self.svc.deny
        return fn(rid, who, note=note)

    def pending(self, mine):
        return self.svc.pending_for(self._who()) if mine else self.svc.pending()

    def audit(self, **match):
        return self.svc.audit_documents(**match)

    def agents(self):
        return self.svc.served_agents()


class _Remote:
    """The request commands against a running broker; the broker knows who this process is."""

    def __init__(self, args) -> None:
        from .client import BrokerClient

        if getattr(args, "who", None) and args.cmd in (*_AGENT_CMDS, "pending", "import-proposals"):
            raise ValueError("--as is not accepted with --socket: the broker authenticates you")
        self.c = BrokerClient(args.socket)

    def actions(self):
        return self.c.actions()

    def call(self, action, params, target, related=None):
        return self.c.call(action, params, target=target, related=related)

    def submit(self, action, params, target, related=None):
        return self.c.submit(action, params, target=target, related=related)

    def status(self, rid):
        return self.c.status(rid)

    def run(self, rid):
        return self.c.run(rid)

    def cancel(self, rid):
        self.c.cancel(rid)

    def decide(self, cmd, rid, who, note):
        issuer, sep, subject = who.partition(":")
        if not sep:
            raise ValueError("--as is the approver, issuer:subject")
        fn = self.c.approve if cmd == "approve" else self.c.deny
        return fn(rid, issuer, subject, note=note)

    def pending(self, mine):
        return self.c.pending_for_me() if mine else self.c.pending()

    def audit(self, **match):
        return self.c.audit(tail=500, **match)

    def agents(self):
        return self.c.agents()


def _run(args) -> int:
    b = _Remote(args) if args.socket else _Local(args)
    if args.cmd == "actions":
        doc = b.actions()
        text = "\n".join(
            f"{r['action']}  {r['tier']}  {r['kind']}"
            + ("  [needs approval]" if r["needs_approval"] else "")
            for r in doc["actions"]
        )
        _out(args, doc, text or f"{doc['caller']} may do nothing")
    elif args.cmd == "call":
        result = b.call(args.action, _params(args), args.target, args.related)
        _out(args, {"result": result}, json.dumps(result, default=repr))
    elif args.cmd == "submit":
        doc = b.submit(args.action, _params(args), args.target, args.related)
        note = " (awaiting approval)" if doc["awaiting_approval"] else ""
        _out(args, doc, doc["request_id"] + note)
    elif args.cmd == "status":
        d = b.status(args.request_id)
        _out(args, d, f"{args.request_id}: {d['state']} ({d['request']['action']})")
    elif args.cmd == "run":
        result = b.run(args.request_id)
        _out(
            args,
            {"request_id": args.request_id, "result": result},
            json.dumps(result, default=repr),
        )
    elif args.cmd == "cancel":
        b.cancel(args.request_id)
        _out(
            args,
            {"request_id": args.request_id, "state": "cancelled"},
            f"{args.request_id}: cancelled",
        )
    elif args.cmd in ("approve", "deny"):
        doc = b.decide(args.cmd, args.request_id, args.who, args.note)
        _out(args, doc, f"{args.request_id}: {doc['decision']} ({doc['approval_id']})")
    elif args.cmd == "pending":
        rows = b.pending(args.mine)
        text = "\n".join(
            f"{r['request_id']}  {r.get('actor', '')}  {r['action']}  "
            + json.dumps(r.get("params", {}), sort_keys=True)
            + ("  [approved, not yet run]" if r["approved"] else "")
            + (
                f"  [approval {r['approval_state']}: approve again]"
                if r.get("approval_state") in ("expired", "consumed", "invalid")
                else ""
            )
            for r in rows
        )
        _out(args, rows, text or ("nothing pending" if args.mine else "nothing awaiting approval"))
    elif args.cmd == "agents":
        keys = b.agents()
        _out(args, {"agents": keys}, "\n".join(keys))
    else:  # audit
        match = {
            k: getattr(args, k) for k in ("action", "caller", "outcome", "operation", "request_id")
        }
        rows = b.audit(**match)
        if args.tail is not None:
            rows = rows[-args.tail :] if args.tail > 0 else []
        text = "\n".join(
            f"{r['at']}  {r['operation']:<7} {r['outcome']:<7} {r['caller']}  {r['action']}"
            + (f"  {r['reason']}" if r["reason"] else "")
            + (f"  {r['request_id']}" if r.get("request_id") else "")
            for r in rows
        )
        _out(args, rows, text or "no audit records")
    return 0


def _import(args) -> int:
    from . import importer

    rows = importer.read_dir(
        args.directory, default_risk=args.default_risk, default_rollback=args.default_rollback
    )
    if args.apply:
        b = _Remote(args) if args.socket else _Local(args)
        source = b.actions()["caller"]
        importer.apply(rows, lambda params: b.call(args.action, params, None), source)
    lines = []
    for r in rows:
        line = f"{r.outcome:<10} {r.source}"
        if r.params is not None and r.outcome == "mapped":
            line += f"  -> {r.params['note']['title']!r} (risk {r.params['note']['risk']})"
        if r.result:
            line += f"  {r.result}"
        if r.problem:
            line += f"  ({r.problem})"
        if r.unmapped:
            line += "  unmapped: " + ", ".join(r.unmapped)
        lines.append(line)
    mode = "applied" if args.apply else "dry run (use --apply to file)"
    lines.append(f"{len(rows)} files, {mode}")
    _out(args, {"apply": args.apply, "files": [r.as_dict() for r in rows]}, "\n".join(lines))
    bad = ("unmappable", "refused", "conflict", "not-attempted")
    return 1 if any(r.outcome in bad for r in rows) else 0


def _import_vault(args) -> int:
    from . import importer_vault

    defaults = {"risk": args.default_risk, "rollback": args.default_rollback}
    accepts = args.accept_not_imported is not None or args.accept_hold
    writes = args.apply or args.incremental or accepts
    if args.compare and writes:
        raise ValueError("--compare writes nothing: give it alone")
    result, report = importer_vault.run(
        _service(args),
        args.directory,
        args.map,
        apply=args.apply,
        defaults=defaults,
        incremental=args.incremental,
        accept_not_imported=args.accept_not_imported,
        accept_holds=tuple(args.accept_hold),
        comparing=args.compare,
    )
    if args.compare:
        lines = [f"stops the import: {why}" for why in result.vault.stops]
        lines += result.differences
        lines += result.scope
        lines.append(f"{len(result.differences)} differences; report {report}")
        _out(args, result.as_dict(), "\n".join(lines))
        return result.exit_code
    lines = [f"stops the import: {why}" for why in result.stops]
    lines += [
        f"not imported  {i.source}  ({i.reason})"
        for i in result.items
        if i.outcome == "not-imported"
    ]
    lines += [f"kept  {i.source}  ({i.reason})" for i in result.items if i.outcome == "kept"]
    if gone := [i.legacy_id for i in result.items if i.outcome == "gone"]:
        lines.append(f"gone from the vault, accepted before: {', '.join(gone)}")
    lines += [f"the tree would be wrong: {p}" for p in result.problems]
    lines += [result.refused] * bool(result.refused)
    lines += [
        f"an earlier run ({e['run']}) stopped after {e['written']} of {e['of']} items"
        + ("; this one finished it" if result.applied else "")
        for e in result.earlier
    ]
    for folder, counts in result.counts.items():
        said = ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "nothing"
        lines.append(f"{folder}: {result.found[folder]} found: {said}")
    lines += [f"{f}: the counts do not add up" for f in result.unaccounted]
    mode = "applied" if result.applied else "nothing written"
    if not result.applied and not args.apply:
        mode = "dry run, nothing written (use --apply)"
    lines.append(f"{mode}; report {report}")
    _out(args, result.as_dict(), "\n".join(lines))
    return result.exit_code


def _serve(args) -> int:
    from .server import DEFAULT_MAX_REQUEST_BYTES, DEFAULT_TIMEOUT_S, BrokerServer

    logging.basicConfig(level=logging.INFO, format="hnx-broker %(levelname)s %(message)s")
    try:
        mode = int(args.socket_mode, 8)
    except ValueError:
        raise ValueError("--socket-mode is an octal mode such as 660") from None
    svc = _service(args)
    log = logging.getLogger("homelabnext.broker.cli")
    for row in svc.lane_usage():
        (log.warning if row["warn"] else log.info)("%s", _usage_line(row))
    server = BrokerServer(
        svc,
        args.socket,
        mode=mode,
        group=args.socket_group,
        max_request_bytes=args.max_request_bytes or DEFAULT_MAX_REQUEST_BYTES,
        timeout_s=args.timeout or DEFAULT_TIMEOUT_S,
    )
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    server.start()
    try:
        stop.wait()
    finally:
        server.close()
    return 0


def events_connector(target: str, *, stream: str, subject_prefix: str) -> Any:
    """A zero-argument factory for the bus the target file's ``events`` binding names, on the
    standing ``stream`` / ``subject_prefix`` (never a scratch stream), which it never creates:
    the stream and its DLQ must be provisioned, each with a ``max_bytes`` limit (a relay with
    ``STREAM.CREATE`` could make an unbounded one; its bus user is granted lookups only)."""
    from dataclasses import replace

    from homelabnext.conform.target import load_target, make_factory

    binding = load_target(target).binding("events")
    if binding.builtin or not binding.adapter:
        raise ValueError(f"{target}: the events binding must name an adapter")
    config = {
        **binding.config,
        "scratch": False,
        "provision": False,
        "stream": stream,
        "subject_prefix": subject_prefix,
    }
    return make_factory(replace(binding, config=config))


def _relay(args) -> int:
    from .relay import OutboxRelay, RelayBusy, RelayFirstStart, RelayStore

    logging.basicConfig(level=logging.INFO, format="hnx-broker-relay %(levelname)s %(message)s")
    if not args.state:
        print("hnx broker relay: --state (or HNX_BROKER_STATE) is required", file=sys.stderr)
        return 2
    if args.skip:
        try:
            store = RelayStore(args.state)
            fd = store.lock()  # a running relay could publish the event while it is skipped
        except RelayBusy as exc:
            print(f"hnx broker relay: {exc}: stop the relay, --skip, start it", file=sys.stderr)
            return 2
        except Exception as exc:
            print(f"hnx broker relay: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        try:
            for eid in args.skip:
                done = store.skip(eid)
                print(f"hnx broker relay: {eid[:80]} {'skipped' if done else 'already done'}")
        except Exception as exc:
            print(f"hnx broker relay: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        finally:
            os.close(fd)
        return 0
    if not (args.events_target and args.stream and args.subject_prefix):
        print(
            "hnx broker relay: --events-target, --stream and --subject-prefix are required",
            file=sys.stderr,
        )
        return 2
    try:
        connect = events_connector(
            args.events_target, stream=args.stream, subject_prefix=args.subject_prefix
        )
        relay = OutboxRelay(
            args.state,
            connect,
            batch=args.batch,
            backoff_max_s=args.backoff_max,
            max_attempts=args.max_attempts,
            retain_s=args.retain_days * 86400.0,
            since=args.since,
            stats_file=args.stats_file,
        )
        relay.acquire()
    except (RelayBusy, RelayFirstStart) as exc:
        print(f"hnx broker relay: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # the target file, the adapter, the state directory
        print(f"hnx broker relay: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.once:
        try:
            published = relay.drain()
            left = relay.pending()
        finally:
            relay.close()
        print(f"hnx broker relay: published {published}, {left} pending")
        return 1 if left else 0
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    relay.run(stop, idle_s=args.idle)
    return 0


def _mcp(args) -> int:
    from homelabnext.mcp.server import sdk_missing

    from .client import BrokerClient
    from .mcp_tools import serve

    if not args.socket:
        print("hnx broker mcp: --socket (or HNX_BROKER_SOCKET) is required", file=sys.stderr)
        return 2
    if sdk_missing():
        print(
            "hnx broker mcp: the MCP SDK is not installed (pip install 'homelabnext[mcp]')",
            file=sys.stderr,
        )
        return 2
    serve(BrokerClient(args.socket))
    return 0


#: refusals of ``agents`` that mean this process is not one of the manifest's operators
_OPERATOR_HINTED = frozenset({"not-the-operator", "unknown-caller"})
_OPERATOR_HINT = (
    "hnx broker agents: only a peer the broker's manifest lists in operators (manifest 1.8) may"
    " ask; list this uid there, and in no other role"
)


def _gate_cli(args, clock: Callable[[], datetime]) -> int:
    """``hnx broker gate``: files only, no broker is asked.  2: an input that cannot be used."""
    if args.gate_cmd == "eval":
        return _gate_eval(args)
    from . import gate, risk

    try:
        if args.gate_cmd == "emergency":
            path = Path(args.file).absolute()
            if args.state == "on":
                changed = gate.emergency_on(path, args.why)
                print(f"emergency switch: on ({path})" + ("" if changed else ", already"))
            elif args.state == "off":
                changed = gate.emergency_off(path)
                print(f"emergency switch: off ({path})" + ("" if changed else ", already"))
            else:
                state = gate.emergency_state(path)
                word = {True: "on", False: "off", None: "unreadable (counts as on)"}[state]
                print(f"emergency switch: {word} ({path})")
            return 0
        if args.gate_cmd == "policy":
            return _gate_policy(args)
        now = clock()
        unread: list[str] = []
        if args.gate_cmd == "metrics":
            records = gate.read_audit(Path(args.audit), now - gate.VERDICT_WINDOW, unread)
            got = gate.verdict(records, now, caller=args.canary_caller, unread=unread)
            page = gate.metrics_text(got, now)
            if args.out:
                gate.write_metrics(Path(args.out), page)
            else:
                print(page, end="")
            return 0
        records = gate.read_audit(Path(args.audit), unread=unread)
        if args.gate_cmd == "status":
            doc = gate.counters(records)
            doc["verdict"] = gate.verdict(records, now, caller=args.canary_caller, unread=unread)
            if args.emergency_file:
                doc["emergency"] = gate.emergency_state(Path(args.emergency_file)) is not False
            text = f"{gate.verdict_text(doc['verdict'])}\n{gate.counters_text(doc)}"
            if "emergency" in doc:
                text += f"\nemergency {'on' if doc['emergency'] else 'off'}"
            _out(args, doc, text)
            return 1 if args.check and not doc["verdict"][args.check] else 0
        since = None
        if args.since:
            since = datetime.fromisoformat(args.since.replace("Z", "+00:00"))
            since = since if since.tzinfo else since.replace(tzinfo=UTC)
        manifest = None
        if args.manifest:
            manifest, _docs = load_manifest(args.manifest)
        doc = gate.replay(
            records, risk.load_policy(Path(args.policy)), since=since, manifest=manifest
        )
        _out(args, doc, gate.replay_text(doc))
        return 0
    except (ValueError, OSError, KeyError, ManifestError) as exc:
        print(f"hnx broker gate: {exc}", file=sys.stderr)
        return 2


def _gate_policy(args) -> int:
    """``gate policy``: the broker's own switch for policy approvals, a file in its state
    directory.  Raises ValueError or OSError for an input that cannot be used."""
    from . import gate
    from .common import POLICY_OFF_FILE
    from .fleet import read_switch

    if not args.state_dir:
        raise ValueError("--state (or HNX_BROKER_STATE) names the broker's state directory")
    root = Path(args.state_dir).absolute()
    if not root.is_dir():
        raise ValueError(f"{root} is not a directory")
    path = root / POLICY_OFF_FILE
    if args.state == "off":
        already = not gate.emergency_on(path, args.why)
    elif args.state == "on":
        already = not gate.emergency_off(path)
    else:
        already = False
    held = read_switch(path)
    word = f"off ({held})" if held else "on"
    print(f"policy approvals: {word} ({path})" + (", already" if already else ""))
    return 0


def _gate_eval(args) -> int:
    from . import risk

    try:
        policy = risk.load_policy(Path(args.policy))
        entry: dict[str, Any] = {"risk": None, "tier": None, "requires_approval": False}
        if args.declarations:
            entry = risk.load_declarations(Path(args.declarations)).get(args.action, entry)
        elif args.attributes:
            entry["risk"] = dict(zip(risk.ATTRIBUTES, args.attributes, strict=True))
        decision = risk.evaluate(
            policy,
            args.action,
            entry["risk"],
            target=args.target,
            recent_unapproved=args.recent,
            lockdown={"off": False, "on": True, "unknown": None}[args.lockdown],
            lane_write=args.lane_write,
            broker_tier=entry["tier"],
            requires_approval=entry["requires_approval"],
        )
    except ValueError as exc:  # PolicyError too
        print(f"hnx broker gate: {exc}", file=sys.stderr)
        return 2
    score = "-" if decision.score is None else decision.score
    note = " [shadow: nothing is held]" if decision.shadow else ""
    head = f"{decision.action}: {decision.tier} (score {score}){note}"
    _out(args, decision.to_dict(), "\n".join([head, *(f"  {r}" for r in decision.reasons)]))
    return 0


def main(
    argv: list[str] | None = None, *, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "validate":
        return _validate(args)
    if args.cmd == "mcp":
        return _mcp(args)
    if args.cmd == "relay":
        return _relay(args)
    if args.cmd == "handler-exec":
        from . import isolated

        return isolated.main(args.doc, args.program, args.broker_user)
    if args.cmd == "gate":
        return _gate_cli(args, clock)
    try:
        if args.cmd == "import-proposals":
            return _import(args)
        if args.cmd == "import-vault":
            return _import_vault(args)
        return _serve(args) if args.cmd == "serve" else _run(args)
    except ManifestError as exc:
        print(f"hnx broker: {exc}", file=sys.stderr)
        return 2
    except BrokerError as exc:
        reason = getattr(exc, "reason", "") or type(exc).__name__
        if getattr(args, "json", False):
            print(json.dumps({"error": reason, "message": str(exc)}, indent=2))
        print(f"hnx broker {args.cmd}: refused ({reason}): {exc}", file=sys.stderr)
        if args.cmd == "agents" and reason in _OPERATOR_HINTED:
            print(_OPERATOR_HINT, file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"hnx broker {args.cmd}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
