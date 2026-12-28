# SPDX-License-Identifier: Apache-2.0
"""``hnx agent compile|verify|pack|terms|keyring|lint|prompts|injection``.

``compile SPEC --library LIB [--policy POLICY] [--roles TABLE]``  compile a profile spec against a parts library.
``verify PROFILE --policy POLICY [--lock LOCK]``  check a compiled profile against the policy.
``pack MANIFEST --inputs FILE [--denylist FILE]`` assemble a context pack and print its hash.
    ``[--profile P --policy POLICY --lock LOCK --registry R [--runs-on HOST] [--broker M]]``
                                                  start a session: the profile, verified against
                                                  the policy and the lock, gives the pack its
                                                  access block (stable ``access``).
    ``[--root DIR] [--task-path P ...] [--task-text T | --task-file F] [--explain]``
                                                  with a profile that has ``include:`` rules, add
                                                  the linked knowledge from the graph of the
                                                  checkout at DIR (default ``.``); ``--explain``
                                                  prints what was included and excluded and why.
``terms [--check | --write] [PATH]``               the project's terms (the reserved ``terms``
                                                  section of every session pack): print them, or
                                                  check / regenerate PATH (default
                                                  ``docs/terms.md``).
``keyring build|check SOURCES``                   generate the keyring from its sources, or fail
                                                  when the committed one has drifted (M-12).
``run pack|show``                                 build and store the context pack of one run,
                                                  or read a stored one (ADR-0068;
                                                  ``hnx agent run pack --help``).
``lint [PATH ...]``                               readers cannot act (G-03) and actors act only
                                                  through the broker (G-13): every agent profile
                                                  and context manifest under PATH (default
                                                  ``.``), and every manifest against the
                                                  profiles it names (what ``start_session``
                                                  refuses); ``--rule R`` runs one of the three,
                                                  ``--policy P`` supplies each profile's
                                                  ``direct_mcp`` (without it no direct server).
``prompts lint [PATH ...]``                         G-01 template lint (default: shipped templates).
``prompts render TEMPLATE [--values FILE]``         render a template (default: its examples).
``injection run [--fake MODE | --role ROLE ...]``   G-02 injection eval; ``--check`` a golden.
``injection check-report REPORT``                   a stored report is current with 0 follows.
``memory dependents|retract|review|lift|purge|restamp``    the operator's retraction tools (ADR-0037
                                                  decision 12); ``hnx`` routes them to the
                                                  memory admin's own command, which this package
                                                  never imports.

Library file (YAML or JSON): ``{parts: {<logical id>: <path relative to the file>}}``.
Policy file: ``{ceilings: {<profile id>: {mcp, capabilities, tier, budgets, reads_untrusted,
data_tier, model_role}}}``, owned and reviewed separately from the specs (``data_tier`` and
``model_role`` are attested there: a profile must match, and only an attested ``local-only``
profile is granted a local-only MCP server).  Lock file: ``{profiles: {<profile id>: <digest>}}``.
Exit codes: 0 ok, 1 refused (missing part, ceiling, reader, broker or budget violation, an
invalid spec, policy, lock, manifest or inputs document; for ``lint``, a reader holding an acting
tool, a profile acting other than through the broker, a manifest that does not fit a profile it
names, or no profile found at all), 2 a usage
error or a spec, library, policy, lock, manifest, inputs, profile or broker file that cannot be
read or parsed, 3 (``pack`` only) the pack was assembled but is ``deferred``.  ``prompts lint``
and ``injection`` exit 1 on any problem,
instruction-follow, error or stale report.  ``--classes FILE`` replaces the packaged
capability-class table (``homelabnext/agent/tool_classes.yml``) for ``compile``, ``verify`` and
``lint``; its ``mcp`` section is always the MCP catalog's (a table with its own is refused).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from homelabnext.ids import MappingResolver
from homelabnext.registry import RegistryError

from .access import start_session
from .compiler import (
    CeilingPolicy,
    PartsLibrary,
    UnverifiedProfile,
    compile_profile,
    lock_from_mapping,
    verified_profile,
    verify_profile,
)
from .errors import AgentError
from .pack import assemble_pack
from .prompts_cli import add_injection_parser, add_prompts_parser, run_injection, run_prompts
from .readers import RULES, ToolClasses, lint_paths
from .schemas import schema_errors


def _clock_arg(value: str) -> Callable[[], datetime]:
    """``--now``: an RFC 3339 time with an offset, as the zero-argument clock ``assemble_pack``
    takes."""
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError("expected an RFC 3339 time with an offset") from None
    if t.tzinfo is None:
        raise argparse.ArgumentTypeError("expected an RFC 3339 time with an offset")
    return lambda: t


class _Unreadable(Exception):
    """An input document cannot be read or parsed: bad input, exit 2 (docs/interfaces.md)."""


def _load(path: str) -> Any:
    import yaml

    try:
        text = Path(path).read_text(encoding="utf-8")
        if path.endswith(".json"):
            return json.loads(text)
        return yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError) as exc:
        raise _Unreadable(f"cannot read {path}: {exc}") from None


def _library(path: str) -> PartsLibrary:
    base = Path(path).resolve().parent
    doc = _load(path)
    mapping = (doc or {}).get("parts")
    if not isinstance(mapping, dict) or not mapping:
        raise AgentError(f"{path}: expected a non-empty 'parts' mapping of logical id -> path")

    def read(locator: str) -> str:
        target = (base / locator).resolve()
        if base not in target.parents:
            raise AgentError(f"part path {locator!r} escapes the library directory")
        return target.read_text(encoding="utf-8")

    return PartsLibrary(MappingResolver("parts", mapping), read)


def _policy(path: str) -> CeilingPolicy:
    return CeilingPolicy.from_mapping(_load(path) or {}, source=path)


def _roles(path: str | None) -> dict[str, Any] | None:
    if path is None:
        return None
    doc = _load(path)
    roles = doc.get("roles") if isinstance(doc, dict) else None
    if not isinstance(roles, dict):
        raise _Unreadable(f"{path} is not a model role table (no 'roles' mapping)")
    return roles


def _lock(path: str) -> dict[str, str]:
    return lock_from_mapping(_load(path), source=path)


def _reindex(
    args: argparse.Namespace, profile: dict, policy: CeilingPolicy | None, classes: Any
) -> None:
    """After a recompile: the index file for the new digest, only when the profile verifies
    against the policy and the reviewed lock; else the old file is removed."""
    from .memory import FileBackend, MemoryStore
    from .memory_index import IndexFiles

    if not (args.index_state and args.index_deny and policy and args.lock):
        raise AgentError("--index-dir needs --index-state, --index-deny, --policy and --lock")
    files = IndexFiles(args.index_dir)
    try:
        verified = verified_profile(profile, policy=policy, lock=_lock(args.lock), classes=classes)
    except UnverifiedProfile:
        files.remove(profile["id"])
        print(
            f"hnx agent compile: {profile['id']} is not reviewed yet (the lock): no memory "
            "index until `hnx agent memory index render`",
            file=sys.stderr,
        )
        return
    backend = FileBackend(args.index_state, deny_path=args.index_deny, quarantine=False)
    files.renew(verified, MemoryStore(backend))


def _emit(doc: dict, out: str | None) -> None:
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _keyring(action: str, sources: str, classes: ToolClasses | None) -> int:
    from .keyring import build_from_sources, drift

    text, out = build_from_sources(sources, classes)
    if action == "build":
        out.write_text(text, encoding="utf-8")
        print(f"hnx agent keyring: wrote {out}", file=sys.stderr)
        return 0
    problems = drift(text, out.read_text(encoding="utf-8") if out.is_file() else None)
    for prob in problems:
        print(f"hnx agent keyring check: {out}: {prob}", file=sys.stderr)
    if problems:
        print(f"rebuild it: hnx agent keyring build {sources}", file=sys.stderr)
        return 1
    print(f"hnx agent keyring check: {out} matches its sources", file=sys.stderr)
    return 0


def _terms(args: argparse.Namespace) -> int:
    from . import terms

    if not (args.check or args.write):
        sys.stdout.write(terms.terms_text())
        return 0
    path = Path(args.path)
    if args.write:
        path.write_text(terms.render_doc(), encoding="utf-8")
        print(f"hnx agent terms: wrote {path}", file=sys.stderr)
        return 0
    problems = terms.check_doc(path)
    for prob in problems:
        print(f"hnx agent terms check: {prob}", file=sys.stderr)
    return 1 if problems else 0


def _knowledge(profile: Any, args: argparse.Namespace) -> Any:
    """The profile's knowledge selection over a fresh graph of ``--root``."""
    from homelabnext.graph import build

    from .knowledge import select_knowledge

    text = args.task_text
    if args.task_file:
        text = (text + "\n" if text else "") + Path(args.task_file).read_text(encoding="utf-8")
    graph, _ = build(args.root)
    return select_knowledge(profile, graph, args.root, task_paths=args.task_path, task_text=text)


def main(argv: list[str]) -> int:
    if argv[:1] == ["run"]:
        from .run_pack import main as run_main

        return run_main(argv[1:])
    ap = argparse.ArgumentParser(prog="hnx agent", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compile", help="compile a profile spec")
    c.add_argument("spec")
    c.add_argument("--library", required=True)
    c.add_argument("--out")
    c.add_argument(
        "--roles", help="model role table (needed for memory_consolidation above a cloud ceiling)"
    )
    c.add_argument(
        "--policy", help="ceiling policy file (without it the spec's own ceiling is used)"
    )
    c.add_argument("--lock", help="reviewed digests, for --index-dir")
    for name in ("--index-dir", "--index-state", "--index-deny"):
        c.add_argument(name, help="with the others: re-render the profile's memory index")
    v = sub.add_parser("verify", help="check a compiled profile against a ceiling policy")
    v.add_argument("profile")
    v.add_argument("--policy", required=True)
    v.add_argument("--lock", help="reviewed digests: {profiles: {<profile id>: <digest>}}")
    for sp in (c, v):
        sp.add_argument("--classes", help="capability-class table (default: the packaged one)")
    li = sub.add_parser(
        "lint",
        help="readers cannot act, actors act via the broker: lint every profile and manifest",
    )
    li.add_argument("paths", nargs="*", default=["."])
    li.add_argument("--classes", help="capability-class table (default: the packaged one)")
    li.add_argument(
        "--rule",
        choices=RULES,
        action="append",
        help="run only this rule (repeatable; default all)",
    )
    li.add_argument(
        "--policy", help="ceiling policy whose direct_mcp entries allow acts_via: direct servers"
    )
    p = sub.add_parser("pack", help="assemble a context pack")
    p.add_argument("manifest")
    p.add_argument("--inputs", required=True)
    p.add_argument("--out", help="write the pack JSON here (default: stdout)")
    p.add_argument(
        "--denylist", help="deny-list file (one term or re:<regex> per line) redacted from input"
    )
    p.add_argument("--profile", help="compiled profile: start a session with its access block")
    p.add_argument("--policy", help="ceiling policy the --profile is verified against")
    p.add_argument("--lock", help="reviewed digests the --profile is verified against")
    p.add_argument("--registry", help="service registry (with --profile)")
    p.add_argument(
        "--runs-on",
        help="registry host the agent runs on (default: the one host with role agent-runtime)",
    )
    p.add_argument("--broker", help="broker manifest, to list the profile's broker actions")
    p.add_argument("--root", default=".", help="checkout whose graph feeds include: rules")
    p.add_argument("--task-path", action="append", default=[], help="file the task edits")
    p.add_argument("--task-text", default="", help="task text (seeds for from: task)")
    p.add_argument("--task-file", help="read the task text from this file")
    p.add_argument(
        "--explain",
        action="store_true",
        help="print the included and excluded knowledge and why (the pack goes to --out only)",
    )
    p.add_argument(
        "--now",
        type=_clock_arg,
        help="RFC 3339 time with an offset to age pre-gate outputs against, to reproduce a "
        "recorded pack (default: the current time; a pre-gate output older than its gate's "
        "max_age_s defers the pack, exit 3)",
    )
    t = sub.add_parser("terms", help="the project's terms: print, or check/write docs/terms.md")
    mode = t.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when PATH has drifted")
    mode.add_argument("--write", action="store_true", help="regenerate PATH")
    t.add_argument("path", nargs="?", default="docs/terms.md")
    k = sub.add_parser("keyring", help="generate the keyring from its sources, or check drift")
    k.add_argument("action", choices=("build", "check"))
    k.add_argument("sources", help="sources file: {registry, profiles, policy, lock, broker, out}")
    k.add_argument("--classes", help="capability-class table (default: the packaged one)")
    add_prompts_parser(sub)
    add_injection_parser(sub)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "prompts":
            return run_prompts(args)
        if args.cmd == "injection":
            return run_injection(args)
        classes = ToolClasses.load(args.classes) if getattr(args, "classes", None) else None
        if args.cmd == "lint":
            notes: list[tuple[str, str]] = []
            rules = tuple(args.rule or RULES)
            policy = _policy(args.policy) if args.policy else None
            if policy is not None:
                notes += [(str(args.policy), n) for n in policy.direct_notes(classes)]
                notes += [(str(args.policy), n) for n in policy.tlp_notes()]
            by_rule: dict[str, list[tuple[str, str]]] = {}
            problems, counts = lint_paths(
                args.paths, classes, notes, policy=policy, rules=rules, by_rule=by_rule
            )
            judged = {x for got in by_rule.values() for x in got}
            for where, prob in problems:  # a file that is not there or does not parse
                if (where, prob) not in judged:
                    print(f"hnx agent lint: {where}: {prob}", file=sys.stderr)
            for rule in rules:  # each rule's own problems and count
                got = by_rule.get(rule, [])
                for where, prob in got:
                    print(f"hnx agent lint: {where}: {prob}", file=sys.stderr)
                print(
                    f"hnx agent lint: {rule}: {counts['profile']} profile(s), "
                    f"{counts['manifest']} manifest(s), {len(got)} problem(s)",
                    file=sys.stderr,
                )
            for where, note in notes:
                print(f"hnx agent lint: note: {where}: {note}", file=sys.stderr)
            print(
                f"hnx agent lint: {counts['profile']} profile(s), {counts['manifest']} "
                f"manifest(s), {len(problems)} problem(s)",
                file=sys.stderr,
            )
            if not counts["profile"]:
                print("hnx agent lint: no agent profile found (wrong path?)", file=sys.stderr)
                return 1
            return 1 if problems else 0
        if args.cmd == "terms":
            return _terms(args)
        if args.cmd == "keyring":
            return _keyring(args.action, args.sources, classes)
        if args.cmd == "compile":
            policy = _policy(args.policy) if args.policy else None
            if policy is None:
                print(
                    "hnx agent compile: no --policy; the ceiling comes from the spec itself",
                    file=sys.stderr,
                )
            for note in policy.tlp_notes() if policy is not None else ():
                print(f"hnx agent compile: note: {args.policy}: {note}", file=sys.stderr)
            profile = compile_profile(
                _load(args.spec),
                _library(args.library),
                policy=policy,
                classes=classes,
                roles=_roles(args.roles),
            )
            _emit(profile, args.out)
            print(f"compiled {profile['id']} {profile['digest']}", file=sys.stderr)
            if args.index_dir:
                _reindex(args, profile, policy, classes)
            return 0
        if args.cmd == "verify":
            lock = _lock(args.lock) if args.lock else None
            problems = verify_profile(
                _load(args.profile), policy=_policy(args.policy), lock=lock, classes=classes
            )
            for prob in problems:
                print(f"hnx agent verify: {prob}", file=sys.stderr)
            return 1 if problems else 0
        manifest = _load(args.manifest)
        errs = schema_errors("agent", "context_manifest", manifest)
        if errs:
            print("hnx agent pack: manifest invalid:\n  " + "\n  ".join(errs), file=sys.stderr)
            return 1
        deny = None
        if args.denylist:
            deny = Path(args.denylist).read_text(encoding="utf-8").splitlines()
        pack_inputs = _load(args.inputs) or {}
        if isinstance(pack_inputs, dict) and "items" in pack_inputs:
            # an input item's uid must be resolved by a records or lake reader (ADR-0037
            # decision 7), which this command does not run
            raise AgentError(
                "input items need a records/lake reader to resolve their uids; "
                "not supported from the CLI (drop 'items' from the inputs file)"
            )
        if args.profile or args.registry:
            if not (args.profile and args.registry):
                raise AgentError("--profile and --registry go together")
            if not (args.policy and args.lock):
                raise AgentError(
                    "--profile needs --policy and --lock: a session starts only from a profile "
                    "verified against the ceiling policy and the reviewed digests"
                )
            from homelabnext.registry import load as load_registry

            profile = verified_profile(
                _load(args.profile) or {},
                policy=_policy(args.policy),
                lock=_lock(args.lock),
                classes=classes,
            )
            knowledge = None
            if profile.get("include") or args.explain:
                from .knowledge import explain

                knowledge = _knowledge(profile, args)
                if args.explain:
                    sys.stdout.write(explain(knowledge))
            pack, digest = start_session(
                manifest,
                pack_inputs,
                profile,
                load_registry(args.registry),
                runs_on=args.runs_on,
                broker=_load(args.broker) if args.broker else None,
                denylist=deny,
                knowledge=knowledge,
                now=args.now,
            )
        else:
            if args.explain:
                raise AgentError("--explain needs --profile and --registry")
            if args.policy or args.lock:
                raise AgentError("--policy and --lock go with --profile")
            pack, digest = assemble_pack(manifest, pack_inputs, denylist=deny, now=args.now)
        if args.out or not args.explain:
            _emit({"hash": digest, "pack": pack}, args.out)
        print(f"pack {digest} status={pack['status']}", file=sys.stderr)
        for r in pack["deferred_reasons"]:
            print(f"deferred: {r}", file=sys.stderr)
        return 0 if pack["status"] == "ready" else 3
    except _Unreadable as exc:
        print(f"hnx agent {args.cmd}: {exc}", file=sys.stderr)
        return 2
    except (AgentError, OSError, ValueError, RegistryError) as exc:
        print(f"hnx agent {args.cmd}: {exc}", file=sys.stderr)
        return 1
