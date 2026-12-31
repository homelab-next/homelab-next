# SPDX-License-Identifier: Apache-2.0
"""``hnx`` command line: validate, resolve, bindings, generate, check.

Exit codes: 0 ok, 1 an invalid registry, an unresolvable capability or drift, 2 usage error or a
registry file that cannot be read or parsed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from homelabnext.generators import (
    GENERATORS,
    GeneratorRefusal,
    check_tree,
    flatten,
    generate,
    write_tree,
)
from homelabnext.generators.core import owned_dirs
from homelabnext.registry.model import RegistryError, RegistryUnreadable, load
from homelabnext.registry.resolver import ResolutionError, Resolver


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    ap = argparse.ArgumentParser(
        prog="hnx registry", description="HomelabNext service registry tools"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("validate", "list-generators"):
        p = sub.add_parser(name)
        if name == "validate":
            p.add_argument("registry")
    p = sub.add_parser(
        "resolve", help="resolve one capability using the registry, DNS and hosts file"
    )
    p.add_argument("registry")
    p.add_argument("capability")
    p.add_argument(
        "--row",
        action="store_true",
        help="resolve an eval or retiring row by its row name (ADR-0039), not a capability",
    )
    p = sub.add_parser(
        "bindings",
        help="refuse a binding to a non-primary row (ADR-0039 decision 3): upstreams, role "
        "bindings, pack targets and event sources, requires through the selection",
    )
    p.add_argument("registry")
    p.add_argument("--roles", action="append", default=[], help="a model-role table (repeatable)")
    p.add_argument(
        "--eval-report",
        action="append",
        default=[],
        help="an evaluation report whose canary bindings may name an eval row (repeatable); "
        "with --base or --ci-base also read from that commit, as the swap gate reads it",
    )
    which = p.add_mutually_exclusive_group()
    which.add_argument("--base", help="also read --eval-report from this commit")
    which.add_argument(
        "--ci-base",
        action="store_true",
        help="also read --eval-report from the base CI compares with",
    )
    p.add_argument(
        "--root",
        help="the checkout the inputs belong to (default: the working directory): "
        "--eval-report is relative to it, and a gateway spec's role table must stay inside it "
        "(by default, inside the working directory when the spec is in it, else the spec's)",
    )
    p.add_argument(
        "--packs", action="append", default=[], help="a workflow pack or a directory of packs"
    )
    p.add_argument(
        "--deployed",
        help="a workflow deploy manifest (workflows/deploy.yml): check only the --packs it pins",
    )
    p.add_argument(
        "--target", action="append", default=[], help="a conformance target file (repeatable)"
    )
    p.add_argument(
        "--reference-examples",
        action="store_true",
        help="this repository's reference examples (make check only): a pack may name a "
        "capability bindings.UNPLACED declares for it; never for a lab",
    )
    p.add_argument(
        "--gateway",
        action="append",
        default=[],
        help="an LLM gateway spec: its backends and role table against the registry (repeatable)",
    )
    p.add_argument("--site", help="a site selection: its modules' requires (with --modules)")
    p.add_argument(
        "--modules",
        action="append",
        default=[],
        help="a directory of module manifests the selection names (repeatable)",
    )
    p = sub.add_parser(
        "consumers",
        help="list every line of the checkout that names a svc: id, by kind; exit 1 while any "
        "remain (an old id is dropped only when none do, ADR-0026 decision 16). During an "
        "overlap it also lists the overlap's own deliberate lines (the id's declaration, the "
        "constant that keeps it, the example kept to show it), which go in the change that ends "
        "the overlap. Run it over the overlay too (--root <overlay checkout>): a lab's dashboards, "
        "rules and packs consume the id there",
    )
    p.add_argument("svc_id", help="the id, e.g. svc:llm-orchestrator")
    p.add_argument("--root", default=".", help="the git checkout to read")
    p = sub.add_parser(
        "standing",
        help="list the non-primary rows and their until dates; --overdue fails on one past its "
        "date (ADR-0039 decision 8, checklist X-12)",
    )
    p.add_argument("registry")
    p.add_argument("--overdue", action="store_true", help="only rows past their until; exit 1")
    p.add_argument("--today", help="judge against this date (YYYY-MM-DD; default HNX_TODAY)")
    p.add_argument("--json", action="store_true", help="print the rows as JSON")
    for name in ("generate", "check"):
        p = sub.add_parser(
            name,
            help="render generators into a tree"
            if name == "generate"
            else "fail on drift between registry and tree",
        )
        p.add_argument("registry")
        p.add_argument("out_dir")
        p.add_argument("--only", action="append", default=None, help="generator name (repeatable)")
        p.add_argument(
            "--edge-host",
            action="append",
            default=None,
            metavar="HOST",
            help="a registry host of this deployment (repeatable): the edge generator renders "
            "only the public rows on these hosts and refuses any dial outside them; the IdP realm "
            "renders only auth=idp clients on these hosts (default: each generator's usual output)",
        )
        p.add_argument(
            "--node-exporter-port",
            type=int,
            default=None,
            metavar="PORT",
            help="the metrics generator also renders a host-metrics target list: every registry "
            "host on PORT, less the hosts named by --node-exporter-exclude",
        )
        p.add_argument(
            "--node-exporter-exclude",
            action="append",
            default=None,
            metavar="HOST",
            help="a registry host with no host-metrics exporter (repeatable); needs "
            "--node-exporter-port",
        )
        p.add_argument(
            "--scrape-exclude",
            action="append",
            default=None,
            metavar="ROW",
            help="a service row with a metrics block that gets no scrape job (repeatable)",
        )
        p.add_argument(
            "--probe-targets",
            action="store_true",
            help="the metrics generator also renders the HTTP(S) probe target list: every row "
            "published at the edge or declaring an http health endpoint, less --probe-exclude",
        )
        p.add_argument(
            "--probe-exclude",
            action="append",
            default=None,
            metavar="SERVICE",
            help="a service row not to probe (repeatable); needs --probe-targets",
        )
        p.add_argument(
            "--reserved-username",
            action="append",
            default=None,
            metavar="NAME",
            help="a username the IdP realm must refuse (repeatable), beside the built-in ones "
            "(the Stage 4 proof approver): the idp_realm generator renders a user-profile "
            "validator refusing each, and lists them for the IdP module's health hook",
        )
        p.add_argument(
            "--machine-client",
            action="append",
            default=None,
            metavar="NAME=AUDIENCE",
            help="an account for a program in the IdP realm (repeatable): the idp_realm generator "
            "renders a client that signs in with its own secret (client_credentials, no browser) "
            "and whose access token carries AUDIENCE; its secret is idp/clients/NAME",
        )
        p.add_argument(
            "--module-row",
            action="append",
            default=None,
            metavar="ROW=MODULE",
            help="a registry row a module contributes (repeatable): the idp_realm and dns_zone "
            "generators label that row's client and records with the module's id; other rows "
            "are hnx:site",
        )
        p.add_argument(
            "--mfa-exempt-group",
            default=None,
            metavar="GROUP",
            help="the IdP realm's one passkey exemption: the members of this group sign in with "
            "a password alone, every other user still needs the passkey (default: no exemption)",
        )
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0) if exc.code != 0 else 0
    if args.cmd == "consumers":
        return _consumers(args, out, err)
    if args.cmd == "list-generators":
        for n in _names():
            print(n, file=out)
        return 0
    try:
        reg = load(args.registry)
    except RegistryUnreadable as exc:
        print(f"hnx: {exc}", file=err)
        return 2
    except RegistryError as exc:
        print(f"hnx: {exc}", file=err)
        return 1
    if args.cmd == "validate":
        print(
            f"ok: {len(reg.services)} services, {len(reg.non_primary)} non-primary, "
            f"{len(reg.hosts)} hosts, sha256:{reg.digest[:16]}",
            file=out,
        )
        # every PKCE exemption (2.15) is listed on each validate, so none is ever silent
        for s in sorted(reg.services.values(), key=lambda s: s.name):
            if not s.oidc_pkce:
                print(f"note: pkce exemption: {s.name} (oidc.pkce false): {s.oidc_why}", file=out)
        return 0
    if args.cmd == "bindings":
        return _bindings(args, reg, out, err)
    if args.cmd == "standing":
        from homelabnext.registry import standing

        try:
            on = standing.today(_date(args.today) if args.today else None)
        except ValueError as exc:
            print(f"hnx: {exc}", file=err)
            return 2
        return standing.run(reg, on, overdue_only=args.overdue, as_json=args.json, out=out, err=err)
    if args.cmd == "resolve":
        try:
            res = Resolver(reg)
            ep = res.resolve_row(args.capability) if args.row else res.resolve(args.capability)
            print(ep.url, file=out)
            return 0
        except ResolutionError as exc:
            print(f"hnx: {exc}", file=err)
            return 1
    if args.node_exporter_exclude and args.node_exporter_port is None:
        print("hnx: --node-exporter-exclude needs --node-exporter-port", file=err)
        return 2
    if args.probe_exclude and not args.probe_targets:
        print("hnx: --probe-exclude needs --probe-targets", file=err)
        return 2
    module_rows: dict[str, str] | None = None
    if args.module_row:
        module_rows = dict(m.split("=", 1) for m in args.module_row if "=" in m)
        if len(module_rows) != len(args.module_row):
            print("hnx: --module-row is ROW=MODULE, each row once", file=err)
            return 2
    machine_clients: dict[str, str] | None = None
    if args.machine_client:
        machine_clients = dict(m.split("=", 1) for m in args.machine_client if "=" in m)
        if len(machine_clients) != len(args.machine_client):
            print("hnx: --machine-client is NAME=AUDIENCE, each name once", file=err)
            return 2
    probe_targets = {"exclude": args.probe_exclude or []} if args.probe_targets else None
    node_targets = (
        None
        if args.node_exporter_port is None
        else {"port": args.node_exporter_port, "exclude": args.node_exporter_exclude or []}
    )
    try:
        files = flatten(
            generate(
                reg,
                args.only,
                {
                    "edge_hosts": args.edge_host,
                    "reserved_usernames": args.reserved_username,
                    "mfa_exempt_group": args.mfa_exempt_group,
                    "module_rows": module_rows,
                    "machine_clients": machine_clients,
                    "node_targets": node_targets,
                    "probe_targets": probe_targets,
                    "scrape_exclude": args.scrape_exclude,
                },
            )
        )
    except KeyError as exc:
        print(f"hnx: {exc.args[0]}", file=err)
        return 2
    except GeneratorRefusal as exc:
        # a generator refusing this registry (an edge site with no login, a realm asked for by
        # name with no idp row of its format): the registry cannot be rendered as it is
        print(f"hnx: {exc}", file=err)
        return 1
    if args.cmd == "generate":
        res = write_tree(
            Path(args.out_dir), files, prune=args.only is None, dirs=owned_dirs(args.only)
        )
        print(
            f"written={len(res.written)} unchanged={len(res.unchanged)} pruned={len(res.pruned)}",
            file=out,
        )
        return 0
    problems = check_tree(Path(args.out_dir), files, owned_dirs(args.only))
    for p in problems:
        print(p, file=err)
    return 1 if problems else 0


def _consumers(args: argparse.Namespace, out, err) -> int:
    """``hnx registry consumers``: 0 when nothing names the id, 1 when something does (each
    listed), 2 when the checkout cannot be read."""
    from homelabnext.registry import bindings as bd

    try:
        found = bd.consumers(Path(args.root), args.svc_id)
    except bd.BindingsInputError as exc:
        print(f"hnx registry consumers: {exc}", file=err)
        return 2
    for c in found:
        print(f"{c.kind}\t{c.path}:{c.line}", file=out)
    declared = [d for d in bd.PLATFORM_SOURCES if f"svc:{d.name}" == args.svc_id]
    note = f"; declared platform source ({declared[0].why})" if declared else ""
    kinds = sorted({c.kind for c in found})
    print(
        f"consumers: {len(found)} line(s) name {args.svc_id} in {len({c.path for c in found})} "
        f"file(s){' (' + ', '.join(kinds) + ')' if kinds else ''}{note}",
        file=out,
    )
    return 1 if found else 0


def _bindings(args: argparse.Namespace, reg, out, err) -> int:
    """``hnx registry bindings``: exit 0 when every binding reaches a primary, 1 when one does
    not, 2 when an input cannot be read (:mod:`homelabnext.registry.bindings`)."""
    from homelabnext.registry import bindings as bd

    try:
        if bool(args.site) != bool(args.modules):
            raise bd.BindingsInputError("--site and --modules go together")
        tables = bd.load_role_tables(args.roles)
        reports = bd.load_eval_reports(args.eval_report, root=args.root or ".", base=_base(args))
        packs = bd.load_packs(args.packs, args.deployed)
        targets = bd.load_targets(args.target)
        gateways = bd.load_gateways(args.gateway)
        site = mods = None
        if args.site:
            site, mods = bd.load_selection(args.site, args.modules)
        rep = bd.check(
            reg,
            tables=tables,
            reports=reports,
            packs=packs,
            targets=targets,
            gateways=gateways,
            site=site,
            mods=mods,
            reference_examples=args.reference_examples,
            root=args.root,
        )
    except bd.BindingsInputError as exc:
        print(f"hnx registry bindings: {exc}", file=err)
        return 2
    for n in rep.notes:
        print(f"note: {n}", file=out)
    for p in rep.problems:
        print(p, file=err)
    print(
        f"bindings: {len(rep.problems)} problem(s); {len(tables)} role table(s), "
        f"{len(reports)} report(s), {len(packs)} pack(s), {len(targets)} target(s), "
        f"{len(gateways)} gateway spec(s)" + (", the selection's requires" if site else ""),
        file=out,
    )
    return 1 if rep.problems else 0


def _base(args: argparse.Namespace) -> str | None:
    """The commit ``--eval-report`` is also read from: ``--base``, or ``--ci-base``'s pick (None
    for a root commit, which has no base)."""
    if args.base:
        return args.base
    if not args.ci_base:
        return None
    from homelabnext.gitbase import ci_base_from_env
    from homelabnext.registry.bindings import BindingsInputError

    try:
        base, _why = ci_base_from_env(Path(args.root or "."))
    except ValueError as exc:
        raise BindingsInputError(f"--ci-base: {exc}") from None
    return base or None


def _date(raw: str):
    import datetime as dt

    try:
        return dt.date.fromisoformat(raw)
    except ValueError:
        raise ValueError(f"--today {raw!r} is not a YYYY-MM-DD date") from None


def _names() -> list[str]:
    from homelabnext.generators import builtin  # noqa: F401

    return sorted(GENERATORS)


if __name__ == "__main__":
    raise SystemExit(main())
