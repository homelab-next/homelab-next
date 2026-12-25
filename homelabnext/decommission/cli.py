# SPDX-License-Identifier: Apache-2.0
"""``hnx decommission check|plan NAME``, and ``hnx decommission check --module ID --base REV |
--ci-base`` for what a module left behind (homelabnext.decommission.contributions).

Exit codes: 0 clean, 1 remnants (or, with ``--strict``, REVIEW/SKIP left; or the positive control
came back clean), 2 usage error, 100 nothing could be measured (UNMEASURED).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters import Adapters, DirTree
from .engine import plan, positive_control, render, run
from .model import Result, Status, Target
from .planes import PLANES


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="hnx decommission",
        description="Read-only audit: what of a retired guest is still lying around?",
    )
    ap.add_argument("cmd", choices=["check", "plan", "planes", "snapshot"])
    ap.add_argument("name", nargs="?", help="guest name")
    ap.add_argument("--root", action="append", default=[], help="source tree to scan (repeatable)")
    ap.add_argument("--vmid", type=int)
    ap.add_argument("--node")
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--alias", action="append", default=[])
    ap.add_argument("--snapshot", help="JSON snapshot of hypervisor/SIEM/DNS/... state")
    ap.add_argument("--only", action="append", default=None, help="plane name (repeatable)")
    ap.add_argument("--strict", action="store_true", help="REVIEW and SKIP also fail")
    ap.add_argument(
        "--control", metavar="LIVE_NAME", help="positive control: a LIVE guest that must be flagged"
    )
    ap.add_argument("--control-vmid", type=int)
    ap.add_argument("--json", action="store_true")
    mod = ap.add_argument_group(
        "module (check only; --root is the one repository that holds the base)"
    )
    mod.add_argument("--module", metavar="ID", help="audit what a module left behind")
    which = mod.add_mutually_exclusive_group()
    which.add_argument("--base", help="the commit whose manifest says what the module was")
    which.add_argument("--ci-base", action="store_true", help="pick the base as CI does")
    mod.add_argument("--running", help="the census (platform/module_inventory)")
    mod.add_argument("--services", help="the site's registry: the truth for service rows")
    mod.add_argument("--site", help="the site selection; needed for --control")
    mod.add_argument("--overlay", help="a private overlay: the base is its commit (lab/modules/)")
    mod.add_argument("--examples", action="store_true", help="also the example modules")
    snap = ap.add_argument_group(
        "snapshot (the read-only exporter; the one part that uses ssh/HTTP)"
    )
    snap.add_argument("--pve-host", help="ssh target of the hypervisor, user@host")
    snap.add_argument("--siem", help="ssh target of the SIEM host")
    snap.add_argument("--siem-container", help="manager container name on the SIEM host")
    snap.add_argument("--dns-api", help="DNS server API base URL (scheme://host:port)")
    snap.add_argument("--dns-user", default="admin")
    snap.add_argument("--dns-password-env", help="NAME of the env var holding the DNS password")
    snap.add_argument("--edr", help="ssh target of the EDR server host")
    snap.add_argument("--edr-container", help="EDR server container name")
    snap.add_argument("--edr-api-config", help="API client config path on that host or container")
    snap.add_argument("--edr-binary", help="EDR server CLI name inside that container or host")
    snap.add_argument("--out", help="snapshot file to write (default: stdout)")
    return ap


def _module_usage(args: argparse.Namespace) -> str | None:
    """What is wrong with the arguments of a module audit, or None."""
    guest = {
        "a guest NAME": args.name,
        "--vmid": args.vmid,
        "--node": args.node,
        "--ip": args.ip,
        "--alias": args.alias,
        "--only": args.only,
        "--control-vmid": args.control_vmid,
    }
    if args.cmd != "check":
        return "--module goes with check only"
    if extra := [k for k, v in guest.items() if v not in (None, [])]:
        return f"--module does not take {', '.join(extra)}"
    if not (args.base or args.ci_base):
        return "--module needs --base REV or --ci-base"
    if len(args.root) > 1:
        return "--module takes one --root"
    if args.root and args.overlay:
        return "the base is a commit of one repository: --root or --overlay, not both"
    if args.control and not (args.site or args.overlay):
        return "--control needs --site: the control is a module the site selects"
    return None


def _module_check(args: argparse.Namespace) -> int:
    from homelabnext.modules import loader as ld
    from homelabnext.modules.census import NAME_RE

    from . import contributions as mc

    for mid in filter(None, (args.module, args.control)):
        if len(mid) > 64 or not NAME_RE.fullmatch(mid):
            raise ValueError(f"not a module id: {mid[:64]!r}")
    here = Path(__file__).resolve().parents[2]
    root = Path(args.root[0]).resolve() if args.root else here
    overlay = Path(args.overlay).resolve() if args.overlay else None
    repo, places, base, tree = mc.base_inputs(
        root, overlay, examples=args.examples, base=args.base, ci_base=args.ci_base
    )
    site_path = args.site
    if site_path is None and overlay and (overlay / "lab" / "modules.yml").is_file():
        site_path = overlay / "lab" / "modules.yml"
    selected: set[str] = set()
    if site_path is not None:
        site = ld.load_input(site_path)
        if errs := ld._errors(ld._schema("platform", "module_selection.schema.json"), site):
            raise ValueError(f"site selection {site_path}: schema: {errs[0]}")
        # not rules.selected: a selection may still name the module whose directory is gone
        selected = {c["provider"] for v in site["slots"].values() if isinstance(v, list) for c in v}
        selected |= set(site.get("features", {}))
        selected |= {n for n, m in tree.mods.items() if m.get("kind") == "core"}
    elif args.control:
        raise ValueError("--control needs --site: the control is a module the site selects")

    subject = mc.subject_at(repo, base, args.module, places)
    ids = set(tree.mods) | mc.module_ids_at(repo, subject.sha, places)
    inventory = mc.read_inventory(args.running) if args.running else None
    secrets = mc.read_snapshot_secrets(args.snapshot) if args.snapshot else None

    services = args.services
    if services is None and overlay and (overlay / "lab" / "services.yml").is_file():
        services = overlay / "lab" / "services.yml"
    rows = list(mc.read_services(services)) if services else None

    if args.control:
        if args.control not in selected:
            raise ValueError(f"--control {args.control}: the site does not select it")
        live = mc.subject_at(repo, base, args.control, places)
        ctl = mc.audit(live, inventory, secrets, ids | {live.id}, rows)
        if not ctl.remnants:
            if ctl.measured == 0:
                print(
                    "hnx decommission: POSITIVE CONTROL not measured: nothing could be looked at",
                    file=sys.stderr,
                )
                return 100
            print(
                f"hnx decommission: POSITIVE CONTROL FAILED: selected module {args.control!r} "
                "came back clean, so this audit cannot be trusted",
                file=sys.stderr,
            )
            return 1
    report = mc.audit(subject, inventory, secrets, ids, rows)
    if subject.id in selected:
        report.results.insert(
            0, Result("selection", Status.INFO, "the site still selects this module")
        )
    if args.json:
        print(json.dumps(report.to_dict(args.strict), indent=2))
    else:
        print(render(report, args.strict))
    return report.exit_code(args.strict)


def main(argv: list[str] | None = None) -> int:
    ap = _parser()
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.cmd == "planes":
        for n in PLANES:
            print(n)
        return 0
    if args.cmd == "snapshot":
        if not args.pve_host:
            print("hnx decommission snapshot: --pve-host is required", file=sys.stderr)
            return 2
        if args.siem and not args.siem_container:
            print("hnx decommission snapshot: --siem needs --siem-container", file=sys.stderr)
            return 2
        from .export import main_snapshot

        return main_snapshot(args)
    if args.module:
        if problem := _module_usage(args):
            print(f"hnx decommission: {problem}", file=sys.stderr)
            return 2
        try:
            return _module_check(args)
        except (OSError, ValueError, RecursionError) as exc:
            said = "".join(c if c.isprintable() else "?" for c in str(exc)[:600])
            print(f"hnx decommission: {said}", file=sys.stderr)
            return 2
    given = (
        args.base,
        args.ci_base,
        args.running,
        args.services,
        args.site,
        args.overlay,
        args.examples,
    )
    if any(given):
        print(
            "hnx decommission: --base, --ci-base, --running, --services, --site, --overlay and "
            "--examples go with --module",
            file=sys.stderr,
        )
        return 2
    if not args.name:
        print("hnx decommission: a guest NAME is required", file=sys.stderr)
        return 2
    try:
        tree = DirTree(*args.root) if args.root else None
        adapters = Adapters.from_file(args.snapshot, tree) if args.snapshot else Adapters(tree=tree)
        target = Target(args.name, args.vmid, args.node, tuple(args.ip), tuple(args.alias))
        if args.control:
            ctl = positive_control(Target(args.control, args.control_vmid), adapters, args.only)
            if not ctl.remnants:
                print(
                    f"hnx decommission: POSITIVE CONTROL FAILED: live guest {args.control!r} came "
                    "back clean, so this audit cannot be trusted",
                    file=sys.stderr,
                )
                return 1
        report = run(target, adapters, args.only)
    except (OSError, ValueError, KeyError) as exc:
        print(f"hnx decommission: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(args.strict), indent=2))
    else:
        print(plan(report) if args.cmd == "plan" else render(report, args.strict))
    return report.exit_code(args.strict)


if __name__ == "__main__":
    sys.exit(main())
