# SPDX-License-Identifier: Apache-2.0
"""python -m homelabnext.invariants run REGISTER [--module ID --cadence NAME] [--root DIR] [--out FILE] [--only A-01,B-02]
[--skip C-01,D-02] [--fast] [--jobs N] [--plugins-dir DIR] [--state FILE --notify-cmd CMD | --no-notify]
[--notify-ceiling LABEL] [--baseline] [--ring-id A-01,B-02 --ring-cmd CMD --ring-channel NAME]

A page is a notification channel, an egress point (ADR-0033 decision 13): every page goes through
``homelabnext.notify.CeilingSender`` at ``--notify-ceiling``.  ``--notify-cmd`` and
``--ring-cmd`` are refused (a usage error) without one; the stdout pager, read by whoever runs the command, stays
``red``.  A page carries criterion evidence, lab data that is ``red`` by default (decision 2), so
on a channel below ``red`` it arrives as the fixed withheld notice.  Only the flag declares the
ceiling: ``run`` takes no registry, so a registry notify row is not consulted.

``python -m homelabnext.invariants controls REGISTER [--root DIR]`` runs every fixture control of
the register (:mod:`homelabnext.invariants.controls`).  Exit 0 every check caught its fixture,
1 a check passed on it, 100 a control could not run, 2 a bad register.
"""

import argparse
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import traceback

import yaml

from homelabnext import paths
from homelabnext._yaml import safe_load as _yaml_safe_load

from ..notify.ceiling import CeilingSender, ceiling_arg
from ..notify.core import Message
from ..registers.schema import RegisterError, validate_invariants
from ..scripts.catalog import build as build_catalog
from . import Context, default_registry, load_directory, load_entry_points, overall_exit
from . import modules as modsel
from .controls import run_controls
from .runner import (
    EXIT_COULD_NOT_MEASURE,
    STANDING_TITLE,
    Ring,
    metrics_text,
    page_changes,
    run_criteria,
    write_metrics,
)


class _CommandSender:
    """``--notify-cmd`` as a ``notify.Sender``: the command gets TITLE and BODY as argv."""

    def __init__(self, cmd: str) -> None:
        self.argv = cmd.split()

    def send(self, message: Message) -> None:
        subprocess.run([*self.argv, message.title, message.body], check=True)


class _PrintSender:
    def send(self, message: Message) -> None:
        print(f"[page] {message.title}\n{message.body}")


def pager(sender, ceiling):
    """The ``page_changes`` callable: each page a ``Message`` (no claimed label, so ``red``)
    through a :class:`CeilingSender` at ``ceiling``."""
    gate = CeilingSender(sender, ceiling)

    def send(title: str, body: str) -> None:
        recovered = title == "Invariant recovered"
        standing = title == STANDING_TITLE
        gate.send(
            Message(
                key="invariants:recovered"
                if recovered
                else "invariants:standing"
                if standing
                else "invariants:newly-broken",
                title=title,
                body=body,
                level="info" if recovered else "warn" if standing else "crit",
                tags=("recovered",) if recovered else ("standing",) if standing else (),
            )
        )

    return send


def _write_atomic(path: pathlib.Path, text: str) -> None:
    """The results by rename, so a reader (the hub's reader account) never sees half a file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def _metrics(path: str, doc: dict, partial: bool, now: dt.datetime | None = None) -> None:
    """``--metrics-out``.  Whatever goes wrong is one line on stderr (the unit's journal): the
    metrics never decide the run."""
    if partial:
        print(
            f"[invariants] no metrics written to {path}: this run did not execute the whole register",
            file=sys.stderr,
        )
        return
    try:
        stamp = doc.get("generated_at")  # absent without --valid-for: the run ends now
        ended = dt.datetime.fromisoformat(stamp) if stamp else now or dt.datetime.now(dt.UTC)
        write_metrics(path, metrics_text(doc, ended))
    except Exception as ex:
        print(f"[invariants] metrics not written to {path}: {ex}", file=sys.stderr)


def _assemble(ns) -> int:
    try:
        by_module = {
            m: modsel.load_module_criteria(ns.modules_dir, m) for m in sorted(set(ns.module))
        }
        doc = modsel.assemble(by_module, tuple(ns.without))
        validate_invariants(doc)
    except (OSError, KeyError, yaml.YAMLError, modsel.CadenceError, RegisterError) as ex:
        print(f"[invariants] FATAL: {ex}", file=sys.stderr)
        return 2
    ns.out.parent.mkdir(parents=True, exist_ok=True)
    ns.out.write_text(modsel.dump(doc))
    print(f"assembled {len(doc['criteria'])} criteria of {len(by_module)} module(s) into {ns.out}")
    return 0


def _controls(ns) -> int:
    try:
        reg = validate_invariants(
            _yaml_safe_load(pathlib.Path(ns.register).read_text(encoding="utf-8"))
        )
    except (OSError, UnicodeDecodeError, yaml.YAMLError, RegisterError) as ex:
        print(f"[invariants] FATAL: {ex}", file=sys.stderr)
        return 2
    root = pathlib.Path(ns.root)
    report = run_controls(reg["criteria"], build_catalog(root), root)
    print("\n".join(report.lines()))
    return report.exit_code


def _host_data(ns, root: pathlib.Path | None, now: dt.datetime | None = None) -> dict:
    """The checks that read the tree and get their input made here, at deploy time
    (:func:`modsel.check_files`).  With no checkout there is nothing to read, and the check says
    on the host that it could not measure."""
    today = (now or dt.datetime.now(dt.UTC)).date()

    def end_of_life(mdir: pathlib.Path) -> dict[str, bytes]:
        if root is None:
            return {}
        from ..recovery import eol

        table = mdir / "data" / "end-of-life.yml"
        return eol.host_files(root, table, today, site=ns.site, freshness=ns.freshness)

    return {"core-recovery/end-of-life": end_of_life}


def _units(ns) -> int:
    from ..generators import fleet_units

    try:
        reg = validate_invariants(
            _yaml_safe_load(pathlib.Path(ns.register).read_text(encoding="utf-8"))
        )
        users = dict(u.split("=", 1) for u in ns.user)
        root = paths.checkout_root()
        module_dirs = ns.modules_dir or ([root / "modules"] if root else [])
        needs = {
            c["id"]: modsel.check_files(c, module_dirs, _host_data(ns, root))
            for c in reg["criteria"]
            if c.get("cadence")
        }
        from_tree = sorted(i for i, f in needs.items() if f is None)
        by_role, skipped = modsel.units(
            reg["criteria"],
            not_on_host=set(from_tree),
            register=ns.register_path or ns.register,
            state_dir=ns.state_dir,
            results_dir=ns.results_dir,
            last_run_dir=ns.last_run_dir,
            last_run_group=ns.last_run_group,
            notify_cmd=ns.notify_cmd,
            notify_ceiling=str(ns.notify_ceiling) if ns.notify_ceiling is not None else None,
            no_notify=set(ns.no_notify_module),
            default_runs_on=ns.default_runs_on,
            users=users,
            checks_dir=ns.checks_dir,
        )
        files = {role: fleet_units.render(entries) for role, entries in by_role.items()}
        checks: dict[str, dict] = {role: {} for role in by_role}
        for (mod, cad, role), slot in modsel.schedule(reg["criteria"]).items():
            role = role or ns.default_runs_on
            name = f"{modsel.UNIT_PREFIX}{mod}-{cad}"
            if any(e["name"] == name for e in by_role.get(role, [])):
                for cid in slot["ids"]:
                    checks[role].update(needs[cid] or {})
        for role, wanted in checks.items():
            modsel.write_checks(wanted, ns.out / f"{role}.checks")
    except (OSError, ValueError, yaml.YAMLError, RegisterError, fleet_units.FleetUnitsError) as ex:
        print(f"[invariants] FATAL: {ex}", file=sys.stderr)
        return 2
    for role, rendered in files.items():
        fleet_units.write(rendered, ns.out / role)
    for why in skipped:
        print(f"[invariants] not rendered: {why}", file=sys.stderr)
    for cid in from_tree:
        print(
            f"[invariants] {cid}: not run on hosts (its check reads the source tree): its unit "
            "records it as skip; run it from a checkout",
            file=sys.stderr,
        )
    print(
        f"rendered {sum(len(v) for v in by_role.values())} unit(s) for {len(by_role)} host role(s)"
    )
    return 1 if skipped else 0


def main(argv=None) -> int:
    """A crash is exit 100 (could not measure), which a unit counts as failed: 1 means "ran, a
    criterion is red", which it counts as success."""
    try:
        return _main(argv)
    except Exception as ex:
        traceback.print_exc()
        print(f"[invariants] FATAL: could not run: {type(ex).__name__}: {ex}", file=sys.stderr)
        return EXIT_COULD_NOT_MEASURE


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hnx invariants")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("register")
    r.add_argument("--root", default=".")
    r.add_argument("--out", help="results JSON (default: next to the register)")
    r.add_argument("--only")
    r.add_argument(
        "--module",
        help="run only this module's criteria (ids <module>/<slug>); needs --cadence",
    )
    r.add_argument(
        "--cadence",
        help="with --module: the cadence name (hourly, daily, weekly, monthly, every-Nm, every-Nh) "
        "or the exact calendar expression; the default results go to "
        "<register dir>/invariants/<module>.<cadence>.json",
    )
    r.add_argument(
        "--not-on-host",
        action="append",
        help="criteria this host cannot run: in the results as skip, by name "
        "(hnx invariants units writes it)",
    )
    r.add_argument(
        "--skip",
        action="append",
        help="criteria not to run this time (e.g. a main-only property on a pull request); "
        "comma-separated, and repeatable: every --skip adds to the set",
    )
    r.add_argument(
        "--valid-for",
        metavar="NAME",
        help="without --module: how often this run is scheduled (hourly, daily, every-Nm...); the "
        "results then say until when they count, and a reader takes later ones as not measured",
    )
    r.add_argument("--fast", action="store_true")
    r.add_argument(
        "--jobs",
        type=int,
        default=1,
        metavar="N",
        help="run up to N command criteria side by side (default 1); plugins stay one after another",
    )
    r.add_argument(
        "--metrics-out",
        metavar="FILE",
        help="also write the results as a metrics textfile; not with --only, --fast, --skip or "
        "--module, which run part of the register",
    )
    r.add_argument("--plugins-dir")
    r.add_argument("--state", help="state file for state-diffed paging")
    r.add_argument("--notify-cmd", help="command receiving TITLE and BODY as argv[1], argv[2]")
    r.add_argument("--no-notify", action="store_true")
    r.add_argument(
        "--notify-ceiling",
        type=ceiling_arg,
        default=None,
        metavar="LABEL",
        help="the page channel's TLP ceiling; required with --notify-cmd (the stdout pager stays red); a page above it is withheld",
    )
    r.add_argument("--baseline", action="store_true", help="record state without paging")
    r.add_argument(
        "--standing-after-h",
        type=float,
        help="also page, once a day, the criteria red for at least this many hours, with their age "
        "(a standing red is otherwise never paged again); needs --state",
    )
    r.add_argument(
        "--ring-id",
        action="append",
        help="criteria whose 'newly broken' goes to --ring-cmd instead of --notify-cmd (their "
        "recovery stays with --notify-cmd); comma-separated and repeatable",
    )
    r.add_argument("--ring-cmd", help="like --notify-cmd, for the criteria of --ring-id")
    r.add_argument(
        "--ring-channel",
        metavar="NAME",
        help="what --ring-cmd posts to (a topic): what it has been told counts for this name only",
    )
    a = sub.add_parser("assemble", help="write the assembled register of the named modules")
    a.add_argument("--modules-dir", required=True, type=pathlib.Path)
    a.add_argument("--module", action="append", required=True, help="a module id (repeatable)")
    a.add_argument("--out", required=True, type=pathlib.Path)
    a.add_argument(
        "--without",
        action="append",
        default=[],
        metavar="ID",
        help="leave this criterion out, because something else runs it (repeatable)",
    )
    u = sub.add_parser("units", help="render the per-module, per-cadence criterion units")
    u.add_argument("register", help="the assembled register")
    u.add_argument(
        "--out", required=True, type=pathlib.Path, help="directory: <host role>/<unit files>"
    )
    u.add_argument(
        "--default-runs-on",
        required=True,
        help="the site's checks role (a criterion with no runs_on)",
    )
    u.add_argument(
        "--register-path", help="where the register is installed on the host (default: REGISTER)"
    )
    u.add_argument(
        "--modules-dir",
        action="append",
        type=pathlib.Path,
        help="where the modules' check scripts are (repeatable; default: the checkout's modules/)",
    )
    u.add_argument(
        "--checks-dir",
        default=modsel.CHECKS_DIR,
        help="where the role installs the checks on the host; the units run from it",
    )
    u.add_argument(
        "--site",
        type=pathlib.Path,
        help="the site's module selection (lab/modules.yml): a host's end-of-life check then judges "
        "its modules, not the whole tree",
    )
    u.add_argument(
        "--freshness",
        type=pathlib.Path,
        help="the pin-freshness report for that check (default: build/pin-freshness.json of the "
        "checkout, if there)",
    )
    u.add_argument("--state-dir", default="/var/lib/hnx-criteria/state")
    u.add_argument("--results-dir", default="/var/lib/hnx-criteria/results")
    u.add_argument("--last-run-dir", default="/var/lib/homelabnext/last-run")
    u.add_argument("--last-run-group", default="root")
    u.add_argument("--notify-cmd")
    u.add_argument(
        "--notify-ceiling",
        type=ceiling_arg,
        default=None,
        metavar="LABEL",
        help="the site's declared ceiling for that channel; a unit with none is not rendered",
    )
    u.add_argument(
        "--no-notify-module", action="append", default=[], help="a module in shadow (repeatable)"
    )
    u.add_argument("--user", action="append", default=[], metavar="MODULE=USER")
    k = sub.add_parser("controls", help="run every fixture positive control of a register")
    k.add_argument("register")
    k.add_argument("--root", default=".", help="the checkout with the scripts and fixtures")
    ns = ap.parse_args(argv)
    if ns.cmd == "controls":
        return _controls(ns)
    if ns.cmd == "assemble":
        return _assemble(ns)
    if ns.cmd == "units":
        return _units(ns)
    if bool(ns.module) != bool(ns.cadence):
        ap.error("--module and --cadence are given together")
    if ns.valid_for:
        if ns.module:
            ap.error("--valid-for is for the whole register; --module takes --cadence")
        try:
            modsel.period_s(ns.valid_for)
        except modsel.CadenceError as ex:
            ap.error(str(ex))
    ring_ids = {i for arg in ns.ring_id or () for i in arg.split(",") if i}
    if (ns.ring_id or ns.ring_cmd or ns.ring_channel) and not (
        ring_ids and ns.ring_cmd and ns.ring_channel and ns.state
    ):
        ap.error("--ring-id, --ring-cmd, --ring-channel and --state are given together")
    if (ns.notify_cmd or ns.ring_cmd) and not ns.no_notify and ns.notify_ceiling is None:
        # ADR-0033 decision 6: a channel with no declared ceiling is refused; only stdout is red
        ap.error(
            "--notify-cmd (and --ring-cmd) needs a declared TLP ceiling: --notify-ceiling LABEL "
            "(red only for a channel only the operators read)"
        )
    if not pathlib.Path(ns.root).is_dir():
        print(f"[invariants] FATAL: --root {ns.root} is not a directory", file=sys.stderr)
        return 2
    reg_path = pathlib.Path(ns.register)
    # a register that is missing or does not parse is bad input (2), never a failed fleet (1)
    try:
        raw = _yaml_safe_load(reg_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as ex:
        print(f"[invariants] FATAL: cannot read register {reg_path}: {ex}", file=sys.stderr)
        return 2
    try:
        reg = validate_invariants(raw)
    except RegisterError as ex:
        print(f"[invariants] FATAL: {ex}", file=sys.stderr)
        return 2
    unknown = sorted(ring_ids - {c["id"] for c in reg["criteria"]})
    if unknown:
        print(
            f"[invariants] --ring-id names no criterion of this register: {', '.join(unknown)}",
            file=sys.stderr,
        )
    registry = default_registry()
    load_entry_points(registry)
    if ns.plugins_dir:
        load_directory(registry, ns.plugins_dir)
    criteria = reg["criteria"]
    if ns.module:
        try:
            criteria = modsel.select(criteria, ns.module, ns.cadence)
            default_out = (
                reg_path.parent
                / modsel.RESULTS_DIR
                / modsel.results_name(
                    ns.module, modsel.cadence_name(ns.cadence) if " " in ns.cadence else ns.cadence
                )
            )
        except modsel.CadenceError as ex:
            print(f"[invariants] FATAL: {ex}", file=sys.stderr)
            return 2
        if not criteria:
            print(
                f"[invariants] FATAL: no criterion of module {ns.module} has cadence {ns.cadence}",
                file=sys.stderr,
            )
            return 2
    else:
        default_out = reg_path.with_name("invariants.results.json")
    out = pathlib.Path(ns.out) if ns.out else default_out
    try:  # the last results: a truncated file (a full disk, a killed run) is bad input too
        previous = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    except (OSError, UnicodeDecodeError, ValueError) as ex:
        print(f"[invariants] FATAL: cannot read previous results {out}: {ex}", file=sys.stderr)
        return 2
    skip = {i for arg in ns.skip or () for i in arg.split(",") if i}
    only = set(ns.only.split(",")) if ns.only else None
    doc = run_criteria(
        criteria,
        Context(ns.root),
        registry,
        only=only,
        fast=ns.fast,
        previous=previous,
        skip=skip,
        not_on_host={i for arg in ns.not_on_host or () for i in arg.split(",") if i},
        jobs=ns.jobs,
    )
    if ns.module:
        # a scheduled per-module document says when it ran and until when it counts, so a reader
        # (the hub) shows a runner that stopped as not measured instead of its last green
        name = modsel.cadence_name(ns.cadence) if " " in ns.cadence else ns.cadence
        doc.update(modsel.validity(name))
    elif ns.valid_for:
        doc.update(modsel.validity(ns.valid_for))
    out.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(out, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    if ns.metrics_out:
        partial = only is not None or ns.fast or bool(skip) or bool(ns.module)
        _metrics(ns.metrics_out, doc, partial)
    for i, x in sorted(doc["results"].items()):
        print(f"{x['status']:5s} {i}  {x['evidence'][:100]!r}")
    if ns.state and not ns.no_notify:
        sender = _CommandSender(ns.notify_cmd) if ns.notify_cmd else _PrintSender()
        ceiling = ns.notify_ceiling if ns.notify_ceiling is not None else ceiling_arg("red")
        statements = {c["id"]: c.get("statement", "") for c in criteria}
        page_changes(
            doc,
            ns.state,
            pager(sender, ceiling),
            baseline=ns.baseline,
            statements=statements,
            seat={c["id"] for c in criteria if c.get("route") == "seat"},
            standing_after_s=None
            if ns.standing_after_h is None
            else int(ns.standing_after_h * 3600),
            ring=Ring(ring_ids, pager(_CommandSender(ns.ring_cmd), ceiling), ns.ring_channel)
            if ring_ids
            else None,
        )
    # carried-over results of criteria not run this time do not decide the exit code
    return overall_exit(doc, only - skip if only else None)


if __name__ == "__main__":
    sys.exit(main())
