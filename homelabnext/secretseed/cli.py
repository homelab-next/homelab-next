# SPDX-License-Identifier: Apache-2.0
"""``hnx secrets``: list the credentials a lab names, and create the missing ones.

    hnx secrets plan PATH... [--spec lab/secrets.yml] [--json] [--registry lab/services.yml]
                     [--profiles GLOB ...] [--strict]
    hnx secrets seed PATH... --spec lab/secrets.yml [--vaultwarden] [--ask]
                     [--from-file NAME=FILE ...] [--dry-run] [--yes]
    hnx secrets rotate NAME [PATH...] --spec lab/secrets.yml [--registry lab/services.yml]
                     [--profiles GLOB ...] [--ask | --from-file FILE] [--reason TEXT]
                     [--copy] [--finish [--force] | --back] [--version N ...] [--run]
    hnx secrets audit --metadata PATH... --spec lab/secrets.yml [--registry ...] [--profiles ...]
                     [--drills FILE]
    hnx secrets drill run|verify [NAME...] --spec lab/secrets.yml --registry lab/services.yml
                     --record FILE --site PATH...
    hnx secrets audit --values

``plan`` reads files only (and, for a transitional standing exception, the spec's git history).
With ``--registry``, ``--profiles`` or ``--strict`` it adds the names the generators compute and
an owner column (:mod:`.owners`).  It exits 0, 2 on a usage or configuration error (a spec that
breaks a rule about exceptions among them), and with ``--strict`` 1 when a name is unowned,
unclassified or has two owners, a service holds the gateway's admin key, a broad rule has no
standing exception or a marked rule is hidden behind an unmarked one.  ``seed`` writes to OpenBao as the operator (``BAO_ADDR``,
``BAO_TOKEN``, ``BAO_CACERT``) and, with ``--vaultwarden``, to the folder the spec names through
an unlocked ``bw`` (``BW_SESSION``).  Both print names and outcomes, never a value.

``seed`` exits 0 when every secret exists, 1 on any error (OpenBao or ``bw`` unreachable or
refusing, a mount that is not KV v2), 2 on a usage or configuration error (a bad argument or
spec, ``BAO_ADDR`` / ``BAO_TOKEN`` unset or unsafe), and 3 when some still need a value (an
external one not given, or a name no rule classifies), so a bootstrap script cannot mistake an
unfinished run for a finished one.

``rotate`` writes a name's next version (:mod:`.rotate`); without ``--run`` it says what it would
do and changes nothing.  It exits 0, 1 on a refusal or a failing store, 2 on a usage error, and
with ``--finish`` 100 when an old version could not be checked (130 when interrupted).  ``audit`` (:mod:`.audit`) exits
0 when it finds nothing, 1 on a finding, 100 when not everything could be read.  ``drill``
(:mod:`.drill`) rotates the spec's ``drill/...`` secrets and back and records what was proved: 0
done, 1 something failed, 100 not all proved yet (another deploy, then ``verify``).
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from . import (
    NAME,
    UNCLASSIFIED,
    Copies,
    OpenBaoKV,
    Rule,
    SeedConfigError,
    SeedError,
    Spec,
    Vaultwarden,
    audit,
    drill,
    load_spec,
    mentioned,
    rotate,
    scan,
    seed,
    standing,
    value_store_from_env,
)

if TYPE_CHECKING:
    from .owners import Owners

#: the most a --from-file value may be (a kubeconfig or a key, not a disk image)
MAX_FILE = 64 * 1024


def _ask(name: str, rule: Rule) -> str:
    print(f"secret:{name} is external: {rule.how}", file=sys.stderr)
    value = getpass.getpass(f"value for secret:{name} (empty to skip): ")
    return value if value.strip() else ""


def _given(pairs: Sequence[str]) -> dict[str, str]:
    out = {}
    for pair in pairs:
        name, sep, path = pair.partition("=")
        name = name.removeprefix("secret:")
        if not sep or not NAME.match(name) or not path:
            raise SeedError(f"--from-file {pair!r}: expected NAME=FILE")
        p = Path(path)
        failed = ""
        try:
            if p.stat().st_size > MAX_FILE:
                raise SeedError(f"--from-file {name}: {p} is larger than {MAX_FILE} bytes")
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            failed = f"--from-file {name}: cannot read {p}: {exc.__class__.__name__}"
        if failed:  # raised here: a decode error holds what was read
            raise SeedError(failed)
        if not text.strip():
            raise SeedError(f"--from-file {name}: {p} is empty")
        out[name] = text
    return out


def _private_value(path: str) -> str:
    """The new value of ``rotate``: standard input (``-``, never a terminal, which would show
    it) or a file nobody but its owner may read."""
    failed, text = "", ""
    try:
        if path == "-":
            if sys.stdin.isatty():
                failed = "--from-file -: standard input is a terminal (use --ask)"
            else:
                text = sys.stdin.read(MAX_FILE + 1)
        else:
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                failed = f"--from-file {path}: not a file"
            elif info.st_mode & 0o077:
                failed = f"--from-file {path}: others may read it (chmod 600)"
            else:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read(MAX_FILE + 1)
    except (OSError, UnicodeDecodeError) as exc:
        failed = f"--from-file {path}: cannot be read: {exc.__class__.__name__}"
    if not failed and len(text) > MAX_FILE:
        failed = f"--from-file {path}: larger than {MAX_FILE} bytes"
    if failed:
        raise SeedConfigError(failed)
    if text.endswith("\n"):  # what an editor or `echo` adds, from a file as from a pipe
        print("the trailing newline of the value was removed", file=sys.stderr)
        text = text.removesuffix("\n").removesuffix("\r")
    return text


def _asked(name: str, how: str) -> str:
    if not sys.stdin.isatty():
        raise SeedConfigError("--ask needs a terminal: pipe the value into --from-file -")
    print(f"secret:{name}: {how}" if how else f"secret:{name}", file=sys.stderr)
    return getpass.getpass(f"new value for secret:{name} (empty to stop): ")


def _owners(args: argparse.Namespace, spec: Spec, found: dict[str, list[str]]):
    from .owners import collect  # the generators, only when asked for

    owners = collect(args.paths, (*spec.also, *spec.drill), args.registry, args.profiles)
    return owners, owners.extend(found)


def _named(paths: Sequence[str], spec: Spec) -> dict[str, list[str]]:
    found = scan(paths)
    for name in spec.also:
        found.setdefault(name, ["the spec's also"])
    for name in spec.drill:
        found.setdefault(name, ["the spec's drill"])
    return dict(sorted(found.items()))


def _rotate(args: argparse.Namespace, now: datetime.datetime) -> int:
    name = args.name.removeprefix("secret:")
    supplied = args.ask or args.from_file is not None
    if not NAME.match(name):
        raise SeedConfigError(f"{args.name!r} is not a secret name")
    if (args.finish or args.back) and supplied:
        raise SeedConfigError("--finish and --back take no value")
    if args.finish and args.back:
        raise SeedConfigError("--finish and --back are two steps: one at a time")
    if args.version and not (args.finish or args.back):
        raise SeedConfigError("--version goes with --finish or --back")
    if args.back and len(args.version) > 1:
        raise SeedConfigError("--back goes to one --version")
    if args.reason and not args.reason.isprintable():
        raise SeedConfigError("--reason is one line of printable characters")
    if args.force and not (args.finish and args.reason.strip()):
        raise SeedConfigError("--force goes with --finish and needs --reason TEXT")
    if len(args.reason.encode()) > rotate.MAX_REASON:
        raise SeedConfigError(f"--reason is at most {rotate.MAX_REASON} bytes")
    spec = load_spec(args.spec)
    if (
        spec.mention(name) is not None
        and not mentioned.marks(spec, name)
        and mentioned.read_at(scan(args.paths).get(name, ())) is None
    ):
        raise SeedConfigError(
            f"secret:{name} is only mentioned (the spec's mentioned): nothing to rotate"
        )
    holders, verifiers = None, None
    if args.paths or args.registry or args.profiles:
        owners, _ = _owners(args, spec, {})
        holders = owners.of(name)
        if args.registry:
            verifiers = sorted(owners.verified.get(name, ()))
    rule = spec.rule(name)
    bao = value_store_from_env()
    copied = spec.copied(name)
    vault, problems = None, []
    try:  # from here a SeedError is the store, bw or what they hold
        if args.run and args.copy and copied:
            vault = Copies.of(spec)
        if args.finish and args.run:
            code, line = rotate.finish(
                name, spec, bao, vault, verifiers=verifiers,
                force=args.reason if args.force else "", versions=args.version, now=now,
            )  # fmt: skip
            print(line, file=sys.stderr if code else sys.stdout)
            if copied and vault is None:
                print("the password vault's copy was not looked at: --copy updates it")
            return code
        if args.finish:
            found = rotate.stored(bao, name, now)
            if not found.older:
                print(f"secret:{name}: no unfinished rotation")
                return 0
            tried = ", ".join(f"{p.verifier} at {p.url}" for p in spec.probes_for(name))
            how = f"after trying each at {tried}" if tried else "with no probe declared"
            print(
                f"would destroy {rotate._listed(args.version or found.older)} of secret:{name} "
                f"and keep version {found.current}, {how}\nnothing was changed: add --run"
            )
            return 0
        if args.back:
            wanted = args.version[0] if args.version else None
            if not args.run:
                found = rotate.stored(bao, name, now)
                source, already = rotate.way_back(found, bao, wanted)
                print(
                    f"secret:{name} is already back at version {source}: nothing would change"
                    if already
                    else f"would write version {found.current + 1} of secret:{name} with what "
                    f"version {source} holds"
                )
            else:
                version, source, problems, already = rotate.back(
                    name, spec, bao, vault, version=wanted, reason=args.reason,
                    verifiers=verifiers, now=now,
                )  # fmt: skip
                print(
                    f"secret:{name}: already back at version {source}: nothing changed"
                    if already
                    else f"secret:{name}: version {version} written, with what version {source} "
                    "holds"
                )
        elif args.run:
            supply = None
            if args.ask:
                supply = lambda: _asked(name, rule.how)  # noqa: E731
            elif args.from_file is not None:
                supply = lambda: _private_value(args.from_file)  # noqa: E731
            version, problems = rotate.rotate(
                name, spec, bao, vault, supply=supply, reason=args.reason,
                verifiers=verifiers, now=now,
            )  # fmt: skip
            print(f"secret:{name}: version {version} written; version {version - 1} is kept")
        else:
            # a plan needs no value: only what forbids this way of rotating at all
            rotate.refuse(name, spec, supplied or rule.kind == "external")
            found = rotate.stored(bao, name, now)
            rotate.check_finished(found)
            rotate.check_room(found, bao)
            source = "drawn here"
            if rule.kind == "external" or supplied:
                source = "given with --ask or --from-file"
            print(
                f"would write version {found.current + 1} of secret:{name} ({rule.kind}, "
                f"rule {rule.match!r}, {source}) and keep version {found.current} until --finish"
            )
    except SeedConfigError:
        raise
    except SeedError as exc:
        print(f"hnx secrets rotate: {exc}", file=sys.stderr)
        return 1
    if holders is None:
        print("redeploy: not known (pass the files and --registry)")
    else:
        checked = ", ".join(verifiers) or "none" if verifiers is not None else "not known"
        print(f"redeploy: holder {', '.join(holders) or 'unowned'}; verifiers {checked}")
    if copied and vault is None:
        print("the spec asks for a copy of it in the password vault: --copy updates it")
    if args.run:
        print(f"then: hnx secrets rotate {name} --finish --run")
    else:
        print("nothing was changed: add --run")
    for problem in problems:
        print(f"hnx secrets rotate: secret:{name} is rotated, but {problem}", file=sys.stderr)
    return 1 if problems else 0


def _audit(args: argparse.Namespace, now: datetime.datetime) -> int:
    if args.values:
        if not sys.stdin.isatty():
            raise SeedConfigError(
                "--values is run by the operator at a terminal, never by CI or a timer"
            )
        bao = value_store_from_env()
        print(
            f"this READS EVERY VALUE under {bao.base} mount {bao.mount!r} to compare them; "
            "none is shown or written",
            file=sys.stderr,
        )
        # asked on stderr: with the output redirected the question is still seen
        print("read them? [y/N] ", end="", file=sys.stderr, flush=True)
        try:
            answer = input()
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("hnx secrets audit: nothing was read", file=sys.stderr)
            return 2
        run = lambda: audit.values(bao, now)  # noqa: E731
    else:
        if not args.paths or not args.spec:
            raise SeedConfigError("--metadata needs --spec and the files that name the secrets")
        spec = load_spec(args.spec)
        owners, named = _owners(args, spec, _named(args.paths, spec))
        # not expected in the store; one that is there all the same is reported as stale
        for name in mentioned.set_aside(spec, named, owners):
            del named[name]
        bao = value_store_from_env()
        record = Path(args.drills) if args.drills else None
        run = lambda: audit.metadata(spec, bao, named, owners, now, record)  # noqa: E731
    report = run()
    for line in report.findings:
        print(line)
    for line in report.unmeasured:
        print(f"could not measure: {line}", file=sys.stderr)
    print(
        f"{report.names} stored name(s); {len(report.findings)} finding(s); "
        f"{len(report.unmeasured)} could not be measured"
    )
    return report.code


def _drill(args: argparse.Namespace, now: datetime.datetime) -> int:
    from homelabnext import sops
    from homelabnext.registry.model import RegistryError, build_registry, read_registry_doc

    spec = load_spec(args.spec)
    if not spec.drill:
        raise SeedConfigError("the spec lists no drill: nothing is drilled until it does")
    names = [n.removeprefix("secret:") for n in args.names] or list(spec.drill)
    failed, services = "", {}
    try:
        doc = read_registry_doc(sops.read_text(Path(args.registry)))
        build_registry(doc)
        services = doc["services"]
    except (OSError, sops.SopsError, RegistryError):  # their text can quote the file
        failed = f"--registry {args.registry}: cannot be read as a registry"
    if failed:
        raise SeedConfigError(failed)
    bao = value_store_from_env()
    try:
        return drill.drill(
            args.step, names, spec, bao, services, Path(args.record),
            site=args.site, registry=Path(args.registry), now=now, say=print,
        )  # fmt: skip
    except SeedConfigError:
        raise
    except SeedError as exc:
        print(f"hnx secrets drill: {exc}", file=sys.stderr)
        return 1


def _confirm(n: int, where: str, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        print("hnx secrets: not a terminal: pass --yes to write without asking", file=sys.stderr)
        return False
    answer = input(f"write {n} new secret(s) to {where}? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def main(
    argv: Sequence[str] | None = None,
    *,
    today: datetime.date | None = None,
    now: datetime.datetime | None = None,
) -> int:
    ap = argparse.ArgumentParser(prog="hnx secrets", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("plan", help="list every secret:<name> the files name, and its kind")
    sd = sub.add_parser("seed", help="create the missing secrets in OpenBao (and Vaultwarden)")
    for p in (pl, sd):
        p.add_argument("paths", nargs="+", help="the overlay and the roles you deploy")
    pl.add_argument("--spec", help="secrets.yml: how each name gets its value")
    pl.add_argument("--json", action="store_true")
    pl.add_argument("--registry", help="services.yml: owners, and the IdP clients' secrets")
    pl.add_argument(
        "--profiles", action="append", default=[], metavar="GLOB",
        help="compiled agent profiles: each one's gateway key; repeatable",
    )  # fmt: skip
    pl.add_argument(
        "--strict", action="store_true",
        help="exit 1 on an unowned or unclassified name, or a broad rule without an exception",
    )  # fmt: skip
    sd.add_argument("--spec", required=True, help="secrets.yml: how each name gets its value")
    sd.add_argument("--vaultwarden", action="store_true", help="also copy into Vaultwarden (bw)")
    sd.add_argument("--ask", action="store_true", help="prompt for each missing external secret")
    sd.add_argument(
        "--from-file", action="append", default=[], metavar="NAME=FILE",
        help="the value of NAME is FILE's contents (a key, a kubeconfig); repeatable",
    )  # fmt: skip
    sd.add_argument("--dry-run", action="store_true", help="read only: write nothing anywhere")
    sd.add_argument("--yes", action="store_true", help="write without asking")
    ro = sub.add_parser("rotate", help="write a secret's next version; --finish drops the old")
    ro.add_argument("name", help="the secret, with or without secret:")
    dr = sub.add_parser("drill", help="prove a rotation and its way back on drill/ secrets")
    dr.add_argument("step", choices=("run", "verify"))
    dr.add_argument("names", nargs="*", help="of the spec's drill: list (default: all of it)")
    dr.add_argument("--spec", required=True, help="secrets.yml")
    dr.add_argument("--registry", required=True, help="services.yml: who uses and verifies them")
    dr.add_argument("--record", required=True, help="the drill record (JSON; holds no value)")
    dr.add_argument(
        "--site", required=True, nargs="+", action="extend",
        help="the files and folders of the site: none may use a drill's name",
    )  # fmt: skip
    au = sub.add_parser("audit", help="report old, stale and doubled secrets")
    what = au.add_mutually_exclusive_group(required=True)
    what.add_argument("--metadata", action="store_true", help="ages and names; reads no value")
    what.add_argument(
        "--values", action="store_true",
        help="one value under two names: reads EVERY value, at a terminal",
    )  # fmt: skip
    for p in (ro, au):
        p.add_argument("paths", nargs="*", help="the overlay and the roles you deploy")
        p.add_argument("--spec", required=p is ro, help="secrets.yml")
        p.add_argument("--registry", help="services.yml: holders and verifiers")
        p.add_argument("--profiles", action="append", default=[], metavar="GLOB")
    au.add_argument("--drills", metavar="FILE", help="with --metadata: the drill record")
    how = ro.add_mutually_exclusive_group()
    how.add_argument("--ask", action="store_true", help="prompt for the new value")
    how.add_argument("--from-file", metavar="FILE", help="the new value: a 0600 file, or - (stdin)")
    ro.add_argument("--reason", default="", help="recorded in the secret's metadata")
    ro.add_argument(
        "--copy", action="store_true", help="also update the password vault's copy (bw)"
    )
    ro.add_argument("--finish", action="store_true", help="destroy the older versions")
    ro.add_argument("--force", action="store_true", help="finish though the probe did not pass")
    ro.add_argument("--back", action="store_true", help="write an older version again")
    ro.add_argument(
        "--version", type=int, action="append", default=[], metavar="N",
        help="with --finish (repeatable) or --back: the older version meant",
    )  # fmt: skip
    ro.add_argument("--run", action="store_true", help="do it (without: print what would happen)")
    args = ap.parse_args(argv)
    now = now or datetime.datetime.now(datetime.UTC)
    if args.cmd in ("rotate", "audit", "drill"):
        try:
            handle = {"rotate": _rotate, "audit": _audit, "drill": _drill}[args.cmd]
            return handle(args, now)
        except SeedError as exc:  # the arguments, the spec or the settings
            print(f"hnx secrets {args.cmd}: {exc}", file=sys.stderr)
            return 2
        except KeyboardInterrupt:  # no traceback: nothing was measured, or not all was done
            after = {
                "rotate": "run it again without --run to see where the name stands",
                "audit": "nothing was judged",
                "drill": "the next `drill run` cleans what it left",
            }[args.cmd]
            print(f"hnx secrets {args.cmd}: interrupted; {after}", file=sys.stderr)
            return 130
    try:
        spec = load_spec(args.spec) if args.spec else Spec()
        found = scan(args.paths)
        for name in spec.also:
            found.setdefault(name, ["the spec's also"])
        found = dict(sorted(found.items()))
        if args.cmd == "plan":
            day = today or now.date()
            _check_exceptions(args.spec, spec, day)
            owners = None
            if args.registry or args.profiles or args.strict:
                from .owners import collect  # the generators, only when asked for

                owners = collect(
                    args.paths, (*spec.also, *spec.drill), args.registry, args.profiles
                )
                found = owners.extend(found)
            _refuse_unrotated(found, spec)
            aside = mentioned.set_aside(spec, found, owners)
            code = _plan(found, spec, args.json, owners, aside)
            return _strict(found, spec, owners, day) if args.strict else code
        given = _given(args.from_file)
        if args.ask and not sys.stdin.isatty():
            print("hnx secrets: --ask needs a terminal; external values are left", file=sys.stderr)
            args.ask = False
        bao = OpenBaoKV.from_env()
        aside = mentioned.set_aside(spec, found)
        if supplied := sorted(set(given or {}) & set(aside)):
            raise SeedConfigError(
                ", ".join(f"secret:{n}" for n in supplied)
                + ": only mentioned (the spec's mentioned), so seed takes no value for it"
            )
        names = [n for n in found if n not in aside]
    except SeedError as exc:  # the arguments, the spec or the settings: a usage error
        print(f"hnx secrets: {exc}", file=sys.stderr)
        return 2
    try:  # from here a SeedError is a backend failing, not the caller
        if not args.dry_run:
            preview = seed(
                names, spec, bao, dry_run=True, ask=_ask if args.ask else None, given=given
            )
            pending = sum(1 for o in preview if o.openbao == "would-create")
            pending += sum(1 for o in preview if o.openbao == "needs-value") if args.ask else 0
            if pending and not _confirm(pending, bao.base, args.yes):
                return 1
        vault = (
            Vaultwarden(spec.vaultwarden_folder, dry_run=args.dry_run) if args.vaultwarden else None
        )
        out = seed(
            names, spec, bao, vault, dry_run=args.dry_run, ask=_ask if args.ask else None,
            given=given,
        )  # fmt: skip
    except SeedConfigError as exc:  # BW_SESSION unset, or a supplied value a rule refuses
        print(f"hnx secrets: {exc}", file=sys.stderr)
        return 2
    except SeedError as exc:
        print(f"hnx secrets: {exc}", file=sys.stderr)
        return 1
    for o in out:
        line = f"{o.openbao:<12} {o.vaultwarden:<12} {o.kind:<12} secret:{o.name}"
        print(line + (f"  {o.detail}" if o.detail else ""))
    errors = sum(1 for o in out if "error" in (o.openbao, o.vaultwarden))
    owed = sum(1 for o in out if o.openbao in ("needs-value", UNCLASSIFIED))
    print(f"{len(out)} secret(s); {errors} error(s); {owed} still need a value or a rule")
    if errors:
        return 1
    return 3 if owed and not args.dry_run else 0


def _check_exceptions(path: str | None, spec: Spec, today: datetime.date) -> None:
    """ADR-0045 decision 11: no transitional exception further than 180 days from its commit."""
    try:
        problems = standing.date_problems(path, spec.exceptions, today) if path else []
    except standing.StandingError as exc:
        raise SeedConfigError(str(exc)) from None
    if problems:
        raise SeedConfigError("; ".join(problems))


def _refuse_unrotated(found: dict[str, list[str]], spec: Spec) -> None:
    """A name the files hold, under a permanent exception, whose rule sets no short ``max_age``
    (the spec's own load judges the rules; this judges the names)."""
    if names := spec.unrotated_permanent(found):
        raise SeedConfigError(
            ", ".join(f"secret:{n}" for n in names)
            + ": under a permanent exception, so its rule needs a max_age of at most 90d"
        )


def _plan(
    found: dict[str, list[str]], spec: Spec, as_json: bool, owners: Owners | None,
    aside: dict[str, str],
) -> int:  # fmt: skip
    rows = [
        {
            "name": n,
            "kind": spec.rule(n).kind,
            "by": "rule" if spec.matched(n) else ("default" if spec.default else "none"),
            "named_in": where,
        }
        for n, where in found.items()
    ]
    if owners is not None:
        for r in rows:
            r["owner"] = ",".join(owners.of(r["name"])) or "unowned"
    for r in rows:
        if r["name"] in aside:
            r["mentioned"] = aside[r["name"]]
            r.pop("owner", None)
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    rows = [r for r in rows if "mentioned" not in r]
    for r in rows:
        more = len(r["named_in"]) - 1
        also = f" and {more} more" if more else ""
        mark = " (default)" if r["by"] == "default" else ""
        owner = f" {r['owner']:<28}" if owners is not None else ""
        print(f"{r['kind']:<12}{owner} secret:{r['name']}{mark}  ({r['named_in'][0]}{also})")
    unclassified = sum(1 for r in rows if r["kind"] == UNCLASSIFIED)
    unowned = ""
    if owners is not None:
        unowned = f"; {sum(1 for r in rows if r['owner'] == 'unowned')} unowned"
    if aside:
        print("only mentioned (nothing reads them; no command acts on them):")
        for name, why in aside.items():
            print(f"  secret:{name}  ({found[name][0]}): {why}")
    only = f"; {len(aside)} only mentioned" if aside else ""
    print(
        f"{len(rows)} secret(s); {unclassified} unclassified (add a rule; never generated)"
        f"{unowned}{only}"
    )
    return 0


def _strict(found: dict[str, list[str]], spec: Spec, owners: Owners, today: datetime.date) -> int:
    findings = [
        f"the exception {e.match!r} expired on {e.expires}: it covers nothing"
        for e in spec.expired(today)
    ]
    aside = mentioned.set_aside(spec, found, owners)
    findings += mentioned.problems(spec, found, owners)
    for name in found:
        if name in aside:
            continue
        who = owners.of(name)
        if spec.rule(name).kind == UNCLASSIFIED:
            findings.append(f"secret:{name} is unclassified: no rule in the spec matches it")
        if not who:
            findings.append(f"secret:{name} is unowned: no principal declares it")
        elif len(who) > 1:
            findings.append(f"secret:{name} has more than one owner: {', '.join(who)}")
        holders = [w for w in who if w.startswith(("service:", "profile:"))]
        if holders and owners.is_admin(name):
            findings.append(
                f"secret:{name} is a gateway's admin key, held by {', '.join(holders)}: "
                "no client holds it"
            )
        if hit := spec.shadowed_mark(name):
            findings.append(
                f"secret:{name}: the unmarked rule {hit[0].match!r} hides the marked rule "
                f"{hit[1].match!r}"
            )
    findings += [
        f"the rule {r.match!r} is broad and no standing exception covers it"
        for r in spec.unexcepted_broad(today)
    ]
    for line in findings:
        print(f"hnx secrets plan: {line}", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
