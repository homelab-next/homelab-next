# SPDX-License-Identifier: Apache-2.0
"""``hnx modules remove ID`` (ADR-0040 decision 3, plan step 12; docs/modules/remove.md).

Without ``--run`` it prints the plan and changes nothing.  With ``--run`` it does the steps, in
order, and writes each to one record file before and after, so an interrupted removal goes on
where it stopped: export, the module's remove playbook, the lists of labelled objects per kind,
tombstones, approvals for the destructive lists, and the proof (the decommission audit).

It deletes nothing.  It runs playbooks through ``ansible-playbook``, writes files, and leaves the
deleting to each provider's own apply.  It opens no connection of its own.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from homelabnext import paths, tlp
from homelabnext.broker import digest_of
from homelabnext.decommission import contributions as mc
from homelabnext.decommission.engine import render
from homelabnext.decommission.model import Status
from homelabnext.modules import apply, export_ceiling, rules
from homelabnext.modules import loader as ld
from homelabnext.modules import swap_evidence as se
from homelabnext.modules.census import NAME_RE
from homelabnext.modules.remove_lists import (
    ACTION,
    DESTRUCTIVE,
    LIST_KINDS,
    Doc,
    Removal,
    Stop,
    approval_of,
    broker_manifest,
    lists,
    tombstones,
)
from homelabnext.state import atomic_write_text

SCHEMA = "module-removal/1"
_TIMEOUT = 3600
_MAX_EXPORT_FILES = 100_000
_TAIL = 20
Runner = Callable[[list[str], int], tuple[int, str]]


def _run(argv: list[str], timeout: int) -> tuple[int, str]:
    """Exit code and output, standard error among it (it says why a playbook did not run)."""
    try:
        done = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout,
            env=os.environ | {"ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (124 if isinstance(exc, subprocess.TimeoutExpired) else 127), str(exc)
    return done.returncode, done.stdout


def _names(site: Doc, mods: Mapping[str, Doc]) -> set[str]:
    """The modules a site selects (not rules.selected: it may name one whose directory is gone)."""
    out = {c["provider"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    out |= set(site.get("features", {}))
    return out | {n for n, m in mods.items() if m.get("kind") == "core"}


def _site(doc: Any, where: str) -> Doc:
    if errs := ld._errors(ld._schema("platform", "module_selection.schema.json"), doc):
        raise ValueError(f"site selection {where}: schema: {errs[0]}")
    return doc


def checkouts(args: argparse.Namespace) -> tuple[Path, Path | None]:
    """The public checkout and the overlay (None without ``--overlay``)."""
    root = args.root.resolve() if args.root else paths.checkout_root()
    if root is None:
        raise ValueError("not a source checkout: pass --root")
    return root, args.overlay.resolve() if args.overlay else None


def _later_site(repo: Path, base: str, later: str, site_path: Path) -> Doc:
    """The site as committed at ``later``, a commit that has ``base`` in its history: only its
    ``export_destinations`` are read, so that a removal whose base lists none can go on."""
    sha = se.resolve_base(repo, later)
    if se._git(repo, "merge-base", "--is-ancestor", base, sha).returncode:
        raise ValueError(f"--destinations-base {later}: it does not come after --base")
    data = se.read_base(repo, sha, site_path.resolve().relative_to(repo).as_posix())
    return _site(ld.parse_yaml(ld._decoded(data)), f"{site_path} at --destinations-base")


def load(args: argparse.Namespace) -> Removal:
    """Everything the plan and the run read, or a sentence why not."""
    mid = args.module
    if len(mid) > 64 or not NAME_RE.fullmatch(mid):
        raise ValueError(f"not a module id: {mid[:64]!r}")
    root, overlay = checkouts(args)
    lab = overlay / "lab" if overlay else None
    site_path = args.site or (lab and lab / "modules.yml")
    services_path = args.services or (lab and lab / "services.yml")
    if not site_path or not services_path:
        raise ValueError("needs the site selection and its registry: --site and --services")
    repo, places, base, tree = mc.base_inputs(
        root, overlay, examples=args.examples, base=args.base, ci_base=args.ci_base
    )
    subject = mc.subject_at(repo, base, mid, places)

    def at_base(path: Path) -> Any:
        try:
            rel = path.resolve().relative_to(repo).as_posix()
        except ValueError:
            raise ValueError(f"{path}: not in the repository whose base is read") from None
        data = se.read_base(repo, subject.sha, rel)
        return ld.parse_yaml(ld._decoded(data))

    for place in places:
        data = se.read_base(repo, subject.sha, f"{place}/{mid}/module.yml", missing_ok=True)
        if data is not None:
            break
    doc = ld.parse_yaml(ld._decoded(data))  # subject_at held it to the schema
    site = _site(ld.load_input(site_path), str(site_path))
    before = _site(at_base(Path(site_path)), f"{site_path} at the base")
    listing = before
    if later := getattr(args, "destinations_base", None):
        listing = _later_site(repo, subject.sha, later, Path(site_path))
    out = Removal(
        module=mid,
        sha=subject.sha,
        doc=doc,
        subject=subject,
        mod_dir=tree.dirs.get(mid),
        selected=_names(site, tree.mods),
        ids=set(tree.mods) | mc.module_ids_at(repo, subject.sha, places),
        rows_before=mc.service_rows(at_base(Path(services_path)), "at the base"),
        rows_now=mc.read_services(services_path),
        destinations=listing.get("export_destinations", []),
    )
    instances = {
        c["instance"]
        for v in before["slots"].values()
        if isinstance(v, list)
        for c in v
        if c["provider"] == mid
    }
    now = {c["instance"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    out.held = (subject.rows | (instances - now)) & set(out.rows_before)
    out.successors = now
    # an instance name no successor serves is the module's own row
    subject.rows |= instances - now
    for other in out.selected & set(tree.mods) - {mid}:
        m = tree.mods[other]
        out.others_secrets |= {c["secret"] for c in m.get("credentials", [])}
        out.others_tables |= {d["table"] for d in m.get("data", []) if "table" in d}
    _refuse(out, tree.mods, site)
    return out


def _refuse(r: Removal, mods: dict[str, Doc], site: Doc) -> None:
    """Refuse while the site selects the module, or a selected module needs a slot only it gave."""
    needs: dict[str, str] = {}
    for slot in r.doc.get("provides", {}).get("slots", {}):
        line = site["slots"].get(slot)
        if not isinstance(line, list) or all(c["provider"] == r.module for c in line):
            known = {n: m for n, m in mods.items() if n != r.module}
            here = {"slots": {}, "features": dict.fromkeys(r.selected & set(known))}
            for name, how in rules.dependants(f"cap:{slot}", known, here).items():
                if how == "requires":
                    needs[name] = slot
    why = []
    if r.module in r.selected:
        why.append(f"the site still selects {r.module}")
    if needs:
        said = ", ".join(f"{n} needs {s}" for n, s in sorted(needs.items()))
        why.append(f"selected modules depend on it: {said}")
    if why:
        raise Stop("; ".join(why))


def datasets(r: Removal) -> tuple[list[Doc], str | None]:
    """The datasets to export, or none and the manifest's reason why the data may go.  (The
    schema gives every dataset an ``export``, so a manifest lacking one is refused as read.)"""
    remove = r.doc.get("lifecycle", {}).get("remove", {})
    if remove.get("export_first", True) is False:
        return [], str(remove.get("discard_reason", ""))
    return r.doc.get("data", []), None


def export_labels(owned: list[Doc], holds: str | None) -> dict[str, tlp.Label]:
    """Each dataset's export and its label: the dataset's declaration, and at least ``holds``
    when the module holds another's data (an abandoned replacement)."""
    labels = {d["id"]: rules.dataset_label(d)[0] for d in owned}
    return {k: tlp.strictest([v, holds]) if holds else v for k, v in labels.items()}


def destination_lines(destinations: list[Doc], wanted: Mapping[str, tlp.Label]) -> list[str]:
    """For a plan: what each export needs, and where the site lets it be kept."""
    out = []
    for name, label in sorted(wanted.items()):
        where = ", ".join(export_ceiling.holding(destinations, label))
        said = f"may be kept under {where}" if where else "BLOCKED: no declared directory holds it"
        out.append(f"export {name} is {label}: {said}")
    return out


def need_destinations(
    destinations: list[Doc], wanted: Mapping[str, tlp.Label], how: str, then: str
) -> None:
    """Stop, before ``then`` is done, when the site lists no directory for one of ``wanted``."""
    lacking = [
        f"{name} ({label})"
        for name, label in sorted(wanted.items())
        if not export_ceiling.holding(destinations, label)
    ]
    if lacking:
        raise Stop(
            f"no directory under export_destinations in the site may hold the export of "
            f"{', '.join(lacking)}; {then}. {how}"
        )


DECLARE = (
    "List such a directory there, merge that, and run again with the same --base and --record, "
    "adding --destinations-base COMMIT (the merged commit)"
)


def plan_text(
    r: Removal, inventory: Mapping[str, Any] | None, holds: str | None = None
) -> list[str]:
    owned, discard = datasets(r)
    found, unread = lists(r, inventory)
    remove = r.doc.get("lifecycle", {}).get("remove", {})
    out = [f"plan: remove {r.module} as of {r.sha[:12]} (nothing is changed without --run)"]
    out.append(
        f"export: none, the manifest says why: {discard}"
        if discard is not None
        else f"export: {', '.join(d['id'] for d in owned) or 'no datasets'}"
    )
    out += destination_lines(r.destinations, export_labels(owned, holds))
    out.append(f"playbook: {remove.get('playbook', 'none')}")
    for kind, names in found.items():
        need = " (needs an approval)" if kind in DESTRUCTIVE and names else ""
        out.append(f"reconcile {kind}: {', '.join(names) or 'nothing'}{need}")
    if unread:
        out.append(f"not read in the census, so no list: {', '.join(unread)}")
    for kind, names in tombstones(r).items():
        out.append(f"tombstone {kind}: {', '.join(names) or 'none'}")
    out.append("then: the decommission audit must find no remnant and prove every declared kind")
    return out


# ------------------------------------------------------------------------- the run


def may_hold(
    destinations: list[Doc], what: str, path: Path, label: object, how: str = DECLARE
) -> None:
    """Stop unless the site declares a destination at ``path`` that may hold ``label``."""
    why = export_ceiling.problem(export_ceiling.ceiling_at(destinations, path), label)
    if why:
        raise Stop(
            f"{what}: {path}: {why}; nothing was read from it. A directory that may hold it "
            f"stands under export_destinations in the site. {how}"
        )


def receipt(path: Path) -> Doc:
    """``path``, ``size`` and ``sha256`` of an exported copy that is readable here: a file, or a
    directory (the digest is over every file's name, size and digest)."""
    if path.is_symlink() or not (path.is_file() or path.is_dir()):
        raise Stop(f"export {path}: not a file or a directory")
    files = [path] if path.is_file() else sorted(path.rglob("*"))
    if any(p.is_symlink() for p in files) or len(files) > _MAX_EXPORT_FILES:
        raise Stop(f"export {path}: holds a symbolic link, or too many files")
    total, size, count = hashlib.sha256(), 0, 0
    for p in files:
        if not p.is_file():
            continue
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            while block := fh.read(1 << 20):
                h.update(block)
        n = p.stat().st_size
        size, count = size + n, count + 1
        if path.is_dir():
            line = [p.relative_to(path).as_posix(), n, h.hexdigest()]
            total.update(json.dumps(line).encode() + b"\n")
        else:
            total = h
    if not size:
        raise Stop(f"export {path}: empty ({count} file(s))")
    return {"path": str(path.resolve()), "size": size, "sha256": total.hexdigest()}


def export_playbook(r: Removal, owned: list[Doc]) -> list[Doc]:
    """One play per host role that runs the export hook of a dataset there."""
    plays = []
    own = {Path(e["file"]).name: e["file"] for e in r.doc["contributes"].get("roles", [])}
    for host in r.doc.get("requires", {}).get("hosts", []):
        tasks = []
        for via in sorted({d["export"]["via"] for d in owned} & set(host.get("roles", []))):
            name = via.removeprefix("role:")
            where = str(r.mod_dir / own[name]) if name in own and r.mod_dir else name
            tasks.append({"ansible.builtin.include_role": {"name": where, "tasks_from": "export"}})
        if tasks:
            group = apply.module_group(r.module, host["role"])
            plays.append({"hosts": group, "become": True, "tasks": tasks})
    return plays


def _play(args: argparse.Namespace, run: Runner, playbook: Path) -> str:
    """Run one playbook, only when every play of it has a host: ``ansible-playbook`` exits 0 on a
    group the inventory lacks, which would read as removed."""
    if not args.inventory:
        raise Stop("needs --inventory (with the module's groups, as the base selection made them)")
    argv = [args.ansible_playbook, "-i", str(args.inventory)]
    rc, out = run([*argv, "--list-hosts", str(playbook)], _TIMEOUT)
    if rc != 0:
        said = f"{playbook.name}: ansible-playbook --list-hosts failed (exit {rc})"
        raise Stop(said, out.splitlines()[-_TAIL:])
    counts = re.findall(r"hosts \((\d+)\):", out)
    if not counts or "0" in counts:
        raise Stop(f"{playbook.name}: a play has no host in {args.inventory}; nothing was run")
    rc, out = run([*argv, str(playbook)], _TIMEOUT)
    if rc != 0:
        said = f"{playbook.name}: ansible-playbook failed (exit {rc})"
        raise Stop(said, out.splitlines()[-_TAIL:])
    return out


class Record:
    """The one file of a removal, rewritten atomically."""

    def __init__(self, path: Path, module: str, sha: str) -> None:
        self.path = path
        if path.exists():
            doc = ld.load_json(path)
            if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
                raise ValueError(f"record {path}: not a removal record")
            if (doc.get("module"), doc.get("base")) != (module, sha):
                raise ValueError(f"record {path}: another module's or another base's removal")
            self.doc = doc
        else:
            self.doc = {"schema": SCHEMA, "module": module, "base": sha, "done": [], "step": None}
            self.doc |= {"exports": {}, "approvals": {}}

    def save(self) -> None:
        atomic_write_text(
            self.path, json.dumps(self.doc, indent=2, sort_keys=True) + "\n", mode=0o600
        )

    @contextlib.contextmanager
    def step(self, name: str) -> Iterator[None]:
        """``step`` names the step being done; ``done`` gets it when it came through."""
        self.doc["step"] = name
        self.save()
        yield
        self.doc["step"] = None
        if name not in self.doc["done"]:
            self.doc["done"].append(name)
        self.save()

    def beside(self, suffix: str) -> Path:
        return self.path.with_name(f"{self.path.stem}.{suffix}")


def audit(r: Removal, args: argparse.Namespace) -> tuple[Any, list[str]]:
    """The decommission audit, in process: its report and what is still open (with no census
    that is at least "nothing was looked at")."""
    inventory = mc.read_inventory(args.running) if args.running else None
    secrets = mc.read_snapshot_secrets(args.snapshot) if args.snapshot else None
    # a successor's instance keeps a row name the provider's manifest declares: that row is
    # the successor's, and only that name is left out
    kept = r.subject.shared_rows & r.successors & set(r.rows_now)
    for name in sorted(kept):
        print(f"exempt: row {name}: a successor's instance keeps the name")
    services = [n for n in r.rows_now if n not in kept]
    report = mc.audit(r.subject, inventory, secrets, r.ids, services)
    review = {x.plane for x in report.results if x.status is Status.REVIEW}
    left = {x.plane for x in report.remnants} | set(report.not_proven)
    left = sorted(left | (review - {"volumes"}))  # data left on a host is the operator's
    if inventory is None:
        left.append("no census (--running)")  # nothing was looked at
    return report, left


def _finish(r: Removal, args: argparse.Namespace, record: Record) -> int:
    """The proof of a removal."""
    with record.step("proof"):
        report, left = audit(r, args)
        record.doc["finished"] = not left
        record.doc["open"] = left
    print(render(report))
    if left:
        print(f"not finished: {', '.join(left)}; run again with a newer census")
        return 1
    print(f"{r.module} is removed")
    return 0


def _reconcile_file(
    record: Record,
    module: str,
    kind: str,
    names: list[str],
    unread: list[str],
    expires: str | None = None,
) -> None:
    doc = {"module": module, "kind": kind, "read": kind not in unread, "delete": names}
    if expires:
        doc["expires"] = expires  # of the approval that released this list
    path = record.beside(f"reconcile.{kind}.json")
    atomic_write_text(path, json.dumps(doc, indent=2) + "\n", mode=0o600)


def run_removal(
    r: Removal, args: argparse.Namespace, record: Record, run: Runner, now: dt.datetime
) -> int:
    done = record.doc["done"]
    owned, discard = datasets(r)
    if "export" in done and "playbook" not in done:
        for name, kept in sorted(record.doc["exports"].items()):
            if receipt(Path(kept["path"])) != kept:
                raise Stop(
                    f"export {name} ({kept['path']}) is not the copy the record holds; nothing "
                    "was removed (a new copy needs a new record)"
                )
    how = getattr(args, "declare_how", None) or DECLARE
    if holds := getattr(args, "holds", None):
        record.doc["holds"] = holds  # kept: a later run on this record counts it too
        record.save()
    labels = export_labels(owned, record.doc.get("holds"))
    if "export" not in done:
        need_destinations(r.destinations, labels, how, "nothing was exported")
        plays = export_playbook(r, owned)
        if plays and "export-run" not in done:
            with record.step("export-run"):
                book = record.beside("export.yml")
                atomic_write_text(book, json.dumps(plays, indent=2) + "\n", mode=0o600)
                _play(args, run, book)
        if bare := [x for x in args.export if not x.partition("=")[2]]:
            raise ValueError(f"--export {bare[0]}: not DATASET=PATH")
        given = dict(x.partition("=")[::2] for x in args.export)
        if unknown := sorted(set(given) - {d["id"] for d in owned}):
            raise ValueError(f"--export: no dataset {', '.join(unknown)} to export")
        held = {name: kept["path"] for name, kept in record.doc["exports"].items()}
        for name, path in (held | given).items():
            may_hold(r.destinations, f"--export {name}", Path(path), labels.get(name), how)
        for name, path in given.items():
            record.doc["exports"][name] = receipt(Path(path))
        record.save()
        if missing := [d["id"] for d in owned if d["id"] not in record.doc["exports"]]:
            raise Stop(
                f"waiting for the export of {', '.join(missing)}: fetch each copy and pass "
                "--export DATASET=PATH"
            )
        with record.step("export"):
            record.doc["discard_reason"] = discard
    if "playbook" not in done:
        with record.step("playbook"):
            remove = r.doc.get("lifecycle", {}).get("remove")
            if remove:
                book = r.mod_dir / remove["playbook"] if r.mod_dir else None
                if book is None or not book.is_file() or book.is_symlink():
                    raise Stop(
                        f"{remove['playbook']} is not in the tree: remove the module before "
                        "deleting its directory"
                    )
                _play(args, run, book)
    inventory = mc.read_inventory(args.running) if args.running else None
    with record.step("reconcile"):
        found, unread = lists(r, inventory)
        record.doc["lists"], record.doc["unread"] = found, unread
        for kind in LIST_KINDS:
            # a destructive list is handed to nobody before its approval (below)
            held = kind in DESTRUCTIVE and bool(found.get(kind))
            _reconcile_file(record, r.module, kind, [] if held else found.get(kind, []), unread)
    with record.step("tombstones"):
        old = record.doc.get("tombstones", {})
        record.doc["tombstones"] = {
            k: sorted({*v, *old.get(k, [])}) for k, v in tombstones(r).items()
        }
    wanted = {
        k: {"module": r.module, "kind": k, "names": found[k]} for k in DESTRUCTIVE if found.get(k)
    }
    with record.step("approvals"):
        approvals = record.doc["approvals"]
        if args.approval:
            if not args.broker_manifest:
                raise ValueError("--approval needs --broker-manifest FILE (the site's)")
            manifest = broker_manifest(args.broker_manifest)
            for path in args.approval:
                kind, entry = approval_of(path, wanted, manifest, now)
                if entry is None:
                    print(f"approval {path.name}: no {kind} list is waiting; skipped")
                else:
                    approvals[kind] = entry
        waiting = [
            k
            for k, params in wanted.items()
            if approvals.get(k, {}).get("list") != digest_of(params)
            or dt.datetime.fromisoformat(approvals[k]["expires"]) <= now
        ]
        for kind in waiting:
            proposal = {"action": ACTION, "params": wanted[kind]}
            atomic_write_text(
                record.beside(f"proposal.{kind}.json"),
                json.dumps(proposal, indent=2) + "\n",
                mode=0o600,
            )
        for kind in sorted(set(wanted) - set(waiting)):
            until = approvals[kind]["expires"]
            _reconcile_file(record, r.module, kind, found[kind], unread, until)
        record.doc["waiting"] = waiting
        record.save()
        if waiting:
            raise Stop(
                f"waiting for approval of: {', '.join(waiting)} (file each proposal with the "
                "broker, then pass --approval FILE)"
            )
    return _finish(r, args, record)


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("module", metavar="ID")
    p.add_argument("--run", action="store_true", help="act; without it the plan is printed")
    p.add_argument("--root", type=Path, help="the repository root (default: this checkout)")
    p.add_argument("--overlay", type=Path, help="a private overlay checkout (lab/modules/)")
    p.add_argument("--examples", action="store_true", help="also the example modules")
    p.add_argument("--site", type=Path, help="the site selection, without the module")
    p.add_argument("--services", type=Path, help="the site's registry, without its rows")
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--base", help="the commit that still selects the module")
    which.add_argument("--ci-base", action="store_true", help="pick the base as CI does")
    p.add_argument("--record", type=Path, help="the removal's record file (needed with --run)")
    p.add_argument(
        "--destinations-base",
        metavar="REV",
        help="a later commit whose site lists export_destinations (default: --base)",
    )
    p.add_argument("--inventory", type=Path, help="the Ansible inventory the playbooks run on")
    p.add_argument("--ansible-playbook", default="ansible-playbook")
    p.add_argument("--running", type=Path, help="the census (platform/module_inventory)")
    p.add_argument("--snapshot", type=Path, help="a decommission snapshot (secret names)")
    p.add_argument("--export", action="append", default=[], metavar="DATASET=PATH")
    p.add_argument("--approval", action="append", default=[], type=Path, metavar="FILE")
    p.add_argument(
        "--broker-manifest", type=Path, help="the site's broker manifest (needed with --approval)"
    )


def main(args: argparse.Namespace, *, run: Runner = _run, now: dt.datetime | None = None) -> int:
    try:
        r = load(args)
        if not args.run:
            inventory = mc.read_inventory(args.running) if args.running else None
            print("\n".join(plan_text(r, inventory, getattr(args, "holds", None))))
            return 0
        if not args.record:
            raise ValueError("--run needs --record FILE")
        with one_run(args.record, "removal"):
            record = Record(args.record, r.module, r.sha)
            return run_removal(r, args, record, run, now or dt.datetime.now(dt.UTC))
    except (Stop, OSError, ValueError, KeyError, RecursionError) as exc:
        return refused("remove", exc)


@contextlib.contextmanager
def one_run(record: Path, what: str) -> Iterator[None]:
    """One run at a time on a record file."""
    record.parent.mkdir(parents=True, exist_ok=True)
    lock = os.open(f"{record}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, mode=0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Stop(f"record {record} is in use by another {what}") from None
        yield
    finally:
        os.close(lock)


def refused(command: str, exc: Exception) -> int:
    """Say why on standard error: exit 1 for a step that cannot go on, else 2."""
    tail, code = (exc.tail, 1) if isinstance(exc, Stop) else ([], 2)
    print(f"hnx modules {command}: {_shown(str(exc))}", file=sys.stderr)
    for line in tail:
        print(f"  | {_shown(line)}", file=sys.stderr)
    return code


def _shown(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in text[:800])
