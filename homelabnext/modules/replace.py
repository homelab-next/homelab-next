# SPDX-License-Identifier: Apache-2.0
"""``hnx modules replace FROM TO`` (ADR-0040 decision 5, plan step 14; docs/modules/replace.md):
steps 1 to 5 of the protocol: plan, shadow, conformance, migrate into the shadow, compare.

Without ``--run`` it prints the plan and changes nothing.  With ``--run`` it does the steps in
order and keeps the draft ``platform/module_swap`` record, plus a state file beside it, so an
interrupted run goes on where it stopped.  The plan is computed again on every run and compared
with the record; the conformance report, the exports and the comparison are judged again on every
run.  The state file only saves work: it is no evidence.

It deletes nothing, switches nothing and opens no connection of its own: it runs playbooks
through ``ansible-playbook`` and writes files.  Steps 6 to 9 are plan step 15.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext.decommission import contributions as mc
from homelabnext.modules import loader as ld
from homelabnext.modules import remove, rules
from homelabnext.modules import swap as ms
from homelabnext.modules import swap_evidence as se
from homelabnext.modules.census import NAME_RE
from homelabnext.modules.remove_lists import Stop
from homelabnext.state import atomic_write_text

SCHEMA = "module-replace-state/1"
#: the record's fields the plan computes: compared on every run
PLANNED = ("swap_id", "from_module", "to_module", "slots", "route", "legs", "dependants")
#: the record's other fields a run may find there
ALLOWED = ("migration", "start_empty", "meaning_changes")
Doc = dict[str, Any]


@dataclass
class Replacement:
    """What every step reads: the two modules, the site, the manifests and the base commit."""

    frm: str
    to: str
    root: Path  # the public checkout
    repo: Path  # the repository whose commit is the base (the overlay's, if one is given)
    sha: str
    places: list[str]  # where that repository keeps modules
    tree: ld.Tree
    site: Doc
    rows: dict[str, dict[str, Doc]]  # module -> its contributed service rows
    slots: dict[str, Doc]  # the slot registry, read from the base
    pairs: list[tuple[str, str]] = field(default_factory=list)  # the moving (slot, instance)

    @property
    def mods(self) -> dict[str, Doc]:
        return self.tree.mods

    def privileged(self, slot: str) -> bool:
        entry = self.slots.get(slot, {})
        return bool(entry.get("privileged") or entry.get("authority"))

    def trusted(self, path: Path) -> bytes:
        """``path`` as committed: in the base's repository, the base's; in the public checkout
        beside an overlay, its HEAD's, and only while the file there is the same."""
        path = Path(os.path.abspath(path))
        if path.is_relative_to(self.repo):
            return se.read_base(self.repo, self.sha, path.relative_to(self.repo).as_posix())
        rel = path.relative_to(self.root).as_posix()
        try:
            data = se.read_base(self.root, se.resolve_base(self.root, "HEAD"), rel)
        except se.EvidenceError:
            raise se.EvidenceError(
                f"{rel} cannot be read from the public checkout {self.root} at its HEAD: it must "
                "be a git checkout with the file committed"
            ) from None
        if ld.read_tree_file(self.root, rel) != data:
            raise Stop(f"{rel} in the public checkout differs from its HEAD: commit or restore it")
        return data

    def trusted_manifest(self, mid: str) -> tuple[Path, Doc]:
        """The module's directory and its manifest as :meth:`trusted` reads it."""
        where = self.tree.dirs[mid]
        return where, ld.parse_yaml(ld._decoded(self.trusted(where / "module.yml")))


def load(args: argparse.Namespace) -> Replacement:
    for mid in (args.from_module, args.to_module):
        if len(mid) > 48 or not NAME_RE.fullmatch(mid):
            raise ValueError(f"not a module id: {mid[:64]!r}")
    if args.from_module == args.to_module:
        raise Stop(f"FROM and TO are both {args.from_module}: a replacement needs two modules")
    root, overlay = remove.checkouts(args)
    lab = overlay / "lab" if overlay else None
    site_path = args.site or (lab and lab / "modules.yml")
    if not site_path:
        raise ValueError("needs the site selection: --site (or --overlay)")
    repo, places, base, tree = mc.base_inputs(
        root, overlay, examples=args.examples, base=args.base, ci_base=args.ci_base
    )
    sha = se.resolve_base(repo, base)
    site = remove._site(ld.load_input(site_path), str(site_path))
    r = Replacement(
        args.from_module, args.to_module, root, repo, sha, places, tree, site,
        ld.inputs(tree).rows, {},
    )  # fmt: skip
    registry = root / "examples" / "modules" / "slots.yml"
    r.slots = ld.parse_yaml(ld._decoded(r.trusted(registry)))["slots"]
    for mid in (r.frm, r.to):
        if mid not in r.mods:
            raise Stop(f"{mid} has no manifest")
    r.pairs = sorted(
        (slot, c["instance"])
        for slot, lines in site["slots"].items()
        if isinstance(lines, list)
        for c in lines
        if c["provider"] == r.frm
    )
    if not r.pairs:
        raise Stop(f"the site selects {r.frm} for no slot: there is nothing to replace")
    if r.to in rules.selected(site, r.mods):
        raise Stop(
            f"the site already selects {r.to}: a shadow of it would share its data, secrets and "
            "grants"
        )
    return r


# ------------------------------------------------------------------------- the plan


def swap_id(r: Replacement) -> str:
    text = f"{r.frm}-to-{r.to}"
    if len(text) <= 64:
        return text
    return f"{text[:47]}-{hashlib.sha256(text.encode()).hexdigest()[:16]}"


def stateful(r: Replacement) -> list[tuple[str, str]]:
    """The moving slot instances that keep data."""
    return [p for p in r.pairs if r.slots.get(p[0], {}).get("stateful")]


def datasets(r: Replacement) -> tuple[list[tuple[str, str, str]], list[str], list[str]]:
    """What moves, as ``(<module>.<dataset>[@<instance>], slot, instance)`` once for every moving
    slot instance that holds it; FROM's own datasets that cannot be placed in one; and FROM's
    datasets in a slot that does not move, which stay where they are."""
    out, stuck, stays = [], [], []
    kept, chosen = stateful(r), rules.chosen(r.site)
    for mid, mod in rules.selected(r.site, r.mods).items():
        for d in mod.get("data", []):
            name, via = f"{mid}.{d['id']}", d.get("via")
            if via:
                cap, instance = via["cap"], via.get("instance")
                if cap not in chosen and (to := rules._fallback_to(mod, cap.removeprefix("cap:"))):
                    cap, instance = to, None
                hit = [p for p in r.pairs
                       if p[0] == cap.removeprefix("cap:") and instance in (None, p[1])]  # fmt: skip
                if not hit and mid == r.frm:
                    stays.append(f"{name} in {cap.removeprefix('cap:')}")
            elif mid != r.frm:
                continue
            elif len({s for s, _ in kept}) == 1:
                hit = kept
            else:
                stuck.append(name)
                continue
            out += [(name if len(hit) == 1 else f"{name}@{i}", s, i) for s, i in hit]
    return sorted(out), sorted(stuck), sorted(stays)


def stays_text(r: Replacement, stays: list[str]) -> str:
    return f"stays where it is, {r.to} does not get it: {', '.join(stays)}"


def left_behind(r: Replacement) -> list[str]:
    """What ``--start-empty`` leaves behind, one line each."""
    moving, stuck, _ = datasets(r)
    names = sorted([k for k, _, _ in moving] + stuck) or ["(no declared dataset)"]
    return ["--start-empty leaves all of these behind:", *names]


def stuck_text(r: Replacement, stuck: list[str]) -> str:
    slots = sorted({s for s, _ in stateful(r)})
    why = (
        f"does not say which of the slots {', '.join(slots)} it is in"
        if slots
        else "is in no moving slot that keeps data"
    )
    return (
        f"cannot move {', '.join(stuck)}: {r.frm}'s own data {why}; --start-empty REASON "
        "--decided-by WHO goes on and migrates nothing at all"
    )


def plan_record(r: Replacement) -> Doc:
    """The record the plan writes: computed, never read."""
    if any(s == "inference" for s, _ in r.pairs):
        raise Stop(
            f"nothing vouches for {r.to} in an inference slot: the role table still binds "
            f"{r.frm}, and an evaluation report has no field naming a module's model or endpoint; "
            "replace it with a swap record that rebinds the model roles, checked by hnx modules "
            "swap-check (docs/modules/swap-flow.md)"
        )
    slots = [{"slot": s, "instance": i} for s, i in r.pairs]
    diff = [{"slot": s, "instance": i, "from": r.frm, "to": r.to} for s, i in r.pairs]
    head = {"from_module": r.frm, "to_module": r.to, "slots": slots}
    report = ms.dependants_report(head, r.mods, r.site)
    doc = {"swap_id": swap_id(r), **head, "route": {"selection_diff": diff}}
    instances = sorted({i for _, i in r.pairs})
    if len(instances) > 1:
        doc["legs"] = [{"instance": i, "order": n} for n, i in enumerate(instances, 1)]
    doc["dependants"] = {"report": report, "blocked": ms.blocked(report)}
    if problems := ms.module_swap_problems(doc, r.mods, r.site):
        raise Stop("; ".join(problems))
    try:
        _, committed = r.trusted_manifest(r.to)
    except se.EvidenceError:
        raise Stop(f"{r.to}'s manifest is not committed: commit it in an earlier change") from None
    asked = ms.dependants_report(head, r.mods | {r.to: committed}, r.site)
    if lost := sorted(set(ms.blocked(asked)) - set(doc["dependants"]["blocked"])):
        raise Stop(
            f"{r.to}'s committed manifest cannot meet {', '.join(lost)}: commit the change to it "
            "first"
        )
    return doc


def plan_text(r: Replacement, doc: Doc) -> list[str]:
    out = [
        f"plan: replace {r.frm} with {r.to} as of {r.sha[:12]} (nothing is changed without --run)"
    ]
    out.append("slot instances: " + ", ".join(f"{s}/{i}" for s, i in r.pairs))
    for e in doc["dependants"]["report"]:
        why = f": {'; '.join(e['reasons'])}" if "reasons" in e else ""
        out.append(f"dependant {e['module']} ({e['relation']} {e['slot']}): {e['verdict']}{why}")
    moving, stuck, stays = datasets(r)
    out.append("datasets that move: " + (", ".join(k for k, _, _ in moving) or "none declared"))
    if stays:
        out.append(stays_text(r, stays))
    if stuck:
        out.append(f"BLOCKED: {stuck_text(r, stuck)}")
    if moving or stuck:
        out += left_behind(r)
    for mid in (r.frm, r.to):
        rows = ", ".join(sorted(r.rows.get(mid, {}))) or "none"
        out.append(f"contributions of {mid} to regenerate (service rows): {rows}")
    issued = sorted(c["secret"] for c in r.mods[r.to].get("credentials", []))
    out.append(f"credentials to reissue (from {r.to}): {', '.join(issued) or 'none'}")
    if blocked := doc["dependants"]["blocked"]:
        out.append(f"BLOCKED: {r.to} cannot meet {', '.join(blocked)}")
    return out


# ------------------------------------------------------------------------- the files


def read_record(path: Path, want: Doc) -> Doc | None:
    """The record at ``path`` when it is this replacement's and its plan is the computed one;
    None when there is no file."""
    if not os.path.lexists(path):
        return None
    doc = ld.load_json(path)
    if not isinstance(doc, dict) or doc.get("swap_id") != want["swap_id"] or (
        doc.get("from_module"), doc.get("to_module")
    ) != (want["from_module"], want["to_module"]):  # fmt: skip
        raise Stop(f"record {path}: not the record of this replacement")
    changed = [k for k in PLANNED if doc.get(k) != want.get(k)]
    changed += sorted(set(doc) - set(PLANNED) - set(ALLOWED))
    errs = ld._errors(ld._schema("platform", "module_swap.schema.json"), doc)
    if changed or errs:
        said = f"differs in {', '.join(changed)}" if changed else f"schema: {errs[0]}"
        raise Stop(
            f"record {path} {said}: it is not what the manifests and the site give now (edited, "
            "or they changed); move it away to plan again"
        )
    return doc


class Files:
    """The record and the state file beside it, rewritten atomically."""

    def __init__(self, path: Path, want: Doc, *, checked: bool = True) -> None:
        self.path = path
        self.doc = (read_record(path, want) if checked else None) or want
        self.state: Doc = {"schema": SCHEMA, "swap_id": want["swap_id"]}
        beside = self.beside("state.json")
        if os.path.lexists(beside):
            state = ld.load_json(beside)
            if (
                not isinstance(state, dict)
                or (state.get("schema"), state.get("swap_id")) != (SCHEMA, want["swap_id"])
            ):  # fmt: skip
                raise Stop(f"state {beside}: not the state of this replacement")
            for key in ("exports", "reexports"):
                got = state.get(key, {})
                if not isinstance(got, dict) or not all(isinstance(v, str) for v in got.values()):
                    raise Stop(f"state {beside}: {key} is not dataset to directory: move it away")
            self.state = state

    def beside(self, suffix: str) -> Path:
        return self.path.with_name(f"{self.path.stem}.{suffix}")

    def before_play(self, step: str) -> None:
        """Drop everything that depends on ``step``'s playbook, and save, before it runs: an
        interrupted run then holds nothing older than the play."""
        gone = [step, "reexports"]
        if step != "reexport":
            gone += ["import", "reexport"]
        if step == "export":
            gone += ["exports", "imported", "mark"]
            self.state["export_ran"] = True
        for key in gone:
            self.state.pop(key, None)
        self.doc.pop("migration", None)
        self.save()

    def save(self) -> None:
        for path, doc in ((self.beside("state.json"), self.state), (self.path, self.doc)):
            atomic_write_text(path, json.dumps(doc, indent=2, sort_keys=True) + "\n", mode=0o600)


# ------------------------------------------------------------------------- the run


def run_replacement(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    from homelabnext.modules import replace_compare, replace_migrate, replace_shadow

    if files.state.get("abandoned"):
        raise Stop(f"this replacement was abandoned: finish it with hnx modules remove {r.to}")
    files.save()
    print(f"plan: recorded in {files.path}")
    if blocked := files.doc["dependants"]["blocked"]:
        raise Stop(f"{r.to} cannot meet {', '.join(blocked)}: nothing was deployed")
    if stays := datasets(r)[2]:
        print(stays_text(r, stays))
    replace_migrate.decide(r, args, files)
    for line in replace_shadow.shadow(r, args, files, run):
        print(line)
    replace_compare.conformance(r, args, files)
    print("conformance: holds")
    replace_migrate.migrate(r, args, files, run, now)
    print("migrate: holds")
    replace_compare.compare(r, files)
    print("compare: holds")
    print(f"steps 1 to 5 hold for {r.to}; the switch (step 6) is not built: nothing was switched")
    return 0


def abandon(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    """Hand TO to ``hnx modules remove``, which exports, removes and lists; it deletes nothing."""
    if args.run:
        if not os.path.lexists(files.path):
            raise Stop(f"record {files.path} does not exist: nothing was deployed to abandon")
        files.state["abandoned"] = True
        files.save()
    argv = {
        "module": r.to, "run": args.run, "root": args.root, "overlay": args.overlay,
        "examples": args.examples, "site": args.site, "services": args.services, "base": r.sha,
        "ci_base": False, "record": args.run and files.beside("abandon.json"),
        "inventory": args.inventory, "ansible_playbook": args.ansible_playbook,
        "running": args.running, "snapshot": None, "export": [], "approval": [],
        "broker_manifest": None,
    }  # fmt: skip
    print(f"abandon: handing {r.to} to hnx modules remove")
    return remove.main(argparse.Namespace(**argv), run=run, now=now)


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("from_module", metavar="FROM")
    p.add_argument("to_module", metavar="TO")
    p.add_argument("--run", action="store_true", help="act; without it the plan is printed")
    p.add_argument("--abandon", action="store_true", help="give up: hand TO to modules remove")
    p.add_argument("--root", type=Path, help="the repository root (default: this checkout)")
    p.add_argument("--overlay", type=Path, help="a private overlay checkout (lab/modules/)")
    p.add_argument("--examples", action="store_true", help="also the example modules")
    p.add_argument("--site", type=Path, help="the site selection the swap starts from")
    p.add_argument("--services", type=Path, help="the site's registry (for --abandon)")
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--base", help="the commit that already holds the evidence")
    which.add_argument("--ci-base", action="store_true", help="pick the base as CI does")
    p.add_argument("--record", type=Path, help="the swap record (needed with --run)")
    p.add_argument("--inventory", type=Path, help="the Ansible inventory the playbooks run on")
    p.add_argument("--ansible-playbook", default="ansible-playbook")
    p.add_argument("--place", action="append", default=[], metavar="ROLE=HOST",
                   help="where TO's host role goes (default: where FROM's is)")  # fmt: skip
    p.add_argument("--report", type=Path, help="hnx conform run --out FILE, run against TO")
    p.add_argument("--export", action="append", default=[], metavar="MODULE.DATASET=DIR")
    p.add_argument("--reexport", action="append", default=[], metavar="MODULE.DATASET=DIR")
    p.add_argument("--start-empty", metavar="REASON", help="migrate nothing, by decision")
    p.add_argument("--decided-by", metavar="WHO", help="who decided --start-empty")
    p.add_argument("--running", type=Path, help="the census (for --abandon)")


def main(
    args: argparse.Namespace, *, run: remove.Runner = remove._run, now: dt.datetime | None = None
) -> int:
    now = now or dt.datetime.now(dt.UTC)
    try:
        r = load(args)
        # giving up needs no plan that still holds
        want = {} if args.abandon else plan_record(r)
        if not args.run:
            if args.abandon:
                return abandon(r, args, None, run, now)
            if args.record:
                read_record(args.record, want)
            print("\n".join(plan_text(r, want)))
            return 0
        if not args.record:
            raise ValueError("--run needs --record FILE")
        with remove.one_run(args.record, "replacement"):
            if args.abandon:
                return abandon(r, args, _existing(args.record, r), run, now)
            return run_replacement(r, args, Files(args.record, want), run, now)
    except (Stop, OSError, ValueError, KeyError, RecursionError) as exc:
        return remove.refused("replace", exc)


def _existing(path: Path, r: Replacement) -> Files:
    """The files of a replacement being abandoned: the record must be this pair's, but its plan
    need not hold any more (giving up is always allowed)."""
    if not os.path.lexists(path):
        return Files(path, {"swap_id": swap_id(r)})
    doc = ld.load_json(path)
    want = (swap_id(r), r.frm, r.to)
    if not isinstance(doc, dict) or want != tuple(
        doc.get(k) for k in ("swap_id", "from_module", "to_module")
    ):
        raise Stop(f"record {path}: not the record of this replacement")
    return Files(path, doc, checked=False)
