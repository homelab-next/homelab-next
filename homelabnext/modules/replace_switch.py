# SPDX-License-Identifier: Apache-2.0
"""Steps 6 and 7 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`): the switch
and the rollback within its window.

**Switch**: steps 1 to 5 are judged again (no playbook of theirs may need to run), FROM is
stopped for writes, its writes since the export's mark go into TO, TO must then hold exactly what
the stopped FROM holds, and one change is written with both halves: the selection lines and the
registry's standing promotion.  The change goes to the working tree or to a patch file.  Nothing
is committed, pushed or deployed.

**Rollback**: the reverse change, only within the window of the ledger row.

Where the switch stands is read from the site and the registry, never from the state file, so an
interrupted run goes on, or is undone with ``--undo``."""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from homelabnext.cutover import model as cm
from homelabnext.modules import importcheck as ic
from homelabnext.modules import loader as ld
from homelabnext.modules import remove, replace_migrate, replace_shadow
from homelabnext.modules import swap as ms
from homelabnext.modules import swap_evidence as se
from homelabnext.modules.remove_lists import Stop
from homelabnext.modules.replace import Files, Replacement, datasets, run_replacement, stateful
from homelabnext.state import atomic_write_text
from homelabnext.swap.flip import FlipError, PromotePlan, load_doc, plan_promote, promote_text

Doc = dict[str, Any]
STAMP = "%Y-%m-%dT%H:%M:%SZ"
Item = tuple[str, str, str]  # dataset key, slot, instance


# ------------------------------------------------------------------------- what is read


def ledger_row(r: Replacement, args: argparse.Namespace) -> Doc:
    """The one cutover row for this replacement, as the base holds it (a change cannot shorten
    its own window): ``new: module:TO``, ``module:FROM`` among ``old``."""
    if not args.ledger:
        raise ValueError("needs the cutover ledger: --ledger DIR")
    found = []
    check = cm._validator()
    for path in sorted(args.ledger.glob("*.md")):
        try:
            doc, _ = cm._split(r.trusted(path).decode("utf-8"), path.name)
        except (se.EvidenceError, ValueError):
            continue  # not committed, or not a row
        if doc.get("new") == f"module:{r.to}" and f"module:{r.frm}" in (doc.get("old") or []):
            if errs := sorted(e.message for e in check.iter_errors(doc)):
                raise Stop(f"ledger row {path.name}: {errs[0]}")
            found.append(doc)
    if len(found) != 1:
        raise Stop(
            f"the ledger on the base has {len(found)} rows with new: module:{r.to} and "
            f"module:{r.frm} in old: there must be one, and it gives rollback_days"
        )
    return found[0]


@dataclass
class Change:
    """The two files the switch changes, and whether each already reads as switched."""

    site: Path
    services: Path
    site_text: str
    services_text: str
    site_on: bool
    services_on: bool


def site_path(args: argparse.Namespace) -> Path:
    path = args.site or (args.overlay and args.overlay / "lab" / "modules.yml")
    return Path(os.path.abspath(path))


def _services_path(args: argparse.Namespace) -> Path:
    path = args.services or (args.overlay and args.overlay / "lab" / "services.yml")
    if not path:
        raise ValueError("needs the site's registry: --services")
    return Path(os.path.abspath(path))


def flip_lines(text: str, pairs: list[tuple[str, str]], frm: str, to: str) -> str:
    """``text`` with the provider of each ``(slot, instance)`` line changed from ``frm`` to
    ``to``; nothing else in the file moves."""

    def get(node: Any, key: str) -> Any:
        if isinstance(node, yaml.MappingNode):
            return next((v for k, v in node.value if k.value == key), None)
        return None

    spans = []
    slots = get(yaml.compose(text), "slots")
    for slot, instance in pairs:
        lines = get(slots, slot)
        for line in lines.value if isinstance(lines, yaml.SequenceNode) else []:
            who, name = get(line, "provider"), get(line, "instance")
            if who and name and (who.value, name.value) == (frm, instance):
                spans.append((who.start_mark.index, who.end_mark.index))
    if len(spans) != len(pairs):
        raise Stop(f"the site does not select {frm} on each line that moves")
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + to + text[end:]
    return text


def selects(site: Doc, pairs: list[tuple[str, str]], mid: str) -> bool:
    return all(
        [
            c.get("provider")
            for c in site["slots"].get(slot) or []
            if isinstance(c, dict) and c.get("instance") == instance
        ]
        == [mid]
        for slot, instance in pairs
    )


def _standing(services_text: str, row: str) -> str:
    return (
        (load_doc(services_text).get("services", {}).get(row) or {})
        .get("standing", {})
        .get("tier", "primary")
    )


def read_change(r: Replacement, args: argparse.Namespace, row: str) -> Change:
    site, services = site_path(args), _services_path(args)
    for path in (site, services):
        if not path.is_relative_to(r.repo):
            raise ValueError(f"{path}: not in the repository the change is written to ({r.repo})")
    site_text, services_text = site.read_text("utf-8"), services.read_text("utf-8")
    tier = _standing(services_text, row)
    if tier not in ("primary", "eval"):
        raise Stop(f"registry row {row} is {tier}: it was changed outside this replacement")
    doc = ld.parse_yaml(site_text.encode())
    return Change(
        site, services, site_text, services_text, selects(doc, r.pairs, r.to), tier == "primary"
    )


def recorded_plan(
    r: Replacement, files: Files, row: Doc, change: Change
) -> tuple[PromotePlan, str]:
    """The record's promotion, only when it is the one ``plan_promote`` computes from the
    registry without it and with the ledger's window; and that registry text."""
    said = files.doc["switch"]
    try:
        plan = PromotePlan.from_dict(said["promotion"])
        text = change.services_text
        before = promote_text(text, plan.inverse()) if change.services_on else text
        again = plan_promote(
            load_doc(before), plan.capability, plan.row, said["on"], row["rollback_days"]
        )
        after = promote_text(before, plan)
    except (FlipError, KeyError, TypeError) as exc:
        raise Stop(f"the record's switch does not fit the registry: {exc}") from None
    if again != plan or (change.services_on and after != text):
        raise Stop(
            "the record's switch is not what the registry and the ledger's rollback_days give "
            "(the record, the registry or the ledger row changed)"
        )
    return plan, before


def write_change(
    r: Replacement, args: argparse.Namespace, new: list[tuple[Path, str]], what: str
) -> str:
    """The changed files into the working tree, or all of them as one patch file."""
    changed = [(p, t) for p, t in new if p.read_text("utf-8") != t]
    if args.patch:
        out = ""
        for path, text in changed:
            rel = path.relative_to(r.repo).as_posix()
            old = path.read_text("utf-8").splitlines(keepends=True)
            lines = difflib.unified_diff(
                old, text.splitlines(keepends=True), f"a/{rel}", f"b/{rel}"
            )
            out += "".join(x if x.endswith("\n") else f"{x}\n\\ No newline at end of file\n"
                           for x in lines)  # fmt: skip
        atomic_write_text(args.patch, out, mode=0o600)
        return f"{what}: written to {args.patch}; apply, review and merge it: nothing was changed"
    for path, text in changed:
        atomic_write_text(path, text, mode=path.stat().st_mode & 0o777)
    names = ", ".join(p.relative_to(r.repo).as_posix() for p, _ in new)
    return f"{what}: written to {names}; review and commit it (nothing is committed or deployed)"


# ------------------------------------------------------------------------- hooks and trees


def role_path(r: Replacement, mid: str, slot: str, key: str, hook: str) -> tuple[str, str]:
    try:
        return replace_migrate._hook(r, mid, slot, key, hook)
    except Stop:
        raise Stop(
            f"{mid} has no {hook} for the {slot} slot: its {key} role needs tasks/{hook}.yml "
            "(no module here has it yet)"
        ) from None


def need_since(mid: str, role: str) -> None:
    """A delta export needs a mark: the role's ``export`` entry point declares ``hnx_since``."""
    data = ld.read_tree_file(Path(role), "meta/argument_specs.yml")
    try:
        declared = (
            "hnx_since" in ld.parse_yaml(ld._decoded(data))["argument_specs"]["export"]["options"]
        )
    except (KeyError, TypeError, AttributeError):
        declared = False
    if not declared:
        raise Stop(
            f"{mid}: its export has no mark (no hnx_since option of the export entry point), so "
            "there is no delta: a switch without one is only for a replacement started empty"
        )


def play(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner,
    name: str, mid: str, key: str, hook: str, targets: list[tuple[str, str, Doc]],
) -> str:  # fmt: skip
    """One play per ``(slot, instance name, vars)``.  Run every time: the hooks are idempotent,
    so no saved state is believed."""
    plays = []
    for slot, instance, given in targets:
        group, role = role_path(r, mid, slot, key, hook)
        task = {"ansible.builtin.include_role": {"name": role, "tasks_from": hook}}
        plays.append(
            {"hosts": group, "become": True, "vars": {"hnx_instance": instance, **given},
             "tasks": [task]}
        )  # fmt: skip
    book = files.beside(f"{name}.yml")
    atomic_write_text(book, json.dumps(plays, indent=2) + "\n", mode=0o600)
    return remove._play(args, run, book)


def change_count(out: str) -> int | None:
    """How much a playbook says it changed, from its recap; None when it has none."""
    _, found, recap = out.rpartition("PLAY RECAP")
    counts = re.findall(r"\bchanged=(\d+)\b", recap)
    return sum(map(int, counts)) if found and counts else None


def _targets(
    r: Replacement, items: list[Item], live: bool, paths: dict[str, str] | None = None, **given: Any
) -> list[tuple[str, str, Doc]]:
    """A target per dataset: under the live instance name, or the shadow's."""
    out = []
    for key, slot, instance in items:
        v = {"hnx_dataset": key.partition("@")[0], "hnx_format": replace_migrate._format(r, slot)}
        v |= given | ({"hnx_import_path": paths[key]} if paths else {})
        out.append((slot, instance if live else replace_shadow.instance_name(instance), v))
    return out


def _instances(r: Replacement, live: bool = True) -> list[tuple[str, str, Doc]]:
    return [(s, i if live else replace_shadow.instance_name(i), {}) for s, i in stateful(r)]


def marker(files: Files, name: str, now: dt.datetime) -> tuple[str, int]:
    """A file written the first time ``name`` happens: its text is when, and a tree fetched
    after it has no older file."""
    path = files.beside(name)
    if not path.is_file():
        atomic_write_text(path, now.strftime(STAMP) + "\n", mode=0o600)
    return path.read_text().strip(), path.stat().st_mtime_ns


#: what each stop made true, dropped when the side turns out to have run again
_TREES = {"": ("delta", "final", "final-reexport"),
          "rollback-": ("delta-back", "final-back", "reexport-back")}  # fmt: skip
_MARKS = {"": ("delta-imported",), "rollback-": ("rollback-imported",)}


def forget(files: Files, side: str, *, stop: bool, trees: bool = True) -> bool:
    """Drop the trees and marks of a phase ("" switch, "rollback-"), and with ``stop`` the
    marks of the stop itself (the side takes writes again).  Whether any tree was held."""
    popped = [files.state.pop(k, None) for k in _TREES[side] if trees]
    held = any(popped)
    files.save()
    names = [*_MARKS[side], f"{side}stopped.before"]
    for name in names + ([f"{side}stopped", f"{side}stopping"] if stop else []):
        files.beside(name).unlink(missing_ok=True)
    return held


def stop(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime,
    side: str = "",
) -> None:  # fmt: skip
    """Stop FROM's writes (``side`` "") or TO's ("rollback-").  The mark that a stop began is
    written first.  ``<side>stopped`` stays only while every stop since it changed nothing: when
    one did, failed, or cannot say, the side may have run, and what was fetched is dropped."""
    mid = r.to if side else r.frm
    kept, aside = files.beside(f"{side}stopped"), files.beside(f"{side}stopped.before")
    clean = kept.is_file()
    if clean:
        kept.replace(aside)
    began = files.beside(f"{side}stopping").is_file()
    marker(files, f"{side}stopping", now)
    out = play(r, args, files, run, "back-stop" if side else "stop", mid, "export",
               "stop_writes", _instances(r))  # fmt: skip
    changed = change_count(out)
    if clean and changed == 0:
        aside.replace(kept)
        return
    held = forget(files, side, stop=False)
    marker(files, f"{side}stopped", now)
    if began or held:
        why = "the change count of the stop play cannot be read" if changed is None else (
            f"{mid} had been taking writes, or the last stop did not finish"
        )  # fmt: skip
        print(f"{why}: what was fetched is dropped, start afresh and fetch each tree again")


def resume(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, side: str = "",
    *, trees: bool = True,
) -> None:  # fmt: skip
    """Let FROM (``side`` "") or TO ("rollback-") take writes again.  A rollback keeps the trees
    of the switch: they are what FROM held."""
    mid = r.to if side else r.frm
    if stateful(r):
        name = "back-resume" if side else "resume"
        play(r, args, files, run, name, mid, "export", "resume_writes", _instances(r))
    forget(files, side, stop=True, trees=trees)


def merged_day(r: Replacement, args: argparse.Namespace) -> dt.date | None:
    """The committer date (UTC) of the commit on the base that first selects TO, following the
    base's first parents; None when it cannot be told (not merged, or the history is cut).  A
    file that was moved since then has no older commits under its name: in a whole history its
    oldest one counts, which is later, so the window only gets longer."""
    rel = site_path(args).relative_to(r.repo).as_posix()

    def git(*argv: str) -> subprocess.CompletedProcess[str]:
        cmd = ["git", "-C", str(r.repo), *argv]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

    done = git("log", "--first-parent", "--format=%H %ct", r.sha, "--", rel)
    first = None
    for line in done.stdout.splitlines() if done.returncode == 0 else []:
        sha, _, when = line.partition(" ")
        try:
            data = se.read_base(r.repo, sha, rel, missing_ok=True)
            now_to = data is not None and selects(ld.parse_yaml(ld._decoded(data)), r.pairs, r.to)
        except (se.EvidenceError, ValueError, KeyError, TypeError, AttributeError):
            return None
        if not now_to:
            break
        first = when
    else:  # every commit of the file selects TO
        if git("rev-parse", "--is-shallow-repository").stdout.strip() != "false":
            return None
    return dt.datetime.fromtimestamp(int(first), dt.UTC).date() if first else None


def window_end(r: Replacement, args: argparse.Namespace, row: Doc, on: str) -> tuple[dt.date, bool]:
    """The last day of the window: the ledger's ``rollback_days`` from the day the switch was
    merged, or from ``on`` when that is later.  And whether the merge was found."""
    day = merged_day(r, args)
    start = max(dt.date.fromisoformat(on), day or dt.date.min)
    return start + dt.timedelta(days=row["rollback_days"]), day is not None


def trees(
    r: Replacement, args: argparse.Namespace, files: Files, flag: str, items: list[Item],
    since: int, what: str,
) -> dict[str, dict[str, Doc]]:  # fmt: skip
    """``--<flag> DATASET=DIR`` read: dataset -> file path -> its manifest line.  Every file
    must be newer than ``since``."""
    keys = {k for k, _, _ in items}
    kept = dict(files.state.get(flag, {}))
    given = replace_migrate._given(getattr(args, flag.replace("-", "_")), f"--{flag}", keys)
    kept.update({k: str(p) for k, p in given.items()})
    replace_migrate.may_hold(r, f"--{flag}", kept, to_wrote=flag.endswith("-back"))
    files.state[flag] = kept
    files.save()
    if missing := sorted(keys - set(kept)):
        raise Stop(
            f"waiting for {what} of {', '.join(missing)}: fetch each tree and pass "
            f"--{flag} MODULE.DATASET=DIR"
        )
    out = {}
    for key in sorted(keys):
        top = Path(kept[key])
        if top.is_symlink() or not top.is_dir():
            raise Stop(f"--{flag} {key}: {top}: not a directory")
        if any(s.st_mtime_ns < since for s in replace_migrate._files_of(top)):
            raise Stop(
                f"--{flag} {key}: {top} holds a file older than this step: fetch it again, "
                "without keeping file times"
            )
        if not any(top.iterdir()):
            out[key] = {}
            continue
        try:
            doc = ic.build_manifest(top, "object-store", "object-tree")
        except ic.ImportRefused as exc:
            raise Stop(f"--{flag} {key}: {'; '.join(exc.problems[:3])}") from None
        out[key] = {f["path"]: f for f in doc["files"]}
    return out


def _differ(want: dict[str, dict], got: dict[str, dict]) -> list[str]:
    return sorted(
        f"{key}/{path}"
        for key in want
        for path in set(want[key]) | set(got.get(key, {}))
        if want[key].get(path) != got.get(key, {}).get(path)
    )


def _digest(tree: dict[str, dict]) -> str:
    return hashlib.sha256(json.dumps(tree, sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------------------- step 6


def _promotion(
    r: Replacement, args: argparse.Namespace, row: Doc, text: str, today: dt.date
) -> PromotePlan:
    if len({s for s, _ in r.pairs}) != 1:
        raise Stop(
            "the switch of more than one slot at once is not built: one change promotes one "
            "capability"
        )
    slot = r.pairs[0][0]
    product = ms._product(r.mods, r.to)
    rows = load_doc(text).get("services") or {}
    want = [
        n
        for n, s in rows.items()
        if s.get("capability") == slot
        and (s.get("standing") or {}).get("tier") == "eval"
        and s.get("impl") == product
    ]
    if args.row:
        want = [n for n in want if n == args.row]
    if len(want) != 1:
        raise Stop(
            f"the registry needs one eval row of {slot} with impl {product} for the promotion "
            f"(found {', '.join(want) or 'none'}): add it in an earlier change, or name it "
            "with --row"
        )
    try:
        return plan_promote(load_doc(text), slot, want[0], today, row["rollback_days"])
    except FlipError as exc:
        raise Stop(f"the promotion cannot be planned: {exc}") from None


def _delta(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime,
    items: list[Item],
) -> str:  # fmt: skip
    """FROM's writes since the mark into TO; the digest of what TO then holds."""
    mark = files.state.get("mark")
    if not mark:
        raise Stop("the export's mark is not saved: delete the state file and migrate again")
    _, since = marker(files, "stopped", now)
    play(r, args, files, run, "delta", r.frm, "export", "export",
         _targets(r, items, True, hnx_since=mark))  # fmt: skip
    play(r, args, files, run, "final", r.frm, "export", "export", _targets(r, items, True))
    delta = trees(r, args, files, "delta", items, since, f"{r.frm}'s writes since {mark}")
    final = trees(r, args, files, "final", items, since, f"all of {r.frm}'s data, now stopped,")
    exports = files.state["exports"]
    first = {
        k: {
            f["path"]: f
            for f in replace_migrate._manifest(Path(exports[k]), "object-store", "object-tree")[
                "files"
            ]
        }
        for k, _, _ in items
    }
    if off := _differ({k: first[k] | delta[k] for k in first}, final):
        raise Stop(
            f"the first export and the delta do not give what {r.frm} holds now "
            f"({len(off)} file(s): {', '.join(off[:5])}): a write is not in the delta, or "
            f"{r.frm} deleted something, which a delta cannot carry; --undo resumes {r.frm}'s "
            "writes, then migrate again"
        )
    paths = {k: str(Path(files.state["delta"][k])) for k in delta if delta[k]}
    if changed := [i for i in items if i[0] in paths]:
        play(r, args, files, run, "delta-import", r.to, "import", "import",
             _targets(r, changed, False, paths=paths))  # fmt: skip
    _, imported = marker(files, "delta-imported", now)
    play(r, args, files, run, "delta-reexport", r.to, "export", "export",
         _targets(r, items, False))  # fmt: skip
    got = trees(r, args, files, "final-reexport", items, imported, f"{r.to}'s data after the delta")
    for key in got:
        replace_migrate._not_the_export(
            key, Path(files.state["final-reexport"][key]),
            [files.state["final"][key], files.state["delta"][key], exports[key]], imported,
        )  # fmt: skip
    if off := _differ(final, got):
        files.state.pop("final-reexport", None)
        files.save()
        raise Stop(
            f"{r.to} does not hold what {r.frm} holds ({len(off)} file(s): "
            f"{', '.join(off[:5])}): {r.to} changed since the comparison, or the delta import "
            "failed"
        )
    return _digest(final)


def switch(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    if "rollback" in files.doc:
        raise Stop("this replacement was rolled back: a new one needs a new record")
    row = ledger_row(r, args)
    if "switch" in files.doc:
        change = read_change(r, args, files.doc["switch"]["promotion"].get("row", ""))
        if change.site_on or change.services_on:  # the change is (partly) written: finish it
            plan, before = recorded_plan(r, files, row, change)
            text = change.site_text
            if not change.site_on:
                text = flip_lines(text, r.pairs, r.frm, r.to)
            new = [(change.site, text), (change.services, promote_text(before, plan))]
            both = change.site_on and change.services_on
            merged = ld.parse_yaml(ld._decoded(r.trusted(site_path(args))))
            if stateful(r) and not (both and selects(merged, r.pairs, r.to)):
                need_rollback_destinations(r, files)
                stop(r, args, files, run, now)
                moved = "start_empty" not in files.doc and datasets(r)[0]
                if moved and "final-reexport" not in files.state:
                    raise Stop(
                        f"{r.frm} may have taken writes since the switch was written, and {r.to} "
                        "does not have them: take the switch back with --undo and switch again"
                    )
            if not both:
                print(write_change(r, args, new, "switch"))
            print(window_text(r, window_end(r, args, row, plan.switched_on), now.date()))
            return 0
    today = now.date()
    plan = _promotion(r, args, row, _services_path(args).read_text("utf-8"), today)
    change = read_change(r, args, plan.row)
    if change.site_on:
        raise Stop(f"the site already selects {r.to} with no switch recorded")
    if r.trusted(change.services) != change.services_text.encode():
        raise Stop("commit the registry first: the switch is planned on the committed one")

    # steps 1 to 5 again; none of their playbooks may need to run
    files.frozen = True
    args.report = None
    run_replacement(r, args, files, run, now)
    files.frozen = False

    items = [] if "start_empty" in files.doc else datasets(r)[0]
    held = stateful(r)
    for slot, _ in held:  # every hook is looked for before FROM is touched
        for hook in ("stop_writes", "resume_writes"):
            role_path(r, r.frm, slot, "export", hook)
        role_path(r, r.to, slot, "export", "stop_writes")
    for _, slot, _i in items:
        need_since(r.frm, role_path(r, r.frm, slot, "export", "export")[1])
        role_path(r, r.to, slot, "import", "adopt")
    if held:
        need_rollback_destinations(r, files)
        stop(r, args, files, run, now)
    cut, _ = marker(files, "stopped", now)
    holds = _delta(r, args, files, run, now, items) if items else None
    if items:
        # TO's data is under the shadow's name: its role copies it to the name it will serve
        play(
            r, args, files, run, "adopt", r.to, "import", "adopt",
            [(s, i, v | {"hnx_shadow_instance": replace_shadow.instance_name(i)})
             for s, i, v in _targets(r, items, True)],
        )  # fmt: skip

    registry = change.services_text
    try:
        evidence = [ld.load_input(p) for p in args.evidence]
        after_site, after = ms.apply_switch(
            r.site, files.doc, r.mods, registry, plan, reports=evidence, today=today
        )
    except ValueError as exc:
        more = (
            "; pass --evidence FILE (hnx conform report --out)" if "evidenced" in str(exc) else ""
        )
        raise Stop(f"{exc}{more}") from None
    site_text = flip_lines(change.site_text, r.pairs, r.frm, r.to)
    if ld.parse_yaml(site_text.encode()) != after_site:
        raise Stop("the edit of the site file does not give the checked selection")
    files.doc["switch"] = {
        "on": today.isoformat(),
        "cut": cut,
        "base": r.sha,
        "promotion": plan.to_dict(),
        **({"holds_sha256": holds} if holds else {}),
    }
    files.save()
    print(write_change(r, args, [(change.site, site_text), (change.services, after)], "switch"))
    print(window_text(r, window_end(r, args, row, plan.switched_on), today))
    return 0


def window_text(r: Replacement, window: tuple[dt.date, bool], today: dt.date) -> str:
    end, merged = window
    left = (end - today).days
    if left < 0:
        return f"rollback window: ended on {end}; {r.frm} may be decommissioned"
    later = "" if merged else " (later if merged after today)"
    return (
        f"rollback window: {left} day(s) left, until {end}{later}: {r.frm} is kept and not changed"
    )


def undo(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    """Let the module the base selects take writes again.  Before the switch is merged that is
    FROM, and the switch is taken back; after it, TO, and a rollback that is not merged is."""
    merged = ld.parse_yaml(ld._decoded(r.trusted(site_path(args))))
    to_serves = selects(merged, r.pairs, r.to)
    recorded = "switch" in files.doc
    change = plan = before = None
    if recorded:
        change = read_change(r, args, files.doc["switch"]["promotion"].get("row", ""))
    both = change is not None and change.site_on and change.services_on
    if not to_serves and "rollback" in files.doc and not both:
        resume(r, args, files, run)
        print(
            f"rolled back: {r.frm} takes writes again.  A patch or an unmerged commit of the "
            "switch may still exist: it must be discarded."
        )
        return 0
    if recorded and (to_serves or change.site_on or change.services_on):
        plan, before = recorded_plan(r, files, ledger_row(r, args), change)
    if to_serves:
        if not recorded:
            raise Stop("the base selects TO with no switch recorded")
        if not both:  # a rollback written here and not merged: the files as the base has them
            text = change.site_text
            if not change.site_on:
                text = flip_lines(text, r.pairs, r.frm, r.to)
            new = [(change.site, text), (change.services, promote_text(before, plan))]
            print(write_change(r, args, new, "undo"))
        files.doc.pop("rollback", None)
        files.save()
        resume(r, args, files, run, "rollback-")
        print(
            f"{r.to} takes writes again.  A patch or an unmerged commit of a rollback may still "
            "exist: it must be discarded."
        )
        return 0
    if plan is not None:
        text = change.site_text
        if change.site_on:
            text = flip_lines(text, r.pairs, r.to, r.frm)
        print(write_change(r, args, [(change.site, text), (change.services, before)], "undo"))
    resume(r, args, files, run)
    files.doc.pop("switch", None)
    files.doc.pop("rollback", None)
    files.save()
    if recorded:
        print(
            "A patch or an unmerged commit of the switch may still exist: it must be discarded, "
            f"because {r.frm} takes writes again."
        )
    print(f"undone: {r.frm} takes writes again; {r.to} stays in shadow")
    return 0


# ------------------------------------------------------------------------- step 7


def merges(r: Replacement) -> str:
    """Why TO's writes cannot go into FROM ("" when they can): the slot registry on the base
    must say ``import_mode: merge`` and name the test of its conflict rule."""
    for slot, _ in stateful(r):
        entry = r.slots.get(slot, {})
        if entry.get("import_mode") != "merge":
            return f"the {slot} slot does not declare import_mode: merge"
        test = entry.get("merge_test")
        try:
            if not test:
                raise se.EvidenceError("")
            r.trusted(r.root / test)
        except (se.EvidenceError, OSError, ValueError):
            return f"the {slot} slot names no committed merge_test for its conflict rule"
    return ""


def need_rollback_destinations(r: Replacement, files: Files) -> None:
    """Stop, before writes are stopped, when a merge rollback would find no directory for its
    trees: it is better learnt now than during the outage.  The forward trees are the export's,
    which :func:`replace_migrate.decide` has judged."""
    if "start_empty" in files.doc or not stateful(r) or merges(r):
        return
    wanted = replace_migrate.labels_of(r, datasets(r)[0], to_wrote=True)
    how = replace_migrate.DECLARE
    said = "a merge rollback would take such trees, and nothing was stopped"
    remove.need_destinations(r.destinations() if wanted else [], wanted, how, said)


def _merge_back(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime,
    items: list[Item],
) -> None:  # fmt: skip
    cut = files.doc["switch"]["cut"]
    for _, slot, _i in items:
        need_since(r.to, role_path(r, r.to, slot, "export", "export")[1])
        role_path(r, r.frm, slot, "import", "import")
    _, since = marker(files, "rollback-stopped", now)
    play(r, args, files, run, "back-delta", r.to, "export", "export",
         _targets(r, items, True, hnx_since=cut))  # fmt: skip
    play(r, args, files, run, "back-final", r.to, "export", "export", _targets(r, items, True))
    delta = trees(r, args, files, "delta-back", items, since, f"{r.to}'s writes since {cut}")
    final = trees(r, args, files, "final-back", items, since, f"all of {r.to}'s data, now stopped,")
    held = files.state.get("final", {})
    if set(held) != {k for k, _, _ in items}:
        raise Stop("the trees of the switch are not saved: what FROM held cannot be compared")
    at_cut = {
        k: {
            f["path"]: f
            for f in replace_migrate._manifest(Path(v), "object-store", "object-tree")["files"]
        }
        for k, v in held.items()
    }
    if _digest(at_cut) != files.doc["switch"].get("holds_sha256"):
        raise Stop("the trees of the switch changed on disk: what FROM held cannot be compared")
    want = {k: at_cut[k] | delta[k] for k in at_cut}
    if off := _differ(want, final):
        raise Stop(
            f"{r.to}'s writes since the switch are not all in its delta, or it deleted something "
            f"({', '.join(off[:5])}): a merge cannot carry that; pass --accept-loss to roll back "
            "without its writes"
        )
    paths = {k: files.state["delta-back"][k] for k in delta if delta[k]}
    if changed := [i for i in items if i[0] in paths]:
        play(r, args, files, run, "back-import", r.frm, "import", "import",
             _targets(r, changed, True, paths=paths, hnx_import_mode="merge"))  # fmt: skip
    _, imported = marker(files, "rollback-imported", now)
    play(r, args, files, run, "back-reexport", r.frm, "export", "export",
         _targets(r, items, True))  # fmt: skip
    got = trees(r, args, files, "reexport-back", items, imported, f"{r.frm}'s data after the merge")
    if off := _differ(want, got):
        files.state.pop("reexport-back", None)
        files.save()
        raise Stop(f"the merge back into {r.frm} does not hold ({', '.join(off[:5])})")


def loss_text(r: Replacement, files: Files, why: str) -> tuple[str, str]:
    """What a rollback without a merge loses, and the word that approves exactly that."""
    names = ", ".join(sorted(k for k, _, _ in datasets(r)[0])) or "the data of the moving slots"
    text = (
        f"everything written to {r.to} since {files.doc['switch']['cut']} is lost ({names}): {why}"
    )
    return text, hashlib.sha256(text.encode()).hexdigest()[:12]


def rollback(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    if "switch" not in files.doc:
        raise Stop("nothing was switched: there is nothing to roll back")
    row = ledger_row(r, args)
    change = read_change(r, args, files.doc["switch"]["promotion"].get("row", ""))
    # the record's rollback is believed only when a file already reads as before the switch
    done = "rollback" in files.doc and not (change.site_on and change.services_on)
    if not done and files.doc.pop("rollback", None):
        files.save()
    if done and not (change.site_on or change.services_on):
        resume(r, args, files, run, trees=False)
        print("rolled back: the reverse change is written")
        return 0
    plan, before = recorded_plan(r, files, row, change)
    if not (change.site_on or change.services_on):
        raise Stop("the switch change is not written: use --undo")
    held = stateful(r)
    if held:
        for slot, _ in held:
            role_path(r, r.to, slot, "export", "stop_writes")
            role_path(r, r.frm, slot, "export", "resume_writes")
    lost = done and files.doc["rollback"]["writes"] == "lost"
    if held and args.accept_loss is None and not lost:
        need_rollback_destinations(r, files)
    if done and held:  # half written: TO is stopped again before it is finished
        stop(r, args, files, run, now, "rollback-")
        if files.doc["rollback"]["writes"] == "merged" and "reexport-back" not in files.state:
            files.doc.pop("rollback")
            files.save()
            done = False
    if not done:
        end, found = window_end(r, args, row, plan.switched_on)
        base = ld.parse_yaml(ld._decoded(r.trusted(site_path(args))))
        if not found and selects(base, r.pairs, r.to):
            raise Stop(
                "the commit on the base that first selects TO cannot be found (a shallow clone?): "
                "the rollback window cannot be counted"
            )
        if found and now.date() > end:
            raise Stop(f"the rollback window ended on {end}: there is no rollback any more")
    if done:
        said = files.doc["rollback"]
    elif held:
        why = merges(r)
        items = datasets(r)[0] if "start_empty" not in files.doc else []
        if not items and not why:
            why = "no dataset was moved that could be merged back"
        if args.accept_loss is None and not why:
            stop(r, args, files, run, now, "rollback-")
            _merge_back(r, args, files, run, now, items)
            said = {"on": now.date().isoformat(), "writes": "merged"}
        else:
            text, word = loss_text(r, files, why or "the operator chose not to merge")
            if args.accept_loss != word or not (args.decided_by or "").strip():
                raise Stop(
                    f"{text}. To roll back anyway a named person approves that loss: "
                    f"--accept-loss {word} --decided-by WHO"
                )
            stop(r, args, files, run, now, "rollback-")
            said = {
                "on": now.date().isoformat(),
                "writes": "lost",
                "loss": text,
                "approved_by": args.decided_by.strip(),
            }
    else:
        said = {"on": now.date().isoformat(), "writes": "none"}
    files.doc["rollback"] = said
    files.save()
    text = change.site_text
    if change.site_on:
        text = flip_lines(text, r.pairs, r.to, r.frm)
    print(write_change(r, args, [(change.site, text), (change.services, before)], "rollback"))
    resume(r, args, files, run, trees=False)
    print(f"{r.to}'s writes: {said['writes']}; {r.frm} takes writes again")
    return 0
