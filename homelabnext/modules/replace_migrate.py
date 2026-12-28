# SPDX-License-Identifier: Apache-2.0
"""Step 4 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`): each dataset that
moves, exported from FROM and imported into the shadow of TO through the roles each manifest
names under ``provides.slots.<slot>.migration``, hooks ``export`` and ``import``.  There is no
other path: a role with no such hook stops the step before anything is exported.

The round trip is the check: TO's own export of what it imported must hold the same files, sizes
and digests.  The paths are the operator's to fetch (``--export``, then ``--reexport``); every
run reads them again and compares them with what the record says.  A re-export is refused when a
file of it is one of the export's own (same inode) or is older than the import.  That catches a
mistake, not a forgery: the operator can write any file and any time on their own disk."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext.modules import apply, remove, replace_shadow, rules
from homelabnext.modules import importcheck as ic
from homelabnext.modules.remove_lists import Stop
from homelabnext.modules.replace import (
    Files,
    Replacement,
    datasets,
    left_behind,
    stateful,
    stuck_text,
)
from homelabnext.state import atomic_write_text

Doc = dict[str, Any]


def _hook(r: Replacement, mid: str, slot: str, key: str, hook: str) -> tuple[str, str]:
    """``(group, role directory)`` of the role that runs ``hook`` for the module's slot."""
    doc = r.mods[mid]
    ref = doc["provides"]["slots"][slot].get("migration", {}).get(key)
    path = replace_shadow.role_dirs(r, mid).get(ref)
    tasks = path / "tasks" / f"{hook}.yml" if path else None
    if tasks is None or not tasks.is_file() or tasks.is_symlink() or path.is_symlink():
        raise Stop(
            f"{mid} has no {hook} for the {slot} slot yet ({ref or 'no role named'} has no "
            f"tasks/{hook}.yml; ADR-0040 plan steps 7 and 8): nothing was migrated"
        )
    hosts = doc.get("requires", {}).get("hosts", [])
    role = next((h["role"] for h in hosts if ref in h.get("roles", [])), None)
    if role is None:
        raise Stop(f"{mid}: {ref} runs on no host role: its {hook} cannot be run")
    if mid == r.to:
        replace_shadow.need_instance_name(mid, ref, path)
    return apply.module_group(mid, role), str(path)


def _format(r: Replacement, slot: str) -> str:
    offers = [r.mods[m]["provides"]["slots"][slot].get("migration", {}) for m in (r.frm, r.to)]
    both = set(r.slots[slot].get("export_formats", []))
    for offer in offers:
        both &= set(offer.get("formats", []))
    if not both:
        raise Stop(f"{r.frm} and {r.to} share no export format for {slot}: nothing was migrated")
    return sorted(both)[0]


def _given(pairs: list[str], flag: str, keys: set[str]) -> dict[str, Path]:
    out = {}
    for x in pairs:
        key, _, path = x.partition("=")
        if key not in keys or not path or "{{" in path or "{%" in path:
            raise ValueError(f"{flag} {x}: not MODULE.DATASET=DIR of a dataset that moves")
        out[key] = Path(path).resolve()
    return out


def label_of(r: Replacement, key: str, *, to_wrote: bool = False) -> tlp.Label:
    """The TLP label of the tree of ``key``: its dataset's declaration as committed, ``red`` when
    it declares none.  A tree that holds what TO wrote after a switch (``to_wrote``) takes the
    strictest of that and TO's own datasets, ``red`` when TO declares none.  A file's own label
    is not read: an item stricter than its dataset's declaration is not seen."""
    mid, _, name = key.partition("@")[0].partition(".")
    held = r.trusted_manifest(mid)[1].get("data", [])
    labels = [rules.dataset_label(d)[0] for d in held if d["id"] == name]
    if to_wrote:
        theirs = r.trusted_manifest(r.to)[1].get("data", [])
        labels += [rules.dataset_label(d)[0] for d in theirs] or [tlp.Label.RED]
    return tlp.strictest(labels)


#: how an operator of ``hnx modules replace`` declares a destination that is missing
DECLARE = "List such a directory there, merge that, and run again with the new --base"


def labels_of(
    r: Replacement, items: list[tuple[str, str, str]], *, to_wrote: bool = False
) -> dict[str, tlp.Label]:
    return {key: label_of(r, key, to_wrote=to_wrote) for key, _, _ in items}


def may_hold(r: Replacement, flag: str, trees: dict[str, str], *, to_wrote: bool = False) -> None:
    """Judge every tree a step is about to take against where it lies (ADR-0040 decision 6)."""
    destinations = r.destinations() if trees else []
    for key, path in sorted(trees.items()):
        label = label_of(r, key, to_wrote=to_wrote)
        remove.may_hold(destinations, f"{flag} {key}", Path(path), label, DECLARE)


def _manifest(path: Path, slot: str, fmt: str) -> Doc:
    if path.is_symlink() or not path.is_dir():
        raise Stop(f"export {path}: not a directory")
    try:
        doc = ic.build_manifest(path, slot, fmt)
    except ic.ImportRefused as exc:
        raise Stop(f"export {path}: {'; '.join(exc.problems[:3])}") from None
    if not doc["totals"]["bytes"]:
        raise Stop(f"export {path}: empty")
    return doc


def _run_hooks(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner,
    name: str, items: list[tuple[str, str, str]], mid: str, key: str, hook: str,
    paths: dict[str, str], now: dt.datetime | None = None,
) -> None:  # fmt: skip
    """One play per dataset, unless ``state[name]`` says this very playbook ran on the same roles
    and inventory."""
    plays, roles = [], []
    for item, slot, instance in items:
        group, role = _hook(r, mid, slot, key, hook)
        live = replace_shadow.instance_name(instance) if mid == r.to else instance
        given = {"hnx_dataset": item.partition("@")[0], "hnx_instance": live,
                 "hnx_format": _format(r, slot)}  # fmt: skip
        if item in paths:
            given["hnx_import_path"] = paths[item]
        task = {"ansible.builtin.include_role": {"name": role, "tasks_from": hook}}
        plays.append({"hosts": group, "become": True, "vars": given, "tasks": [task]})
        roles.append(role)
    text = json.dumps(plays, indent=2) + "\n"
    digest = replace_shadow.fingerprint(args, text, roles)
    if files.state.get(name) == digest:
        return
    book = files.beside(f"{name}.yml")
    atomic_write_text(book, text, mode=0o600)
    files.before_play(name)
    if name == "export":  # the mark: every write from here on is the switch's delta
        files.state["mark"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    remove._play(args, run, book)
    if name == "import":  # its time is what a re-export must be newer than
        atomic_write_text(files.beside("imported"), f"{digest}\n", mode=0o600)
    files.state[name] = digest
    files.save()


def _files_of(top: Path) -> list[os.stat_result]:
    return [p.stat() for p in top.rglob("*") if p.is_file()]


def _not_the_export(key: str, path: Path, exports: list[str], imported_ns: int) -> None:
    theirs = {(s.st_dev, s.st_ino) for e in exports for s in _files_of(Path(e))}
    for s in _files_of(path):
        if (s.st_dev, s.st_ino) in theirs:
            raise Stop(
                f"--reexport {key}: {path} holds the export's own files, which proves nothing"
            )
        if s.st_mtime_ns < imported_ns:
            raise Stop(
                f"--reexport {key}: {path} holds a file older than the import: fetch TO's export "
                "again, without keeping file times"
            )


def _start_empty(args: argparse.Namespace, files: Files) -> None:
    decided = files.state.get("start_empty")
    if args.start_empty is not None:
        if "migration" in files.doc or files.state.get("exports"):
            raise Stop("--start-empty: this replacement is already migrating its data")
        reason, who = args.start_empty.strip(), args.decided_by or ""
        if len(reason) < 10 or not who:
            raise Stop("--start-empty needs a reason (10 characters or more) and --decided-by")
        decided = {"reason": reason, "decided_by": who}
        files.state["start_empty"] = decided
        files.doc["start_empty"] = decided
        files.save()
    if files.doc.get("start_empty") != decided:
        raise Stop("the record's start_empty is not one this command recorded")


def _again(r: Replacement, files: Files, items: list[tuple[str, str, str]]) -> str:
    """How to begin the data step again."""
    names = ", ".join(sorted({replace_shadow.instance_name(i) for _, _, i in items}))
    return (
        f"to begin the data step again, first remove the data of {r.to}'s shadow instance "
        f"{names} on its hosts, then delete {files.beside('state.json')} and run again (it "
        "exports afresh)"
    )


def decide(r: Replacement, args: argparse.Namespace, files: Files) -> None:
    """What is settled about the data before anything is installed."""
    items, stuck, _ = datasets(r)
    if not (items or stuck or stateful(r)):
        if args.export or args.reexport or args.start_empty is not None:
            raise Stop("no moving slot keeps data: nothing to migrate or to start empty")
        if "migration" in files.doc or "start_empty" in files.doc:
            raise Stop("the record migrates a slot that keeps no data")
        return
    _start_empty(args, files)
    if stuck and "start_empty" not in files.doc:
        raise Stop(stuck_text(r, stuck), left_behind(r))
    if "start_empty" not in files.doc:
        wanted = labels_of(r, items)
        said = "nothing was installed or exported"
        remove.need_destinations(r.destinations() if wanted else [], wanted, DECLARE, said)


def migrate(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> None:
    items = datasets(r)[0]
    if "start_empty" in files.doc or not (items or stateful(r)):
        return
    if empty := sorted({p[0] for p in stateful(r)} - {s for _, s, _ in items}):
        raise Stop(
            f"no dataset declares data in {', '.join(empty)}: there is nothing to export; to "
            "start empty pass --start-empty REASON --decided-by WHO",
            left_behind(r),
        )
    # every hook is looked for before anything is exported
    for _, slot, _i in items:
        _format(r, slot)
        _hook(r, r.frm, slot, "export", "export")
        _hook(r, r.to, slot, "import", "import")
        _hook(r, r.to, slot, "export", "export")
    keys = {k for k, _, _ in items}
    ran_before, last = "export_ran" in files.state, files.state.get("export")
    _run_hooks(r, args, files, run, "export", items, r.frm, "export", "export", {}, now)
    if ran_before and files.state["export"] != last:
        raise Stop(
            "what the export ran on changed, or its last run did not finish, so it ran again: "
            "fetch each tree again and pass --export"
        )
    exports = dict(files.state.get("exports", {}))
    for key, path in _given(args.export, "--export", keys).items():
        if key in exports and exports[key] != str(path) and files.state.get("import"):
            raise Stop(
                f"--export {key}: another copy was already imported; pass the first one, or "
                f"{_again(r, files, items)}"
            )
        exports[key] = str(path)
    may_hold(r, "--export", exports)
    files.state["exports"] = exports
    files.save()
    if missing := sorted(keys - set(exports)):
        raise Stop(
            f"waiting for the export of {', '.join(missing)}: fetch each tree and pass "
            "--export MODULE.DATASET=DIR"
        )
    fmts = {k: (s, _format(r, s)) for k, s, _ in items}
    source = {k: _manifest(Path(exports[k]), *fmts[k]) for k in sorted(keys)}
    combined, boundary = _combine(source)
    digest = ic.manifest_sha256(combined)
    if files.state.get("import") and files.state.get("imported") != digest:
        raise Stop(
            "an export is not the copy that was imported (it was changed or replaced): put it "
            f"back, or {_again(r, files, items)}"
        )
    files.state["imported"] = digest
    marker = files.beside("imported")
    if not marker.is_file():
        files.state.pop("import", None)
    _run_hooks(r, args, files, run, "import", items, r.to, "import", "import", exports)
    since = marker.stat().st_mtime_ns
    _run_hooks(r, args, files, run, "reexport", items, r.to, "export", "export", {})
    again = dict(files.state.get("reexports", {}))
    again.update({k: str(p) for k, p in _given(args.reexport, "--reexport", keys).items()})
    may_hold(r, "--reexport", again)
    for key, path in again.items():
        _not_the_export(key, Path(path), list(exports.values()), since)
    files.state["reexports"] = again
    files.save()
    if missing := sorted(keys - set(again)):
        raise Stop(
            f"waiting for {r.to}'s export of {', '.join(missing)}: fetch each tree and pass "
            "--reexport MODULE.DATASET=DIR"
        )
    back = _combine({k: _manifest(Path(again[k]), *fmts[k]) for k in sorted(keys)})[0]
    if back["files"] != combined["files"]:
        sent = {f["path"]: f for f in combined["files"]}
        got = {f["path"]: f for f in back["files"]}
        differ = sorted(p for p in set(sent) | set(got) if sent.get(p) != got.get(p))
        files.doc.pop("migration", None)
        files.save()
        raise Stop(
            f"the round trip failed: {len(differ)} file(s) differ or are missing in {r.to}'s "
            f"export ({', '.join(differ[:5])})",
            [f"fetch that export again; if it was fetched right, {_again(r, files, items)}"],
        )
    formats = sorted({f for _, f in fmts.values()})
    if len(formats) != 1:
        raise Stop(f"the datasets move in more than one format ({', '.join(formats)})")
    found = {
        "format": formats[0],
        "export_manifest_sha256": digest,
        "import_result": {"imported": boundary["count"], "rejected": 0},
        "boundary": boundary,
    }
    if files.doc.get("migration", found) != found:
        raise Stop("the record's migration is not what the exports give: it was edited")
    files.doc["migration"] = found
    files.save()


def _combine(manifests: dict[str, Doc]) -> tuple[Doc, Doc]:
    """One manifest of every dataset's files, and the boundary across it."""
    listed = sorted(
        ({**f, "path": f"{key}/{f['path']}"} for key, m in manifests.items() for f in m["files"]),
        key=lambda f: f["path"],
    )
    boundary = {
        "min": listed[0]["path"][:128], "max": listed[-1]["path"][:128], "count": len(listed)
    }  # fmt: skip
    return {"files": listed}, boundary
