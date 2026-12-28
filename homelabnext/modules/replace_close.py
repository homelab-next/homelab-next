# SPDX-License-Identifier: Apache-2.0
"""Steps 8 and 9 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`).

Both need a switch that is on the base commit, not rolled back, and whose window has ended.

**Decommission** hands FROM to ``hnx modules remove`` with the commit the switch was planned on.
It deletes nothing by itself.

**Close** marks FROM's manifest ``status: retired`` with ``replaced_by``, once the decommission
audit, run again here, finds nothing of FROM's and could measure everything."""

from __future__ import annotations

import argparse
import datetime as dt
from typing import Any

from homelabnext.modules import loader as ld
from homelabnext.modules import remove, replace_migrate, replace_switch
from homelabnext.modules import swap as ms
from homelabnext.modules import swap_evidence as se
from homelabnext.modules.remove_lists import Stop
from homelabnext.modules.replace import Files, Replacement

Doc = dict[str, Any]


def finished_switch(
    r: Replacement, args: argparse.Namespace, files: Files, today: dt.date
) -> tuple[Doc, str, Doc]:
    """The ledger row, the promoted registry row's name and the record's switch, only when the
    switch is merged, was not rolled back and its window has ended."""
    if "switch" not in files.doc or "rollback" in files.doc:
        raise Stop("this needs a switch that was not rolled back")
    row = replace_switch.ledger_row(r, args)
    said = files.doc["switch"]
    change = replace_switch.read_change(r, args, said["promotion"].get("row", ""))
    merged = ld.parse_yaml(ld._decoded(r.trusted(replace_switch.site_path(args))))
    if not (change.site_on and change.services_on) or not replace_switch.selects(
        merged, r.pairs, r.to
    ):
        raise Stop("the switch is not merged: the base must select " + r.to)
    plan, _ = replace_switch.recorded_plan(r, files, row, change)
    end, found = replace_switch.window_end(r, args, row, plan.switched_on)
    if not found:
        raise Stop(
            "the commit on the base that first selects TO cannot be found (a shallow clone?): "
            "the rollback window cannot be counted"
        )
    if today <= end:
        raise Stop(f"the rollback window runs until {end}: {r.frm} is kept until it ends")
    return row, plan.row, said


def removal_args(r: Replacement, args: argparse.Namespace, files: Files) -> argparse.Namespace:
    """``hnx modules remove FROM`` as of the commit the switch was planned on, which must still
    select FROM on every line that moved."""
    sha = se.resolve_base(r.repo, files.doc["switch"].get("base", ""))
    rel = replace_switch.site_path(args).relative_to(r.repo).as_posix()
    before = ld.parse_yaml(ld._decoded(se.read_base(r.repo, sha, rel)))
    if not replace_switch.selects(before, r.pairs, r.frm):
        raise Stop(f"the record's switch.base does not select {r.frm}: the record was edited")
    services = args.services or (args.overlay and args.overlay / "lab" / "services.yml")
    argv = {
        "destinations_base": r.sha, "declare_how": replace_migrate.DECLARE,
        "module": r.frm, "run": True, "root": args.root, "overlay": args.overlay,
        "examples": args.examples, "site": args.site, "services": services, "base": sha,
        "ci_base": False, "record": files.beside("remove.json"), "inventory": args.inventory,
        "ansible_playbook": args.ansible_playbook, "running": args.running,
        "snapshot": args.snapshot, "export": args.export, "approval": args.approval,
        "broker_manifest": args.broker_manifest,
    }  # fmt: skip
    return argparse.Namespace(**argv)


def decommission(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    finished_switch(r, args, files, now.date())
    if args.revoked:
        issued = {c["secret"] for c in r.mods[r.frm].get("credentials", [])}
        if unknown := sorted(set(args.revoked) - issued):
            raise Stop(f"--revoked: {r.frm} does not issue {', '.join(unknown)}")
        files.doc["credentials_revoked"] = sorted(
            set(args.revoked) | set(files.doc.get("credentials_revoked", []))
        )
        files.save()
    # --export here is the copy of FROM's data that modules remove keeps: DATASET=PATH
    print(f"decommission: handing {r.frm} to hnx modules remove")
    return remove.main(removal_args(r, args, files), run=run, now=now)


def retired_text(text: str, to: str, reason: str) -> str:
    """The manifest with ``status: retired``, ``replaced_by`` and ``reason``; nothing else of it
    moves."""
    keep = [x for x in text.split("\n") if not x.startswith(("replaced_by:", "reason:"))]
    at = [i for i, x in enumerate(keep) if x.startswith("status:")]
    if len(at) != 1:
        raise Stop("the manifest has no one status line: retire it by hand")
    keep[at[0] : at[0] + 1] = ["status: retired", f"replaced_by: {to}", f"reason: {reason}"]
    return "\n".join(keep)


def close(
    r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner, now: dt.datetime
) -> int:
    row, registry_row, _ = finished_switch(r, args, files, now.date())
    if not args.running:
        raise Stop(f"the census was not measured: pass --running; {r.frm} stays as it is")
    args.export = []
    removal = remove.load(removal_args(r, args, files))
    report, left = remove.audit(removal, args)
    # data left in a volume still carries FROM's label: the census sees it
    left += sorted({x.plane for x in report.results if x.status.name == "REVIEW"} - set(left))
    if any(x.plane == "volumes" and x.status.name == "SKIP" for x in report.results):
        left.append("volumes (not measured)")  # whatever the manifest declares
    if left:
        raise Stop(
            f"the census still sees {r.frm}, or has not measured it: {', '.join(left)}; "
            "nothing was closed"
        )
    after = ld.parse_yaml(ld._decoded(r.trusted(replace_switch.site_path(args))))
    if owed := ms.decommission_problems(files.doc, r.mods, after):
        raise Stop(f"{'; '.join(owed)}: revoke them and pass --revoked to --decommission")
    path = r.tree.dirs[r.frm] / "module.yml"
    if not path.is_relative_to(r.repo):
        raise Stop(
            f"{r.frm}'s manifest is not in {r.repo}: retire it by a change to its repository"
        )
    old = path.read_text("utf-8")
    was = ld.parse_yaml(old.encode())
    new = old
    if (was.get("status"), was.get("replaced_by")) != ("retired", r.to):
        new = retired_text(old, r.to, f"replaced by {r.to} on {files.doc['switch']['on']}")
        doc = ld.parse_yaml(new.encode())
        if errs := ld._errors(ld._schema("platform", "module.schema.json"), doc):
            raise Stop(f"the retired manifest would not hold: {errs[0]}")
    files.doc["close"] = {
        "on": now.date().isoformat(), "ledger": row["uid"], "registry_row": registry_row,
    }  # fmt: skip
    files.save()
    print(replace_switch.write_change(r, args, [(path, new)], "close"))
    print(f"by hand: record the transition of ledger row {row['uid']} to old-retired, and remove "
          f"{r.frm}'s retiring registry row in a reviewed change")  # fmt: skip
    return 0
