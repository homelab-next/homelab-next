# SPDX-License-Identifier: Apache-2.0
"""What ``hnx modules remove`` (:mod:`homelabnext.modules.remove`) may list for deletion, what it
tombstones, and which approval releases a destructive list."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext.broker import (
    DEFAULT_APPROVAL_TTL_S,
    MemoryApprovalStore,
    decide,
    digest_of,
)
from homelabnext.decommission import contributions as mc
from homelabnext.modules import egress, rules
from homelabnext.modules import loader as ld
from homelabnext.registry.model import row_name_label

#: the kinds a provider's own apply reconciles from a list
LIST_KINDS = ("sso_clients", "dns_records", "firewall_rules", "secrets", "tables")
#: the lists nothing may delete without an approval of exactly that list
DESTRUCTIVE = ("sso_clients", "secrets", "tables")
#: the broker action an approval is asked for; the site's broker manifest defines it
ACTION = "module.reconcile"
Doc = dict[str, Any]


class Stop(Exception):
    """The removal cannot go on; the sentence says why (exit 1).  ``tail`` is a command's last
    output lines."""

    def __init__(self, said: str, tail: tuple[str, ...] | list[str] = ()) -> None:
        super().__init__(said)
        self.tail = list(tail)


@dataclass
class Removal:
    """What a removal reads: the module at the base commit, and the site before and after."""

    module: str
    sha: str
    doc: Doc  # the manifest at the base
    subject: mc.Subject
    mod_dir: Path | None  # in the working tree
    selected: set[str]  # now
    ids: set[str]
    rows_before: Mapping[str, Mapping[str, Any]]  # the registry at the base
    rows_now: Mapping[str, Any]
    held: set[str] = field(default_factory=set)  # the registry rows that were the module's
    others_secrets: set[str] = field(default_factory=set)  # of the modules selected now
    others_tables: set[str] = field(default_factory=set)
    successors: set[str] = field(default_factory=set)  # the instance names the site serves now
    destinations: list[Doc] = field(default_factory=list)  # export_destinations at the base

    @property
    def gone(self) -> set[str]:
        """The module's rows the registry no longer renders."""
        return self.held - set(self.rows_now)


# ------------------------------------------------------------------------- what is to be done


def previous_only(r: Removal) -> dict[str, set[str]]:
    """Per list kind, the names the previous render (the base) produced for the module that the
    render without it does not."""
    chains = {
        egress._chain(r.module, h["role"]) for h in r.doc.get("requires", {}).get("hosts", [])
    }
    # a primary row answers by its capability, not its name; a successor may serve that now
    now = {row_name_label(n, s) for n, s in r.rows_now.items()}
    labels = {row_name_label(n, r.rows_before[n]) for n in r.gone} - now - {None}
    return {
        "sso_clients": {n for n in r.gone if r.rows_before[n].get("auth") == "idp"},
        "dns_records": labels,
        "firewall_rules": chains,
        "secrets": {c["secret"] for c in r.doc.get("credentials", [])} - r.others_secrets,
        "tables": r.subject.tables - r.others_tables,
    }


def lists(r: Removal, inventory: Mapping[str, Any] | None) -> tuple[dict[str, list[str]], list]:
    """Per kind, what a provider may delete: in the census, labelled with the id, produced by the
    previous render and by nothing now, and not kept by the manifest.  And the kinds not read."""
    prev = previous_only(r)
    out: dict[str, list[str]] = {}
    unread: list[str] = []
    for kind in LIST_KINDS:
        if kind == "tables":
            if inventory is None or "tables" not in inventory:
                unread.append(kind)
                continue
            space = f"table:{rules.us(r.module)}."
            found = [n for n in inventory["tables"] if n.startswith(space) and n in prev[kind]]
        else:
            if inventory is None or kind in ld.unread_labelled(inventory):
                unread.append(kind)
                continue
            found = []
            for obj in inventory["labelled"][kind]:
                name = obj["name"]
                if obj.get("label") != r.module:
                    continue
                key = name.rsplit("/", 1)[0].split(".", 1)[0] if kind == "dns_records" else name
                if key in prev[kind]:
                    found.append(name)
        out[kind] = sorted(n for n in found if not mc._kept(r.subject, kind, n))
    return out, unread


def tombstones(r: Removal) -> dict[str, list[str]]:
    """The names no later module may take: SSO client ids, secret paths, DNS names."""
    prev = previous_only(r)
    return {
        "sso_clients": sorted(prev["sso_clients"]),
        "secret_paths": sorted(prev["secrets"]),
        "dns_names": sorted(prev["dns_records"]),
        "identifiers": sorted(
            f"{i['kind']}:{i['name']}"
            for i in r.doc.get("identifiers", [])
            if i.get("on_remove") == "tombstone"
        ),
    }


# ------------------------------------------------------------------------------- approvals


def broker_manifest(path: Path) -> Doc:
    """The site's broker manifest, which must hold :data:`ACTION` behind an approval."""
    doc = ld.load_json(path)
    if errs := ld._errors(ld._schema("broker", "manifest.schema.json"), doc):
        raise ValueError(f"--broker-manifest {path}: schema: {errs[0]}")
    entry = next((a for a in doc["actions"] if a["action"] == ACTION), None)
    if entry is None:
        raise Stop(f"--broker-manifest {path}: no action {ACTION}; no approval can count")
    if not (entry["requires_approval"] or entry["tier"] in ("execute", "privileged")):
        raise Stop(f"--broker-manifest {path}: {ACTION} needs no approval; none can count")
    return doc


def approval_of(
    path: Path,
    wanted: Mapping[str, Doc],
    manifest: Mapping[str, Any],
    now: dt.datetime,
) -> tuple[str, Doc | None]:
    """The kind a receipt ``{request, approval}`` approves, with what to record (None: no list
    of that kind is waiting).  The broker's own :func:`homelabnext.broker.decide` judges it; a
    receipt for another list counts for nothing."""
    doc = ld.load_input(path)
    why = "not a {request, approval} object for this action"
    try:
        req, ok = doc["request"], doc["approval"]
        kind = req["params"]["kind"]
        if req["action"] == ACTION and kind in DESTRUCTIVE and kind not in wanted:
            return kind, None
        errs = ld._errors(ld._schema("broker", "approval.schema.json"), ok)
        errs += ld._errors(ld._schema("broker", "request.schema.json"), req)
        if errs:
            why = f"schema: {errs[0]}"
        elif req["action"] == ACTION and req["params"] != wanted.get(kind):
            why = "it is for another list"
        elif req["action"] == ACTION:
            said = decide(
                manifest,
                req,
                ok,
                now=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                store=MemoryApprovalStore(),  # the broker spends it when the action runs
            )
            why = said["reason"]
            if why == "approved" and "modified_text" not in ok:
                ttl = manifest.get("approval_ttl_s") or DEFAULT_APPROVAL_TTL_S
                until = dt.datetime.fromisoformat(ok["approved_at"]) + dt.timedelta(seconds=ttl)
                if "expires_at" in ok:
                    until = min(until, dt.datetime.fromisoformat(ok["expires_at"]))
                return kind, {
                    "approval_id": ok["approval_id"],
                    "list": digest_of(req["params"]),
                    "approver": ok["approver"]["subject"],
                    "expires": until.isoformat(),
                }
    except (KeyError, TypeError, ValueError):
        pass
    raise Stop(f"approval {path}: {why}; it counts for nothing")
