# SPDX-License-Identifier: Apache-2.0
"""The module-keyed part of swap record 1.2 (draft schema ``platform/module_swap`` 1.1;
docs/modules.md, "Swap record 1.2"), as plain functions over a swap document, the manifests and
the site selection the swap starts from.

Like :mod:`homelabnext.modules.rules`, these are plain functions: ``hnx modules swap-check`` runs
them on a 1.2 record against the loader's discovered manifests, while the swap kit
(:mod:`homelabnext.swap`) still drives the 1.1 record (ADR-0027's swap record 1.2 waits for the
collector pilot).  The contract tests apply them to the fictional examples.

:func:`dependants_report` is the re-check the cutover waits on.  Every selected module that
requires or prefers a moving slot instance (core modules included) is checked against what the
**incoming** provider offers for that slot: the features it requires and the formats it reads.
A failed requirement blocks; a failed preference falls back.  A swap document's report is never
trusted as written: :func:`module_swap_problems` recomputes it and refuses a difference.

A swap that moves the ``inference`` slot may rebind model roles: each ``model_roles`` leg names a
role, its outgoing and incoming binding (by pin digest or by model-store entry) and the pinned
evaluation report for the role table after the rebind.  A leg's ``change`` may instead be ``add``
(a role only the table after has, with its one incoming binding and the same evidence) or
``remove`` (a role only the table before has, with its outgoing binding).  :func:`model_role_problems` checks the
legs against :class:`ModelEvidence` (both role tables, the reports, the store): every role whose
bindings differ between the tables has exactly one leg and no other role has one, each binding
resolves on the backend the incoming provider serves (``svc:<instance>`` of the leg's moving
instance), and the report is the one pinned and passes ``hnx golden pins check`` against the new
table, canary entry of the new binding included (an owner's acceptance aside, below).  How live that check is, and whether a store is
needed, is the evidence's policy (live and a store by default); a leg may ask for live, never
waive it.  A swap that moves ``inference`` is refused without evidence, legs or none: the two
tables are what show which roles it rebinds.

A leg's ``evaluation.accepted`` is a named owner's acceptance of the egress-canary problems of a
role the swap does not touch (:func:`_acceptances` says when one holds).  It takes away that
role's canary problems and nothing else.

These functions check the evidence they are given.  :mod:`homelabnext.modules.swap_evidence`
builds it from the repository (``hnx modules swap-check``): the table before from the base commit,
the table after from the working tree, the store and the reports from where the repository keeps
them, and live as policy; a caller that assembles its own evidence is trusted with it.  A report's
``live`` is the report's claim, checked for shape, not provenance.  Calibration refit is not a
field of the record, so it is not enforced.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext.golden import pins as gp
from homelabnext.models.store import Store, resolve_binding
from homelabnext.modules import claims
from homelabnext.modules.rules import selected
from homelabnext.registry.models import Binding, RoleTable, UnknownRole, normalize_role

Doc = dict[str, Any]


def _offer(mod: Doc, slot: str) -> Doc | None:
    return mod.get("provides", {}).get("slots", {}).get(slot)


def _asks(mod: Doc, slot: str, instance: str) -> list[tuple[str, Doc]]:
    """The module's requirements and preferences on this slot instance: one naming another
    instance does not ask for this one; one naming none may be served by any, so it is asked."""
    out = []
    for relation, block in (
        ("requires", mod.get("requires", {})),
        ("prefers", mod.get("prefers", {})),
    ):
        for ask in block.get("capabilities", []):
            if ask["cap"] == f"cap:{slot}" and ask.get("instance", instance) == instance:
                out.append((relation, ask))
    return out


def _lines(site: Doc, slot: str) -> list[Doc]:
    """The site's selection lines for a slot: none for ``none``, ``pass-through`` or no entry."""
    chosen = site.get("slots", {}).get(slot)
    return chosen if isinstance(chosen, list) else []


def _key(e: Doc) -> tuple:
    # a module may ask twice for one instance: the whole entry breaks the tie, so order is stable
    return (e["slot"], e["instance"], e["module"], e["relation"], json.dumps(e, sort_keys=True))


def _fmt(f: Doc) -> str:
    return f"{f['format']}@{f['version']}"


def dependants_report(swap: Doc, mods: dict[str, Doc], site: Doc) -> list[Doc]:
    """Every selected module that asks for a moving slot instance, re-checked against the
    incoming provider; sorted by slot, instance and module."""
    incoming = mods[swap["to_module"]]
    movers = {swap["from_module"], swap["to_module"]}
    out = []
    for si in swap["slots"]:
        slot, instance = si["slot"], si["instance"]
        offer = _offer(incoming, slot) or {}
        have_features = set(offer.get("features", []))
        have_formats = {_fmt(f) for f in offer.get("formats", [])}
        for mid, mod in selected(site, mods).items():
            if mid in movers:
                continue
            for relation, ask in _asks(mod, slot, instance):
                reasons = []
                missing_f = sorted(set(ask.get("features", [])) - have_features)
                missing_x = sorted({_fmt(f) for f in ask.get("formats", [])} - have_formats)
                if missing_f:
                    reasons.append(f"{swap['to_module']} does not offer {', '.join(missing_f)}")
                if missing_x:
                    reasons.append(f"{swap['to_module']} does not speak {', '.join(missing_x)}")
                wanted = ask.get("version")
                behind = claims.unmet(incoming, slot, wanted) if wanted else ""
                if behind:
                    reasons.append(behind[:300])
                checks = {
                    "features": (
                        "not-asked"
                        if not ask.get("features")
                        else "fails"
                        if missing_f
                        else "holds"
                    ),
                    "formats": (
                        "not-asked" if not ask.get("formats") else "fails" if missing_x else "holds"
                    ),
                }
                if behind:  # only when it fails: a record whose dependants hold reads as before
                    checks["version"] = "fails"
                verdict = "holds"
                if reasons:
                    verdict = "blocks" if relation == "requires" else "falls-back"
                entry = {
                    "module": mid,
                    "kind": mod["kind"],
                    "relation": relation,
                    "slot": slot,
                    "instance": instance,
                    "checks": checks,
                    "verdict": verdict,
                }
                if reasons:
                    entry["reasons"] = reasons
                out.append(entry)
    return sorted(out, key=_key)


def blocked(report: list[Doc]) -> list[str]:
    """The modules whose verdict blocks the cutover, sorted and listed once."""
    return sorted({e["module"] for e in report if e["verdict"] == "blocks"})


@dataclass(frozen=True)
class ModelEvidence:
    """What a swap's model-role legs are checked against: the role table the swap starts from,
    the table after the rebind, the evaluation reports a leg may pin (any number, matched by
    :func:`homelabnext.golden.pins.report_digest`), the golden suites ``pins check`` runs with, and
    the model store.  ``require_live`` is policy, not the record's: by default every canary entry
    in the pinned report must have run live and the store is required; with it off, the new
    binding's entry must still be live unless the table after is the shipped example, and a
    record's ``require_live: true`` turns it back on for its leg.

    ``before_rows`` and ``after_rows`` are the two tables' raw ``roles`` mappings (a
    :class:`RoleTable` drops fields such as ``leaves_lab``) and ``today`` the date an owner
    acceptance may not be later than; without them no acceptance holds."""

    before: RoleTable
    after: RoleTable
    reports: Sequence[Any] = ()
    suites: Sequence[Path] = field(default_factory=lambda: tuple(gp.DEFAULT_SUITES))
    store: Store | None = None
    require_live: bool = True
    before_rows: Mapping[str, Any] | None = None
    after_rows: Mapping[str, Any] | None = None
    today: dt.date | None = None


def _pin_of(b: Binding) -> str:
    return gp.pin_digest(
        {"backend": f"svc:{b.backend}", "model_id": b.model_id, "version": b.version,
         "digest": b.digest}
    )  # fmt: skip


_SHA = re.compile(r"^sha256:[0-9a-f]{64}$")

#: the keys of one item of ``evaluation.accepted``, all required
ACCEPTED_KEYS = ("role", "pins", "accepted_by", "date", "reason")
#: names that are not an owner (compared without case): an agent cannot accept its own model
NOT_OWNERS = frozenset({"claude", "agent", "bot", "ci", "auto", "automation", "none", "n/a", "tbd"})
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _ref_problem(ref: Any) -> str:
    """Why a leg's ``from`` or ``to`` is not one binding reference ("" when it is)."""
    if not isinstance(ref, dict) or len(ref) != 1 or not ({"pin", "store_entry"} & set(ref)):
        return "must be exactly one of {pin} or {store_entry}"
    (value,) = ref.values()
    if not isinstance(value, str) or ("pin" in ref and not _SHA.match(value)):
        return "names no pin digest or store entry id"
    return ""


#: a leg's change, and the binding references it names: a rebind moves one binding of a role both
#: tables have, an add brings a role with its one binding, a remove drops a role, an extend adds
#: one more deployment of a model the role already binds
CHANGES = {"rebind": ("from", "to"), "add": ("to",), "remove": ("from",), "extend": ("to",)}


def _change(leg: Doc) -> str:
    return leg.get("change", "rebind")


def _leg_problem(leg: Any) -> str:
    """Why a leg is malformed ("" when its shape holds), so a record no schema has checked is
    refused by name, never by an internal error."""
    if not isinstance(leg, dict):
        return "a leg must be a mapping"
    for key in ("role", "instance"):
        if not isinstance(leg.get(key), str):
            return f"a leg's {key} must be a string"
    change = leg.get("change", "rebind")
    if change not in CHANGES:
        return f"change must be one of {sorted(CHANGES)}"
    names = CHANGES[change]
    for key in ("from", "to"):
        if key not in names:
            if key in leg:
                return f"{'an' if change == 'add' else 'a'} {change} leg names no {key} binding"
            continue
        if why := _ref_problem(leg.get(key)):
            return f"{key} {why}"
    ev = leg.get("evaluation")
    if ev is None and change == "extend":
        return ""  # an extend's model is already evidenced in the role (model_role_problems)
    if not isinstance(ev, dict) or not isinstance(ev.get("report"), str):
        return "evaluation must name its report digest"
    if not isinstance(ev.get("require_live", False), bool):
        return "evaluation.require_live must be a boolean"
    if "accepted" in ev:
        return _accepted_shape(ev["accepted"])
    return ""


def _accepted_shape(items: Any) -> str:
    """Why ``evaluation.accepted`` is malformed ("" when its shape holds)."""
    if not isinstance(items, list) or not items:
        return "evaluation.accepted must be a non-empty list, or absent"
    for item in items:
        if not isinstance(item, dict) or set(item) != set(ACCEPTED_KEYS):
            return f"an accepted item has exactly the keys {', '.join(ACCEPTED_KEYS)}"
        role, pins = item["role"], item["pins"]
        if not (isinstance(role, str) and role.startswith("mdl:") and _role_of(role)):
            return "an accepted item's role must be a mdl: alias"
        if not (isinstance(pins, list) and pins and all(isinstance(p, str) for p in pins)):
            return "an accepted item's pins must be a non-empty list of pin digests"
    return ""


def _words(text: str) -> list[str]:
    """``text`` as words: NFKC and casefold, split at everything that is not a letter or digit."""
    text = unicodedata.normalize("NFKC", text).casefold()
    return "".join(c if c.isalnum() else " " for c in text).split()


def _is_owner(name: Any) -> bool:
    """A printable name with a word of two letters or more and no non-owner among its words.  It
    catches an honest mistake, no more: the review of the record is the control."""
    if not isinstance(name, str) or not name.isprintable():
        return False
    words = _words(name)
    if not any(sum(c.isalpha() for c in w) >= 2 for w in words):
        return False
    text = f" {' '.join(words)} "
    return not any(f" {' '.join(_words(x))} " in text for x in NOT_OWNERS)


def _date_problem(value: Any, today: dt.date | None) -> str:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        return "date must be YYYY-MM-DD"
    try:
        day = dt.date.fromisoformat(value)
    except ValueError:
        return f"date {value} is not a real date"
    if today is None:
        return "no date to check it against is given"
    if day > today:
        return f"date {value} is in the future"
    return ""


def _fallbacks(table: RoleTable, role: str) -> set[str]:
    """The roles ``role``'s fallback chain reaches, walked as the resolver walks it."""
    out: set[str] = set()
    cur = table.roles[role].fallback if role in table.roles else None
    while cur is not None and cur not in out and cur in table.roles:
        out.add(cur)
        cur = table.roles[cur].fallback
    return out


def _new_fallbacks_into(role: str, leg_roles: set, models: ModelEvidence) -> list[str]:
    """The roles this change touches (added, its row differs, or a leg's) whose fallback chain
    reaches ``role`` in the table after and did not in the table before."""
    before, after = models.before_rows or {}, models.after_rows or {}
    touched = {
        r
        for r in models.after.roles
        if r in leg_roles
        or json.dumps(before.get(r), sort_keys=True) != json.dumps(after.get(r), sort_keys=True)
    }
    return sorted(
        r
        for r in touched
        if role in _fallbacks(models.after, r) and role not in _fallbacks(models.before, r)
    )


def _acceptances(
    where: str,
    leg: Doc,
    swap: Doc,
    models: ModelEvidence,
    report: Any,
    live: bool,
) -> tuple[list[Doc], list[str]]:
    """The leg's ``evaluation.accepted`` items that hold, and why each other one does not.

    An item holds for a role that is in both tables with an identical row, is neither this leg's
    role nor one another leg or ``model_role_changes`` names, has no binding on an instance the
    swap moves, is newly in no touched role's fallback chain, is pinned exactly as the item says,
    by a named owner, on a real date not in the future, with a reason, and whose egress canary
    does not pass in the report.  Its role's canary problems are then not judged."""
    items = leg["evaluation"].get("accepted", [])
    legs = [x for x in swap.get("model_roles", []) if isinstance(x, dict)]
    named = [_role_of(str(x.get("role"))) for x in legs]
    changes = swap.get("model_role_changes", [])
    changes = {_role_of(str(x)) for x in changes} if isinstance(changes, list) else set()
    roles = [_role_of(item["role"]) for item in items]
    moving = {si["instance"] for si in swap.get("slots", []) if si.get("slot") == "inference"} | {
        x["instance"] for x in legs if isinstance(x.get("instance"), str)
    }
    held: list[Doc] = []
    out: list[str] = []
    for item, role in zip(items, roles, strict=True):
        why: list[str] = []
        if roles.count(role) > 1:
            why.append("the role is accepted more than once")
        if role == _role_of(leg["role"]):
            why.append("it is the leg's own role")
        elif role in named:
            why.append("another leg of the swap names the role")
        if role in changes:
            why.append("model_role_changes names the role")
        if role not in models.before.roles or role not in models.after.roles:
            why.append("the role is not in both role tables")
        else:
            rows = (models.before_rows, models.after_rows)
            old, new = (r.get(role) if r is not None else None for r in rows)
            if old is None or new is None:
                why.append("the role's rows are not given, so it cannot be shown unchanged")
            elif json.dumps(old, sort_keys=True) != json.dumps(new, sort_keys=True):
                why.append("the role's row differs between the role tables")
            bindings = [*models.before.get(role).bindings, *models.after.get(role).bindings]
            if any(b.backend in moving for b in bindings):
                why.append("the swap changes the engine that role runs on")
            why += [
                f"the change makes mdl:{r} fall back into it"
                for r in _new_fallbacks_into(role, set(named), models)
            ]
            want = sorted(gp.pin_digest(p) for p in models.after.pins()[role])
            if sorted(item["pins"]) != want:
                why.append("pins are not exactly the role's pins in the table")
        if not _is_owner(item["accepted_by"]):
            why.append("accepted_by must be an owner's name, not an agent or a placeholder")
        if bad := _date_problem(item["date"], models.today):
            why.append(bad)
        if not (isinstance(item["reason"], str) and item["reason"].strip()):
            why.append("reason is blank")
        if (
            isinstance(report, Mapping)
            and role in models.after.roles
            and not gp.role_canary_problems(report, models.after, role, require_live=live)
        ):
            why.append("unnecessary: the role's egress canary passes in the report")
        if why:
            out += [f"{where}: accepted {item['role']}: {w}" for w in why]
        else:
            held.append(item)
    return held, out


def _binding(
    ref: Doc, table: RoleTable, role: str, store: Store | None
) -> tuple[Binding | None, str]:
    """The one binding of ``role`` in ``table`` a leg's ``from`` or ``to`` names, or
    ``(None, why)``.  A ``from`` is best named by ``pin``: an outgoing model may since have left
    the store."""
    bindings = table.get(role).bindings
    if "pin" in ref:
        hit = [b for b in bindings if _pin_of(b) == ref["pin"]]
        return (hit[0], "") if hit else (None, f"pin {ref['pin'][:19]}... is no binding of it")
    if store is None:
        return None, f"it names store entry {ref['store_entry']!r}, and no model store is given"
    entry = store.entries.get(ref["store_entry"])
    if entry is None:
        return None, f"store entry {ref['store_entry']!r} is not in the model store"
    hit = [b for b in bindings if (b.model_id, b.digest) == (entry.served_model_name, entry.digest)]
    if len(hit) != 1:
        return None, f"store entry {entry.id!r} is {len(hit)} bindings of it, not one"
    return hit[0], ""


def _role_of(name: str) -> str | None:
    try:
        return normalize_role(name)
    except UnknownRole:
        return None


def _new_entry_problem(report: Any, role: str, new: Binding) -> str:
    """The new binding's canary entry ran against the fake ("" otherwise, or when the report has
    no entry for it, which ``pins check`` already refuses)."""
    canary = report.get("canary") if isinstance(report, dict) else None
    c = canary.get(role) if isinstance(canary, dict) else None
    entries = c.get("bindings") if isinstance(c, dict) else None
    pin = _pin_of(new)
    for e in entries if isinstance(entries, list) else ():
        if isinstance(e, dict) and e.get("pin") == pin and e.get("mode") != "live":
            return (
                f"the new binding's egress canary ran against the {e.get('mode')!r} model; a "
                "rebind is evidenced by a live run (make models-eval) unless the table after is "
                "the shipped example"
            )
    return ""


def _changed_roles(models: ModelEvidence) -> tuple[set[str], set[str], set[str]]:
    """The roles whose bindings differ between the tables, the roles only the table after has
    (added) and the roles only the table before has (removed)."""
    before, after = models.before.pins(), models.after.pins()
    changed = {r for r in set(before) & set(after) if before[r] != after[r]}
    return changed, set(after) - set(before), set(before) - set(after)


def _kind_problem(change: str, role: str, changed: set, added: set, removed: set) -> str:
    """Why a leg's change does not fit what happened to its role between the tables ("" when it
    does): a rebind is for a role both tables have, an add for one only the table after has, a
    remove for one only the table before has."""
    if role in added and change != "add":
        return (
            "the role is only in the role table after: a role the swap brings needs an add leg "
            f"(change: add), not a {change}"
        )
    if role in removed and change != "remove":
        return (
            "the role is only in the role table before: a role the swap drops needs a remove leg "
            f"(change: remove), not {'an' if change == 'add' else 'a'} {change}"
        )
    if change == "add" and role not in added:
        return "an add leg brings a role only the table after has; this one is in the table before"
    if change == "remove" and role not in removed:
        return "a remove leg drops a role only the table before has; this one is in the table after"
    if change == "extend" and role not in changed:
        return "an extend leg adds a binding to a role both tables have"
    return ""


def model_role_problems(
    swap: Doc, models: ModelEvidence, *, used: list[Doc] | None = None
) -> list[str]:
    """The ``model_roles`` legs against the role tables, the store and the pinned reports.

    Every role that differs between the tables has exactly one leg, of the change that fits it,
    and no unchanged role has one:

    * **rebind** (the default) a role both tables have: the old binding is one of the table the
      swap starts from, the new one resolves in the table after it (and in the store) and
      differs, and the role's other bindings stay as they were;
    * **add** a role only the table after has: its one binding is the leg's ``to``, resolves in
      the store, and the role has no other binding; the record names the role in
      ``model_role_changes``, since every field beside its pin arrives new (the gate holds that
      name to the trust change, as for an existing role);
    * **remove** a role only the table before has: the leg's ``from`` is its one binding, on the
      instance the leg moves (the gate also refuses it while a configuration file names it);
    * **extend** a role both tables have by one more deployment of a model it already binds: the
      table after is the table before plus the leg's ``to``, whose model id, version and digest
      are those of a binding the role has before (the same store entry, so the same weights and
      the same evidence), on the instance the leg moves.  Its ``evaluation`` is optional (when
      given it is checked as any leg's); a new model on a new backend is an add or a rebind, with
      its live report.  The gate also refuses an extend whose new binding leaves the lab, and
      the record names the role in ``model_role_changes`` (the binding list is a trust change).

    A new binding's backend is the instance the leg moves (``svc:<instance>``, the row the swap
    renames the incoming provider's to; inferred from the name, no manifest is read).  Every leg,
    a remove included, pins the report for the table after, which must pass ``pins check`` (but for
    the canary of a role an owner accepted, :func:`_acceptances`)
    against that table, live as :class:`ModelEvidence` says (and the fake-canary guard of
    ``pins check`` either way): an add carries exactly the evidence a rebind does.  So a leg
    cannot add a binding on another backend, a fallback included, and a role cannot appear or
    disappear without a leg naming it.

    Each owner acceptance a leg's report was checked with is appended to ``used``, once."""
    legs = swap.get("model_roles", [])
    if not isinstance(legs, list) or ("model_roles" in swap and not legs):
        return ["model_roles must be a non-empty list of legs, or absent"]
    out: list[str] = []
    changed, added, removed = _changed_roles(models)
    moving = {si["instance"] for si in swap["slots"] if si["slot"] == "inference"}
    reports = {gp.report_digest(r): r for r in models.reports}
    example = gp._example_pins() == models.after.pins()
    seen: set[str] = set()
    for i, leg in enumerate(legs):
        if why := _leg_problem(leg):
            out.append(f"model_roles[{i}]: {why}")
            continue
        role = _role_of(leg["role"])
        where = f"model_roles {leg['role']}"
        if role is None:
            out.append(f"{where}: {leg['role']!r} is not a model-role alias")
            continue
        if leg["instance"] not in moving:
            out.append(
                f"{where}: inference/{leg['instance']} is not a slot instance the swap moves"
            )
        if role in seen:
            out.append(f"{where}: the role is rebound by more than one leg")
            continue
        seen.add(role)
        change = _change(leg)
        if role not in changed | added | removed:
            try:
                models.before.get(role)
                models.after.get(role)
            except UnknownRole as exc:
                out.append(f"{where}: {exc.args[0]}")
                continue
            out.append(
                f"{where}: the role's bindings are the same in both tables; nothing is rebound"
            )
            continue
        if why := _kind_problem(change, role, changed, added, removed):
            out.append(f"{where}: {why}")
            continue
        old = new = None
        if "from" in CHANGES[change]:
            old, why_old = _binding(leg["from"], models.before, role, models.store)
            if old is None:
                out.append(
                    f"{where}: the old binding does not resolve in the role table before: {why_old}"
                )
        if "to" in CHANGES[change]:
            new, why_new = _binding(leg["to"], models.after, role, models.store)
            if new is None:
                out.append(
                    f"{where}: the new binding does not resolve in the role table after: {why_new}"
                )
                continue
            out += _new_binding_problems(where, leg, swap, new, models)
        if change == "extend" and new is not None:
            was = models.before.get(role).bindings
            now = models.after.get(role).bindings
            if sorted(_pin_of(b) for b in now) != sorted(
                [*(_pin_of(b) for b in was), _pin_of(new)]
            ):
                out.append(
                    f"{where}: the table after is not the table before plus the new binding; an "
                    "extend adds one binding, and every binding the role had stays as it was"
                )
            if (new.model_id, new.version, new.digest) not in {
                (b.model_id, b.version, b.digest) for b in was
            }:
                out.append(
                    f"{where}: the new binding's model ({new.model_id} {new.version} "
                    f"{new.digest}) is not one the role binds before: an extend deploys a model "
                    "the role already carries; a new model is a rebind or an add, with its live "
                    "report"
                )
            if "evaluation" not in leg:
                continue
        if change == "rebind" and old is not None and new is not None:
            if _pin_of(old) == _pin_of(new):
                out.append(f"{where}: the old and new binding are the same pin; nothing is rebound")
            else:
                rest = sorted(_pin_of(b) for b in models.before.get(role).bindings)
                rest.remove(_pin_of(old))
                got = sorted(_pin_of(b) for b in models.after.get(role).bindings)
                if sorted([*rest, _pin_of(new)]) != got:
                    out.append(
                        f"{where}: the role's other bindings change too; a leg rebinds one "
                        "binding, and the rest of the role stays as it was"
                    )
        if change == "add" and new is not None and len(models.after.get(role).bindings) != 1:
            out.append(
                f"{where}: the role is added with {len(models.after.get(role).bindings)} "
                "bindings; an add leg brings a role with its one binding (each further binding "
                "is evidenced on its own)"
            )
        if change == "add" and f"mdl:{role}" not in swap.get("model_role_changes", []):
            out.append(
                f"{where}: an added role brings every field beside its pin new (kind, fallback, "
                "limits, params, tlp_ceiling, a binding's leaves_lab and provider_terms): the "
                f"record names mdl:{role} in model_role_changes, as it would an existing role's "
                "change, so a reviewer approves them"
            )
        if change == "remove" and old is not None:
            gone = models.before.get(role).bindings
            if old.backend != leg["instance"]:
                out.append(
                    f"{where}: the removed binding's backend svc:{old.backend} is not the instance "
                    f"the leg moves (svc:{leg['instance']}): a leg removes only a role the swap's "
                    "own instance serves"
                )
            if len(gone) != 1:
                out.append(
                    f"{where}: the role has {len(gone)} bindings; a remove leg drops a role with "
                    "its one binding, the one it names (drop the others first, each on its own)"
                )
        live = models.require_live or leg["evaluation"].get("require_live", False)
        if live and models.store is None:
            out.append(f"{where}: live evidence is required, and no model store is given")
        ev = leg["evaluation"]
        report = reports.get(ev["report"])
        held, refused = _acceptances(where, leg, swap, models, report, live)
        out += refused
        if report is None:
            out.append(
                f"{where}: the evaluation report {ev['report'][:19]}... is not supplied; the leg's "
                "evidence is the pinned report for the role table after the change"
            )
            continue
        if used is not None:
            used += [item for item in held if item not in used]
        found = gp.check_report(
            report,
            models.after,
            models.suites,
            require_live=live,
            accepted=frozenset(_role_of(item["role"]) for item in held),
        )
        if not live:
            if guard := gp.fake_canary_on_a_real_table(report, models.after):
                found.append(guard)
            elif (
                not example and new is not None and (fake := _new_entry_problem(report, role, new))
            ):
                found.append(fake)
        out += [f"{where}: pins check: {p}" for p in found]
    out += [
        f"mdl:{r}: its bindings differ between the role tables, and no model_roles leg rebinds it"
        for r in sorted(changed - seen)
    ]
    out += [
        f"mdl:{r} is only in the role table after, and no model_roles leg adds it (change: add, "
        "with the new binding and the live report for the table after)"
        for r in sorted(added - seen)
    ]
    out += [
        f"mdl:{r} is only in the role table before, and no model_roles leg removes it "
        "(change: remove, with the old binding and the report for the table after)"
        for r in sorted(removed - seen)
    ]
    return out


def _new_binding_problems(
    where: str, leg: Doc, swap: Doc, new: Binding, models: ModelEvidence
) -> list[str]:
    """A rebind's or an add's new binding: on the instance the leg moves, and, with a store, one
    of its entries."""
    out = []
    if new.backend != leg["instance"]:
        out.append(
            f"{where}: the new binding's backend svc:{new.backend} is not the instance the leg "
            f"moves (svc:{leg['instance']}): a leg rebinds onto the row the swap renames "
            f"{swap.get('to_module')!r}'s to, never onto another backend"
        )
    if models.store is not None:
        entry, why = resolve_binding(models.store, new.model_id, digest=new.digest)
        if entry is None:
            out.append(f"{where}: the new binding does not resolve in the model store: {why}")
    return out


def module_swap_problems(
    swap: Doc,
    mods: dict[str, Doc],
    site: Doc,
    *,
    models: ModelEvidence | None = None,
    used: list[Doc] | None = None,
) -> list[str]:
    """The rules JSON Schema cannot say, against the manifests and the site the swap starts from.
    Each problem is one string; an empty list is a record that holds.  Whether its cutover may run
    is :func:`cutover_problems`, which also refuses a blocking dependant.  A record with
    ``model_roles`` legs, or that moves the ``inference`` slot, needs ``models``, the evidence
    :func:`model_role_problems` checks it against; ``used`` receives the acceptances it used."""
    out: list[str] = []
    frm, to = swap["from_module"], swap["to_module"]
    # gate modules-differ (it replaces 1.1's adapters-differ: the same adapter is normal)
    if frm == to:
        return [f"from_module and to_module are both {frm!r}: a swap moves between two modules"]
    for role, mid in (("from_module", frm), ("to_module", to)):
        if mid not in mods:
            out.append(f"{role} {mid!r} has no manifest")
        elif mods[mid]["kind"] != "provider":
            out.append(f"{role} {mid!r} is a {mods[mid]['kind']} module, not a provider")
    if out:
        return out
    pairs = [(si["slot"], si["instance"]) for si in swap["slots"]]
    for slot, instance in pairs:
        for mid in (frm, to):
            if _offer(mods[mid], slot) is None:
                out.append(f"{mid} does not fill the {slot} slot")
        serving = [c["provider"] for c in _lines(site, slot) if c.get("instance") == instance]
        if serving != [frm]:
            out.append(
                f"{slot}/{instance} is served by {serving or 'nothing'} in the site, not {frm}: "
                "the site is the selection the swap starts from"
            )
    diff = swap["route"].get("selection_diff")
    if diff is not None:
        got = sorted((d["slot"], d["instance"], d["from"], d["to"]) for d in diff)
        want = sorted((s, i, frm, to) for s, i in pairs)
        if got != want:
            out.append(
                f"route.selection_diff is {got}, but the swap changes exactly {want}: "
                "one line per slot instance, from the outgoing to the incoming module"
            )
    legs = swap.get("legs")
    if legs is not None:
        if sorted(leg["instance"] for leg in legs) != sorted({i for _, i in pairs}) or len(
            legs
        ) != len({i for _, i in pairs}):
            out.append("legs must name every instance of the swap exactly once")
        if sorted(leg["order"] for leg in legs) != list(range(1, len(legs) + 1)):
            out.append("legs' orders must be 1..n, each once")
    for ask in mods[to].get("requires", {}).get("capabilities", []):
        need = ask["cap"].removeprefix("cap:")
        if need in (site.get("planned") or {}) and not _lines(site, need):
            out.append(f"{to} requires {ask['cap']}, which the site plans but does not serve yet")
        elif not _lines(site, need) and need not in (site.get("incumbents") or {}):
            out.append(f"{to} requires {ask['cap']}, which the site does not select")
    try:
        want_report = dependants_report(swap, mods, site)
    except KeyError as exc:
        return [*out, f"the site selects a module with no manifest: {exc}"]
    got_report = sorted(swap["dependants"]["report"], key=_key)
    if got_report != want_report:
        missing = [e["module"] for e in want_report if e not in got_report]
        extra = [e["module"] for e in got_report if e not in want_report]
        out.append(
            "dependants.report differs from the re-check of the manifests "
            f"(missing or different: {missing or 'none'}; not expected: {extra or 'none'})"
        )
    if sorted(swap["dependants"]["blocked"]) != blocked(want_report):
        out.append(
            f"dependants.blocked is {sorted(swap['dependants']['blocked'])}, "
            f"the re-check blocks {blocked(want_report)}"
        )
    mig = swap.get("migration")
    if mig is not None:
        for slot, _ in pairs:
            for mid in (frm, to):
                fmts = (_offer(mods[mid], slot) or {}).get("migration", {}).get("formats", [])
                if mig["format"] not in fmts:
                    out.append(
                        f"migration.format {mig['format']!r} is not one {mid} migrates {slot} in"
                    )
        if mig["import_result"]["rejected"]:
            out.append(
                f"migration rejected {mig['import_result']['rejected']} record(s): every exported "
                "record is imported, or the swap starts empty by decision"
            )
        if mig["import_result"]["imported"] != mig["boundary"]["count"]:
            out.append(
                f"migration imported {mig['import_result']['imported']} but the boundary counts "
                f"{mig['boundary']['count']}"
            )
    if mig is not None and "start_empty" in swap:
        out.append("migration and start_empty are exclusive: the data moves or it does not")
    issued = {c["secret"] for c in mods[frm].get("credentials", [])}
    for s in swap.get("credentials_revoked", []):
        if s not in issued:
            out.append(f"credentials_revoked names {s}, which {frm} does not issue")
    moves_inference = any(si["slot"] == "inference" for si in swap["slots"])
    if models is not None:
        out += model_role_problems(swap, models, used=used)
    elif "model_roles" in swap:
        out.append("the record rebinds model roles, and no model evidence is given to check it")
    elif moves_inference:
        out.append(
            "the swap moves the inference slot, and no model evidence is given: the role tables "
            "before and after it are what show which model roles it rebinds"
        )
    return out


def _unevidenced(swap: Doc, mods: dict[str, Doc], site: Doc, reports: Sequence[Any]) -> list[str]:
    """The versions dependants require of a moving slot that no report proves the incoming
    provider meets (ADR-0041 decision 7)."""
    incoming = mods[swap["to_module"]]
    movers = {swap["from_module"], swap["to_module"]}
    wanted = {
        (si["slot"], ask["version"])
        for si in swap["slots"]
        for mid, mod in selected(site, mods).items()
        if mid not in movers
        for relation, ask in _asks(mod, si["slot"], si["instance"])
        if relation == "requires" and "version" in ask
    }
    out = []
    for slot, version in sorted(wanted):
        if why := claims.evidence_gaps(incoming, slot, version, reports):
            out.append(f"{swap['to_module']}: claim of {slot} {version} not evidenced: {why}")
    return out


def cutover_problems(
    swap: Doc,
    mods: dict[str, Doc],
    site: Doc,
    *,
    models: ModelEvidence | None = None,
    reports: Sequence[Any] = (),
) -> list[str]:
    """The cutover gate: the record holds (:func:`module_swap_problems`, its model-role legs
    included), no dependant blocks, a conformance report among ``reports`` proves every contract
    version a dependant requires of a moving slot, and the data either moved (``migration``) or the
    swap starts empty by a recorded decision."""
    out = module_swap_problems(swap, mods, site, models=models)
    if out:
        return out
    stop = blocked(dependants_report(swap, mods, site))
    if stop:
        out.append(f"the cutover is blocked by {', '.join(stop)}")
    else:
        out += _unevidenced(swap, mods, site, reports)
    if "migration" not in swap and "start_empty" not in swap:
        out.append("the cutover waits on a migration or a recorded start_empty decision")
    return out


def credentials_outstanding(swap: Doc, mods: dict[str, Doc]) -> list[str]:
    """The outgoing provider's credentials not yet revoked."""
    issued = {c["secret"] for c in mods[swap["from_module"]].get("credentials", [])}
    return sorted(issued - set(swap.get("credentials_revoked", [])))


def decommission_problems(swap: Doc, mods: dict[str, Doc], after: Doc) -> list[str]:
    """The decommission gate, against the selection after the cutover: once the outgoing module
    serves nothing, every credential it issued is revoked.  While it still serves another
    instance its credentials stay (revoking them would break that instance), so none is owed."""
    frm = swap["from_module"]
    if frm in selected(after, mods):
        return []
    return [f"{s} is not revoked" for s in credentials_outstanding(swap, mods)]


def apply_selection_diff(
    site: Doc,
    swap: Doc,
    mods: dict[str, Doc],
    *,
    models: ModelEvidence | None = None,
    reports: Sequence[Any] = (),
) -> Doc:
    """The cutover of a swap whose route is a selection diff: a copy of ``site`` with each changed
    line flipped to the incoming module.  It runs :func:`cutover_problems` first and refuses on
    any, so the diff is the record's checked one; a line that does not read ``from`` refuses, so a
    diff cannot be applied to a selection it was not checked against (the result included)."""
    problems = cutover_problems(swap, mods, site, models=models, reports=reports)
    if problems:
        raise ValueError("cutover refused: " + "; ".join(problems))
    if "selection_diff" not in swap["route"]:
        raise ValueError("the route is an endpoint: there is no selection diff to apply")
    out = copy.deepcopy(site)
    for d in swap["route"]["selection_diff"]:
        lines = [c for c in _lines(out, d["slot"]) if c.get("instance") == d["instance"]]
        if len(lines) != 1 or lines[0]["provider"] != d["from"]:
            raise ValueError(
                f"{d['slot']}/{d['instance']}: the site does not select it from {d['from']}"
            )
        lines[0]["provider"] = d["to"]
    return out


def _product(mods: dict[str, Doc], mid: str) -> str | None:
    return ((mods.get(mid) or {}).get("product") or {}).get("name")


def _promotion_problems(swap: Doc, mods: dict[str, Doc], doc: Doc, promotion: Any) -> list[str]:
    """Why ``promotion`` is not this swap's standing half: its capability is no slot the swap's
    selection diff moves, its row does not run the incoming provider's product (nor its
    incumbent the outgoing one's, for a ``retiring`` incumbent), or it changes anything but the
    standing fields of those two rows."""

    cap = promotion.capability
    # a slot's name is its capability: the slot registry (examples/modules/slots.yml) is keyed by
    # capability name, and a selection line's slot is the capability its provider serves
    diff = (swap.get("route") or {}).get("selection_diff") or []
    lines = [d for d in diff if d.get("slot") == cap]
    if not lines:
        slots = sorted({str(d.get("slot")) for d in diff})
        return [
            f"the promotion is of {cap}, and the swap's selection diff moves no {cap} line "
            f"(it moves {', '.join(slots) or 'nothing'})"
        ]
    out = []
    rows = doc.get("services") or {}
    incoming = {_product(mods, d.get("to")) for d in lines}
    impl = (rows.get(promotion.row) or {}).get("impl")
    if impl not in incoming:
        out.append(
            f"the promoted row {promotion.row} runs {impl!r}, not the incoming provider's product "
            f"({', '.join(sorted(str(p) for p in incoming))})"
        )
    outgoing = {_product(mods, d.get("from")) for d in lines} - {None}
    ours = sorted({str(d.get("from")) for d in lines if d.get("from") in mods})
    if promotion.incumbent and promotion.incumbent_tier == "legacy" and ours:
        out.append(
            f"the incumbent {promotion.incumbent} is promoted out as legacy, but the swap's "
            f"outgoing provider ({', '.join(ours)}) is a module this repository deploys: it goes "
            "retiring, kept restorable for its rollback window (legacy is the old lab's)"
        )
    if promotion.incumbent and outgoing:
        was = (rows.get(promotion.incumbent) or {}).get("impl")
        if was not in outgoing:
            out.append(
                f"the {promotion.incumbent_tier} row {promotion.incumbent} runs {was!r}, not the "
                f"outgoing provider's product ({', '.join(sorted(outgoing))})"
            )
    return out + _field_problems(promotion)


def _field_problems(promotion: Any) -> list[str]:
    """A promotion changes only the standing fields of its two rows."""
    from homelabnext.swap.flip import PROMOTION_FIELDS

    out = []
    for c in promotion.changes:
        parts = str(c.path).split(".")
        ok = (
            len(parts) == 3
            and parts[0] == "services"
            and parts[1] in {promotion.row, promotion.incumbent}
            and parts[2] in PROMOTION_FIELDS
        )
        if not ok:
            out.append(f"the promotion changes {c.path}, which no promotion touches")
    return out


def apply_switch(
    site: Doc,
    swap: Doc,
    mods: dict[str, Doc],
    registry_text: str,
    promotion: Any,
    *,
    models: ModelEvidence | None = None,
    reports: Sequence[Any] = (),
    today: Any = None,
) -> tuple[Doc, str]:
    """The switch of ADR-0040 decision 5 step 6: both halves of the one reviewed change, the
    selection diff (:func:`apply_selection_diff`) and the registry standing promotion (ADR-0039
    decision 6, a :class:`homelabnext.swap.flip.PromotePlan`).

    The promotion must be this swap's: its capability a slot the selection diff moves, its row
    the incoming provider's product, and the plan exactly the one ``plan_promote`` computes from
    this registry (a plan read with ``from_dict`` is not trusted as given).  Returns ``(site,
    registry text)`` after the switch, the registry written by ``promote_text`` (only the changed
    fields, with a byte-exact inverse), or raises with neither applied.  The caller writes **both
    files in one commit** (the overlay's one reviewed pull request): a selection switched without
    its promotion, or the reverse, leaves consumers bound to a row that no longer answers.  The
    promotion's inverse with the selection before the switch is the rollback.

    The promotion must be dated ``today`` (default ``HNX_TODAY``, else the local date) and never
    after the real local date, so its ``until`` runs from the day it is computed and applied,
    not the day the pull request merges (merge lag shortens the window: re-run it on the day a
    waiting pull request merges), and its window is at most
    ``flip.MAX_ROLLBACK_DAYS``, until ADR-0043's ledger row binds both.  An incumbent leaving as
    ``legacy`` is refused when the swap's outgoing provider is one of ``mods`` (a module this
    repository deploys goes ``retiring``); an old-lab switch is a promotion without a module swap.
    A slot's name is its capability (the slot registry is keyed by capability)."""
    from homelabnext.swap.flip import FlipError, promote_text

    _checked_promotion(registry_text, promotion, today, swap_problems=(swap, mods))
    after_site = apply_selection_diff(site, swap, mods, models=models, reports=reports)
    try:
        after_text = promote_text(registry_text, promotion)
    except FlipError as exc:
        raise ValueError(f"cutover refused: the standing promotion does not apply: {exc}") from None
    return after_site, after_text


#: how many days before today's real date a promotion may be dated: an override of a few days
#: (a pull request computed yesterday, or across a timezone) is accepted, an older one would write
#: a rollback window already spent
MAX_PROMOTION_AGE_DAYS = 3


def _real_today() -> Any:
    """Today's real date in UTC, the bound a promotion's date is held to: never ``HNX_TODAY`` or
    ``today=`` (those only say which day the promotion claims), and the same on every machine
    whatever its timezone."""
    import datetime

    return datetime.datetime.now(datetime.UTC).date()  # hermetic: allow the real date bound


def _checked_promotion(
    registry_text: str, promotion: Any, today: Any, *, swap_problems: tuple | None = None
) -> Doc:
    """Every check a standing promotion meets before it is written, with or without a module
    swap: it is ``plan_promote``'s (not its inverse), dated ``today`` (``HNX_TODAY``, else today's
    real UTC date: one clock), never after today's real UTC date (an override may not post-date a window:
    ``until`` stays within ``MAX_ROLLBACK_DAYS`` of the day it is really applied) and no more than
    :data:`MAX_PROMOTION_AGE_DAYS` before it (a stale override would write an ``until`` already
    spent), it changes only
    the standing fields of its two rows (and, with ``swap_problems=(swap, mods)``, it is that
    swap's), and it is exactly the plan ``plan_promote`` computes from this registry.  Returns
    the parsed registry; raises ``ValueError`` (``cutover refused: ...``)."""
    import datetime

    from homelabnext.registry.standing import today as judged_on
    from homelabnext.swap.flip import FlipError, PromotePlan, load_doc, plan_promote

    if not isinstance(promotion, PromotePlan) or promotion.reverted:
        raise ValueError("the switch takes a promotion from plan_promote, not its inverse")
    # one clock: with no date given and no HNX_TODAY, the day is today's real UTC date, the same
    # one the bounds below use (a local date ran a day ahead east of UTC for part of every day)
    on = judged_on(
        today if today is not None or os.environ.get("HNX_TODAY") else _real_today()
    ).isoformat()
    if promotion.switched_on != on:
        raise ValueError(
            f"cutover refused: the promotion is dated {promotion.switched_on}, and the switch is "
            f"on {on}: its rollback window runs from the day it is applied (recompute it today)"
        )
    real = _real_today()
    try:
        dated = datetime.date.fromisoformat(promotion.switched_on)
    except (TypeError, ValueError):
        raise ValueError(
            f"cutover refused: the promotion's date {promotion.switched_on!r} is not a date"
        ) from None
    if dated > real:
        raise ValueError(
            f"cutover refused: the promotion is dated {promotion.switched_on}, after today's "
            f"real date {real.isoformat()} (UTC): an overridden date may not post-date its "
            "rollback window (HNX_TODAY and today= do not move this bound)"
        )
    if (real - dated).days > MAX_PROMOTION_AGE_DAYS:
        raise ValueError(
            f"cutover refused: the promotion is dated {promotion.switched_on}, more than "
            f"{MAX_PROMOTION_AGE_DAYS} days before today's real date {real.isoformat()} (UTC): "
            "its window would already be spent (recompute it today)"
        )
    try:
        doc = load_doc(registry_text)
    except FlipError as exc:
        raise ValueError(f"cutover refused: {exc}") from None
    problems = (
        _promotion_problems(swap_problems[0], swap_problems[1], doc, promotion)
        if swap_problems is not None
        else _field_problems(promotion)
    )
    if problems:
        raise ValueError("cutover refused: " + "; ".join(problems))
    why = next(
        (
            c.after.get("why")
            for c in promotion.changes
            if c.path == f"services.{promotion.incumbent}.standing" and isinstance(c.after, dict)
        ),
        None,
    )
    try:
        rebuilt = plan_promote(
            doc,
            promotion.capability,
            promotion.row,
            promotion.switched_on,
            promotion.rollback_days,
            old_lab=promotion.incumbent_tier == "legacy",
            why=why,
        )
    except FlipError as exc:
        raise ValueError(f"cutover refused: the standing promotion does not apply: {exc}") from None
    if rebuilt != promotion:
        raise ValueError(
            "cutover refused: the promotion is not the one plan_promote computes from this "
            "registry (recompute it; a plan is never applied as given)"
        )
    return doc


def apply_promotion(
    registry_text: str,
    promotion: Any,
    *,
    site: Doc,
    mods: dict[str, Doc],
    today: Any = None,
) -> str:
    """A standing promotion with no selection diff (ADR-0039 decision 6): the step-10 switches.
    It meets every check :func:`apply_switch`'s promotion half meets (:func:`_checked_promotion`:
    the date and its real-date bounds; the standing fields only; the plan ``plan_promote``
    computes) and returns the registry text ``promote_text`` writes, whose inverse is the
    rollback.

    What is deployed is read from ``site``'s selection, with ``mods`` only the manifests its
    providers are looked up in (every selected provider must have one, so an empty ``mods``
    cannot hide a deployment).  Allowed, as nothing in the selection moves:

    * an old-lab switch: neither the candidate nor the incumbent runs a selected provider's
      product, and the capability is no slot the site selects;
    * an own-product candidate already selected (shadowed, ADR-0040) replacing an old-lab
      incumbent: the capability's selected providers run the candidate's product and none runs
      the incumbent's, and the incumbent leaves ``legacy`` or ``retiring``.

    Everything else moves a selection line and goes through :func:`apply_switch`: a deployed
    incumbent (a selected provider runs its product) leaving as anything but ``retiring``, a
    selected capability whose candidate is not its selected product, or a candidate that is a
    deployed product selected for another capability.  Products and aliases compare without
    case."""
    from homelabnext.swap.flip import FlipError, promote_text

    doc = _checked_promotion(registry_text, promotion, today)
    problems = _module_backed_problems(site, mods, doc, promotion)
    if problems:
        raise ValueError("cutover refused: " + "; ".join(problems))
    try:
        return promote_text(registry_text, promotion)
    except FlipError as exc:
        raise ValueError(f"cutover refused: the standing promotion does not apply: {exc}") from None


def _selected_products(site: Doc, mods: dict[str, Doc]) -> dict[str, set[str]]:
    """``{slot: the lower-cased products and aliases of its selected providers}``; a selection
    of the wrong shape, or a selected provider with no manifest in ``mods``, is a ValueError."""
    if not isinstance(site, Mapping):
        raise ValueError("cutover refused: the site selection is not a mapping")
    slots = site.get("slots", {})
    if slots is None:
        slots = {}
    if not isinstance(slots, Mapping):
        raise ValueError(
            "cutover refused: the site selection's slots is not a mapping of slot to lines"
        )
    out: dict[str, set[str]] = {}
    for slot, lines in slots.items():
        if isinstance(lines, str):  # none / pass-through: nothing selected
            continue
        if not isinstance(lines, list) or not all(
            isinstance(ln, Mapping) and isinstance(ln.get("provider"), str) for ln in lines
        ):
            raise ValueError(
                f"cutover refused: the site selection's slots.{slot} is not a list of lines with a "
                "provider"
            )
        names: set[str] = set()
        for ln in lines:
            m = mods.get(ln["provider"])
            if not isinstance(m, Mapping):
                raise ValueError(
                    f"cutover refused: slots.{slot} selects {ln['provider']}, which has no module "
                    "manifest here: what is deployed cannot be told"
                )
            prod = m.get("product") or {}
            for name in (prod.get("name"), *(prod.get("aliases") or ())):
                if isinstance(name, str):
                    names.add(name.lower())
        out[str(slot)] = names
    return out


def _module_backed_problems(site: Doc, mods: dict[str, Doc], doc: Doc, promotion: Any) -> list[str]:
    """Why a promotion is not one :func:`apply_promotion` may write without a selection diff."""
    chosen = _selected_products(site, mods)
    cap = promotion.capability
    rows = doc.get("services") or {}

    def impl(name: str | None) -> str | None:
        v = (rows.get(name) or {}).get("impl") if name else None
        return v.lower() if isinstance(v, str) else None

    inc, cand = impl(promotion.incumbent), impl(promotion.row)
    here = chosen.get(cap)
    everywhere = set().union(*chosen.values()) if chosen else set()
    out = []
    if here:  # the capability is a slot this site selects
        if not (
            cand in here and inc not in here and promotion.incumbent_tier in ("legacy", "retiring")
        ):
            out.append(
                f"{cap} is a slot this site selects: unless its selected provider already runs "
                f"the candidate {promotion.row}'s product and none runs the incumbent's, the "
                "switch moves the selection and goes through apply_switch"
            )
    elif cand in everywhere:
        out.append(
            f"the candidate {promotion.row} runs a product the site selects for another "
            f"capability, not for {cap}: switch it through apply_switch"
        )
    if inc in everywhere and promotion.incumbent_tier != "retiring":
        out.append(
            f"the incumbent {promotion.incumbent} runs a product the site deploys (a selected "
            "provider's): it leaves as retiring through apply_switch, kept restorable with its "
            "backups"
        )
    return out
