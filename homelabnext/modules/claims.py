# SPDX-License-Identifier: Apache-2.0
"""Contract versions that providers claim and dependants ask for (ADR-0041 decisions 4 and 7).

Plain functions over manifests and a site.  Three questions:

* what does a provider claim for a slot (:func:`claimed`)?  A provider with a conformance target
  and no ``contract_versions`` is read as claiming ``1.0`` until the next module schema version,
  with a warning (:func:`assumed_warnings`); a ``provisional`` one claims nothing;
* does the claim meet what each selected module requires or prefers (:func:`selection`)?
* is the claim backed by a conformance report (:func:`evidence_gaps`)?  A report that cannot be
  judged (made before reports carried versions, say) is never evidence, and says why.

A requirement not met is a problem for this repository's modules and a warning for a site's own
(its requirer, or a provider of the site that declares no claim): the site may have changed
nothing.  A ``provisional`` provider claims nothing, so it fails a versioned requirement (ADR-0041
decision 7); where the requirer or the provider is the site's own it is "not judged" instead.
Nothing here raises on a version that cannot be read.

The locks are ``conformance/versions/`` of the checkout, or the copy the wheel carries
(:func:`homelabnext.paths.version_lock`); for a slot with no lock nothing is said about the lock.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from homelabnext import paths

Doc = dict[str, Any]

ASSUMED = "1.0"
REPORT_SCHEMA = "homelabnext.conform.report/1"
#: an agent-runtime provider is proved by running it under this launcher (rules.REFERENCE_LAUNCHER)
_LAUNCHER = "conformance.fakes.agent_runner_launcher:make"


def capability_of(slot: str) -> str:
    """The suite, and lock, that prove a slot."""
    return "agent-runner" if slot == "agent-runtime" else slot


def _offer(mod: Doc, slot: str) -> Doc:
    return mod.get("provides", {}).get("slots", {}).get(slot) or {}


def claimed(mod: Doc, slot: str) -> list[str]:
    offer = _offer(mod, slot)
    if "contract_versions" in offer:
        return list(offer["contract_versions"])
    return [ASSUMED] if "conformance" in offer else []


def _read(version: Any) -> tuple[int, int] | None:
    """``(major, minor)`` of a contract version, or None when it is not one."""
    # here, not above: reading a registry loads these rules and must not load the harness
    from homelabnext.conform.versions import parse

    try:
        return parse(version, contract=True)
    except ValueError:
        return None


def meets(claims: Sequence[str], wanted: str) -> bool:
    """A claim of the same major at an equal or higher minor.  Text that is not MAJOR.MINOR
    meets nothing."""
    want = _read(wanted)
    have = (_read(c) for c in claims)
    return want is not None and any(h and h[0] == want[0] and h[1] >= want[1] for h in have)


def assumed_warnings(mod: Doc) -> list[str]:
    """One line for a provider that declares no claim for a slot it proves."""
    slots = sorted(
        s
        for s, offer in mod.get("provides", {}).get("slots", {}).items()
        if "conformance" in offer and "contract_versions" not in offer
    )
    if not slots:
        return []
    return [
        f"{mod['id']}: no contract_versions for {', '.join(slots)}, read as ['{ASSUMED}']; write "
        f"contract_versions: ['{ASSUMED}'] on the slot and versions: ['{ASSUMED}'] on its "
        "conformance target's binding (required from the next module schema version)"
    ]


def _removed(held: Doc, version: str) -> bool:
    return held.get(version, {}).get("status", "removed") == "removed"


def claim_warnings(mod: Doc, root: Path | None = None) -> list[str]:
    """One line for a module whose declared claims cannot be relied on: a version that is not
    MAJOR.MINOR or not in the slot's lock, or two minors of one major."""
    bad = []
    for slot, offer in sorted(mod.get("provides", {}).get("slots", {}).items()):
        claims = offer.get("contract_versions", [])
        held = lock_of(capability_of(slot), root)
        majors = [r[0] for r in map(_read, claims) if r]
        for v in claims:
            if _read(v) is None:
                bad.append(f"{slot} {v!r} is not MAJOR.MINOR")
            elif held is not None and v not in held:  # a removed one: see lifecycle
                bad.append(f"{slot} {v} is not in its lock")
        if len(majors) != len(set(majors)):
            bad.append(f"{slot} claims two minors of one major")
    if not bad:
        return []
    return [
        f"{mod['id']}: contract_versions: {'; '.join(bad)}; write only versions the lock holds, "
        "at most one per major (the highest the implementation meets)"
    ]


def _named(mod: Doc) -> list[tuple[str, str, str]]:
    """``(what, slot, version)`` of every contract version ``mod`` asks for or claims."""
    out = [
        (f"{relation} cap:{slot}", slot, ask["version"])
        for relation in ("requires", "prefers")
        for ask in _asks(mod, relation)
        for slot in [ask["cap"].removeprefix("cap:")]
    ]
    for slot in sorted(mod.get("provides", {}).get("slots", {})):
        out += [(f"the claim of {slot}", slot, v) for v in claimed(mod, slot)]
    return out


def lifecycle(mod: Doc, root: Path | None = None) -> tuple[list[str], list[str]]:
    """``(problems, warnings)``: a version ``mod`` names that its lock holds as ``removed`` is
    refused, and one it holds as ``deprecated`` is warned of (ADR-0041 decision 6)."""
    problems: list[str] = []
    warnings: list[str] = []
    for what, slot, version in _named(mod):
        entry = (lock_of(capability_of(slot), root) or {}).get(version, {})
        head = f"{mod['id']}: {what} names {version}"
        if entry.get("status") == "removed":
            problems.append(f"{head}, which is removed: move to a version the lock holds as live")
        elif entry.get("status") == "deprecated":
            warnings.append(
                f"{head}, deprecated since release {entry.get('deprecated_in')}: it still runs; "
                "move off it before it is removed"
            )
    return problems, warnings


def feature_problems(mod: Doc, mod_dir: Path, load) -> list[str]:
    """A conformance target's features are its slot entry's (ADR-0041 decision 4)."""
    out = []
    for slot, offer in mod.get("provides", {}).get("slots", {}).items():
        if "conformance" not in offer:
            continue
        try:
            doc = load(mod_dir / offer["conformance"]["target"])
            binding = doc["capabilities"][capability_of(slot)]
            proved = sorted(binding.get("features") or [])
        except Exception:  # an unreadable target or a missing binding: the file rules say so
            continue
        declared = sorted(offer.get("features") or [])
        if proved != declared:
            out.append(
                f"provides.slots.{slot}.features {declared} differ from its conformance "
                f"target's {proved}"
            )
    return out


def lock_of(cap: str, root: Path | None = None) -> Doc | None:
    """The ``versions`` of a capability's lock, or None when there is none to ask."""
    path = root / "conformance" / "versions" / f"{cap}.json" if root else paths.version_lock(cap)
    if path is None or not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))["versions"]


def unmet(mod: Doc, slot: str, wanted: str, root: Path | None = None) -> str:
    """Why ``mod``, serving ``slot``, does not meet contract version ``wanted`` ("" when it
    does)."""
    if _read(wanted) is None:
        return f"version {wanted!r} is not MAJOR.MINOR (no leading zeros)"
    held = lock_of(capability_of(slot), root)
    if held is not None and _removed(held, wanted):
        return f"{slot} has no contract version {wanted} (its lock does not hold it, or removed it)"
    claims = claimed(mod, slot)
    if not meets(claims, wanted):
        has = f"claims {', '.join(claims)}" if claims else "claims no contract version"
        return f"{mod['id']} {has}, not {slot} {wanted}"
    return ""


def _serving(site: Doc, slot: str, instance: str | None) -> list[str]:
    lines = site.get("slots", {}).get(slot)
    return [
        c["provider"]
        for c in (lines if isinstance(lines, list) else [])
        if instance is None or c.get("instance") == instance
    ]


def _asks(mod: Doc, relation: str) -> list[Doc]:
    block = mod.get(relation, {}).get("capabilities", [])
    return [a for a in block if "version" in a]


def _remedy(mid: str, slot: str, wanted: str, offer: Doc, root: Path | None) -> str:
    if offer.get("provisional"):
        return f"remove the version from {mid}'s module.yml ({slot} has no contract yet)"
    held = lock_of(capability_of(slot), root) or {}
    listed = sorted((v for v in held if not _removed(held, v)), key=lambda v: _read(v) or (0, 0))
    if _read(wanted) is None or (held and wanted not in listed):
        like = ", ".join(listed) or ASSUMED
        return f"in {mid}'s module.yml write the version as one of: {like}"
    return (
        f"bind a provider that claims {slot} {wanted}, or write a version it claims in {mid}'s "
        "module.yml"
    )


def selection(
    site: Doc,
    sel: Mapping[str, Doc],
    root: Path | None = None,
    own: Collection[str] = frozenset(),
) -> tuple[list[str], list[str], dict[str, set[str]]]:
    """``(problems, warnings, absent)`` of a selection; ``own`` names the site's own modules.

    A requirement the bound provider does not meet is a problem, or a warning where the site's
    own modules are involved (see the module docstring).  A preference it does not meet is a
    warning, and the slot is in ``absent[module]``: the upstream rule and the egress policy then
    judge that module as if the site left the slot out.  Nothing else changes.  A slot no module
    serves (an incumbent, ``none``) is not judged here."""
    problems: list[str] = []
    warnings: list[str] = []
    absent: dict[str, set[str]] = {}
    for mid, mod in sorted(sel.items()):
        for relation in ("requires", "prefers"):
            for ask in _asks(mod, relation):
                slot = ask["cap"].removeprefix("cap:")
                wanted = ask["version"]
                head = f"{mid}: {relation} {ask['cap']} {wanted}"
                for provider in _serving(site, slot, ask.get("instance")):
                    if provider not in sel:
                        continue
                    offer = _offer(sel[provider], slot)
                    sites_own = mid in own or provider in own
                    if relation == "requires" and offer.get("provisional") and sites_own:
                        warnings.append(
                            f"{head}: not judged: {provider} fills {slot} provisionally (no "
                            "contract yet), so it claims no version"
                        )
                        continue
                    why = unmet(sel[provider], slot, wanted, root)
                    if not why:
                        continue
                    if relation == "requires":
                        line = f"{head}: {why}; {_remedy(mid, slot, wanted, offer, root)}"
                        silent = provider in own and "contract_versions" not in offer
                        (warnings if mid in own or silent else problems).append(line)
                    else:
                        absent.setdefault(mid, set()).add(slot)
                        to = ask.get("fallback", {}).get("to")
                        warnings.append(
                            f"{head}: {why}; the upstream rule and the egress policy treat "
                            f"{slot} as not served for {mid} (its declared fallback"
                            f"{f', {to},' if to else ''} is what it is built to use)"
                        )
    return problems, warnings, absent


def _not_evidence(report: Any, mod: Doc, slot: str, wanted: str, held: Doc | None) -> str:
    """Why ``report`` does not prove ``mod`` meets ``wanted`` of ``slot``; "" when it does.
    None of the reasons is raised: a report is a file a site hands in."""
    if not isinstance(report, Mapping) or report.get("schema") != REPORT_SCHEMA:
        return f"not judged: not a {REPORT_SCHEMA}"
    entries = report.get("capabilities")
    entry = entries.get(capability_of(slot)) if isinstance(entries, Mapping) else None
    if not isinstance(entry, Mapping):
        return "it does not cover the capability"
    provenance = entry.get("provenance")
    adapter = provenance.get("adapter") if isinstance(provenance, Mapping) else None
    want_adapter = _LAUNCHER if slot == "agent-runtime" else _offer(mod, slot).get("adapter")
    if adapter != want_adapter:
        return f"it ran {adapter!r}, not {want_adapter!r}"
    # every claimed version that ran; a report of one version carries it on the entry itself
    records = entry.get("versions") or [entry]
    if not isinstance(records, list) or not all(
        isinstance(r, Mapping)
        and isinstance(r.get("contract_version"), str)
        and isinstance(r.get("suite_digest"), str)
        for r in records
    ):
        return "not judged: it carries no contract version and suite digest (an older report)"
    try:
        covering = [r for r in records if meets([r["contract_version"]], wanted)]
    except ValueError:
        return "not judged: its contract version cannot be read"
    if not covering:
        return f"it ran at {', '.join(r['contract_version'] for r in records)}"
    if held is None:
        return "not judged: there is no version lock to compare its suite digest with"
    why = ""
    for record in covering:
        ran, digest = record["contract_version"], record["suite_digest"]
        if digest not in {p["suite_digest"] for p in held.get(ran, {}).get("patches", [])}:
            why = f"its suite digest is no patch record of {ran} (a stale report)"
        elif any(x.get("passing") is not True or x.get("failed_must") for x in (entry, record)):
            why = "its run did not pass every MUST check"
        else:
            return ""
    return why


def evidence_gaps(
    mod: Doc, slot: str, wanted: str, reports: Sequence[Any], root: Path | None = None
) -> str:
    """Why no report proves the claim ("" when one does)."""
    held = lock_of(capability_of(slot), root)
    reasons = []
    for n, report in enumerate(reports, 1):
        why = _not_evidence(report, mod, slot, wanted, held)
        if not why:
            return ""
        reasons.append(f"report {n}: {why}")
    return "; ".join(reasons) or "no conformance report is given"


def unevidenced(
    site: Doc, sel: Mapping[str, Doc], reports: Sequence[Any], root: Path | None = None
) -> list[str]:
    """For each met requirement, a line when no report backs the claim (a warning at
    selection)."""
    out: set[str] = set()
    for mod in sel.values():
        for ask in _asks(mod, "requires"):
            slot = ask["cap"].removeprefix("cap:")
            for provider in _serving(site, slot, ask.get("instance")):
                if provider not in sel or unmet(sel[provider], slot, ask["version"], root):
                    continue
                why = evidence_gaps(sel[provider], slot, ask["version"], reports, root)
                if why:
                    out.add(f"{provider}: claim of {slot} {ask['version']} not evidenced: {why}")
    return sorted(out)
