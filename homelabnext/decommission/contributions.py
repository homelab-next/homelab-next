# SPDX-License-Identifier: Apache-2.0
"""The ``contributions`` plane (ADR-0040 decision 3, plan step 11): what of a module is still
there, outside its own directory.  ``hnx decommission check --module ID``; see
``docs/decommission.md``.

The module's names and identifiers are read from its manifest **as of a base commit**, so the
module may already be gone from the tree and from the selection.  What is there now is read from
the census (``platform/module_inventory``) and, for secret names only, from the decommission
snapshot.  Both are files, both are untrusted text; nothing here uses the network or writes.

One result per kind.  ``CLEAN`` is said only when everything the manifest declares of the kind
was looked at: a kind that was not gathered, in whole or in part, is ``SKIP`` with the reason.
When the manifest says the module made objects of that kind, the skip is a gap in the proof
(:attr:`ModuleReport.not_proven`).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext.gitbase import ci_base_from_env
from homelabnext.modules import loader as ld
from homelabnext.modules import mounts
from homelabnext.modules import rules as mr
from homelabnext.modules import swap_evidence as se

from .adapters import SnapshotList
from .model import Report, Result, Status, Target, Unreachable

__all__ = [
    "KINDS",
    "ModuleReport",
    "Subject",
    "audit",
    "base_inputs",
    "module_ids_at",
    "read_inventory",
    "read_services",
    "read_snapshot_secrets",
    "service_rows",
    "subject_at",
]

#: every kind the plane reports, in the order it reports them
KINDS = (
    "units",
    "rows",
    "mcp_servers",
    "agents",
    "tables",
    *ld.LABELLED_KINDS,
    "volumes",
    "notify_pairs",
    "dashboards",
    "alert_rules",
)

#: why a kind the census does not hold has nothing to read it (ADR-0040 build table, step 10)
_NOT_GATHERED = {
    "sso_clients": "not gathered: no host's census ran the SSO reader (module_census_sso_reader)",
    "dns_records": "not gathered: no host's census ran the DNS reader (module_census_dns_reader)",
    "firewall_rules": (
        "not gathered: no host's census listed its ruleset (module_census_firewall_become)"
    ),
    "secrets": (
        "not gathered: no host's census listed secret names (module_census_secrets_reader)"
    ),
}
#: the kinds with neither a label carrier nor a census read
_NO_READER = ("dashboards", "alert_rules")

#: the longest one printed name, and the most names listed for one kind
_SHOWN = 200
_LISTED = 100
#: the most a snapshot may hold (it carries guest configurations)
_SNAPSHOT_BYTES = 16 * 1024 * 1024


@dataclass
class Subject:
    """The retired module as its manifest at the base commit declares it."""

    id: str
    sha: str
    units: set[str] = field(default_factory=set)
    rows: set[str] = field(default_factory=set)
    agents: set[str] = field(default_factory=set)
    mcp: dict[str, str] = field(default_factory=dict)  # record id -> instance template
    tables: set[str] = field(default_factory=set)
    volumes: set[str] = field(default_factory=set)
    keep: set[tuple[str, str]] = field(default_factory=set)  # identifiers with on_remove: keep
    #: per kind of :data:`KINDS` the manifest says the module makes: how many entries say so
    declared: dict[str, int] = field(default_factory=dict)
    #: ``timer:<role>/<name>`` jobs with no ``unit`` -> the names the role may give the timer
    timers: dict[str, set[str]] = field(default_factory=dict)
    #: a provider's service row keys: a successor may run under the same names
    shared_rows: set[str] = field(default_factory=set)
    notify: set[str] = field(default_factory=set)  # the problem titles of its notify pairs


class ModuleReport(Report):
    """A module audit.  Under ``strict`` it fails on ``REVIEW`` and on a kind :attr:`not_proven`,
    not on a ``SKIP`` of a kind the module never touched."""

    def __init__(self, target: Target, results: list[Result], declared: Mapping[str, int]) -> None:
        super().__init__(target, results)
        self.declared = dict(declared)

    @property
    def not_proven(self) -> list[str]:
        return [
            r.plane
            for r in self.results
            if self.declared.get(r.plane) and (r.status is Status.SKIP or r.partial)
        ]

    def verdict(self, strict: bool = False) -> str:
        plain = super().verdict()
        if plain != "CLEAN" or not strict:
            return plain
        review = any(r.status is Status.REVIEW for r in self.results)
        return "UNRESOLVED" if review or self.not_proven else "CLEAN"

    def to_dict(self, strict: bool = False) -> dict:
        return {**super().to_dict(strict), "not_proven": self.not_proven}


def _shown(text: str) -> str:
    """``text`` without control characters, and short."""
    out = "".join(c if c.isprintable() else "?" for c in text[: _SHOWN + 1])
    return out if len(out) <= _SHOWN else out[:_SHOWN] + "..."


def _listed(items: list[str]) -> list[str]:
    out = [_shown(i) for i in items[:_LISTED]]
    if len(items) > _LISTED:
        out.append(f"and {len(items) - _LISTED} more")
    return out


def _parse(data: bytes) -> Any:
    return ld.parse_yaml(ld._decoded(data))


def subject_at(repo: Path, base: str, mid: str, places: Iterable[str]) -> Subject:
    """The module ``mid`` as commit ``base`` of ``repo`` holds it, in the first of ``places``
    (directories of modules) that has it.  A base without it is an error, never an empty target."""
    sha = se.resolve_base(repo, base)
    places = list(places)
    for place in places:
        data = se.read_base(repo, sha, f"{place}/{mid}/module.yml", missing_ok=True)
        if data is not None:
            break
    else:
        looked = ", ".join(f"{p}/{mid}/module.yml" for p in places)
        raise ValueError(
            f"module {mid} is not in {sha[:12]} (looked for {looked}): name a base that holds it"
        )
    top = repo / place / mid

    def load(path: Path) -> Any:
        return _parse(se.read_base(repo, sha, path.relative_to(repo).as_posix()))

    where = f"{place}/{mid} at {sha[:12]}"
    try:
        doc = _parse(data)
        errs = ld._errors(ld._schema("platform", "module.schema.json"), doc)
        if errs:
            raise ValueError(f"module.yml does not hold to the schema: {errs[0]}")
        if doc["id"] != mid:
            raise ValueError("the manifest's id is not its directory")
        out = Subject(mid, sha)
        out.units = {str(u) for u in mr._units(doc, top, load) if u}
        rows = {str(r) for r in mr._rows(doc, top, load)}
        # a provider's row keys are slot instance names, which its successor takes over
        if doc["kind"] == "provider":
            out.shared_rows = rows
        else:
            out.rows = rows
        for job in doc.get("contributes", {}).get("scheduler_jobs", []):
            if "unit" in job:
                out.units.add(str(job["unit"]).removeprefix("hnx-"))
            elif "timer" in job:
                role, _, name = str(job["timer"]).removeprefix("timer:").partition("/")
                out.timers[job["timer"]] = {name, f"{role.replace('_', '-')}-{name}"}
        out.notify = {str(p["problem"]) for p in doc.get("contributes", {}).get("notify_pairs", [])}
        out.agents = {str(a["key"]) for a in mr._agents(doc)}
        for entry in doc.get("contributes", {}).get("mcp_servers", []):
            rec = load(top / entry["file"])
            template = rec.get("instance")
            out.mcp[str(rec["id"])] = str(template) if template else "{id}"
        out.tables = {str(x["table"]) for x in doc.get("data", []) if "table" in x}
        for entry in doc.get("contributes", {}).get("lake_tables", []):
            out.tables.add(str(load(top / entry["file"])["id"]))
        out.volumes = set(mounts.declared(doc))
        out.declared = _declared(doc, out, len(rows))
        out.keep = {
            (i["kind"], i["name"]) for i in doc.get("identifiers", []) if i["on_remove"] == "keep"
        }
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ValueError(_shown(f"{where}: cannot be read: {exc}")) from None
    return out


def _declared(doc: Mapping[str, Any], s: Subject, rows: int) -> dict[str, int]:
    """What the manifest says the module makes, per kind.  A service row makes an SSO client, a
    DNS record and firewall rules (:data:`homelabnext.modules.labels.KEY_KINDS`), and every host
    role the module places gets a firewall chain.  No contribution key makes a dashboard or an
    alert rule yet."""
    counts = {
        "units": len(s.units) + len(s.timers),
        "rows": rows,
        "mcp_servers": len(s.mcp),
        "agents": len(s.agents),
        "tables": len(s.tables),
        "sso_clients": rows,
        "dns_records": rows,
        "firewall_rules": len(doc.get("requires", {}).get("hosts", [])) or rows,
        "secrets": len(doc.get("credentials", [])),
        "volumes": len(doc.get("not_state", []))
        + sum(d.get("kind") in ("files", "database", "state") for d in doc.get("data", [])),
        "notify_pairs": len(doc.get("contributes", {}).get("notify_pairs", [])),
    }
    return {kind: n for kind, n in counts.items() if n}


def module_ids_at(repo: Path, sha: str, places: Iterable[str]) -> set[str]:
    """The module ids the base holds, so a name bound to a longer id is not taken for ours."""
    return {name for place in places for name in se.base_dirs(repo, sha, place)}


def base_inputs(
    root: Path, overlay: Path | None, *, examples: bool, base: str | None, ci_base: bool
) -> tuple[Path, list[str], str, ld.Tree]:
    """What names a module at a base: the repository whose commit is the base (the overlay's, if
    one is given), where its modules lie there, the base revision and the modules of the tree."""
    repo = overlay or root
    places = ["lab/modules"] if overlay else ["modules"]
    if examples and not overlay:
        places.append("examples/modules")
    if ci_base:
        base, why = ci_base_from_env(repo)
        if base is None:
            raise ValueError(f"no base: {why}")
    tree, _ = ld.discover(
        root / "modules", root / "examples" / "modules" if examples else None, overlay
    )
    return repo, places, str(base), tree


def read_inventory(path: str | Path) -> dict[str, Any]:
    """The census file, read with the loader's bounds and held to its schema."""
    doc = ld.load_input(path)
    errs = ld._errors(ld._schema("platform", "module_inventory.schema.json"), doc)
    if errs:
        raise ValueError(_shown(f"inventory {path}: schema: {errs[0]}"))
    return doc


def service_rows(doc: Any, where: str) -> Mapping[str, Any]:
    """The rows of a registry document (``services``: name -> row)."""
    rows = doc.get("services") if isinstance(doc, Mapping) else None
    if not isinstance(rows, Mapping) or not all(
        isinstance(k, str) and isinstance(v, Mapping) for k, v in rows.items()
    ):
        raise ValueError(f"registry {where}: services is not a mapping of row name to row")
    return rows


def read_services(path: str | Path) -> Mapping[str, Any]:
    return service_rows(ld.load_input(path), str(path))


def read_snapshot_secrets(path: str | Path) -> list[str] | str | None:
    """The secret names of a decommission snapshot; a sentence when it could not collect them,
    None when it has no ``secrets`` section."""
    if not os.path.isfile(path):
        raise ValueError(f"snapshot {path}: not a regular file")
    with open(path, "rb") as fh:
        data = fh.read(_SNAPSHOT_BYTES + 1)
    if len(data) > _SNAPSHOT_BYTES:
        raise ValueError(f"snapshot {path}: over {_SNAPSHOT_BYTES} bytes")
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"snapshot {path}: not a mapping")
    if "secrets" not in doc:
        return None
    if not isinstance(doc["secrets"], dict):
        return "the snapshot's secrets section is not a mapping"
    try:
        names = SnapshotList(doc["secrets"], "names")._get("names")
    except Unreachable as exc:
        return _shown(f"unreachable: {exc}")
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        return "could not say: secrets.names is not a list of strings"
    return names


def _named_in(name: str, mid: str) -> bool:
    """Whether ``name`` merely mentions ``mid`` (or its ``_`` spelling), as a whole word."""
    return any(
        re.search(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])", name, re.I)
        for w in {mid, mr.us(mid)}
    )


def _kept(s: Subject, kind: str, name: str) -> str | None:
    """Why ``name`` stays: an identifier the base manifest says to keep, or None."""
    for ikind, ident in sorted(s.keep):
        if kind == "secrets" and ikind == "secret-name":
            held = name.startswith(f"secret:{ident}/")
        elif kind == "dns_records" and ikind == "dns-name":
            record = name.rsplit("/", 1)[0].rstrip(".")
            held = ident in (record, record.split(".", 1)[0])
        elif kind == "tables" and ikind == "lake-namespace":
            held = name.startswith(f"table:{ident}.")
        elif kind in ("units", "rows") and ikind == "service-name":
            held = name == ident
        else:
            held = False
        if held:
            return f"identifier {ikind} {ident} has on_remove: keep"
    return None


def _result(
    s: Subject, kind: str, hits: list[str], named: list[str], looked: int, names: dict[str, str]
) -> Result:
    """``hits`` carry the id (``names`` says how each does), ``named`` only mention it."""
    remnants = [f"{h} ({names[h]})" for h in hits if not _kept(s, kind, h)]
    kept = [f"kept: {h} ({why})" for h in hits if (why := _kept(s, kind, h))]
    soft = [
        f"declared row name, a successor may run under it: {n}"
        if n in s.shared_rows and kind == "rows"
        else f"name only, not labelled: {n}"
        for n in named
    ]
    seen = f"{looked} looked at in the census"
    if remnants:
        return Result(
            kind,
            Status.REMNANT,
            f"{len(remnants)} still there; {seen}",
            _listed(remnants + kept + soft),
        )
    if soft:
        return Result(
            kind, Status.REVIEW, f"only a name points at it; {seen}", _listed(soft + kept)
        )
    what = "only kept objects carry it" if kept else "none carries it"
    return Result(kind, Status.CLEAN, f"{what}; {seen}", _listed(kept))


def _plain_kind(
    s: Subject, kind: str, running: list[str], owner: Callable[[str], str | None]
) -> Result:
    """The kinds the census lists by name, the name being the carrier (units, tables) or what the
    base manifest declared."""
    hits: list[str] = []
    named: list[str] = []
    how: dict[str, str] = {}
    declared = {
        "units": s.units,
        "rows": s.rows,
        "agents": s.agents,
        "tables": s.tables,
        "mcp_servers": set(),
    }[kind]
    patterns = (
        [ld.instance_pattern(i, t) for i, t in sorted(s.mcp.items())]
        if kind == "mcp_servers"
        else []
    )
    timed = set().union(*s.timers.values()) if kind == "units" else set()
    for name in sorted(running):
        bound = owner(name)
        if bound == s.id:
            how[name] = "bound to the id"
        elif name in declared:
            how[name] = "declared by the base manifest"
        elif bound is None and name in timed:
            how[name] = "a timer the base manifest names"
        elif kind == "rows" and name in s.shared_rows:
            named.append(name)
            continue
        elif bound is None and any(p.fullmatch(name) for p in patterns):
            how[name] = "an instance of a record the base manifest declares"
        else:
            if bound is None and _named_in(name, s.id):
                named.append(name)
            continue
        hits.append(name)
    return _result(s, kind, hits, named, len(running), how)


def _labelled_kind(s: Subject, kind: str, objects: list[Mapping[str, Any]]) -> Result:
    hits: list[str] = []
    named: list[str] = []
    how: dict[str, str] = {}
    unowned: list[str] = []
    for obj in sorted(objects, key=lambda o: o["name"]):
        name, label = obj["name"], obj.get("label")
        if label == s.id:
            how[name] = f"labelled {s.id}"
        elif kind == "secrets" and name.startswith(f"secret:{s.id}/"):
            how[name] = f"in the secret:{s.id}/ namespace"
        else:
            if label is None:
                unowned.append(name)
                if _named_in(name, s.id):
                    named.append(name)
            continue
        hits.append(name)
    res = _result(s, kind, hits, named, len(objects), how)
    return _unowned(res, unowned, named) if unowned else res


def _unowned(res: Result, unowned: list[str], named: list[str]) -> Result:
    """An object with no owner label could be anyone's, the module's too: the kind is never
    ``CLEAN`` with one.  It is for a person to look at, never a thing to act on."""
    status = Status.REVIEW if res.status is Status.CLEAN else res.status
    others = [f"no owner label: {n}" for n in unowned if n not in named]
    return Result(
        res.plane,
        status,
        f"{res.detail}; {len(unowned)} with no owner label",
        [*res.items, *_listed(others[:3])],
    )


def _partly(res: Result, part: Mapping[str, Any]) -> Result:
    """A kind read on only some hosts is never ``CLEAN``: the others may hold the module's."""
    status = Status.REVIEW if res.status is Status.CLEAN else res.status
    total, not_read = part["hosts"], part["not_read"]
    named = ", ".join(not_read[:10]) + (f" and {len(not_read) - 10} more" if not_read[10:] else "")
    said = f"read on {total - len(not_read)} of {total} hosts, not read: {named}"
    return Result(res.plane, status, f"{res.detail}; {said}", res.items)


def _secrets(s: Subject, inventory: Mapping[str, Any] | None, snapshot: Any) -> Result:
    """The census's labelled secrets, and the snapshot's names in the module's namespace.  The
    snapshot can add a remnant; it never makes the kind clean, since it holds no labels."""
    gathered = inventory is not None and "secrets" not in ld.unread_labelled(inventory)
    objects = list(inventory["labelled"]["secrets"]) if gathered else []
    have = {o["name"] for o in objects}
    extra = []
    if isinstance(snapshot, list):
        extra = [n for n in snapshot if n.startswith(f"secret:{s.id}/") and n not in have]
    said = f"; snapshot: {snapshot}" if isinstance(snapshot, str) else ""
    if gathered:
        res = _labelled_kind(s, "secrets", objects + [{"name": n} for n in extra])
        res.detail += said
        return res
    why = _NOT_GATHERED["secrets"] if inventory is not None else "no census file (--running)"
    if any(not _kept(s, "secrets", n) for n in extra):
        res = _labelled_kind(s, "secrets", [{"name": n} for n in extra])
        res.detail = res.detail.replace("in the census", "in the snapshot")
        return res
    if isinstance(snapshot, list) and not extra:
        said = "; the snapshot's names carry no label and show no secret:<id>/ name"
    kept = [f"kept: {n} ({_kept(s, 'secrets', n)})" for n in extra]
    return Result("secrets", Status.SKIP, why + said, _listed(kept))


def _volumes(s: Subject, inventory: Mapping[str, Any], ids: set[str]) -> Result:
    """Folders, mounts and volumes of the module.  They are data, not labelled objects, and a
    remove playbook keeps them for the operator, so they are REVIEW, never REMNANT."""
    if "volumes" in inventory.get("not_gathered", []) or not inventory.get("volumes"):
        return Result("volumes", Status.SKIP, "the census did not gather it")
    roots = mounts.data_roots(s.id)
    absolute = {p for p in s.volumes if p.startswith("/")}
    paths = (*roots, *sorted(absolute))
    found: list[str] = []
    partial: set[str] = set()
    folders: set[str] = set()
    looked = 0
    for entry in inventory["volumes"]:
        host = entry["host"]
        if entry["unread"]:
            partial.add(host)
        for item in entry["found"]:
            looked += 1
            name, project = item["name"], item.get("project")
            owner = ld._project_owner(project, ids) if project else None
            ours = owner == s.id
            if item["kind"] in ("folder", "mount", "bind"):
                ours = ours or ld._within(name, paths)
                if item["kind"] == "folder":
                    folders.add(name)
            elif item["kind"] == "volume":
                device = item.get("device")
                ours = ours or (owner is None and name in s.volumes)
                ours = ours or bool(device and ld._within(device, paths))
            if ours:
                found.append(f"{item['kind']} {name} on {host}")
    gaps = []
    if partial:
        gaps.append(f"not gathered in whole on {', '.join(sorted(partial))}")
    if unseen := sorted(p for p in absolute if not _listable(p, roots, folders)):
        gaps.append(f"the census does not list {', '.join(unseen)}")
    if found:
        res = Result(
            "volumes",
            Status.REVIEW,
            "data is still on a host: archive or delete it by hand",
            _listed(sorted(found)),
        )
    else:
        res = Result("volumes", Status.CLEAN, f"none is its; {looked} looked at in the census")
    return _gap(res, "; ".join(gaps))


def _listable(path: str, roots: Iterable[str], folders: set[str]) -> bool:
    """Whether the census would show ``path`` if it were there: it lists the folders directly in
    the module data root, and below them only mounts, binds and volumes."""
    top = mounts.DATA_ROOT
    if not path.startswith(f"{top}/"):
        return False
    first = f"{top}/{path[len(top) + 1 :].split('/')[0]}"
    return path == first or ld._within(path, roots) or first not in folders


def _gap(res: Result, why: str) -> Result:
    """``res`` for a kind only part of which could be looked at: never ``CLEAN``."""
    if why:
        res.partial = _shown(why)
        if res.status is Status.CLEAN:
            res.status, res.detail = Status.SKIP, f"{res.partial}; {res.detail}"
        else:
            res.detail = f"{res.detail}; {res.partial}"
    return res


def _kind(
    s: Subject,
    kind: str,
    inventory: Mapping[str, Any] | None,
    snapshot: Any,
    ids: set[str],
    services: Iterable[str] | None,
) -> Result:
    if kind in _NO_READER:
        return Result(kind, Status.SKIP, "no reader yet: no label carrier and no census read")
    if kind == "secrets":
        return _secrets(s, inventory, snapshot)
    if kind == "rows":
        # the site's registry is the truth for service rows, not a host
        if services is None:
            return Result(kind, Status.SKIP, "no registry file (--services)")
        res = _plain_kind(s, kind, list(services), lambda n: ld._bound_to(kind, n, ids))
        res.detail = res.detail.replace("in the census", "in the site's registry")
        return res
    if inventory is None:
        return Result(kind, Status.SKIP, "no census file (--running)")
    if kind == "volumes":
        return _volumes(s, inventory, ids)
    if kind == "notify_pairs":
        pairs = inventory.get("notify_pairs")
        if pairs is None:
            return Result(kind, Status.SKIP, "the census holds no pairs record")
        how = {}
        for p in pairs:
            if p.get("module") == s.id:
                how[p["problem"]] = f"bound to {s.id}"
            elif not p.get("module") and p["problem"] in s.notify:
                how[p["problem"]] = "declared by the base manifest"
        return _result(s, kind, sorted(how), [], len(pairs), how)
    if kind in ld.LABELLED_KINDS:
        if kind in ld.unread_labelled(inventory):
            return Result(kind, Status.SKIP, _NOT_GATHERED[kind])
        res = _labelled_kind(s, kind, inventory["labelled"][kind])
        part = inventory.get("partly_read", {}).get(kind)
        return _partly(res, part) if part else res
    if kind in inventory.get("not_gathered", []) or kind not in inventory:
        return Result(kind, Status.SKIP, _NOT_GATHERED.get(kind, "the census did not gather it"))

    def owner(name: str) -> str | None:
        return ld._bound_to(kind, name, ids)

    res = _plain_kind(s, kind, inventory[kind], owner)
    if kind == "units":
        unseen = [t for t, names in sorted(s.timers.items()) if not names & set(inventory[kind])]
        if unseen:
            res = _gap(res, f"the manifest names no unit for {', '.join(unseen)}")
    return res


def audit(
    subject: Subject,
    inventory: Mapping[str, Any] | None,
    secret_names: list[str] | str | None,
    ids: Iterable[str],
    services: Iterable[str] | None = None,
) -> ModuleReport:
    """One result per kind of :data:`KINDS` for ``subject``; ``ids`` are the module ids a bound
    name may belong to, ``services`` the row names of the site's registry."""
    ids = {*ids, subject.id}
    results = [_kind(subject, k, inventory, secret_names, ids, services) for k in KINDS]
    for r in results:
        n = subject.declared.get(r.plane)
        if n and (r.status is Status.SKIP or r.partial):
            how = "not all looked at" if r.partial else "not looked at"
            r.detail = f"declared by the base manifest ({n}), {how}: {r.detail}"
    target = Target(f"module {subject.id} as of {subject.sha[:12]}")
    return ModuleReport(target, results, subject.declared)
