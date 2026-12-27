# SPDX-License-Identifier: Apache-2.0
"""The module loader's rules (docs/modules.md, "What the loader checks"), as plain functions over
manifests, the slot registry draft and a site selection.

:mod:`homelabnext.modules.loader` discovers the manifests and runs these with every input they
take (``hnx modules check``); ``tests/schemas/test_module_1_0.py`` shows each rule refusing a
planted defect.  Each function returns a list of problem strings, and assumes schema-valid
documents (the loader validates every manifest and selection first).
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

from homelabnext import paths, tlp
from homelabnext._yaml import safe_load
from homelabnext.modules import claims
from homelabnext.modules.authority import (
    AUTHORITY_SLOTS,
    GRANTED_UPSTREAMS,
    SHARED_CONFIG_GRANTS,
)
from homelabnext.modules.scope import (
    ScopeMissing,
    address_literals,
    manifest_scope_problems,
    scope_networks,
    scope_problems,
)
from homelabnext.scripts import catalog as script_catalog
from homelabnext.scripts import run as scripts_run
from homelabnext.scripts.catalog import Catalog

Doc = dict[str, Any]

RECORD_ROOTS = ("findings", "state", "proposals", "memory")


def public_module_roots() -> tuple[Path, ...]:
    """Where an in-tree module lives: the public ``modules/`` tree of this source checkout.

    An overlay's ``lab/modules/`` is never in-tree, and neither is ``examples/modules/`` (the
    fictional examples are never available to a site; the contract tests pass that root
    explicitly).  Outside a checkout (an installed wheel) there is no public tree to trust, so
    this raises :class:`homelabnext.paths.NotACheckout` rather than guess a path."""
    root = paths.checkout_root()
    if root is None:
        raise paths.NotACheckout(
            "the module rules' in-tree root is the checkout's modules/ (pass public_roots)"
        )
    return (root / "modules",)


#: the site section that binds a module's agents and config, by kind
SECTION = {"feature": "features", "core": "core", "provider": "providers"}
SHARED_ADAPTERS = "homelabnext.conform.adapters."
#: shared components a module configures only with grants.shared_config (homelabnext.modules.authority)
PRIVILEGED_SHARED_CONFIG = frozenset("cap:" + s for s in SHARED_CONFIG_GRANTS)
STATIC_HOSTING = "cap:static-hosting"
#: the slots through which data leaves its store, as docs/modules.md "Egress points" lists them
#: (ADR-0033 decision 13): a slot the registry flags ``egress`` must be one of these, each applying
#: the shared check (homelabnext.tlp_egress); a module reaching any other egress slot is refused
EGRESS_SLOTS = frozenset(
    {"static-hosting", "notify", "events", "backup", "records", "cases", "ioc-enrichment"}
)


def us(mid: str) -> str:
    return mid.replace("-", "_")


def _named(name: str, mid: str, sep: str = "-") -> bool:
    base = mid if sep == "-" else us(mid)
    return name == base or name.startswith(base + sep)


def _roles(doc: Doc) -> set[str]:
    return {"role:" + Path(e["file"]).name for e in doc.get("contributes", {}).get("roles", [])}


def _agents(doc: Doc) -> list[Doc]:
    return doc.get("contributes", {}).get("agents", [])


def _own_write_prefix(p: str, mid: str, lane: str | None = None) -> bool:
    """A records write under the module's own namespace: the real lane writes <root>/<id>/, the
    shadow lane <root>/<id>-shadow/, and a lane-less write (a write scope, a records-prefix
    dataset) either."""
    parts = p.split("/")
    own = {"real": (mid,), "shadow": (mid + "-shadow",)}.get(lane, (mid, mid + "-shadow"))
    return len(parts) >= 3 and parts[0] in RECORD_ROOTS and parts[1] in own


def _caps(doc: Doc) -> list[Doc]:
    """Every capability requirement and preference (each with cap, maybe instance)."""
    return doc["requires"].get("capabilities", []) + doc.get("prefers", {}).get("capabilities", [])


def _hosts(doc: Doc) -> dict[str, Doc]:
    return {h["role"]: h for h in doc["requires"].get("hosts", [])}


def _egress(doc: Doc) -> list[Doc]:
    eg = doc.get("egress", "none")
    return eg if isinstance(eg, list) else []


def _mcp_ids(doc: Doc, mod_dir: Path, load) -> set[str]:
    out = set()
    for e in doc.get("contributes", {}).get("mcp_servers", []):
        try:
            out.add(load(mod_dir / e["file"])["id"])
        except Exception:  # an unreadable record fails where module_problems loads it
            continue
    return out


def _units(doc: Doc, mod_dir: Path, load) -> set[str]:
    """The unit names of the module's fleet_units specs (its scheduler_jobs files)."""
    return {
        u.get("name", "")
        for job in doc.get("contributes", {}).get("scheduler_jobs", [])
        if "file" in job
        for u in load(mod_dir / job["file"])
    }


def privileged_unit(e: Doc) -> bool:
    """A unit that runs as root or opts out of hardening: allowed only with grants.units.  A
    numeric ``user: "0"`` is not tested here: the fleet_units validator, which the module rules
    run on every unit (:func:`unit_problems`), refuses a root user (``root`` or ``0``) without
    ``run_as_root``, so such a unit carries the flag this reads."""
    return bool(e.get("run_as_root") or e.get("user") == "root" or e.get("hardening_opt_out"))


def _privileged_units(doc: Doc, mod_dir: Path, load) -> set[str]:
    """The names of the module's units that need grants.units (:func:`privileged_unit`)."""
    return {
        u.get("name", "")
        for job in doc.get("contributes", {}).get("scheduler_jobs", [])
        if "file" in job
        for u in load(mod_dir / job["file"])
        if privileged_unit(u)
    }


def cloud_roles(roles: dict[str, Doc]) -> set[str]:
    """The role table's roles (``mdl:<role>``) a prompt can leave the lab through: a binding marked
    ``leaves_lab``, on the role itself or anywhere down its fallback chain."""
    direct = {
        name
        for name, r in roles.items()
        if any(b.get("leaves_lab") is True for b in r.get("bindings", []))
    }
    out = set()
    for name in roles:
        seen, cur = set(), name
        while cur in roles and cur not in seen:
            seen.add(cur)
            if cur in direct:
                out.add("mdl:" + name)
                break
            cur = str(roles[cur].get("fallback", "")).removeprefix("mdl:")
    return out


#: the TLP ceiling of a model role whose prompts can leave the lab (ADR-0033 decision 10); a local
#: role's is ``red``
CLOUD_CEILING = tlp.Label.CLEAR
#: the most a role that leaves the lab may be raised to, and only with the provider's terms on
#: record (``provider_terms`` on each of its ``leaves_lab`` bindings): ``amber`` and above never
RAISED_CEILING = tlp.Label.GREEN
#: what ``provider_terms`` must record for a raised ceiling: the provider keeps no prompt and
#: trains on none
PROVIDER_TERMS = {"retention": "none", "training": "none"}


def _chain(roles: dict[str, Doc], name: str) -> list[str]:
    """``name`` and its fallback chain as far as it resolves (a dangling or looping fallback ends
    it, as :func:`cloud_roles` reads it)."""
    out, cur = [], name
    while cur in roles and cur not in out:
        out.append(cur)
        cur = str(roles[cur].get("fallback", "")).removeprefix("mdl:")
    return out


def _leaving(roles: dict[str, Doc], name: str) -> list[tuple[str, int, Doc]]:
    """(role, index, binding) of every ``leaves_lab`` binding on ``name`` and its chain."""
    return [
        (step, i, b)
        for step in _chain(roles, name)
        for i, b in enumerate(roles[step].get("bindings", []))
        if isinstance(b, dict) and b.get("leaves_lab") is True
    ]


def _terms_recorded(binding: Doc) -> bool:
    terms = binding.get("provider_terms")
    return isinstance(terms, dict) and all(terms.get(k) == v for k, v in PROVIDER_TERMS.items())


def _declared_raise(role: Doc) -> bool:
    """The role declares the raised ceiling in its canonical spelling, exactly (``green``): any
    other value, an accepted spelling such as ``TLP:GREEN`` included, raises nothing, as
    validation refuses it (:func:`role_ceiling_problems`)."""
    value = role.get("tlp_ceiling")
    return type(value) is str and value == RAISED_CEILING.value


def role_ceiling(roles: dict[str, Doc], role: str) -> tlp.Label:
    """The TLP ceiling of model role ``role`` (``mdl:<role>`` or the bare name) in the role table's
    ``roles`` (ADR-0033 decision 10; docs/modules.md, "Model-role ceilings").

    A role no prompt can leave the lab through (no ``leaves_lab`` binding on it or down its
    fallback chain, as :func:`cloud_roles` reads it) is ``red``, and so is a role the table does
    not hold (nothing is sent to it). A role that leaves the lab is ``clear``; it is ``green`` only
    when every role on its chain that leaves the lab declares ``tlp_ceiling: green`` and every
    ``leaves_lab`` binding on the chain records the provider's terms (``provider_terms``:
    ``retention: none``, ``training: none``), since a request may be served by any of them. It is
    never ``amber`` or above. The ceiling adds to ``grants.cloud_models``; it replaces nothing.
    """
    name = role.removeprefix("mdl:")
    if "mdl:" + name not in cloud_roles(roles):
        return tlp.Label.RED
    cloud = cloud_roles(roles)
    steps = [s for s in _chain(roles, name) if "mdl:" + s in cloud]
    if all(_declared_raise(roles[s]) for s in steps) and all(
        _terms_recorded(b) for _, _, b in _leaving(roles, name)
    ):
        return RAISED_CEILING
    return CLOUD_CEILING


def role_ceilings(roles: dict[str, Doc]) -> dict[str, tlp.Label]:
    """``mdl:<role>`` -> :func:`role_ceiling` for every role of the table."""
    return {"mdl:" + name: role_ceiling(roles, name) for name in sorted(roles)}


def role_ceiling_problems(roles: dict[str, Doc]) -> list[str]:
    """What the role table declares about TLP ceilings that does not hold (ADR-0033 decision 10).
    Each would otherwise read as a ceiling other than the one declared, so validation refuses it:

    * ``tlp_ceiling`` that is not ``clear`` or ``green`` (``amber`` and above are never granted to a
      role that leaves the lab, and an unknown value is not a label);
    * ``tlp_ceiling`` on a role that does not leave the lab (a local role's ceiling is ``red``);
    * ``tlp_ceiling: green`` while a ``leaves_lab`` binding on the role or down its chain does not
      record the provider's terms, or while a role down its chain that leaves the lab is not raised;
    * ``provider_terms`` on a binding that does not leave the lab.
    """
    out: list[str] = []
    cloud = cloud_roles(roles)
    for name in sorted(roles):
        r = roles[name]
        if not isinstance(r, dict):
            continue
        for i, b in enumerate(r.get("bindings", [])):
            if isinstance(b, dict) and "provider_terms" in b and b.get("leaves_lab") is not True:
                out.append(
                    f"mdl:{name}: bindings[{i}] records provider_terms but does not leave the lab "
                    "(leaves_lab: true); the terms describe a provider outside it"
                )
        if "tlp_ceiling" not in r:
            continue
        try:
            declared = tlp.parse(r["tlp_ceiling"])
        except ValueError as exc:
            out.append(f"mdl:{name}: tlp_ceiling: {exc}")
            continue
        if str(declared) != r["tlp_ceiling"]:
            out.append(
                f"mdl:{name}: tlp_ceiling {r['tlp_ceiling']!r} is not written as {str(declared)!r}"
            )
            continue
        if "mdl:" + name not in cloud:
            out.append(
                f"mdl:{name}: declares tlp_ceiling {declared}, but no prompt of it can leave the "
                "lab: a local role's ceiling is red, and tlp_ceiling only raises a cloud role's"
            )
            continue
        if declared > RAISED_CEILING:
            out.append(
                f"mdl:{name}: tlp_ceiling {declared} on a role whose prompts can leave the lab: "
                f"amber and above are never granted to one (at most {RAISED_CEILING}, with the "
                "provider's terms on record)"
            )
            continue
        if declared is not RAISED_CEILING:
            continue
        for step, i, b in _leaving(roles, name):
            if not _terms_recorded(b):
                at = "" if step == name else f" (down its fallback chain, mdl:{step})"
                out.append(
                    f"mdl:{name}: tlp_ceiling green needs the provider's terms on every binding "
                    f"that leaves the lab, and bindings[{i}]{at} records no provider_terms with "
                    "retention: none and training: none"
                )
        for step in _chain(roles, name)[1:]:
            if "mdl:" + step in cloud and not _declared_raise(roles[step]):
                out.append(
                    f"mdl:{name}: tlp_ceiling green, but it falls back to mdl:{step}, which "
                    f"leaves the lab at the clear ceiling: raise mdl:{step} too, or the role "
                    "stays clear"
                )
    return out


#: the one directory a module's ``python/`` tree may hold: the PEP 420 namespace package
CODE_NAMESPACE = "hnx_modules"


def code_tree_problems(mod_dir: Path, mid: str) -> list[str]:
    """A module's ``python/`` tree holds only its own package, ``hnx_modules/<id_>/``.

    ``python/`` is what goes on the import path for the module's code, so anything else there
    would shadow code that is not the module's: another module's package
    (``hnx_modules/<other>/``), the core (``homelabnext/``), any other top-level module, or an
    ``hnx_modules/__init__.py``, which turns the namespace package into a regular one and hides
    every other module's ``hnx_modules/<id_>/``.  A symlink is refused anywhere in the tree (its
    target, not its name, is what an import reads).  No ``python/`` at all is fine."""
    root = mod_dir / "python"
    if not root.exists() and not root.is_symlink():
        return []
    if root.is_symlink() or not root.is_dir():
        return ["python: not a directory of the module's own code"]
    own = us(mid)
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_symlink():
            out.append(f"python/{rel.as_posix()}: a symlink in the module's code tree")
        elif len(rel.parts) == 1 and (rel.parts[0] != CODE_NAMESPACE or not p.is_dir()):
            out.append(
                f"python/{rel.as_posix()}: the code tree holds only {CODE_NAMESPACE}/{own}/ "
                "(nothing else may go on the import path)"
            )
        elif len(rel.parts) == 2 and rel.parts[0] == CODE_NAMESPACE and rel.parts[1] != own:
            out.append(
                f"python/{rel.as_posix()}: not the module's own package {CODE_NAMESPACE}/{own}/"
                + (" (it would end the namespace package)" if rel.name == "__init__.py" else "")
            )
    return out


def _rows(doc: Doc, mod_dir: Path, load) -> dict[str, Doc]:
    rows: dict[str, Doc] = {}
    for e in doc.get("contributes", {}).get("services", []):
        rows.update(load(mod_dir / e["file"])["services"])
    return rows


#: the launcher an agent-runtime provider's conformance target runs its body under: a provider
#: supplies only its runner body's argv and exit_classes, and never certifies its own launcher
#: (ADR-0051 decision 13); the controller's runner/agent replaces it at ADR-0051's step 3
REFERENCE_LAUNCHER = "conformance.fakes.agent_runner_launcher:make"


def _runner_target_problems(target: Path, load) -> list[str]:
    try:
        doc = load(target)
    except Exception:  # the file rules report an unreadable or missing target
        return []
    binding = ((doc or {}).get("capabilities") or {}).get("agent-runner")
    if not isinstance(binding, dict):
        return ["provides.slots.agent-runtime: its conformance target binds no agent-runner"]
    if binding.get("adapter") != REFERENCE_LAUNCHER:
        return [
            "provides.slots.agent-runtime: its conformance target runs under "
            f"{binding.get('adapter')!r}, not the reference launcher {REFERENCE_LAUNCHER}: a "
            "provider supplies its body and exit_classes, never its own launcher"
        ]
    return []


def _claim_problems(slot: str, entry: Doc, mod_dir: Path, load) -> list[str]:
    """A declared ``contract_versions`` is its conformance target's ``versions``
    (ADR-0041 decision 4).  An entry that declares none is not judged."""
    where = f"provides.slots.{slot}.contract_versions"
    if "conformance" not in entry:
        return [f"{where}: a claim needs a conformance target"]
    try:
        doc = load(mod_dir / entry["conformance"]["target"])
    except Exception:  # the file rules report an unreadable or missing target
        return []
    cap = claims.capability_of(slot)
    target = entry["conformance"]["target"]
    if not isinstance(doc, dict):
        return [f"{target}: the document is not a mapping"]
    bindings = doc.get("capabilities")
    if not isinstance(bindings, dict):
        return [f"{target}: capabilities is not a mapping"]
    binding = bindings.get(cap)
    if not isinstance(binding, dict):
        return [f"{where}: its conformance target binds no {cap}"]
    listed = binding.get("versions", [])
    if not isinstance(listed, list) or not all(isinstance(v, str) for v in listed):
        return [f"{target}: capabilities.{cap}.versions is not a list of strings like ['1.0']"]
    claimed = sorted(entry["contract_versions"])
    if claimed != sorted(listed):
        return [f"{where}: {claimed} differs from its conformance target's versions {listed}"]
    return []


def module_problems(
    doc: Doc,
    mod_dir: Path,
    slots: dict[str, Doc],
    load,
    public_roots: tuple[Path, ...] | None = None,
) -> list[str]:
    """Rules one manifest must meet on its own (``load(path)`` reads a contributed YAML file).

    ``public_roots`` are the directories an in-tree module lives directly under (default:
    :func:`public_module_roots`, the checkout's ``modules/``)."""
    if public_roots is None:
        public_roots = public_module_roots()
    mid, out = doc["id"], []
    if doc["id"] != mod_dir.name:
        out.append(f"id {mid} is not the directory name {mod_dir.name}")
    in_public = mod_dir.resolve().parent in {r.resolve() for r in public_roots}
    origin = doc["origin"]["kind"]
    if origin == "in-tree" and not in_public:
        out.append("origin in-tree: the module is not in the public modules/ tree")
    if origin != "in-tree" and in_public:
        out.append(f"origin {origin}: a module in the public modules/ tree is in-tree")
    if doc["kind"] == "core" and not in_public:
        out.append("kind core: a core module lives in the public modules/ tree")
    if doc.get("replaced_by") == mid:
        out.append("replaced_by names the module itself")
    out += manifest_scope_problems(doc)
    roles = _roles(doc)
    for r in roles:
        if not _named(r[5:], mid, "_"):
            out.append(f"{r}: a role name starts with {us(mid)}")
    refs = [r for h in doc["requires"].get("hosts", []) for r in h.get("roles", [])]
    refs += [p["role"] for p in doc.get("contributes", {}).get("preflight", [])]
    for ds in doc.get("data", []):
        refs += [ds["export"]["via"], ds["import"]["via"]]
    for e in doc.get("provides", {}).get("slots", {}).values():
        if "migration" in e:
            refs += [e["migration"]["export"], e["migration"]["import"]]
    for job in doc.get("contributes", {}).get("scheduler_jobs", []):
        if "timer" in job:
            refs.append("role:" + job["timer"].split(":", 1)[1].split("/", 1)[0])
    out += [f"{r}: names a role the module does not contribute" for r in sorted(set(refs) - roles)]
    hosts = set(_hosts(doc))
    for block in ("requires", "prefers"):
        for c in doc.get(block, {}).get("capabilities", []):
            for h in c.get("hosts", []):
                if h not in hosts:
                    out.append(
                        f"{block} {c['cap']} hosts: {h} is not one of the module's host roles"
                    )
    # code is the module's own (or a shared conformance adapter)
    out += code_tree_problems(mod_dir, mid)
    own = f"hnx_modules.{us(mid)}."
    for slot, e in doc.get("provides", {}).get("slots", {}).items():
        if not (e["adapter"].startswith(own) or e["adapter"].startswith(SHARED_ADAPTERS)):
            out.append(
                f"provides.slots.{slot}.adapter: not the module's own code or a shared adapter"
            )
    for c in doc.get("control_plane", []):
        if not c["reader"].startswith(own):
            out.append("control_plane reader: not the module's own code")
    eps = doc.get("contributes", {}).get("entry_points", [])
    for ep in eps:
        if not ep["object"].startswith(own):
            out.append(f"entry point {ep['name']}: not the module's own package")
        if not _named(ep["name"], mid, "_"):
            out.append(f"entry point {ep['name']}: name starts with {us(mid)}")
    # secrets in the module's own namespace
    secrets = [c["secret"] for c in doc.get("credentials", [])]
    secrets += [
        k["default"]
        for k in doc.get("config", {}).values()
        if k["type"] == "secret" and "default" in k
    ]
    for s in secrets:
        if not s.startswith(f"secret:{mid}/"):
            out.append(f"{s}: a secret is in the module's own namespace secret:{mid}/")
    # data, tables and prefixes bound to the module; via names a cap and instance it uses
    caps = _caps(doc)
    for ds in doc.get("data", []):
        via = ds.get("via")
        if via:
            entries = [r for r in caps if r["cap"] == via["cap"]]
            if not entries:
                out.append(
                    f"data {ds['id']}: via {via['cap']}, which it neither requires nor prefers"
                )
            elif via.get("instance") and all(r.get("instance") != via["instance"] for r in entries):
                out.append(
                    f"data {ds['id']}: via instance {via['instance']}, which it does not require"
                )
            elif not via.get("instance") and any(r.get("instance") for r in entries):
                out.append(f"data {ds['id']}: via names the instance it requires")
        if "table" in ds and ds["table"].split(":", 1)[1].split(".")[0] != us(mid):
            out.append(f"data {ds['id']}: table namespace is {us(mid)}")
        p = ds.get("prefix")
        if p and ds["kind"] == "records-prefix" and not _own_write_prefix(p, mid):
            out.append(f"data {ds['id']}: records prefix is <root>/{mid}/")
        if p and ds["kind"] != "records-prefix" and not p.startswith(mid + "/"):
            out.append(f"data {ds['id']}: prefix starts with {mid}/")
    data_ids = {ds["id"]: ds for ds in doc.get("data", [])}
    for pref in doc.get("prefers", {}).get("capabilities", []):
        fb = pref["fallback"]
        to = fb.get("to", "").removeprefix("cap:")
        for x in fb.get("data", []):
            ds = data_ids.get(x["dataset"])
            if ds is None:
                out.append(f"fallback of {pref['cap']}: dataset {x['dataset']} does not exist")
            elif ds.get("via", {}).get("cap") != pref["cap"]:
                out.append(f"fallback of {pref['cap']}: dataset {x['dataset']} does not live in it")
            allowed = set(slots.get(to, {}).get("export_formats", []))
            if not set(x.get("formats", [])) <= allowed:
                out.append(
                    f"fallback of {pref['cap']}: dataset {x['dataset']} formats are not "
                    f"{fb.get('to')}'s export formats {sorted(allowed)}"
                )
    for i in doc.get("provides", {}).get("interfaces", []):
        p = i["via"].get("prefix")
        if p and not p.startswith(mid + "/"):
            out.append(f"interface {i['interface']}: prefix starts with {mid}/")
    # Gate ownership is per id (every version): the module whose gate checks an interface marks
    # its consuming entry gate: true, owns the definition (gate: true) and never provides it.
    provided_ids = {i["interface"] for i in doc.get("provides", {}).get("interfaces", [])}
    defs = doc.get("interfaces", [])
    gated = _gated_interfaces(doc)
    gate_ids = {i["id"] for i in defs if i.get("gate") is True}
    for iid in sorted(gated - {i["id"] for i in defs}):
        out.append(
            f"interface {iid}: consumed with gate: true but not defined here; "
            "the module whose gate checks an interface owns it"
        )
    for i in defs:  # every version of a gate interface is marked, whatever the order
        if i.get("gate") is True:
            continue
        if i["id"] in gated:
            out.append(
                f"interface {i['id']} {i['version']}: consumed with gate: true, so its "
                "definition says gate: true"
            )
        elif i["id"] in gate_ids:
            out.append(
                f"interface {i['id']} {i['version']}: another version is a gate, so every "
                "version says gate: true"
            )
    for iid in sorted(gate_ids):
        if iid not in gated:
            out.append(
                f"interface {iid}: a gate interface; its owner requires or prefers it "
                "with gate: true"
            )
        if iid in provided_ids:
            out.append(
                f"interface {iid}: a gate interface its owner also provides; a producer "
                "never defines what its own output is checked against"
            )
    for i in defs:
        if "schema" in i:
            try:
                sid = str(load(mod_dir / i["schema"]).get("$id", ""))
            except Exception as exc:
                out.append(f"interface {i['id']}: schema unreadable ({exc.__class__.__name__})")
                continue
            if f"/modules/{mid}/" not in sid:
                out.append(f"interface {i['id']}: schema $id is in .../modules/{mid}/")
    # egress from the module's own host roles
    hosts = _hosts(doc)
    for e in _egress(doc):
        if e["host"] not in hosts:
            out.append(f"egress host {e['host']}: not one of the module's host roles")
    # config defaults
    for k, spec in doc.get("config", {}).items():
        if spec["type"] == "enum" and "default" in spec and spec["default"] not in spec["values"]:
            out.append(f"config {k}: enum default is not one of its values")
    # agents: owned ids, lanes, scopes, tools, the spec as the one source
    mcp_ids = _mcp_ids(doc, mod_dir, load)
    for a in _agents(doc):
        key = a["key"]
        if not _named(key, mid):
            out.append(f"agent {key}: key starts with {mid}")
        if a["profile"] != "profile:" + key:
            out.append(f"agent {key}: profile is profile:{key} (owned by the module)")
        lanes = {k for k in ("real", "shadow") if k in a["lanes"]}
        if set(a["prompts"]) != lanes:
            out.append(f"agent {key}: one prompt per lane")
        if a["lanes"].get("production", "real") not in lanes:
            out.append(f"agent {key}: the production lane is declared")
        for lane in lanes:
            own = mid if lane == "real" else mid + "-shadow"
            for w in a["lanes"][lane]["writes"]:
                if not _own_write_prefix(w, mid, lane):
                    out.append(f"agent {key}: lane {lane} writes {w} outside <root>/{own}/")
        needed = {n["cap"].removeprefix("cap:") for n in a.get("needs", [])}
        for t in a.get("tools", []):
            if t.split(".", 1)[0] not in needed | mcp_ids:
                out.append(
                    f"agent {key}: tool {t} is not on a slot it needs or one of the module's MCP records"
                )
        for n in a.get("needs", []):
            if n["access"] == "write":
                for s in n["scope"]:
                    if not _own_write_prefix(s, mid):
                        out.append(f"agent {key}: write scope {s} outside <root>/{mid}/")
        spec = load(mod_dir / a["spec"])
        if "ceiling" in spec:
            out.append(f"agent {key}: a module spec carries no ceiling")
        if spec.get("id") != a["profile"]:
            out.append(f"agent {key}: spec id is the agent's profile")
        # the agent's model role is one the module requires, so the site's model rules (the
        # cloud-model grant above all) cover the agent's prompts too
        required_roles = {r["role"] for r in doc["requires"].get("model_roles", [])}
        role = spec.get("model_role")
        if role is not None and (not isinstance(role, str) or role not in required_roles):
            out.append(
                f"agent {key}: model role {role!s} is not one of the module's requires.model_roles"
            )
        if set(spec.get("capabilities", [])) != {n["cap"] for n in a.get("needs", [])}:
            out.append(f"agent {key}: needs name exactly the spec's capabilities")
        trig = a.get("trigger", {}).get("interface")
        if trig and trig not in _consumed_interfaces(doc):
            out.append(f"agent {key}: triggers on an interface the module does not consume")
    # detections, MCP records, criteria, service rows, units
    c = doc.get("contributes", {})
    for e in c.get("detections", []):
        det = load(mod_dir / e["file"]).get("det", "")
        if not _named(det.removeprefix("det:"), mid):
            out.append(f"{e['file']}: det id starts with {mid}")
    for e in c.get("mcp_servers", []):
        rec = load(mod_dir / e["file"])
        if not _named(rec["id"], mid):
            out.append(f"{e['file']}: MCP record id starts with {mid}")
        if rec.get("capabilities") and doc["kind"] != "provider":
            out.append(f"{e['file']}: only a provider's MCP record fronts a slot")
    out += broker_rule_problems(doc, mod_dir, load)
    plugins = {ep["name"] for ep in eps if ep["group"] == "homelabnext.invariants.checks"}
    for e in c.get("invariants", []):
        criteria = load(mod_dir / e["file"])["criteria"]
        for cr in criteria:
            out += [f"criterion {cr.get('id')}: {p}" for p in criterion_problems(cr, mid, plugins)]
        allowed = _observable_allowed(mod_dir) if in_public else set()
        out += observable_problems(criteria, mid, mod_dir, allowed)
    declared = set()
    instances = {r["instance"] for r in caps if r.get("instance")}
    reachable = {r["cap"].removeprefix("cap:") for r in caps}
    reachable |= {
        p["fallback"]["to"].removeprefix("cap:")
        for p in doc.get("prefers", {}).get("capabilities", [])
        if "to" in p["fallback"]
    }
    for e in c.get("services", []):
        for name, row in load(mod_dir / e["file"])["services"].items():
            ok = (
                name in doc.get("provides", {}).get("slots", {})
                if doc["kind"] == "provider"
                else _named(name, mid)
            )
            if not ok:
                out.append(
                    f"service {name}: a provider's row is keyed by its slot, any other's starts with {mid}"
                )
            if row["host"] not in hosts:
                out.append(f"service {name}: host is one of the module's host roles")
            # the core registry's rule and messages (registry/model.py, ADR-0034): the edge
            # terminates TLS and checks no client certificate, so a public row is idp or own
            if row.get("public_hostname"):
                if row.get("auth", "none") == "none":
                    out.append(f"service {name}: a public route needs auth")
                elif row["auth"] == "mtls":
                    out.append(
                        f"service {name}: a public route needs auth: idp or own "
                        "(the edge terminates TLS, so mtls is never checked)"
                    )
            for u in row.get("upstreams", []):
                if u == "secrets":
                    out.append(
                        f"service {name}: upstream secrets: secrets are read by name, never an upstream"
                    )
                elif u not in reachable | instances:
                    out.append(
                        f"service {name}: upstream {u} is neither a slot it requires or prefers nor an instance it requires"
                    )
            for s in row.get("status_sources", []):
                if not _named(s["id"], mid):
                    out.append(f"status source {s['id']}: starts with {mid}")
                declared.add("status:" + s["id"])
    listed = set(c.get("status_sources", []))
    for s in sorted(listed - declared):
        out.append(f"{s}: not declared by the module's own service rows")
    for s in sorted(declared - listed):
        out.append(f"{s}: declared on a service row but not listed in contributes.status_sources")
    for job in c.get("scheduler_jobs", []):
        if "file" in job:
            out += unit_problems(load(mod_dir / job["file"]), mid)
    # slot registry: declared slots, provisional only without a contract, privileged never
    for r in caps:
        out += _slot_ref_problems(r["cap"], r.get("provisional", False), slots, "requirement")
    # an egress slot not on the egress list is refused wherever a module reaches or provides it,
    # and so is a listed one the registry does not flag (the flag and the list are one fact)
    for name in sorted(reachable | set(doc.get("provides", {}).get("slots", {}))):
        if name not in slots:
            continue  # an unknown slot: refused by the slot reference checks
        flagged = slots[name].get("egress") is True
        if flagged and name not in EGRESS_SLOTS:
            out.append(
                f"cap:{name}: an egress slot not on the egress list (docs/modules.md, "
                '"Egress points"; ADR-0033 decision 13)'
            )
        elif name in EGRESS_SLOTS and not flagged:
            out.append(
                f"cap:{name}: on the egress list, but the slot registry does not flag it egress"
            )
    for slot, e in doc.get("provides", {}).get("slots", {}).items():
        out += _slot_ref_problems("cap:" + slot, e.get("provisional", False), slots, "provider")
        desc = slots.get(slot, {})
        if desc.get("stateful") and "migration" not in e:
            out.append(f"provides.slots.{slot}: a stateful slot carries a migration")
        if not desc.get("stateful") and "migration" in e:
            out.append(f"provides.slots.{slot}: a stateless slot carries no migration")
        if "migration" in e and not set(e["migration"]["formats"]) <= set(
            desc.get("export_formats", [])
        ):
            out.append(f"provides.slots.{slot}: migration formats are the slot's export formats")
        if "contract_versions" in e:
            out += _claim_problems(slot, e, mod_dir, load)
        if slot == "agent-runtime" and "conformance" in e:
            out += _runner_target_problems(mod_dir / e["conformance"]["target"], load)
    # edge, idp or remote-admin shared_config, root or opt-out units and broker, idp or remote-admin upstreams
    # are site rules: each needs the overlay's grant (site_problems), never a manifest's word
    return out


def staging_proof_problems(doc: Doc, allowed: Mapping[str, str]) -> list[str]:
    """ADR-0008 decision 3: a module that owns data is stateful, so each dataset declares its
    export and import (the schema requires both) and a ``staging_proof``, the date and place the
    round trip was shown on staging.  A module without one is accepted only when ``allowed``
    (``tools/staging_proof.allow.yml``) names it with a reason."""
    mid = doc["id"]
    missing = [ds["id"] for ds in doc.get("data", []) if "staging_proof" not in ds]
    if not missing or allowed.get(mid):
        return []
    return [
        f"data.{i}: a stateful dataset records a staging_proof (ADR-0008 decision 3), "
        "or the module is on tools/staging_proof.allow.yml with a reason"
        for i in missing
    ]


#: the dataset kinds that live on the module's own host (ADR-0040 decision 1); the other kinds
#: live in a platform slot
HOST_DATASETS = frozenset({"files", "database", "state"})
#: the lifecycle playbooks a private module names beside install, upgrade and remove
PRIVATE_HOOKS = ("backup", "restore")


def state_problems(
    doc: Doc,
    mod_dir: Path,
    load,
    uncovered: Collection[str] = (),
    unhooked: Collection[str] = (),
    undeclared: bool = False,
) -> list[str]:
    """ADR-0040 decision 1: the module's ``state`` class agrees with its ``data:``, and each
    dataset a private module keeps on its host is covered by an entry of its registry row's
    ``recovery`` block (ADR-0042 decision 2), or is a view that is rebuilt.

    ``uncovered`` (dataset ids) and ``unhooked`` (lifecycle steps) are this module's entries of
    ``tools/module_state.allow.yml``, the counted debt: they excuse a missing recovery entry and a
    missing playbook, and ``undeclared`` (the list says what the module keeps that no dataset
    names) excuses a private module with no host dataset.  Nothing else is excused, and an entry
    that excuses nothing is a problem too."""
    state = doc["state"]
    data = doc.get("data", [])
    out: list[str] = []
    used_datasets: set[str] = set()
    used_hooks: set[str] = set()
    host = [ds for ds in data if ds["kind"] in HOST_DATASETS]
    if state in ("none", "git"):
        out += [
            f"data.{ds['id']}: state {state} declares no dataset (a module with data is "
            "platform or private)"
            for ds in data
        ]
    elif state == "platform":
        out += [
            f"data.{ds['id']}: state platform keeps nothing on its own host, and a "
            f"{ds['kind']} dataset is there (the class is private)"
            for ds in host
        ]
    elif not host and not undeclared:
        out.append("state: private without a files, database or state dataset")
    entries: set[str] = set()
    for row in _rows(doc, mod_dir, load).values():
        entries |= set(row.get("recovery", {}))
    named: set[str] = set()
    for ds in data:
        where, ref = f"data.{ds['id']}.recovery", ds.get("recovery")
        if ref is None:
            if state != "private" or ds["kind"] not in HOST_DATASETS:
                continue
            if ds["id"] in uncovered:
                used_datasets.add(ds["id"])
            else:
                out.append(
                    f"{where}: no recovery entry covers this dataset (name an entry of the "
                    "registry row's recovery block, ADR-0042 decision 2)"
                )
        elif ds["kind"] not in HOST_DATASETS:
            out.append(f"{where}: only a dataset on the module's own host has a recovery entry")
        elif ref == "rebuild":
            if "view_of" not in ds or "rebuild_from" not in ds:
                out.append(f"{where}: rebuild needs both view_of and rebuild_from")
        elif ref in entries:
            named.add(ref)
        else:
            out.append(f"{where}: no registry row of the module has a recovery entry {ref!r}")
    out += [
        f"recovery.{e}: the registry row's entry covers no dataset (a dataset names it with "
        "recovery:)"
        for e in sorted(entries - named)
    ]
    if state == "private":
        for step in PRIVATE_HOOKS:
            if step in doc.get("lifecycle", {}):
                continue
            if step in unhooked:
                used_hooks.add(step)
            else:
                out.append(f"lifecycle.{step}: a private module names its {step} playbook")
    out += [
        f"tools/module_state.allow.yml: the entry for dataset {d!r} excuses nothing; remove it"
        for d in sorted(set(uncovered) - used_datasets)
    ]
    out += [
        f"tools/module_state.allow.yml: the entry for lifecycle.{h} excuses nothing; remove it"
        for h in sorted(set(unhooked) - used_hooks)
    ]
    if undeclared and (state != "private" or host):
        out.append("tools/module_state.allow.yml: the undeclared entry excuses nothing; remove it")
    return out


def broker_rule_problems(doc: Doc, mod_dir: Path, load) -> list[str]:
    """Actors act only through the broker (checklist G-13, ADR-0030), for what a module
    contributes.  A module contributes no authority (ADR-0027, "contributes (never authority)"):
    its effects are contributed as broker actions (the broker manifest and handlers), never as an
    MCP tool or a grant.  So a contributed MCP record has no acting tool (a ``broker_only``
    class) and declares no ``acts_via`` at all (``broker`` is only the broker's own front;
    ``direct`` is an exception only the overlay's own catalog and ceiling policy make), and a
    contributed agent's spec holds no acting grant: no acting MCP server (the broker's front
    included), no acting capability (``cap:broker`` included) and no acting tier.  The overlay
    that selects the module may grant its agent the broker in its own ceiling policy and spec."""
    from homelabnext.agent.readers import broker_problems, default_classes
    from homelabnext.mcp import servers

    c = doc.get("contributes", {})
    if not c.get("mcp_servers") and not c.get("agents"):
        return []
    classes = default_classes()
    only = set(classes.broker_only)
    records: dict[str, Doc] = {}
    out: list[str] = []
    for e in c.get("mcp_servers", []):
        rec = load(mod_dir / e["file"])
        records[rec["id"]] = rec
        acting = sorted(
            str(t.get("name")) for t in rec.get("tools") or () if set(t.get("classes") or ()) & only
        )
        if acting:
            out.append(
                f"{e['file']}: MCP record tool(s) {', '.join(acting)} act: a module contributes "
                "no authority (ADR-0027); its effects are broker actions, never an MCP tool"
            )
        if "acts_via" in rec:
            out.append(
                f"{e['file']}: MCP record declares acts_via: a module's record never does (broker "
                "is only the broker's own front; a direct exception is only the overlay's)"
            )
        # its classes are floored as the catalog check floors them: a run_command classed read
        # is an acting tool declared down, not a reading one
        out += servers.floor_problems(rec, e["file"], only)

    def acts(sid: str) -> bool:
        return any(set(t.get("classes") or ()) & only for t in records[sid].get("tools") or ())

    for a in _agents(doc):
        key = a["key"]
        spec = load(mod_dir / a["spec"])
        who = str(spec.get("id"))
        mcp = [m for m in spec.get("mcp") or [] if m not in records]
        caps = list(spec.get("capabilities") or [])
        grants = {"mcp": mcp, "capabilities": caps, "tier": spec.get("tier")}
        out += [f"agent {key}: {p}" for p in broker_problems(grants, classes, who)]
        for m in sorted(set(mcp)):
            if set(classes.classify("mcp", m) or ()) & only and not broker_problems(
                {"mcp": [m]}, classes, who
            ):
                out.append(f"agent {key}: spec grants acting MCP server {m!r}: a module grants "
                           "its own agent no acting tool (ADR-0027)")  # fmt: skip
        if "cap:broker" in caps:
            out.append(f"agent {key}: spec holds cap:broker: a module grants its own agent no "
                       "acting capability (ADR-0027)")  # fmt: skip
        tier = classes.classify("tiers", str(spec.get("tier"))) if spec.get("tier") else None
        if tier and set(tier) & only and "cap:broker" in caps:
            out.append(f"agent {key}: spec holds an acting tier: a module grants its own agent "
                       "no acting tier (ADR-0027)")  # fmt: skip
        for sid in sorted({m for m in spec.get("mcp") or [] if m in records and acts(m)}):
            out.append(f"agent {key}: spec grants the module's acting MCP record {sid}")
        for t in a.get("tools", []):
            sid, _, name = t.partition(".")
            rec = records.get(sid)
            if rec is not None and any(
                x.get("name") == name and set(x.get("classes") or ()) & only
                for x in rec.get("tools") or ()
            ):
                out.append(f"agent {key}: tool {t} acts: a module's agent holds no acting tool")
    return out


def _consumed_interfaces(doc: Doc) -> set[str]:
    return {
        r["interface"]
        for r in doc["requires"].get("interfaces", [])
        + doc.get("prefers", {}).get("interfaces", [])
    }


def _gated_interfaces(doc: Doc) -> set[str]:
    """The interface ids this module consumes with gate: true (its gate checks every item).
    Tolerates a malformed manifest (the schema reports it): odd entries are skipped."""
    out: set[str] = set()
    for part in ("requires", "prefers"):
        block = doc.get(part) if isinstance(doc, dict) else None
        entries = block.get("interfaces") if isinstance(block, dict) else None
        for r in entries if isinstance(entries, list) else []:
            if (
                isinstance(r, dict)
                and r.get("gate") is True
                and isinstance(r.get("interface"), str)
            ):
                out.add(r["interface"])
    return out


def _slot_ref_problems(cap: str, provisional: bool, slots: dict[str, Doc], what: str) -> list[str]:
    name = cap.removeprefix("cap:")
    if name not in slots:
        return [f"{cap}: no such slot in the slot registry (a typo is not a new slot)"]
    d = slots[name]
    if provisional and d.get("contract"):
        return [f"{cap}: {what} is provisional on a slot that has a contract"]
    if provisional and d.get("privileged"):
        return [f"{cap}: a privileged slot is never provisional"]
    if not provisional and not d.get("contract"):
        return [f"{cap}: the slot has no contract, so the {what} is provisional"]
    return []


def criterion_problems(cr: Doc, mid: str, plugins: set[str]) -> list[str]:
    out = []
    if not re.fullmatch(re.escape(mid) + r"/[a-z][a-z0-9]*(?:-[a-z0-9]+)*", str(cr.get("id", ""))):
        out.append(f"id is {mid}/<slug> (registers/invariant 1.1)")
    if len(str(cr.get("statement", ""))) < 10 or len(str(cr.get("remediation", ""))) < 10:
        out.append("statement and remediation are sentences")
    ev = cr.get("evidence")
    if ev not in ("auto", "plugin", "manual"):
        out.append("evidence is auto, plugin or manual")
    if ev == "plugin" and cr.get("plugin") not in plugins:
        out.append("a plugin criterion names one of the module's own entry points")
    if ev == "auto" and not cr.get("observable"):
        out.append("an auto criterion has an observable command")
    if ev == "manual" and cr.get("status") not in ("untested", "pass", "fail", "deferred"):
        out.append("a manual criterion carries a status")
    if cr.get("status") == "deferred" and not cr.get("note"):
        out.append("a deferred criterion says why")
    return out


#: tools/criterion_observable.allow.yml of the checkout: the in-tree criteria that ran another form
#: before the rule below, each with the exact observable it may keep (tools/allowlist_ratchet.py
#: holds the count and the entries)
OBSERVABLE_ALLOW = "tools/criterion_observable.allow.yml"
#: one word of an observable: nothing a shell reads as more than itself (the runner gives an
#: observable to ``bash -c``, so no quote, ``$``, backtick, ``#``, glob or operator)
_WORD = r"[A-Za-z0-9_.,:=@%+/-]+"
_SCRIPT_RUN = re.compile(rf"(?:/opt/hnx/bin/)?hnx +scripts +run +({_WORD})(?: +{_WORD})*")


def _observable_allowed(mod_dir: Path) -> set[tuple[str, str]]:
    """``(criterion id, observable)`` of :data:`OBSERVABLE_ALLOW` in the tree that holds the public
    module ``mod_dir`` (``<tree>/modules/<id>``), not beside this code: an installed ``hnx`` checks
    the modules of a checkout it was not imported from."""
    listed = mod_dir.resolve().parent.parent / OBSERVABLE_ALLOW
    if not listed.is_file():
        return set()
    doc = safe_load(listed.read_text(encoding="utf-8")) or {}
    return {(e["id"], e["observable"]) for e in doc.get("allow", [])}


def observable_problems(
    criteria: list[Doc], mid: str, mod_dir: Path, allowed: Collection[tuple[str, str]] = ()
) -> list[str]:
    """ADR-0049 decision 7: what an ``evidence: auto`` criterion of a module runs is exactly
    ``hnx scripts run <module>/<script id> [args]`` for a check the module catalogues.  (A
    ``plugin`` criterion names the module's own entry point: :func:`criterion_problems`.  A
    ``manual`` one runs nothing.)  ``allowed`` is the reviewed list of older forms."""
    out, found = [], None
    for cr in criteria:
        text = str(cr.get("observable") or "")
        if cr.get("evidence") != "auto" or not text or (cr.get("id"), text) in allowed:
            continue
        match = _SCRIPT_RUN.fullmatch(text.strip())
        component, _, script = match.group(1).partition("/") if match else ("", "", "")
        if component == mid:
            checks, twice = found = found or script_catalog.module_checks(mod_dir)
            if script in twice:
                out.append(
                    f"criterion {cr.get('id')}: module {mid} has two files with the script id "
                    f"{script}, so `scripts run` runs neither: give each its own id"
                )
                continue
            if script in checks:
                # as `scripts run` names them: the option may be written on the check's path
                entries = [{**e, "path": f"modules/{mid}/{e['path']}"} for e in checks.values()]
                args = text.split()
                args = args[args.index(match.group(1)) + 1 :]
                option = scripts_run.unmeasured_option(Catalog(entries, []), text, args)
                if option:
                    out.append(
                        f"criterion {cr.get('id')}: module {mid} gives its check {option}: it then "
                        "answers from a help text or a recorded input, green whatever the host "
                        "looks like; remove it"
                    )
                continue
        out.append(
            f"criterion {cr.get('id')}: module {mid} may not run this observable. A module's "
            f"criterion runs `/opt/hnx/bin/hnx scripts run {mid}/<script id> [plain args]` for a "
            "check in the module's own files (a `# hnx-script:` header with kind: check; no "
            "quotes, variables or shell operators), or is `evidence: plugin` naming the module's "
            "own entry point (ADR-0049 decision 7)"
        )
    return out


def unit_problems(entries: list[Doc], mid: str) -> list[str]:
    from homelabnext.generators.fleet_units import FleetUnitsError, validate

    out = []
    try:
        validate(entries)
    except FleetUnitsError as exc:
        out.append(f"fleet_units: {exc}")
    for e in entries:
        n = e.get("name", "")
        if not _named(n, mid):
            out.append(f"unit {n}: name starts with {mid}")
        if e.get("pages_directly"):
            out.append(f"unit {n}: pages only through notify (L-03), never directly")
    return out


def _owner(name: str, ids: set[str], sep: str) -> str | None:
    """The module a bound name belongs to: the LONGEST module id it is named under, so module
    ``external`` cannot claim ``external_collector_edge`` from ``external-collector``."""
    hits = [i for i in ids if _named(name, i, sep)]
    return max(hits, key=len) if hits else None


def _bound_names(m: Doc, mod_dir: Path | None, load) -> list[tuple[str, str, str]]:
    """(kind, name, separator) for every name the module binds to its id ('' = not id-bound)."""
    c = m.get("contributes", {})
    out = [("role", r[5:], "_") for r in sorted(_roles(m))]
    out += [("entry point", e["name"], "_") for e in c.get("entry_points", [])]
    out += [("agent", a["key"], "-") for a in _agents(m)]
    out += [("profile", a["profile"], "") for a in _agents(m)]
    out += [("status source", s.removeprefix("status:"), "-") for s in c.get("status_sources", [])]
    out += [("table", d["table"], "") for d in m.get("data", []) if "table" in d]
    out += [("identifier", f"{i['kind']}/{i['name']}", "") for i in m.get("identifiers", [])]
    if mod_dir is None or load is None:
        return out
    for e in c.get("mcp_servers", []):
        out.append(("MCP record", load(mod_dir / e["file"])["id"], "-"))
    for e in c.get("detections", []):
        out.append(
            ("det id", str(load(mod_dir / e["file"]).get("det", "")).removeprefix("det:"), "-")
        )
    for job in c.get("scheduler_jobs", []):
        if "file" in job:
            out += [("unit", u.get("name", ""), "-") for u in load(mod_dir / job["file"])]
    rows = _rows(m, mod_dir, load)
    listed = {s.removeprefix("status:") for s in c.get("status_sources", [])}
    out += [
        ("status source", src["id"], "-")
        for row in rows.values()
        for src in row.get("status_sources", [])
        if src["id"] not in listed
    ]
    if m["kind"] != "provider":  # a provider's row is keyed by its slot, renamed to the instance
        out += [("service row", n, "-") for n in rows]
    return out


def _write_prefixes(m: Doc) -> set[str]:
    out = {d["prefix"] for d in m.get("data", []) if d.get("kind") == "records-prefix"}
    for a in _agents(m):
        for lane in ("real", "shadow"):
            out |= set(a["lanes"].get(lane, {}).get("writes", []))
        for n in a.get("needs", []):
            if n["access"] == "write":
                out |= {s for s in n["scope"] if not s.startswith("table:")}
    return out


def tree_problems(
    mods: dict[str, Doc], dirs: dict[str, Path] | None = None, load=None
) -> list[str]:
    """Rules across every available manifest (selected or not).  With ``dirs`` (module id ->
    directory) and ``load``, names held in contributed files (MCP ids, det ids, units, rows) are
    compared too."""
    out: list[str] = []
    owners: dict[str, set[str]] = {}
    versions: dict[str, set[str]] = {}
    for m in mods.values():
        for i in m.get("interfaces", []):
            owners.setdefault(i["id"], set()).add(m["id"])
            versions.setdefault(i["id"], set()).add(i["version"])
    out += [
        f"interface {k}: defined by {sorted(v)}, one owner per id (every version)"
        for k, v in owners.items()
        if len(v) > 1
    ]
    # per id, every version: an id is a gate when any version says so, and marked only when all do
    all_defs = [i for m in mods.values() for i in m.get("interfaces", [])]
    gate_defs = {i["id"] for i in all_defs if i.get("gate") is True}
    unmarked = {i["id"] for i in all_defs if i.get("gate") is not True}
    out += [
        f"interface {k}: gate: true on some versions only; every version of a gate says it"
        for k in sorted(gate_defs & unmarked)
    ]
    for m in mods.values():  # gate ownership across manifests (per id, every version)
        for iid in sorted(_gated_interfaces(m)):
            others = sorted(owners.get(iid, set()) - {m["id"]})
            if others:
                out.append(f"{m['id']}: gates on interface {iid}, which {others} defines")
            elif iid in owners and iid in unmarked:
                out.append(
                    f"{m['id']}: gates on interface {iid}, whose definition lacks gate: true"
                )
        for i in m.get("provides", {}).get("interfaces", []):
            if i["interface"] in gate_defs and m["id"] in owners.get(i["interface"], set()):
                out.append(f"{m['id']}: provides interface {i['interface']}, a gate it owns")
    for m in mods.values():
        used = [(i["interface"], i["version"]) for i in m.get("provides", {}).get("interfaces", [])]
        used += [
            (r["interface"], r["version"])
            for r in m["requires"].get("interfaces", [])
            + m.get("prefers", {}).get("interfaces", [])
        ]
        out += [
            f"{m['id']}: interface {k[0]} {k[1]} has no owner"
            for k in used
            if k[1] not in versions.get(k[0], set())
        ]
    ids = set(mods)
    seen: dict[tuple[str, str], str] = {}
    for m in mods.values():
        d = (dirs or {}).get(m["id"])
        try:
            names = _bound_names(m, d, load if d else None)
        except Exception as exc:
            out.append(f"{m['id']}: a contributed file is unreadable ({exc.__class__.__name__})")
            names = _bound_names(m, None, None)
        names += [("prefix", f"{x['prefix']}", "") for x in m.get("data", []) if "prefix" in x]
        for kind, n, sep in names:
            if sep:
                own = _owner(n, ids, sep)
                if own and own != m["id"]:
                    out.append(f"{kind} {n}: named under module {own}, not {m['id']}")
            if (kind, n) in seen and seen[(kind, n)] != m["id"]:
                out.append(f"{kind} {n}: claimed by {seen[(kind, n)]} and {m['id']}")
            seen.setdefault((kind, n), m["id"])
    prefixes = [
        (d["prefix"], m["id"]) for m in mods.values() for d in m.get("data", []) if "prefix" in d
    ]
    for a, ma in prefixes:
        for b, mb in prefixes:
            if ma != mb and a != b and b.startswith(a):
                out.append(f"prefix {a} ({ma}) contains {b} ({mb})")
    writes = [(p, m["id"]) for m in mods.values() for p in sorted(_write_prefixes(m))]
    for a, ma in writes:
        for b, mb in writes:
            if ma < mb and (a.startswith(b) or b.startswith(a)):
                out.append(f"write prefix {a} ({ma}) overlaps {b} ({mb})")
    return out


def reaches(m: Doc, cap: str) -> bool:
    caps = [r["cap"] for r in m["requires"].get("capabilities", [])]
    for p in m.get("prefers", {}).get("capabilities", []):
        caps += [p["cap"], p["fallback"].get("to", "")]
    return cap in caps


def selected(site: Doc, mods: dict[str, Doc]) -> dict[str, Doc]:
    """Every module a site runs: its providers, its features and every core module."""
    names = {c["provider"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    names |= set(site.get("features", {}))
    names |= {n for n, m in mods.items() if m["kind"] == "core"}
    missing = sorted(n for n in names if n not in mods)
    if missing:
        raise KeyError(f"selected modules without a manifest: {missing}")
    return {n: mods[n] for n in sorted(names)}


def chosen(site: Doc) -> dict[str, list[Doc]]:
    return {"cap:" + s: c for s, c in site["slots"].items() if isinstance(c, list)}


def incumbents(site: Doc) -> dict[str, Doc]:
    """The slots the site serves outside modules (``incumbents``), slot -> ``{service, why}``: a
    core role or a lab's existing service, named by its registry row.  Never a provider, an
    instance or an egress target; :func:`incumbent_problems` checks each one."""
    got = site.get("incumbents")
    return dict(got) if isinstance(got, dict) else {}


def incumbent_problems(
    site: Doc,
    slots: Mapping[str, Doc],
    registry: Mapping[str, str] | None,
    non_primary: Collection[str] = frozenset(),
) -> list[str]:
    """Each incumbent names a slot of the slot registry that ``slots`` does not also answer (a
    provider, ``none`` or ``pass-through``: one answer per slot), and a row of the core registry
    (``registry``: row name -> capability, ``cap:`` optional) whose capability is that slot and
    which is its capability's primary (``non_primary``: the eval, retiring and legacy rows, which
    serve no consumer, ADR-0039).  Without a registry (``None``) every incumbent is a problem: it
    is never taken on trust."""
    out: list[str] = []
    for slot, inc in sorted(incumbents(site).items()):
        where = f"incumbents.{slot}"
        svc = inc.get("service") if isinstance(inc, dict) else None
        if slot not in slots:
            out.append(f"{where}: no such slot in the slot registry")
        how = site.get("slots", {}).get(slot)
        if how is not None:
            what = "a module provider" if isinstance(how, list) else f"{how}"
            out.append(
                f"{where}: the slot is also selected under slots ({what}): one answer per slot"
            )
        if not isinstance(svc, str):
            continue  # the schema reports it
        if registry is None:
            out.append(f"{where}: service {svc} cannot be checked: no core registry was read")
        elif svc not in registry:
            out.append(f"{where}: service {svc} is not a row of the core registry")
        elif str(registry[svc]).removeprefix("cap:") != slot:
            out.append(
                f"{where}: service {svc} provides {str(registry[svc]).removeprefix('cap:')}, "
                f"not {slot}"
            )
        elif svc in non_primary:
            out.append(
                f"{where}: service {svc} is not its capability's primary (an eval, retiring or "
                "legacy row serves no consumer)"
            )
    return out


def planned(site: Doc) -> dict[str, Doc]:
    """The required core slots the site does not serve yet (``planned``), slot -> ``{why,
    review_by}``: a staged lab's honest "not built".  A planned slot is **not served**: it
    satisfies no requirement and is never a provider, an instance, an egress target or an
    upstream; :func:`planned_problems` checks each one and :func:`planned_warnings` says what
    each stands for."""
    got = site.get("planned")
    return dict(got) if isinstance(got, dict) else {}


def _plan_date(raw: Any) -> dt.date | None:
    """A ``review_by`` as a calendar date, or None (the schema holds it to YYYY-MM-DD; a date
    that does not exist, 2027-02-30, passes the pattern and is refused here)."""
    try:
        return dt.date.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


def planned_problems(site: Doc, slots: Mapping[str, Doc], on: dt.date | None = None) -> list[str]:
    """Each planned slot is a required core slot of the slot registry (an optional slot is simply
    left out), answered nowhere else (not under ``slots``, not an incumbent: one answer per
    slot), with a ``review_by`` that is a real date.  With ``on`` (the date a deploy is judged
    on, :func:`homelabnext.registry.standing.today`), a ``review_by`` before it is a problem: an
    expired plan never rots silently.  Without ``on`` no date is read, so the check stays a pure
    function of its files."""
    out: list[str] = []
    inc = incumbents(site)
    for slot, plan in sorted(planned(site).items()):
        where = f"planned.{slot}"
        if slot not in slots:
            out.append(f"{where}: no such slot in the slot registry")
        elif not slots[slot].get("required_in_core"):
            out.append(
                f"{where}: not a required core slot (only a required core slot may be planned; "
                "an optional slot the site does not select is left out)"
            )
        how = site.get("slots", {}).get(slot)
        if how is not None:
            what = "a module provider" if isinstance(how, list) else f"{how}"
            out.append(
                f"{where}: the slot is also selected under slots ({what}): one answer per slot"
            )
        if slot in inc:
            out.append(f"{where}: the slot is also an incumbent: one answer per slot")
        raw = plan.get("review_by") if isinstance(plan, dict) else None
        if raw is None:
            continue  # the schema reports it
        review = _plan_date(raw)
        if review is None:
            out.append(f"{where}: review_by {raw!r} is not a date")
        elif on is not None and review < on:
            out.append(
                f"{where}: review_by {review} has passed ({on}): serve the slot (a provider or "
                "an incumbent) or review the plan and set a new date"
            )
    return out


def planned_warnings(site: Doc, slots: Mapping[str, Doc]) -> list[str]:
    """One warning per planned slot that is a required core slot of ``slots`` (any other is a
    problem, :func:`planned_problems`, and so is one also answered under ``slots`` or
    ``incumbents``), with what will serve it and when the plan is next
    reviewed: the "a required core slot has no provider" a staged lab owes, said, not refused."""
    out = []
    elsewhere = set(site.get("slots", {})) | set(incumbents(site))
    for slot, plan in sorted(planned(site).items()):
        if slot in elsewhere:
            continue  # answered twice: a problem, never also a warning
        if isinstance(plan, dict) and slots.get(slot, {}).get("required_in_core"):
            out.append(
                f"{slot}: a required core slot has no provider yet (planned: {plan.get('why')}; "
                f"review by {plan.get('review_by')})"
            )
    return out


def lab_namespace_problems(site: Doc, mods: dict[str, Doc]) -> list[str]:
    """The selection's ``lab_table_namespaces`` (the lake namespaces that are the lab's own): a
    namespace listed twice, the core's (:data:`homelabnext.lake.tables.CORE_NAMESPACE`) or a
    module id's (the id with ``-`` read as ``_``, any module in ``mods``) is refused: listing one
    would let a table there pass as the lab's, never judged as the module's or the core's."""
    from homelabnext.lake.tables import CORE_NAMESPACE

    out: list[str] = []
    seen: set[str] = set()
    owners = {us(mid): mid for mid in mods}
    for entry in site.get("lab_table_namespaces") or []:
        ns = entry.get("namespace") if isinstance(entry, dict) else None
        if not isinstance(ns, str):
            continue  # the schema reports it
        where = f"lab_table_namespaces: {ns}"
        if ns in seen:
            out.append(f"{where} is listed twice")
        seen.add(ns)
        if ns == CORE_NAMESPACE:
            out.append(f"{where} is the core's namespace, never the lab's")
        elif ns in owners:
            out.append(f"{where} is module {owners[ns]}'s namespace, never the lab's")
    return out


def site_problems(
    site: Doc,
    mods: dict[str, Doc],
    slots: dict[str, Doc],
    *,
    rows: dict[str, dict[str, Doc]],
    units: dict[str, set[str]],
    privileged_units: dict[str, set[str]],
    roles: dict[str, Doc],
    known: dict[str, Doc] | None = None,
    registry: Mapping[str, str] | None = None,
    non_primary: Collection[str] = frozenset(),
    today: dt.date | None = None,
    own: Collection[str] = frozenset(),
) -> list[str]:
    """Rules a site's selection must meet.  ``rows`` (module id -> its contributed service rows):
    public routes need grants.public_routes, upstreams follow the fallback, and an upstream that
    reaches the broker, idp or remote-admin (directly, through a fallback or through an
    instance) needs grants.upstreams.  ``units`` (module id -> its unit names) and
    ``privileged_units`` (the ones that run as root or opt out of hardening): such a unit needs
    grants.units.  ``roles`` (the model role table's ``roles``): a module that requires a role
    whose prompts can leave the lab needs grants.cloud_models.  All four are required, so no rule
    is skipped for want of an input (a module with none passes an empty mapping); the loader will
    pass them.  ``known`` is every module the tree holds, those that failed validation included
    (default ``mods``): a lab namespace may name none of them.  ``registry`` (the core registry's
    row name -> capability) and ``non_primary`` (its eval, retiring and legacy rows) judge the
    incumbents (:func:`incumbent_problems`); without a registry every incumbent is a problem.  An
    incumbent counts as selected for a required core slot, a requirement (an ``instance`` is then
    the incumbent's row), a preference's fallback, a dataset's slot and a row's upstream; it is
    never an instance, a provider or an egress target.  A **planned** slot (:func:`planned`) is
    not served: a required core slot it names owes no provider (:func:`planned_warnings` says
    so), but it satisfies nothing; ``today`` (a deploy's date) refuses one whose review has
    passed (:func:`planned_problems`).  ``own`` names the
    site's own modules (:func:`homelabnext.modules.claims.selection`).
    """
    # first: a selected module that failed validation stops the rest, not this
    out = lab_namespace_problems(site, mods if known is None else known)
    try:
        sel = selected(site, mods)
    except KeyError as exc:
        return [*out, str(exc)]
    ch = chosen(site)
    inc = incumbents(site)
    plans = planned(site)
    #: every slot the site serves, by a module provider or an incumbent (never a planned one)
    served = set(ch) | {"cap:" + s for s in inc}
    grants = site.get("grants", {})
    out += incumbent_problems(site, slots, registry, non_primary)
    out += planned_problems(site, slots, today)
    out += _binding_problems(site, mods, sel)
    out += _grant_problems(grants, sel, rows, units, privileged_units, roles, ch, slots, served)
    out += role_ceiling_problems(roles)
    out += _config_problems(site, sel, grants)
    out += _live_publish_problems(site, sel, served)
    out += scope_problems(site)
    out += tlp_reader_problems(site, sel)
    for m in sel.values():
        for need in m["requires"].get("scope", []):
            try:
                scope_networks(site, m, need["part"])
            except ScopeMissing:
                out.append(
                    f"{m['id']}: requires scope.{need['part']}, which the site leaves missing, "
                    "empty or unusable (its reader fails closed)"
                )
    authority = {s for s, d in slots.items() if d.get("privileged")} | set(AUTHORITY_SLOTS)
    authority |= {c["instance"] for cap, cs in ch.items() if cap[4:] in authority for c in cs}
    #: registry services an egress svc: target can name: every selected slot, every instance, and
    #: the rows of the selected feature and core modules
    services = {cap[4:] for cap in ch} | {c["instance"] for cs in ch.values() for c in cs}
    services |= {
        n for mid, rs in rows.items() if mid in sel and sel[mid]["kind"] != "provider" for n in rs
    }  # a provider's rows are reached by their slot or instance (the egress generator's rule)
    for slot, d in slots.items():
        if d.get("required_in_core") and "cap:" + slot not in served and slot not in plans:
            out.append(f"{slot}: a required core slot has no provider")
    for cap, cs in ch.items():
        insts = [c["instance"] for c in cs]
        if len(insts) != len(set(insts)):
            out.append(f"{cap}: an instance is selected twice")
        for c in cs:
            if cap.removeprefix("cap:") not in sel[c["provider"]].get("provides", {}).get(
                "slots", {}
            ):
                out.append(f"{cap}: {c['provider']} does not fill it")
    empty = {"cap:" + s: v for s, v in site["slots"].items() if not isinstance(v, list)}
    for cap, how in empty.items():
        if how == "pass-through":
            out += _pass_through_problems(cap, ch, sel, slots, set(inc), set(plans))
    version_problems, _, absent = claims.selection(site, sel, own=own)
    out += version_problems
    for m in sel.values():
        for r in m["requires"].get("capabilities", []):
            if r["cap"] not in served and r["cap"][4:] in plans:
                out.append(
                    f"{m['id']}: requires {r['cap']}, which the site plans but does not serve "
                    "yet (a planned slot satisfies no requirement)"
                )
            elif r["cap"] not in served:
                out.append(f"{m['id']}: requires {r['cap']}, which the site does not select")
            elif r["cap"] not in ch:  # an incumbent: an instance is its registry row
                svc = inc[r["cap"][4:]].get("service")
                if r.get("instance") and r["instance"] != svc:
                    out.append(
                        f"{m['id']}: requires instance {r['instance']} of {r['cap']}, which is "
                        f"served outside modules by {svc}"
                    )
            elif r.get("instance") and r["instance"] not in {c["instance"] for c in ch[r["cap"]]}:
                out.append(f"{m['id']}: requires instance {r['instance']} of {r['cap']}")
        for p in m.get("prefers", {}).get("capabilities", []):
            to = p["fallback"].get("to")
            if p["cap"] not in served and to and to not in served:
                out.append(
                    f"{m['id']}: falls back from {p['cap']} to {to}, which is not selected either"
                )
        for ds in m.get("data", []):
            via = ds.get("via", {}).get("cap")
            if via and via not in served:
                pref = next(
                    (p for p in m.get("prefers", {}).get("capabilities", []) if p["cap"] == via),
                    None,
                )
                moved = pref and pref["fallback"].get("to") in served
                over = pref and any(
                    x["dataset"] == ds["id"] for x in pref["fallback"].get("data", [])
                )
                if not (moved and over):
                    out.append(
                        f"{m['id']}: dataset {ds['id']} lives in {via}, unselected, with no fallback data"
                    )
        if reaches(m, STATIC_HOSTING) and m["id"] not in grants.get("publish", []):
            out.append(f"{m['id']}: reaches {STATIC_HOSTING} without the overlay's publish grant")
        granted = grants.get("egress", {}).get(m["id"], {})
        if not isinstance(
            granted, dict
        ):  # the 1-role-list shape: refused by the schema, no grant here
            out.append(f"grants.egress.{m['id']}: names {{<role>: [targets]}}, not a list of roles")
            granted = {}
        for e in _egress(m):
            for t in e["to"]:
                needs = t == "internet" or t.removeprefix("svc:") in authority
                # an optional entry is a per-site option: allowed when granted, never owed
                if needs and not e.get("optional") and t not in granted.get(e["host"], []):
                    out.append(f"{m['id']}: host {e['host']} egresses to {t} without a grant")
                # an optional target the site does not grant opens nothing, so it need not exist there
                ungranted = e.get("optional") and t not in granted.get(e["host"], [])
                if t.startswith("svc:") and not ungranted and not _is_service(t[4:], services):
                    out.append(f"{m['id']}: host {e['host']} egresses to {t}, which is no service")
        for role, h in _hosts(m).items():
            if h["kind"] == "external" and "external" not in granted.get(role, []):
                out.append(
                    f"{m['id']}: host role {role} is external (outside the lab) without an egress grant"
                )
            if (
                h.get("exposure") == "internet-facing"
                and h["kind"] != "external"
                and role not in grants.get("internet_facing", {}).get(m["id"], [])
            ):
                out.append(
                    f"{m['id']}: host role {role} is internet-facing inside the lab without grants.internet_facing"
                )
        for name, row in rows.get(m["id"], {}).items():
            if row.get("public_hostname") and name not in grants.get("public_routes", {}).get(
                m["id"], []
            ):
                out.append(f"{m['id']}: service {name} is public without grants.public_routes")
            usable = served - {"cap:" + s for s in absent.get(m["id"], ())}
            out += _upstream_problems(m, name, row, ch, slots, grants, usable)
        for u in sorted(privileged_units.get(m["id"], set())):
            if u not in grants.get("units", {}).get(m["id"], []):
                out.append(
                    f"{m['id']}: unit {u} runs as root or opts out of hardening without grants.units"
                )
        for sc_ in m.get("contributes", {}).get("shared_config", []):
            t = sc_["target"]
            if t in PRIVILEGED_SHARED_CONFIG and t not in grants.get("shared_config", {}).get(
                m["id"], []
            ):
                out.append(f"{m['id']}: shared_config {t} without grants.shared_config")
        cloud = cloud_roles(roles)
        for r in m["requires"].get("model_roles", []):
            if r["role"] in cloud and r["role"] not in grants.get("cloud_models", {}).get(
                m["id"], []
            ):
                out.append(
                    f"{m['id']}: requires {r['role']}, whose prompts can leave the lab (a "
                    "binding marked leaves_lab), without grants.cloud_models"
                )
        for a in _agents(m):
            bind = site.get(SECTION[m["kind"]], {}).get(m["id"], {})
            lanes = bind.get("agents", {}).get(a["key"], {}).get("lanes", {})
            want = {k for k in ("real", "shadow") if k in a["lanes"]}
            if set(lanes) != want:
                out.append(f"{a['key']}: each lane is bound to exactly one orchestration instance")
            orch = {c["instance"] for c in ch.get("cap:orchestration", [])}
            out += [
                f"{a['key']}: lane {k} bound to unselected instance {v}"
                for k, v in lanes.items()
                if v not in orch
            ]
    readable = {
        c["secret"]
        for m in sel.values()
        for c in m.get("credentials", [])
        if c["holder"] == "granted"
    }
    for reader, names in grants.get("secrets", {}).items():
        for n in names:
            owner = n.removeprefix("secret:").split("/", 1)[0]
            if n not in readable and owner != reader:
                out.append(f"grants.secrets: {reader} may not read {n} (not a granted credential)")
    out += _interface_problems(sel, mods)
    out += placement_problems(site, sel)
    return out


def _is_service(name: str, services: set[str]) -> bool:
    """A registry service the site has: a selected slot or instance, or a selected feature or
    core module's row (``svc:secret`` for ``svc:secrets`` is refused)."""
    return name in services


def _grant_problems(
    grants: Doc,
    sel: dict[str, Doc],
    rows: dict[str, dict[str, Doc]],
    units: dict[str, set[str]],
    privileged: dict[str, set[str]],
    model_roles: dict[str, Doc],
    ch: dict[str, list[Doc]],
    slots: dict[str, Doc],
    served: set[str] | None = None,
) -> list[str]:
    """Every grant names a selected module and only what that module uses: an egress target its
    entry lists (or external for an external role), an internet-facing role inside the lab, a
    public row (with ``rows``), static hosting it reaches, a granted credential of a selected
    module.  A grant waiting for a role, row or target to appear would switch it on with a
    module upgrade or a placement line nobody reads as a grant."""
    out: list[str] = []

    def stale(where: str, why: str) -> None:
        out.append(f"grants.{where}: {why}; remove the grant")

    for kind in (
        "egress",
        "internet_facing",
        "public_routes",
        "secrets",
        "units",
        "shared_config",
        "upstreams",
        "cloud_models",
    ):
        for mid in grants.get(kind, {}):
            if mid not in sel:
                stale(f"{kind}.{mid}", "the module is not selected")
    for mid, roles in grants.get("egress", {}).items():
        m = sel.get(mid)
        if m is None or not isinstance(roles, dict):
            continue  # unselected (above) or the old list shape (site_problems reports it)
        hosts = _hosts(m)
        for role, targets in roles.items():
            if role not in hosts:
                stale(f"egress.{mid}.{role}", "not one of the module's host roles")
                continue
            used = {t for e in _egress(m) if e["host"] == role for t in e["to"]}
            if hosts[role]["kind"] == "external":
                used.add("external")
            for t in targets:
                if t not in used:
                    stale(f"egress.{mid}.{role}", f"{t} is granted but not used")
    for mid, roles in grants.get("internet_facing", {}).items():
        hosts = _hosts(sel[mid]) if mid in sel else None
        for role in roles if hosts is not None else []:
            h = hosts.get(role)
            if h is None:
                stale(f"internet_facing.{mid}.{role}", "not one of the module's host roles")
            elif h.get("exposure") != "internet-facing" or h["kind"] == "external":
                stale(
                    f"internet_facing.{mid}.{role}",
                    "the role is not an internet-facing role inside the lab",
                )
    for mid, names in grants.get("public_routes", {}).items():
        if mid not in sel:
            continue
        mine = rows.get(mid, {})
        for n in names:
            if n not in mine:
                stale(f"public_routes.{mid}.{n}", "not one of the module's service rows")
            elif not mine[n].get("public_hostname"):
                stale(f"public_routes.{mid}.{n}", "the row has no public_hostname")
    for mid in grants.get("publish", []):
        if mid not in sel:
            stale(f"publish.{mid}", "the module is not selected")
        elif not reaches(sel[mid], STATIC_HOSTING):
            stale(f"publish.{mid}", f"the module does not reach {STATIC_HOSTING}")
    owners = {c["secret"]: m["id"] for m in sel.values() for c in m.get("credentials", [])}
    for mid, names in grants.get("secrets", {}).items():
        for n in names if mid in sel else []:
            if n.startswith(f"secret:{mid}/"):
                stale(f"secrets.{mid}", f"{n} is the module's own secret, which needs no grant")
            elif n not in owners:
                stale(f"secrets.{mid}", f"{n} is no selected module's credential")
    for mid, names in grants.get("units", {}).items():
        if mid in sel:
            for n in names:
                if n not in units.get(mid, set()):
                    stale(f"units.{mid}.{n}", "not one of the module's units")
                elif n not in privileged.get(mid, set()):
                    stale(
                        f"units.{mid}.{n}",
                        "the unit neither runs as root nor opts out of hardening",
                    )
    for mid, targets in grants.get("shared_config", {}).items():
        if mid in sel:
            declared = {
                x["target"] for x in sel[mid].get("contributes", {}).get("shared_config", [])
            }
            for t in targets:
                if t not in declared:
                    stale(f"shared_config.{mid}", f"the module declares no shared_config for {t}")
    for mid, caps in grants.get("upstreams", {}).items():
        if mid not in sel:
            continue
        # what the rows reach as traffic goes (through a fallback, through an instance)
        used = {
            "cap:" + a
            for row in rows.get(mid, {}).values()
            for u in row.get("upstreams", [])
            for a in _resolved_upstream(sel[mid], u, ch, slots, served) & set(GRANTED_UPSTREAMS)
        }
        for c in caps:
            if c not in used:
                stale(f"upstreams.{mid}", f"no service row of the module reaches {c[4:]}")
    for mid, wanted in grants.get("cloud_models", {}).items():
        if mid not in sel:
            continue
        required = {r["role"] for r in sel[mid]["requires"].get("model_roles", [])}
        cloud = cloud_roles(model_roles)
        for r in wanted:
            if r not in required:
                stale(f"cloud_models.{mid}", f"the module does not require {r}")
            elif r not in cloud:
                stale(f"cloud_models.{mid}", f"{r} has no binding that leaves the lab")
    return out


def _binding_problems(site: Doc, mods: dict[str, Doc], sel: dict[str, Doc]) -> list[str]:
    """Each features/core/providers entry names a selected module of that kind, and binds only
    agents the module contributes."""
    out = []
    for kind, sec in SECTION.items():
        for mid, b in site.get(sec, {}).items():
            m = sel.get(mid) or mods.get(mid)
            if m is None:
                out.append(f"{sec}.{mid}: no such module")
                continue
            if m["kind"] != kind:
                out.append(f"{sec}.{mid}: a {m['kind']} module is bound under {SECTION[m['kind']]}")
            if mid not in sel:
                out.append(f"{sec}.{mid}: the module is not selected")
            keys = {a["key"] for a in _agents(m)}
            for k in sorted(set(b.get("agents", {})) - keys):
                out.append(f"{sec}.{mid}.agents.{k}: the module contributes no such agent")
    return out


#: the config keys of a publication's TLP (ADR-0033 decision 9): ``tlp_allowed`` above
#: ``clear`` needs ``audience: community`` and a named ``access_control`` beside it
TLP_ALLOWED, AUDIENCE, ACCESS_CONTROL = "tlp_allowed", "audience", "access_control"


#: access controls that name nothing: a placeholder is not a control (compared lower-cased, with
#: spaces, dots, dashes and slashes removed).  A deny-list is the honest limit here: the selection
#: has no record of the community's access control to check the name against
PLACEHOLDER_CONTROLS = frozenset(
    {"", "none", "na", "nil", "null", "no", "x", "xx", "xxx", "tbd", "todo", "fixme", "unknown",
     "public", "open", "anyone", "everyone", "nobody", "noauth", "n", "y", "yes", "true",
     "false", "dash", "placeholder", "changeme", "example"}
)  # fmt: skip


def _placeholder(control: Any) -> bool:
    if not isinstance(control, str):
        return True
    squashed = re.sub(r"[\s./_-]+", "", control).lower()
    return squashed in PLACEHOLDER_CONTROLS or len(re.findall(r"[A-Za-z]", control)) < 3


def _green_problems(where: str, spec: Doc, cfg: Doc) -> list[str]:
    """``green`` is not public (ADR-0033 decision 9): a block whose ``tlp_allowed`` (its value,
    else the manifest's default) is ``green`` must declare the publication's audience as a
    community and name the access control that restricts it (not a placeholder:
    :data:`PLACEHOLDER_CONTROLS`), each by its value or the manifest's default.  Anything above
    ``green`` (``amber``, ``amber+strict``, ``red``, and a value that does not read, which is
    ``red``) is refused outright: no audience or control lets a publication out at that label."""
    if TLP_ALLOWED not in spec:
        return []

    def value(k: str) -> Any:
        return cfg[k] if k in cfg else spec.get(k, {}).get("default")

    label = tlp.read(value(TLP_ALLOWED))
    if label == tlp.Label.CLEAR:
        return []
    if label > tlp.Label.GREEN:
        return [
            f"{where}.config.{TLP_ALLOWED}: {label} is never published (ADR-0033 decision 9): "
            "the most a publication may carry is green, for a named community"
        ]
    audience, control = value(AUDIENCE), value(ACCESS_CONTROL)
    missing = []
    if audience != "community":
        missing.append(f"{AUDIENCE}: community (not {audience!r})")
    if _placeholder(control):
        missing.append(f"{ACCESS_CONTROL} naming what restricts it to that community")
    if not missing:
        return []
    return [
        f"{where}.config.{TLP_ALLOWED}: {label} is not public (ADR-0033 decision 9): it needs "
        + " and ".join(missing)
    ]


def _live_publish_problems(site: Doc, sel: dict[str, Doc], served: set[str]) -> list[str]:
    """``live`` pushes content through the static-hosting slot; ``stage`` and ``dry-run`` never do
    (no network at all, and reads only), which is why a module may *prefer* the slot rather than
    require it.  A selection whose ``mode`` (its value, else the manifest's default) is ``live``
    must therefore have a provider selected: the loader refuses the combination, so dropping the
    requirement cannot let a lab run live with nowhere to push."""
    out = []
    for sec in SECTION.values():
        for mid, block in site.get(sec, {}).items():
            m = sel.get(mid)
            if m is None or STATIC_HOSTING not in {c["cap"] for c in _caps(m)}:
                continue
            spec = m.get("config", {}).get("mode")
            if spec is None:
                continue
            mode = block.get("config", {}).get("mode", spec.get("default"))
            if mode == "live" and STATIC_HOSTING not in served:
                out.append(
                    f"{sec}.{mid}.config.mode: live pushes through {STATIC_HOSTING}, which the "
                    "site does not select (stage and dry-run need no provider)"
                )
    return out


def _config_problems(site: Doc, sel: dict[str, Doc], grants: Doc) -> list[str]:
    """A selection's config values: declared keys only, no address literal (the scope block is the
    one place for addresses), a secret-typed value is a secret in the module's own namespace
    or one granted to it in grants.secrets (the same rule as a manifest default, so an overlay
    value cannot read another module's secret), and a publication above ``clear`` names its
    community audience and access control (:func:`_green_problems`)."""
    places = [
        (f"{sec}.{mid}", mid, b.get("config", {}))
        for sec in SECTION.values()
        for mid, b in site.get(sec, {}).items()
    ]
    places += [
        (f"slots.{s}.{c['instance']}", c["provider"], c.get("config", {}))
        for s, cs in site["slots"].items()
        if isinstance(cs, list)
        for c in cs
    ]
    out = []
    for where, mid, cfg in places:
        spec = sel.get(mid, {}).get("config", {})
        out += _green_problems(where, spec, cfg)
        for k, v in cfg.items():
            if k not in spec:
                out.append(f"{where}.config.{k}: the module declares no such key")
                continue
            literal = None
            # not scanned: integer, duration_s and boolean keys.  Their value is a number by
            # schema, and any integer of 2**24 or more is also an IPv4 address (a byte count of
            # 170000000 reads as one in 10/8), so scanning them would refuse ordinary sizes; a module
            # that reads an address out of an integer key is a defect in that module
            # (docs/modules.md, "The network scope")
            if spec[k]["type"] not in ("integer", "duration_s", "boolean"):
                text = str(v) if isinstance(v, int) and not isinstance(v, bool) else v
                literal = address_literals(text) if isinstance(text, str) else None
            if literal:
                out.append(
                    f"{where}.config.{k}: an address literal ({literal[0]}): a lab address "
                    "belongs in the selection's scope block, which the module requires; an "
                    "external endpoint (a resolver, an NTP server) is a hostname or a svc: "
                    "reference"
                )
                continue
            secretish = isinstance(v, str) and v.lower().startswith("secret:")
            if spec[k]["type"] != "secret":
                if secretish:
                    out.append(f"{where}.config.{k}: a secret reference in a non-secret key")
                continue
            if not (isinstance(v, str) and v.startswith("secret:")):
                out.append(f"{where}.config.{k}: a secret key's value is a secret name")
            elif not v.startswith(f"secret:{mid}/") and v not in grants.get("secrets", {}).get(
                mid, []
            ):
                out.append(f"{where}.config.{k}: {v} is not {mid}'s own and not granted to it")
    return out


def _fallback_to(m: Doc, slot: str) -> str | None:
    """The ``cap:`` a module falls back to when the site leaves its preferred ``slot`` out."""
    pref = next(
        (p for p in m.get("prefers", {}).get("capabilities", []) if p["cap"] == "cap:" + slot),
        None,
    )
    return pref["fallback"].get("to") if pref else None


def _resolved_upstream(m: Doc, u: str, ch, slots, served=None) -> set[str]:
    """The slots a row's upstream ``u`` reaches on this site, as traffic goes: a selected slot
    itself (``served``, default the slots of ``ch``: an incumbent's slot too); an unselected
    preferred slot, its fallback slot when that is selected; an instance, every slot it fills."""
    served = set(ch) if served is None else served
    if u in slots:
        if "cap:" + u in served:
            return {u}
        to = _fallback_to(m, u)
        return {to[4:]} if to and to in served else set()
    return {cap[4:] for cap, cs in ch.items() for c in cs if c["instance"] == u}


def _upstream_problems(
    m: Doc, name: str, row: Doc, ch, slots, grants: Doc, served=None
) -> list[str]:
    """A row's upstream follows the module's fallback: a preferred slot the site does not select
    resolves to its fallback slot, which must be selected; an instance must be selected.  A
    broker, idp or remote-admin upstream needs grants.upstreams, judged by what the upstream
    reaches as traffic goes (:func:`_resolved_upstream`: the slot, its fallback, an instance)."""
    out = []
    served = set(ch) if served is None else served
    selected_instances = {c["instance"] for cs in ch.values() for c in cs}
    granted = grants.get("upstreams", {}).get(m["id"], [])
    for u in row.get("upstreams", []):
        resolved = _resolved_upstream(m, u, ch, slots, served)
        for authority in sorted(resolved & set(GRANTED_UPSTREAMS)):
            if "cap:" + authority not in granted:
                out.append(
                    f"{m['id']}: service {name} upstream {u} reaches {authority} without "
                    "grants.upstreams"
                )
        if u in slots:
            if "cap:" + u in served:
                continue
            to = _fallback_to(m, u)
            if not (to and to in served):
                out.append(
                    f"{m['id']}: service {name} upstream {u} is not selected, nor a fallback for it"
                )
        elif u not in selected_instances:
            out.append(f"{m['id']}: service {name} upstream {u} is not a selected instance")
    return out


def _pass_through_problems(
    cap, ch, sel, slots, incumbent=frozenset(), planned_=frozenset()
) -> list[str]:
    """``incumbent``: the slots served outside modules, whose formats the selection does not
    declare, so a pass-through next to one is refused with that reason; ``planned_``: the slots
    not served yet, refused with theirs."""
    d = slots.get(cap.removeprefix("cap:"), {})
    if not d.get("pass_through"):
        return [f"{cap}: the slot may not be pass-through"]

    def fmts(stage, side):
        out = []
        for s, desc in slots.items():
            if desc.get("stage") == stage and "cap:" + s in ch:
                f = set()
                for c in ch["cap:" + s]:
                    f |= {
                        x["format"]
                        for x in sel[c["provider"]]["provides"]["slots"][s].get("formats", [])
                    }
                f &= set(desc.get("formats", {}).get(side, []))
                out.append((s, f))
        return out

    up, down = fmts(d["stage"] - 1, "out"), fmts(d["stage"] + 1, "in")
    mine = set(d.get("formats", {}).get("out", []))
    down = [(s, f) for s, f in down if mine & set(slots[s].get("formats", {}).get("in", []))]
    probs = []
    for su, fu in up:
        for sd, _fd in down:
            if not fu & set(slots[sd]["formats"]["in"]):
                probs.append(
                    f"{cap}: pass-through, but {su} out {sorted(fu)} meets nothing {sd} reads"
                )
    if not up:
        inc_up = sorted(
            s for s, desc in slots.items() if desc.get("stage") == d["stage"] - 1 and s in incumbent
        )
        plan_up = sorted(
            s for s, desc in slots.items() if desc.get("stage") == d["stage"] - 1 and s in planned_
        )
        if inc_up:
            probs.append(
                f"{cap}: pass-through, but its upstream stage {', '.join(inc_up)} is an "
                "incumbent, whose formats the selection does not declare"
            )
        elif plan_up:
            probs.append(
                f"{cap}: pass-through, but its upstream stage {', '.join(plan_up)} is planned, "
                "not served yet"
            )
        else:
            probs.append(f"{cap}: pass-through with no upstream stage selected")
    return probs


def _interface_problems(sel, mods) -> list[str]:
    out = []
    provided = {
        (i["interface"], i["version"]): m["id"]
        for m in sel.values()
        for i in m.get("provides", {}).get("interfaces", [])
    }
    for m in sel.values():
        for r in m["requires"].get("interfaces", []):
            if (r["interface"], r["version"]) not in provided:
                out.append(
                    f"{m['id']}: requires interface {r['interface']}, which no selected module provides"
                )
        for i in m.get("provides", {}).get("interfaces", []):
            cap, inst = i["via"].get("cap"), i["via"].get("instance")
            req = [r for r in m["requires"].get("capabilities", []) if r["cap"] == cap]
            if cap and not req:
                out.append(
                    f"{m['id']}: interface {i['interface']} is carried on {cap}, which it does not require"
                )
            if inst and req and all(r.get("instance") != inst for r in req):
                out.append(
                    f"{m['id']}: interface {i['interface']} instance {inst} is not the one it requires"
                )
    return out


#: the footprint dimensions a site may raise per placement (a selection entry's ``footprint``):
#: GPU memory and named resources stay the module's own
RAISABLE = ("cpu", "memory_mb", "disk_gb")


def _entries(site):
    """(module, instance, selection path, entry) for every slot choice, feature and core entry."""
    for slot, cs in site["slots"].items():
        for c in cs if isinstance(cs, list) else []:
            yield c["provider"], c["instance"], f"slots.{slot}", c
    for sec in ("features", "core"):
        for name, f in site.get(sec, {}).items():
            yield name, None, f"{sec}.{name}", f


def _raises(site) -> dict[tuple, list[tuple[str, Doc]]]:
    """(module, instance, host role) -> [(selection path, raised footprint)], in file order."""
    out: dict[tuple, list[tuple[str, Doc]]] = {}
    for mod, inst, where, e in _entries(site):
        for role, fp in (e.get("footprint") or {}).items():
            out.setdefault((mod, inst, role), []).append((where, fp))
    return out


def _number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _raised(h: Doc, fps: list[Doc]) -> Doc:
    """The host role with its footprint raised: each given dimension of :data:`RAISABLE`
    replaces the declared one, never below it (the module's footprint is its minimum, so a
    caller that skipped :func:`raise_problems` still never renders less).  A value that is not
    a number is carried as it is, for the limits renderer to refuse."""
    fp = dict(h["footprint"])
    for raised in fps:
        for dim in RAISABLE:
            if dim not in raised:
                continue
            v, own = raised[dim], h["footprint"].get(dim)
            if _number(v) and _number(own):
                fp[dim] = max(fp[dim], v) if _number(fp[dim]) else fp[dim]
            else:
                fp[dim] = v
    return {**h, "footprint": fp}


def _placed(site, sel):
    """(module, instance, host role, host role as placed, site host) for everything placed: the
    module's declared host role itself, or a copy whose footprint the selection raised."""
    rows = []
    for mod, inst, _where, e in _entries(site):
        for role, host in e.get("placement", {}).items():
            rows.append((mod, inst, role, host))
    raises = _raises(site)
    out = []
    for mod, inst, role, host in sorted(set(rows), key=str):
        h = next((x for x in sel[mod]["requires"].get("hosts", []) if x["role"] == role), None)
        if h is not None and (mod, inst, role) in raises:
            h = _raised(h, [fp for _, fp in raises[(mod, inst, role)]])
        out.append((mod, inst, role, h, host))
    return out


def raise_problems(site: Doc, sel: dict[str, Doc]) -> list[str]:
    """A selection's raised footprints: each names a host role its module places for that
    instance, is never below the module's own footprint (its minimum), and one placement is not
    raised twice to different values.  Whether the raised footprint fits the guest and the
    host's sum is :func:`footprint_problems`' and the guest rules' (they read :func:`_placed`)."""
    out = []
    placed = {(m, i, r) for m, i, r, _, _ in _placed(site, sel)}
    for (mod, inst, role), given in sorted(_raises(site).items(), key=str):
        if mod not in sel:
            continue  # an unselected module is reported where it is named
        who = f"{mod} ({inst})" if inst else mod
        h = next((x for x in sel[mod]["requires"].get("hosts", []) if x["role"] == role), None)
        if h is None or (mod, inst, role) not in placed:
            out += [f"{w}: {who}: footprint names {role}, not a placed host role" for w, _ in given]
            continue
        if len({tuple(sorted(fp.items())) for _, fp in given}) > 1:
            out.append(f"{who}/{role}: footprint raised twice, differently")
        for where, fp in given:
            for dim in RAISABLE:
                v, own = fp.get(dim), h["footprint"].get(dim)
                if _number(v) and _number(own) and v < own:
                    out.append(
                        f"{where}: {who}/{role}: footprint {dim} {v:g} is below the module's own "
                        f"{own:g}, its minimum"
                    )
    return out


def placement_problems(site: Doc, sel: dict[str, Doc]) -> list[str]:
    out = []
    placed = _placed(site, sel)
    for mod, _inst, role, h, host in placed:
        if h is None:
            out.append(f"{mod}: placement names {role}, not one of its host roles")
            continue
        sh = site["hosts"].get(host)
        if sh is None:
            out.append(f"{mod}: placed on unknown host {host}")
            continue
        if "capacity" not in sh:
            continue  # a guest reference that did not resolve (guest_hosts.resolve reports it)
        if (h["kind"] == "external") != (sh["kind"] == "external"):
            out.append(
                f"{mod}/{role}: an external role lands only on an external host, and only it does"
            )
        if (h.get("exposure", "internal") == "isolated") != bool(sh.get("isolated")):
            out.append(
                f"{mod}/{role}: an isolated role lands only on an isolated host, and only it does"
            )
    want = {}
    for cs in site["slots"].values():
        for c in cs if isinstance(cs, list) else []:
            want[(c["provider"], c["instance"])] = {
                x["role"] for x in sel[c["provider"]]["requires"].get("hosts", [])
            }
    for name, m in sel.items():
        if m["kind"] != "provider":  # features and every core module, selected or not by name
            want[(name, None)] = {x["role"] for x in m["requires"].get("hosts", [])}
    got: dict[tuple, set] = {}
    for mod, inst, role, _, _ in placed:
        got.setdefault((mod, inst), set()).add(role)
    for k, roles in want.items():
        if roles and got.get(k, set()) != roles:
            out.append(
                f"{k[0]} ({k[1] or sel[k[0]]['kind']}): every host role is placed exactly once"
            )
    return out + raise_problems(site, sel) + footprint_problems(site, placed)


def footprint_problems(site: Doc, placed) -> list[str]:
    """Every footprint on a host, times its role's count, summed over cpu, memory, disk and GPU
    memory, fits the host's capacity less its headroom.  Every resource claim names a kind the
    host has; an exclusive claim takes one named resource to itself, and the shared claims of
    that kind need one left over."""
    out = []
    use: dict[str, dict[str, float]] = {}
    claims: dict[str, dict[str, list[bool]]] = {}
    for _, _, _, h, host in placed:
        if h is None or "capacity" not in site["hosts"].get(host, {}):
            continue  # an unknown host, or a guest reference that did not resolve
        fp, n = h["footprint"], h.get("count", 1)
        u = use.setdefault(host, {})
        for dim in ("cpu", "memory_mb", "disk_gb", "gpu_memory_mb"):
            u[dim] = u.get(dim, 0) + n * fp.get(dim, 0)
        for r in fp.get("resources", []):
            claims.setdefault(host, {}).setdefault(r["kind"], []).extend([r["exclusive"]] * n)
    for host, u in use.items():
        sh = site["hosts"][host]
        cap = dict(sh["capacity"])
        cap["memory_mb"] -= sh.get("headroom", {}).get("memory_mb", 0)
        # a host that references a guest: name the guest whose capacity it is
        at = f"{host} ({sh['guest']})" if "guest" in sh else host
        for dim, v in u.items():
            if dim == "gpu_memory_mb" and "guest" in sh:
                continue  # a guest record has no GPU memory yet (guest_hosts.placement_problems)
            if v > cap.get(dim, 0):
                out.append(f"{at}: {dim} {v} exceeds {cap.get(dim, 0)}")
        have = [r["kind"] for r in sh.get("resources", [])]
        for kind, cl in claims.get(host, {}).items():
            n, shared, named = cl.count(True), cl.count(False), have.count(kind)
            if not named:
                out.append(f"{at}: no {kind} named, {len(cl)} claim(s) on one")
            elif n > named:
                out.append(f"{at}: {n} exclusive {kind} wanted, {named} named")
            elif shared and n >= named:
                out.append(
                    f"{at}: {shared} shared {kind} claim(s), but every {kind} is held exclusively"
                )
    return out


def dependants(slot: str, mods: dict[str, Doc], site: Doc | None = None) -> dict[str, str]:
    """Who a swap of ``slot`` must re-check: module id -> requires | prefers (the core included)."""
    out = {}
    for m in mods.values():
        if site is not None and m["id"] not in selected(site, mods):
            continue
        if any(r["cap"] == slot for r in m["requires"].get("capabilities", [])):
            out[m["id"]] = "requires"
        elif any(p["cap"] == slot for p in m.get("prefers", {}).get("capabilities", [])):
            out[m["id"]] = "prefers"
    return out


def dataset_label(ds: dict[str, Any]) -> tuple[tlp.Label, bool]:
    """A dataset's declared TLP label and whether its items' own labels are honoured when looser
    (ADR-0033 decision 3): ``red`` and never honoured when it declares none (decision 2), since
    ``honour_item_labels`` applies only beside a declaration. The schema has already held ``tlp``
    to a canonical label; :func:`homelabnext.tlp.parse` still refuses anything else.
    """
    if "tlp" not in ds:
        return tlp.Label.RED, False
    return tlp.parse(ds["tlp"]), ds.get("honour_item_labels") is True


#: the slot whose consumers read the lake (ADR-0033 decision 6)
LAKE_QUERY = "cap:lake-query"


def lake_readers(sel: dict[str, Doc]) -> dict[str, str]:
    """Every lake reader the selected modules hold, reader id -> what it is: each module that
    requires or prefers ``cap:lake-query`` (``module:<id>``) and each of its agents that needs it
    (``profile:<id>``)."""
    out: dict[str, str] = {}
    for mid, doc in sel.items():
        if any(c.get("cap") == LAKE_QUERY for c in _caps(doc)):
            out[f"module:{mid}"] = f"module {mid}"
        for agent in doc.get("contributes", {}).get("agents", []) or []:
            if any(n.get("cap") == LAKE_QUERY for n in agent.get("needs", []) or []):
                profile = agent.get("profile") or f"profile:{agent.get('key')}"
                out[str(profile)] = f"{mid}'s agent {agent.get('key')}"
    return out


def tlp_reader_problems(site: Doc, sel: dict[str, Doc]) -> list[str]:
    """The selection's ``tlp_readers`` (ADR-0033 decision 6): a reader listed twice, a label that
    is not canonical, a writer below red, a table-scoped ``writes`` on a reader that is not an
    analyzer (ADR-0036), and, when the list is declared, a lake reader of the
    selected modules it leaves out (that reader would read nothing)."""
    if "tlp_readers" not in site:
        return []
    out: list[str] = []
    if not isinstance(site.get("lake_catalog"), str):
        out.append("tlp_readers: lake_catalog names the lake catalog the readers' rules reach")
    seen: set[str] = set()
    for entry in site.get("tlp_readers") or []:
        if not isinstance(entry, dict):
            out.append("tlp_readers: an entry is not a mapping")
            continue
        reader = entry.get("reader")
        if reader in seen:
            out.append(f"tlp_readers: {reader} is listed twice")
        seen.add(reader)
        if entry.get("ceiling") not in tlp.LABELS:
            out.append(f"tlp_readers: {reader}: ceiling {entry.get('ceiling')!r} is not a label")
        elif entry.get("write") is True and entry["ceiling"] != "red":
            out.append(f"tlp_readers: {reader} writes rows, so its ceiling is red")
        if "writes" in entry and not isinstance(entry["writes"], list):
            out.append(f"tlp_readers: {reader}: writes is a list of table names")
        elif "writes" in entry and not str(reader).startswith("analyzer:"):
            out.append(f"tlp_readers: {reader}: only an analyzer: reader has writes (ADR-0036)")
        elif "writes" in entry and entry.get("write") is True:
            out.append(f"tlp_readers: {reader}: writes and write: true together")
        elif "writes" in entry and entry.get("ceiling") == "red":
            out.append(f"tlp_readers: {reader}: writes at a red ceiling (it must read below red)")
        elif "writes" in entry:
            from homelabnext.modules.lake_access import ANALYZER_TABLES

            other = sorted(set(entry["writes"] or ()) - set(ANALYZER_TABLES))
            if other:
                out.append(f"tlp_readers: {reader}: writes {other}: not an analyzer-output table")
    for reader, what in sorted(lake_readers(sel).items()):
        if reader not in seen:
            out.append(
                f"tlp_readers: {reader} ({what}) reads the lake but has no ceiling: "
                "it would read nothing"
            )
    return out
