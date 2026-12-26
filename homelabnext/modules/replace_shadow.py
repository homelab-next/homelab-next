# SPDX-License-Identifier: Apache-2.0
"""Step 2 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`): TO deployed beside
FROM under ``<instance>-shadow``, bound to no consumer.

Only TO's own things are rendered: its service rows (no public route), its egress chains and one
install play per host role.  A shadow of a slot the registry marks ``privileged`` or
``authority`` gets no grant at all, no egress beyond what it requires and no higher TLP ceiling
than FROM's: a site that gives it more is refused."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from typing import Any

from homelabnext import tlp
from homelabnext.modules import apply, egress, labels, limits, remove
from homelabnext.modules.authority import GRANTED_UPSTREAMS
from homelabnext.modules.remove_lists import Stop
from homelabnext.modules.replace import Files, Replacement
from homelabnext.state import atomic_write_text

Doc = dict[str, Any]
#: grants no shadow gets, whatever its slot: each one opens it to the outside
_EXPOSING = ("public_routes", "internet_facing", "publish")


def instance_name(instance: str) -> str:
    return f"{instance}-shadow"


def _named(value: Any, mid: str) -> bool:
    return isinstance(value, (dict, list)) and mid in value


def _above(r: Replacement) -> bool:
    """Whether the site lets TO (or an agent of it) read above FROM's ceiling."""

    def ceilings(mid: str) -> list[tlp.Label]:
        readers = {f"module:{mid}"} | {a["profile"] for a in _agents(r.mods[mid])}
        return [tlp.parse(e["ceiling"]) for e in r.site.get("tlp_readers", [])
                if e["reader"] in readers]  # fmt: skip

    new, old = ceilings(r.to), ceilings(r.frm)
    return bool(new) and (not old or max(old) < max(new))


def _agents(doc: Doc) -> list[Doc]:
    agents = doc.get("contributes", {}).get("agents", [])
    return [a for a in agents if isinstance(a, dict) and "key" in a]


def rights_problems(r: Replacement) -> list[str]:
    """What the site or TO's own manifest would give the shadow beyond what it may have."""
    out = []
    private = sorted({s for s, _ in r.pairs if r.privileged(s)})
    grants = r.site.get("grants") or {}
    for key, value in sorted(grants.items()):
        if _named(value, r.to) and (private or key in _EXPOSING):
            out.append(f"grants.{key} names {r.to}: a shadow gets no such grant")
    if not private:
        return out
    where = f"a shadow of a privileged slot ({', '.join(private)})"
    declared = r.mods[r.to].get("egress", "none")
    for e in declared if isinstance(declared, list) else []:
        if not e.get("optional"):
            out.append(
                f"{r.to} declares egress from {e.get('host')} to {', '.join(e.get('to', []))}: "
                f"{where} is default-deny"
            )
    for name, row in sorted(r.rows.get(r.to, {}).items()):
        if up := sorted(set(row.get("upstreams", [])) & set(GRANTED_UPSTREAMS)):
            out.append(f"row {name} of {r.to} names the upstream {', '.join(up)}: {where} has none")
    if _above(r):
        out.append(f"tlp_readers lets {r.to} read above {r.frm}'s ceiling: {where} may not")
    return out


def shadow_site(r: Replacement, place: list[str]) -> Doc:
    """The site with TO beside FROM under each shadow instance name.  It is written for the
    renders here; the site's own selection is not touched."""
    given = dict(x.partition("=")[::2] for x in place)
    want = [h["role"] for h in r.mods[r.to].get("requires", {}).get("hosts", [])]
    if unknown := sorted(set(given) - set(want)):
        raise ValueError(f"--place: {r.to} has no host role {', '.join(unknown)}")
    site = copy.deepcopy(r.site)
    used = {c["instance"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    have: Doc = {}
    for slot, instance in r.pairs:
        for c in site["slots"][slot]:
            if (c["provider"], c["instance"]) == (r.frm, instance):
                have |= c.get("placement") or {}
    placement = {}
    for role in want:
        host = given.get(role) or have.get(role)
        if host is None and len(want) == 1 and len(set(have.values())) == 1:
            host = next(iter(have.values()))
        if host not in site.get("hosts", {}):
            raise Stop(f"where does {r.to}'s host role {role} go? pass --place {role}=HOST")
        placement[role] = host
    for slot, instance in r.pairs:
        name = instance_name(instance)
        if name in used:
            raise Stop(f"the site already has an instance named {name}")
        line = {"provider": r.to, "instance": name}
        if placement:
            line["placement"] = placement
        site["slots"][slot].append(line)
    return site


def rows(r: Replacement) -> dict[str, Doc]:
    """TO's service rows as the shadow has them: under its own name, with no public route."""
    moving = dict(r.pairs)
    out = {}
    for name, row in sorted(r.rows.get(r.to, {}).items()):
        instance = moving.get(row.get("capability"))
        new = instance_name(instance) if instance else f"{r.to}-shadow-{name}"
        out[new] = {k: v for k, v in row.items() if k != "public_hostname"}
    return out


def firewall(r: Replacement, site: Doc) -> dict[str, str]:
    """``host -> nftables`` for TO's roles alone, so no consumer is given a path to the shadow."""
    try:
        s = egress._Site(site, r.mods, lambda m: r.rows.get(m, {}), None)
        lab4, lab6 = s.not_internet()
        hosts: dict[str, list] = {}
        for mod, _inst, role, _h, host in s.placed:
            if mod != r.to or site["hosts"][host].get("kind") == "external":
                continue
            if any(x[1] == role for x in hosts.get(host, [])):
                continue
            allows, internet = egress._role_policy(s, mod, role)
            hosts.setdefault(host, []).append((mod, role, allows, internet))
        return {
            h: egress._nft(h, sorted(v, key=lambda x: x[1]), lab4, lab6) for h, v in hosts.items()
        }
    except egress.EgressError as exc:
        raise Stop(f"the shadow's egress cannot be rendered: {exc}") from None


def playbook(r: Replacement, site: Doc) -> list[Doc]:
    """One play per placed host role of TO: its roles, after its preflight hooks."""
    doc, where = r.mods[r.to], r.tree.dirs[r.to]
    files = {"role:" + e["file"].rstrip("/").rsplit("/", 1)[-1]: e["file"]
             for e in doc.get("contributes", {}).get("roles", [])}  # fmt: skip
    placed = {p.role for p in apply.placements(site) if p.module == r.to}
    plays = []
    for h in doc.get("requires", {}).get("hosts", []):
        if h["role"] not in placed or h["kind"] == "external" or not h.get("roles"):
            continue
        paths = {}
        for ref in h["roles"]:
            path = where / files[ref] if ref in files else None
            if path is None or not path.is_dir() or path.is_symlink():
                raise Stop(f"{r.to}: {ref} is not in the tree: the shadow cannot be installed")
            paths[ref] = str(path)
        play = {
            "hosts": apply.module_group(r.to, h["role"]),
            "become": True,
            "vars": {apply.SLICE_VAR: limits.slice_name(r.to, h["role"]), "hnx_shadow": True},
            "roles": [{"role": p} for p in paths.values()],
        }
        if pre := [
            {"ansible.builtin.include_role": {"name": paths[e["role"]], "tasks_from": e["hook"]}}
            for e in doc.get("contributes", {}).get("preflight", [])
            if e["role"] in paths
        ]:
            play["pre_tasks"] = pre
        plays.append(play)
    return plays


def shadow(r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner) -> None:
    if problems := rights_problems(r):
        raise Stop("; ".join(problems))
    site = shadow_site(r, args.place)
    chains = firewall(r, site)
    shown = {
        "module": r.to,
        "label": labels.comment_label(r.to),
        "instances": sorted({instance_name(i) for _, i in r.pairs}),
        "consumers": [],
        "agent_lanes": {a["key"]: ["shadow"] for a in _agents(r.mods[r.to])},
        "services": rows(r),
    }
    atomic_write_text(files.beside("shadow.json"), json.dumps(shown, indent=2) + "\n", mode=0o600)
    for host, text in chains.items():
        atomic_write_text(files.beside(f"shadow.egress.{host}.nft"), text, mode=0o600)
    book = json.dumps(playbook(r, site), indent=2) + "\n"
    digest = hashlib.sha256(book.encode()).hexdigest()
    if files.state.get("shadow") == digest:
        return
    path = files.beside("shadow.yml")
    atomic_write_text(path, book, mode=0o600)
    if json.loads(book):
        remove._play(args, run, path)
    files.state["shadow"] = digest
    files.save()
