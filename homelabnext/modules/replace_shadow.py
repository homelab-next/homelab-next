# SPDX-License-Identifier: Apache-2.0
"""Step 2 of ``hnx modules replace`` (:mod:`homelabnext.modules.replace`): TO deployed beside
FROM under ``<instance>-shadow``, bound to no consumer.  TO's roles and hooks are given that
name as ``hnx_instance``, so a role must declare the variable to be installed here.

Only TO's own things are rendered: its service rows (no public route), its egress chains and one
install play per host role.  A shadow of a slot the registry marks ``privileged`` or
``authority`` gets no grant at all, no egress beyond what it requires and no higher TLP ceiling
than FROM's: a site that gives it more is refused."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext.modules import apply, egress, labels, limits, remove, rules
from homelabnext.modules import loader as ld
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


def rights_problems(r: Replacement, site: Doc) -> list[str]:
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
    ch = rules.chosen(site)
    served = set(ch) | {"cap:" + s for s in rules.incumbents(site)}
    for name, row in sorted(r.rows.get(r.to, {}).items()):
        for u in row.get("upstreams", []):
            reached = rules._resolved_upstream(r.mods[r.to], u, ch, r.slots, served)
            if got := sorted(reached & set(GRANTED_UPSTREAMS)):
                out.append(
                    f"row {name} of {r.to} names the upstream {u}, which is {', '.join(got)}: "
                    f"{where} has none"
                )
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


def role_dirs(r: Replacement, mid: str) -> dict[str, Path]:
    """``role:<name>`` -> the directory the module contributes for it."""
    listed = r.mods[mid].get("contributes", {}).get("roles", [])
    return {
        "role:" + e["file"].rstrip("/").rsplit("/", 1)[-1]: r.tree.dirs[mid] / e["file"]
        for e in listed
    }


def need_instance_name(mid: str, ref: str, path: Path) -> None:
    """Stop unless the role says it can be installed under another instance name: its
    ``meta/argument_specs.yml`` declares ``hnx_instance`` for the entry point ``main``."""
    data = ld.read_tree_file(path, "meta/argument_specs.yml")
    try:
        options = ld.parse_yaml(ld._decoded(data))["argument_specs"]["main"]["options"]
        declared = "hnx_instance" in options
    except (KeyError, TypeError, AttributeError):  # no file, or not that shape
        declared = False
    if not declared:
        raise Stop(
            f"{mid}: {ref} does not declare hnx_instance in meta/argument_specs.yml (main), so it "
            "cannot be installed under the shadow's name"
        )


def fingerprint(args: argparse.Namespace, book: str, roles: list[str]) -> str:
    """One digest of what a playbook runs on: its own text (the plays and their vars), every file
    of the roles it uses, and the inventory with the group_vars and host_vars beside it."""
    digest = hashlib.sha256(book.encode())
    tops = [Path(p) for p in roles]
    if args.inventory:
        inventory = Path(os.path.abspath(args.inventory))  # however it was typed
        tops += [inventory, inventory.parent / "group_vars", inventory.parent / "host_vars"]
    for top in sorted(set(tops)):
        for path in sorted(top.rglob("*")) if top.is_dir() else [top]:
            if path.is_symlink() and str(top) in roles:
                raise Stop(f"{path}: a symbolic link in a role: its contents cannot be followed")
            if path.is_file():
                entry = [str(path), hashlib.sha256(path.read_bytes()).hexdigest()]
                digest.update(json.dumps(entry).encode())
    return digest.hexdigest()


def playbook(r: Replacement, site: Doc) -> tuple[list[Doc], list[str], list[str]]:
    """One play per shadow instance and host role of TO (its roles, after its preflight hooks),
    the role directories used, and what is left to do by hand for external host roles."""
    doc = r.mods[r.to]
    hosts = doc.get("requires", {}).get("hosts", [])
    outside = [h["role"] for h in hosts if h["kind"] == "external"]
    inside = [h for h in hosts if h["kind"] != "external" and h.get("roles")]
    if not inside and (not hosts or len(outside) != len(hosts)):
        raise Stop(f"{r.to} has no role to install: a shadow that installs nothing holds nothing")
    files = role_dirs(r, r.to)
    names = sorted({instance_name(i) for _, i in r.pairs})
    used: list[str] = []
    plays = []
    for h in inside:
        paths = {}
        for ref in h["roles"]:
            path = files.get(ref)
            if path is None or not path.is_dir() or path.is_symlink():
                raise Stop(f"{r.to}: {ref} is not in the tree: the shadow cannot be installed")
            need_instance_name(r.to, ref, path)
            paths[ref] = str(path)
        used += paths.values()
        pre = [
            {"ansible.builtin.include_role": {"name": paths[e["role"]], "tasks_from": e["hook"]}}
            for e in doc.get("contributes", {}).get("preflight", [])
            if e["role"] in paths
        ]
        for name in names:
            play = {
                "hosts": apply.module_group(r.to, h["role"]),
                "become": True,
                "vars": {apply.SLICE_VAR: limits.slice_name(r.to, h["role"]), "hnx_instance": name},
                "roles": [{"role": p} for p in paths.values()],
            }
            if pre:
                play["pre_tasks"] = pre
            plays.append(play)
    by_hand = [
        f"by hand: install {r.to} on its external host role {role} as {', '.join(names)}; this "
        "command installs nothing there"
        for role in outside
    ]
    return plays, used, by_hand


def shadow(r: Replacement, args: argparse.Namespace, files: Files, run: remove.Runner) -> list[str]:
    """Deploy the shadow; the lines to say about it."""
    site = shadow_site(r, args.place)
    if problems := rights_problems(r, site):
        raise Stop("; ".join(problems))
    plays, roles, by_hand = playbook(r, site)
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
    said = [*by_hand, "shadow: holds" if plays else "shadow: nothing was installed here"]
    book = json.dumps(plays, indent=2) + "\n"
    digest = fingerprint(args, book, roles)
    if not plays or files.state.get("shadow") == digest:
        return said
    path = files.beside("shadow.yml")
    atomic_write_text(path, book, mode=0o600)
    files.before_play("shadow")
    remove._play(args, run, path)
    files.state["shadow"] = digest
    files.save()
    return said
