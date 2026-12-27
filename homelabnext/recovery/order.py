# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery order``: in which order the lab starts after it was off (ADR-0042 decision 7).

Reads the registry and, when named, the guest files (hypervisor edges), the site (router and
switches) and the module selection with its module directories (``requires``).  Exit 0 with an
order; 1 for a cycle (named), an input that is refused (invalid, a placement that cannot start, a
module manifest the loader refuses), or ``--check`` finding drift; 2 for a usage error or an input
that cannot be read or parsed.  ``hnx guests render --target terraform-proxmox`` gives each guest its place in this order.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from homelabnext.compute.loader import (
    NODES_FILE,
    UNREADABLE,
    ComputeError,
    ComputeUnreadable,
    load_guests,
    load_nodes,
)
from homelabnext.modules import rules
from homelabnext.network.loader import SiteError, SiteUnreadable, load_site
from homelabnext.network.validate import schema_problems
from homelabnext.registry import bindings
from homelabnext.registry.model import Registry, RegistryError, RegistryUnreadable, load

from . import graph


class Refused(Exception):
    """An input that reads but cannot be used."""


class Unreadable(Exception):
    """An input that cannot be read."""


def site_devices(site: dict[str, Any], path: str) -> list[str]:
    """The router and switch ids of a site document, checked against the site schema first."""
    problems = schema_problems(site)
    if problems:
        raise Refused(f"{path}: {'; '.join(problems)}")
    return [d["id"] for d in (site["router"], *site.get("switches", []))]


def selection_requires(
    reg: Registry, selection_path: str, module_dirs: list[str]
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """``(requires for graph.build, what was left out)`` of the site's module selection."""
    missing = [p for p in (selection_path, *module_dirs) if not Path(p).exists()]
    if missing:
        raise Unreadable(f"no such file or directory: {', '.join(missing)}")
    try:
        bindings.load_doc(selection_path)
    except bindings.BindingsInputError as exc:
        raise Unreadable(str(exc)) from None
    try:
        selection, mods = bindings.load_selection(selection_path, module_dirs)
        chosen = rules.selected({"slots": {}, **selection}, mods)
        requires, unordered, untied = graph.module_requires(reg, selection, chosen)
    except bindings.BindingsInputError as exc:
        raise Refused(str(exc)) from None
    except (KeyError, TypeError, AttributeError) as exc:
        raise Refused(f"{selection_path}: {exc}") from None
    left_out = []
    if unordered:
        left_out.append(f"modules with no registry row, so not ordered: {', '.join(unordered)}")
    return requires, left_out + untied


def _inputs(a: argparse.Namespace) -> tuple[Registry, graph.Graph, list[str]]:
    """The registry, its graph, and what the run left out."""
    left_out: list[str] = []
    try:
        reg = load(a.registry)
    except RegistryUnreadable as exc:
        raise Unreadable(str(exc)) from None
    except RegistryError as exc:
        raise Refused(str(exc)) from None

    guests, nodes = [], {}
    if a.guests:
        try:
            guests, problems = load_guests(a.guests)
        except ComputeUnreadable as exc:
            raise Unreadable(str(exc)) from None
        if problems:
            kind = (
                Unreadable if any(p.message.startswith(UNREADABLE) for p in problems) else Refused
            )
            raise kind("; ".join(f"{p.where}: {p.message}" for p in problems))
        nodes_file = Path(a.guests) / NODES_FILE
        if nodes_file.is_file():
            try:
                nodes = load_nodes(nodes_file)
            except ComputeUnreadable as exc:
                raise Unreadable(str(exc)) from None
            except ComputeError as exc:
                raise Refused(str(exc)) from None
    else:
        left_out.append("no --guests: no guest waits for its hypervisor")

    devices: list[str] = []
    if a.site:
        try:
            site = load_site(a.site)
        except SiteUnreadable as exc:
            raise Unreadable(str(exc)) from None
        except SiteError as exc:
            raise Refused(str(exc)) from None
        devices = site_devices(site, a.site)
    else:
        left_out.append("no --site: only registry host roles name the router and switches")

    requires: list[tuple[str, str, str]] = []
    if a.selection:
        requires, skipped = selection_requires(reg, a.selection, a.modules)
        left_out += skipped
    else:
        left_out.append("no --selection: module requirements are not read")

    try:
        g = graph.build(reg, guests=guests, devices=devices, requires=requires, nodes=nodes)
    except graph.GraphError as exc:
        raise Refused(str(exc)) from None
    return reg, g, left_out


def _health(check: dict[str, Any] | None) -> str:
    if not check or check.get("kind") == "none":
        return "no health check declared"
    extra = " ".join(str(v) for k, v in sorted(check.items()) if k != "kind")
    return f"{check['kind']} {extra}".strip()


def _text(doc: dict[str, Any]) -> str:
    lines = []
    for t in doc["tiers"]:
        lines.append(f"tier {t['tier']}")
        for m in t["members"]:
            check = f"  ({_health(m['health'])})" if m["id"].startswith("svc:") else ""
            lines.append(f"  {m['id']}{check}")
        for g in doc["gates"]:
            if g["after_tier"] == t["tier"]:
                lines.append(f"BY HAND, before the next tier: {g['what']}")
                lines.append(f"  who: {g['who']}; where: {g['where']}")
    if doc["start_without"]:
        lines.append("started without (declared):")
        lines += [
            f"  {s['from']} without {s['capability']}: {s['degraded']}, {s['reason']}"
            for s in doc["start_without"]
        ]
    if doc["unresolved"]:
        lines.append("unresolved (needed, and no primary row provides it):")
        caps = sorted({u["capability"] for u in doc["unresolved"]})
        for cap in caps:
            who = [u["from"] for u in doc["unresolved"] if u["capability"] == cap]
            lines.append(f"  {cap}: {', '.join(who)}")
    lines += [f"note: {n}" for n in doc["notes"]]
    lines.append("This command starts nothing.")
    return "\n".join(lines) + "\n"


def _cycle_text(cycles: list[dict[str, Any]]) -> str:
    lines = [f"{len(cycles)} cycle(s): no start order"]
    for c in cycles:
        lines.append(f"cycle: {' -> '.join(c['path'])}")
        lines += [f"  {e['from']} -> {e['to']} ({e['why']})" for e in c["edges"]]
    lines.append(
        "Break each with start_without on a row, naming the capability (docs/recovery.md)."
    )
    return "\n".join(lines)


def input_arguments(ap: argparse.ArgumentParser, *, required: bool = False) -> None:
    """The files a start order is made from; ``required``: the guests and the site too."""
    ap.add_argument("--registry", required=True, help="services.yml")
    ap.add_argument("--guests", required=required, help="the guest directory")
    ap.add_argument("--site", required=required, help="site.yml")
    ap.add_argument("--selection", help="the site's module selection (modules.yml)")
    ap.add_argument("--modules", action="append", default=[], help="a module directory (repeat)")


def parse(ap: argparse.ArgumentParser, argv: list[str], document: str) -> argparse.Namespace:
    """Add the output options and parse; SystemExit for a usage error."""
    ap.add_argument("--json", action="store_true", help=f"print {document}")
    ap.add_argument("--out", type=Path, help=f"write {document} here")
    ap.add_argument("--check", action="store_true", help="exit 1 if --out differs; write nothing")
    a = ap.parse_args(argv)
    if a.check and not a.out:
        ap.error("--check needs --out")
    if bool(a.selection) != bool(a.modules):
        ap.error("--selection and --modules go together")
    return a


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx recovery order", description=__doc__.split("\n")[0])
    input_arguments(ap)
    try:
        a = parse(ap, argv, "boot-order.json")
    except SystemExit as exc:
        return int(exc.code or 0)

    try:
        reg, g, left_out = _inputs(a)
    except Unreadable as exc:
        print(f"hnx recovery order: {exc}", file=sys.stderr)
        return 2
    except Refused as exc:
        print(f"hnx recovery order: {exc}", file=sys.stderr)
        return 1

    tiers, cycles = graph.order(g)
    if cycles:
        notes = [*g.notes, *left_out]
        if a.json:
            print(json.dumps({"cycles": cycles, "notes": notes}, indent=2, sort_keys=True))
        print("\n".join([_cycle_text(cycles), *(f"note: {n}" for n in notes)]), file=sys.stderr)
        return 1

    doc = graph.document(reg, g, tiers, left_out)
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if a.check:
        try:
            held = a.out.read_text(encoding="utf-8")
        except FileNotFoundError:
            held = None
        except (OSError, UnicodeDecodeError) as exc:
            print(f"hnx recovery order: {exc}", file=sys.stderr)
            return 2
        if held != text:
            print(f"drift: {a.out} is not the order of these inputs", file=sys.stderr)
            return 1
        print(f"{a.out}: up to date")
        return 0
    if a.out:
        try:
            a.out.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"hnx recovery order: {exc}", file=sys.stderr)
            return 2
    print(text if a.json else _text(doc), end="")
    return 0
