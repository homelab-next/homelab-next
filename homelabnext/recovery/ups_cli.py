# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery ups plan``: write each UPS's shutdown plan (:mod:`.ups_plan`).

Exit 0 with a plan; 1 for an input that is refused (or ``--check`` finding drift); 2 for a usage
error or an input that cannot be read.  It contacts nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from homelabnext.compute.loader import NODES_FILE, load_guests, load_nodes
from homelabnext.network.loader import load_site

from . import order, ups_plan


def _pairs(values: list[str], flag: str) -> list[tuple[str, str]]:
    out = []
    for value in values:
        left, sep, right = value.partition("=")
        if not sep or not left or not right:
            raise order.Unreadable(f"{flag} takes NAME=VALUE, not {value!r}")
        out.append((left, right))
    return out


def make(a: argparse.Namespace) -> dict[str, Any]:
    """The plan of the parsed arguments; :class:`order.Unreadable` or :class:`order.Refused`."""
    monitors = dict(_pairs(a.monitor, "--monitor"))
    if len(monitors) != len(a.monitor):
        raise order.Unreadable("--monitor names a UPS twice")
    # one reading of the inputs, and its refusals, shared with `hnx recovery order`
    reg, start, _ = order._inputs(a)
    guests, _problems = load_guests(a.guests)
    nodes_file = Path(a.guests) / NODES_FILE
    nodes = load_nodes(nodes_file) if nodes_file.is_file() else {}
    try:
        return ups_plan.build(
            load_site(a.site),
            guests=guests,
            nodes=nodes,
            registry=reg,
            start=start,
            monitors=monitors,
            stop_points=_pairs(a.stop_point, "--stop-point"),
        )
    except ups_plan.PlanError as exc:
        raise order.Refused(str(exc)) from None


def arguments(ap: argparse.ArgumentParser) -> None:
    order.input_arguments(ap, required=True)
    ap.add_argument(
        "--monitor", action="append", default=[], help="UPS=HOST that runs its monitor (repeat)"
    )
    ap.add_argument(
        "--stop-point",
        action="append",
        default=[],
        help="MACHINE=PATH of a stop file, over the registry's (repeat)",
    )


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx recovery ups plan", description=__doc__.split("\n")[0])
    arguments(ap)
    try:
        a = order.parse(ap, argv, "the plan")
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        plan = make(a)
        held = a.out.read_text(encoding="utf-8") if a.check and a.out.exists() else None
        text = json.dumps(plan, indent=2, sort_keys=True) + "\n"
        if a.check:
            if held != text:
                print(f"drift: {a.out} is not the plan of these inputs", file=sys.stderr)
                return 1
            print(f"{a.out}: up to date")
            return 0
        if a.out:
            a.out.write_text(text, encoding="utf-8")
    except order.Refused as exc:
        print(f"hnx recovery ups plan: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # the loaders' own errors: said, and never a plan
        print(f"hnx recovery ups plan: {exc}", file=sys.stderr)
        return 2
    print(text if a.json else ups_plan.text(plan), end="")
    return 0
