#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ups-criteria
#   kind: check
#   purpose: Fail when a machine does not say what powers it, or the installed UPS shutdown plan is not the one the site's files give.
#   owner: platform
#   trigger: [manual]
#   invariant: [ups/power-declared, ups/shutdown-plan-current]
#   inputs: site.yml, the guest directory, services.yml, stop-points and plan.json
#   outputs: one line per finding
#   fixture_arg: --fixture
#   input_args: [--site, --guests, --registry, --stop-points, --plan]
#   exit:
#     "0": the criterion holds
#     "1": it does not
#     "100": could not measure (a file is missing or cannot be read)
"""The ups module's two criteria (ADR-0042 decisions 4 and 9).  It runs no command of the plan.

The plan is made again from the files and compared: the monitors are those the installed plan
names; the stop points are the registry's, replaced on a machine by those of ``stop-points`` (one
``MACHINE=PATH`` a line, what was given with ``--stop-point``).  ``--fixture DIR`` reads ``site.yml``, ``guests/``,
``services.yml``, ``stop-points`` and ``plan.json`` from a directory.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from homelabnext import power
from homelabnext.compute.loader import NODES_FILE, load_guests, load_nodes
from homelabnext.network.loader import load_site
from homelabnext.recovery import order, ups_cli, ups_run

COULD_NOT_MEASURE = 100
CONFIG = "/etc/hnx-modules/ups"


def power_findings(site: Path, guests_dir: Path) -> list[str]:
    doc = load_site(site)
    facts = power.site_power(doc)
    if not facts or not facts["ups"]:
        return ["the site has no power section with a UPS"]
    guests, problems = load_guests(guests_dir)
    if problems:
        raise ValueError("; ".join(f"{p.where}: {p.message}" for p in problems))
    nodes_file = guests_dir / NODES_FILE
    nodes = load_nodes(nodes_file) if nodes_file.is_file() else {}
    return power.site_problems(doc) + power.fleet_problems(facts, nodes, [g.raw for g in guests])


def stop_files_first(plan: dict) -> list[str]:
    """A dry run of every entry on a low battery: its first line of action is a stop file."""
    out = []
    low = ups_run.Reading(True, frozenset({"OB", "LB"}), None)
    for ups in plan["ups"]:
        for entry in (*ups["hosts"], *ups["stop_only"]):
            said: list[str] = []
            runner = ups_run.Runner(
                entry,
                ups_run.Settings(),
                read=lambda: low,
                others=lambda: 0,
                commands=None,
                log=said.append,
                clock=lambda: 0.0,
                sleep=lambda _s: None,
            )
            for _ in range(ups_run.CONFIRM):
                runner.step_once()
            done = [line for line in said if line.startswith("would ")]
            first = entry["steps"][0]
            if first["do"] != "stop-files" or (
                first["paths"] and done[0] != f"would create {first['paths'][0]}"
            ):
                out.append(f"{entry['host']}: its plan does not create the stop files first")
    return out


def plan_findings(a: argparse.Namespace) -> list[str]:
    held = json.loads(a.plan.read_text(encoding="utf-8"))
    args = argparse.Namespace(
        registry=str(a.registry),
        guests=str(a.guests),
        site=str(a.site),
        selection=None,
        modules=[],
        monitor=[f"{u['id']}={u['monitor']}" for u in held["ups"]],
        stop_point=(
            a.stop_points.read_text(encoding="utf-8").split() if a.stop_points.exists() else []
        ),
    )
    try:
        made = ups_cli.make(args)
    except order.Refused as exc:
        return [f"no plan can be made from these files: {exc}"]
    if made != held:
        return [f"{a.plan} is not the plan of these files"]
    return stop_files_first(held)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ups-criteria", description=__doc__.split("\n")[0])
    config = Path(os.environ.get("HNX_UPS_CONFIG") or CONFIG)
    ap.add_argument("--criterion", choices=["power", "plan"], required=True)
    ap.add_argument("--site", default=config / "site.yml", type=Path)
    ap.add_argument("--guests", default=config / "guests", type=Path)
    ap.add_argument("--registry", default=config / "services.yml", type=Path)
    ap.add_argument("--plan", default=config / "plan.json", type=Path)
    ap.add_argument("--stop-points", default=config / "stop-points", type=Path)
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the lab's files")
    a = ap.parse_args(argv)
    if a.fixture:
        a.site, a.guests = a.fixture / "site.yml", a.fixture / "guests"
        a.registry, a.plan = a.fixture / "services.yml", a.fixture / "plan.json"
        a.stop_points = a.fixture / "stop-points"
    try:
        findings = power_findings(a.site, a.guests) if a.criterion == "power" else plan_findings(a)
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"ups-criteria: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    for finding in findings:
        print(finding)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
