# SPDX-License-Identifier: Apache-2.0
"""The order in which each UPS's hosts shut down (ADR-0042 decision 9, ADR-0047 decision 13).

Reads what the site already declares: ``power`` (which UPS feeds which machine), the guests and
hypervisors, the registry (where the fleet-stop points run) and the start graph of decision 7.  It
writes one plan per UPS.  Nothing here contacts or changes anything.

The rules, where the inputs could be read two ways:

* A machine no UPS feeds is named and never planned.  So is a router, a switch, an edge device, a
  machine on a UPS that is not read through NUT, and a machine fed by two or more UPSes (it has
  power while one holds; nobody guesses which to believe).
* Hosts stop in reverse start order: a host's place is the earliest tier of any row on it or on
  its guests (what is needed first at start is stopped last).  A substrate host stops after every
  other; a host with no row stops first.  Hosts with the same place form one wave.
* The host that runs a UPS's monitor is named by the operator (``--monitor UPS=HOST``); the site
  does not say where the cable is.  It is last, in its own wave.
* A fleet-stop point is a registry row's: ``fleet_stop_dir`` says where (empty: no stop), and an
  ``orchestration`` row without it has the default.  An inference, llm-gateway or broker row
  without it is named in a note.  ``--stop-point MACHINE=PATH`` replaces what the registry places
  on that machine.  A point inside a VM or container gets a stop-only member: its runner creates
  the file and shuts nothing down.
* A missing ``power`` section, a power problem, an unknown machine, a UPS with hosts and no
  monitor, and a cycle in the start graph are refused.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable, Mapping
from typing import Any

from homelabnext import power
from homelabnext.fleet_stop import STOP_FILE
from homelabnext.registry.model import STANDINGS

from . import graph

VERSION = 1
STOP_CAPABILITY = "orchestration"
#: the capabilities whose rows may have a fleet stop the plan cannot find: a gateway's, a broker's
MAY_STOP = ("inference", "llm-gateway", "broker")
BY_HAND = (
    "After power returns the operator removes each stop file by hand, as root on that machine, and "
    "starts the fleet. Nothing in this plan removes a stop file or starts anything."
)


class PlanError(ValueError):
    """An input no plan can be made from."""


def _stop_path(path: str) -> str:
    ok = path.startswith("/") and posixpath.normpath(path) == path and path.count("/") >= 2
    if not ok or not all(c.isalnum() or c in "/._-" for c in path):
        raise PlanError(f"stop file {path!r}: a plain absolute path of at least two parts")
    return path


def _ranks(g: graph.Graph, tiers: list[list[str]], nodes_of: Mapping[str, str]) -> dict[str, int]:
    """Host -> the earliest start tier of what runs on it (``nodes_of``: guest -> its node)."""
    at = {node: i for i, members in enumerate(tiers, 1) for node in members}
    out: dict[str, int] = {}
    for e in g.edges:
        if e.why == "host":
            machine = e.dst.removeprefix("host:")
            host = nodes_of.get(machine, machine)
            out[host] = min(at[e.src], out.get(host, at[e.src]))
    for e in g.edges:
        if e.why == "substrate":
            host = e.dst.removeprefix("host:")
            out[host] = min(at[e.dst], out.get(host, at[e.dst]))
    return out


def _registry_stops(
    registry: Any, given: Mapping[str, set[str]]
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """``(points, notes)`` of the registry's rows with a fleet stop: ``points`` as ``(machine,
    stop file)``, ``notes`` as ``(machine, text)``.  A row's ``fleet_stop_dir`` places its stop
    file; without it the controller's is at the default, and a gateway or broker is not placed
    (the registry does not say it is one).  ``given``: what ``--stop-point`` names, which replaces
    all that is found on its machine."""
    points, notes = [], []
    capabilities = (STOP_CAPABILITY, *MAY_STOP)
    rows = [r for r in registry.rows(*STANDINGS) if r.capability in capabilities]
    for row in sorted(rows, key=lambda r: (r.host, r.capability, r.name)):
        who = f"the {row.capability} service {row.name} on {row.host}"
        folder = row.fleet_stop_dir
        if folder is None and row.capability == STOP_CAPABILITY:
            folder = posixpath.dirname(STOP_FILE)
        path = f"{folder}/stop" if folder else ""
        if row.host in given:
            if path and path not in given[row.host]:
                text = (
                    f"{who}: the registry places its stop file at {path}, and --stop-point "
                    "replaces what is found on a machine; add that path too to keep it"
                )
                notes.append((row.host, text))
        elif path:
            points.append((row.host, path))
        elif folder == "":
            text = f"{who}: no stop file, its registry row says fleet_stop_dir is empty"
            notes.append((row.host, text))
        else:
            text = (
                f"{who}: its fleet stop is not in this plan (its registry row has no "
                "fleet_stop_dir); if it is a gateway or broker with a stop, set fleet_stop_dir on "
                "the row to the directory the role's setting names, or add --stop-point "
                f"{row.host}={STOP_FILE}"
            )
            notes.append((row.host, text))
    return points, notes


def build(
    site: Mapping[str, Any],
    *,
    guests: Iterable[Any],
    nodes: Mapping[str, Mapping[str, Any]],
    registry: Any,
    start: graph.Graph,
    monitors: Mapping[str, str],
    stop_points: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """The plan document.  ``guests``: the guest records; ``nodes``: ``_nodes.yml``; ``start``:
    the graph of :func:`graph.build` over the same inputs; ``monitors``: UPS id -> machine."""
    facts = power.site_power(site)
    if not facts or not facts["ups"]:
        raise PlanError("the site has no power section with a UPS: nothing says what feeds what")
    guests = sorted(guests, key=lambda g: g.name)
    raws = [g.raw for g in guests]
    problems = power.site_problems(site) + power.fleet_problems(facts, nodes, raws)
    if problems:
        raise PlanError("the power declarations do not hold: " + "; ".join(problems))
    tiers, cycles = graph.order(start)
    if cycles:
        paths = "; ".join(" -> ".join(c["path"]) for c in cycles)
        raise PlanError(f"the start graph has a cycle ({paths}); see hnx recovery order")

    live = [g for g in guests if g.raw.get("status") != "retired"]
    retired = {g.name for g in guests} - {g.name for g in live}
    host_docs = {g.name: g.raw for g in live if g.kind == "host"}
    all_nodes = {
        k: v for k, v in power.hypervisors(nodes, [g.raw for g in live]).items() if k not in retired
    }
    resolved = power.resolve(facts, all_nodes, host_docs)
    hosts = sorted(set(all_nodes) | set(host_docs))
    virtual = {g.name: g.node for g in live if g.kind != "host"}

    ups_docs = facts["ups"]
    nut = {u for u, d in ups_docs.items() if d.get("monitored_by") == "nut" and d.get("nut_name")}
    fed: dict[str, str] = {}
    left_out: dict[str, str] = {}
    for host in hosts:
        key = f"guest:{host}" if host in host_docs else f"node:{host}"
        eff = resolved[key]
        ups = sorted(set(eff["ups"]))
        if not ups:
            left_out[host] = f"no UPS feeds it ({eff['reason'] or 'none declared'})"
        elif len(ups) > 1:
            left_out[host] = (
                f"fed by {' and '.join(ups)}: it has power while one holds, so no plan shuts it "
                "down; do it by hand"
            )
        elif ups[0] not in nut:
            left_out[host] = f"fed by {ups[0]}, which is not read through NUT"
        else:
            fed[host] = ups[0]
    for device in sorted(facts["devices"]):
        left_out[device] = "a network device: no runner can run on it"

    given: dict[str, set[str]] = {}
    for machine, path in stop_points:
        given.setdefault(machine, set()).add(path)
    found, stop_notes = _registry_stops(registry, given)
    points: dict[str, set[str]] = {}
    named = [(machine, path) for machine, paths in given.items() for path in paths] + found
    known = set(hosts) | set(virtual)
    for machine, path in named:
        if machine not in known:
            raise PlanError(
                f"a fleet-stop point is on {machine!r}, which is no live guest or hypervisor"
            )
        points.setdefault(machine, set()).add(_stop_path(path))

    unknown = sorted(set(monitors) - set(ups_docs))
    if unknown:
        raise PlanError(f"--monitor names no UPS of the site: {', '.join(unknown)}")
    for ups, machine in sorted(monitors.items()):
        if machine not in set(hosts):
            raise PlanError(f"--monitor {ups}={machine}: not a hypervisor or a physical host")

    ranks = _ranks(start, tiers, virtual)
    notes = []
    notes += [text for machine, text in stop_notes if virtual.get(machine, machine) in fed]
    if not points:
        notes.append("no fleet-stop point is declared (no orchestration row, no --stop-point)")
    plans = []
    for ups in sorted(nut):
        on = sorted(h for h, u in fed.items() if u == ups)
        if not on:
            notes.append(f"{ups}: feeds no host a runner can shut down")
            continue
        monitor = monitors.get(ups)
        if monitor is None:
            raise PlanError(f"{ups}: name the host that runs its monitor (--monitor {ups}=HOST)")
        ordered = sorted(
            (h for h in on if h != monitor),
            key=lambda h: (-ranks.get(h, len(tiers) + 1), h),
        )
        places = sorted({ranks.get(h, len(tiers) + 1) for h in ordered}, reverse=True)
        entries = [
            _entry(h, places.index(ranks.get(h, len(tiers) + 1)), "secondary", points, virtual)
            for h in ordered
        ]
        if monitor in on:
            entries.append(_entry(monitor, len(places), "primary", points, virtual))
        else:
            notes.append(f"{ups}: its monitor {monitor} is not fed by it and is not shut down")
        stop_only = [
            {
                "host": name,
                "on": node,
                "role": "stop-only",
                "steps": [{"do": "stop-files", "paths": sorted(points[name])}],
            }
            for name, node in sorted(virtual.items())
            if name in points and fed.get(node) == ups
        ]
        plans.append(
            {
                "id": ups,
                "nut_name": ups_docs[ups]["nut_name"],
                "monitor": monitor,
                "hosts": entries,
                "stop_only": stop_only,
            }
        )
    for ups, machine in sorted(monitors.items()):
        if fed.get(machine) not in (None, ups):
            notes.append(
                f"{machine} serves {ups}'s status and is shut down with {fed[machine]}: after that "
                f"{ups}'s hosts read nothing and will not shut down"
            )
    for machine in sorted(points):
        if virtual.get(machine, machine) not in fed:
            notes.append(f"the fleet-stop point on {machine} is in no UPS plan: it is not stopped")

    created = {
        e["host"]: e["steps"][0]["paths"]
        for p in plans
        for e in (*p["hosts"], *p["stop_only"])
        if e["steps"][0]["paths"]
    }
    return {
        "hnx_ups_plan": VERSION,
        "ups": plans,
        "not_planned": [{"machine": m, "why": w} for m, w in sorted(left_out.items())],
        "after_power_returns": {
            "who": BY_HAND,
            "remove": [{"machine": m, "paths": p} for m, p in sorted(created.items())],
        },
        "notes": notes,
    }


def _entry(
    host: str,
    wave: int,
    role: str,
    points: Mapping[str, set[str]],
    virtual: Mapping[str, str],
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [{"do": "stop-files", "paths": sorted(points.get(host, ()))}]
    if role == "primary":
        steps.append({"do": "wait-secondaries"})
    inside = any(node == host and name in points for name, node in virtual.items())
    steps.append({"do": "wait", "wave": wave, "for_guest_stop_files": inside})
    steps += [{"do": "guests"}, {"do": "self"}]
    return {"host": host, "wave": wave, "role": role, "steps": steps}


def find(plan: Mapping[str, Any], host: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """``(the UPS plan, this host's entry)``, or None when no UPS plan names the host."""
    if plan.get("hnx_ups_plan") != VERSION:
        raise PlanError(f"not a version {VERSION} UPS plan")
    for ups in plan["ups"]:
        for entry in (*ups["hosts"], *ups["stop_only"]):
            if entry["host"] == host:
                return ups, entry
    return None


_WORDS = {
    "wait-secondaries": "wait until the other hosts have left upsd (bounded)",
    "guests": "its guests, in the reverse of the start order the hypervisor holds (boot-order.json)",
    "self": "itself",
}


def text(plan: Mapping[str, Any]) -> str:
    """The plan as an operator reads it."""
    lines = []
    for ups in plan["ups"]:
        lines.append(f"{ups['id']} (NUT {ups['nut_name']}, monitor on {ups['monitor']})")
        for e in (*ups["stop_only"], *ups["hosts"]):
            where = f", a guest of {e['on']}" if "on" in e else f", wave {e['wave']}"
            lines.append(f"  {e['host']} ({e['role']}{where})")
            for i, step in enumerate(e["steps"], 1):
                if step["do"] == "stop-files":
                    what = (
                        "create " + ", ".join(step["paths"])
                        if step["paths"]
                        else "stop files: no fleet-stop point on this machine"
                    )
                elif step["do"] == "wait":
                    what = f"wait for its wave ({step['wave']})"
                    if step["for_guest_stop_files"]:
                        what += " and for its guests' stop files"
                else:
                    what = _WORDS[step["do"]]
                lines.append(f"    {i}. {what}")
    if plan["not_planned"]:
        lines.append("never planned:")
        lines += [f"  {n['machine']}: {n['why']}" for n in plan["not_planned"]]
    lines.append(plan["after_power_returns"]["who"])
    lines += [
        f"  {r['machine']}: sudo rm {' '.join(r['paths'])}"
        for r in plan["after_power_returns"]["remove"]
    ]
    lines += [f"note: {n}" for n in plan["notes"]]
    lines.append("This command shuts nothing down.")
    return "\n".join(lines) + "\n"
