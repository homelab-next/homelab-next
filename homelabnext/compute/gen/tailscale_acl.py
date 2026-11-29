# SPDX-License-Identifier: Apache-2.0
"""A Tailscale policy file (HuJSON) for the guests whose remote access is bound to Tailscale.

Access follows the site model, not hand-written policy (ADR-0016 decision 7).  A guest is on
the tailnet when one of its resolved baseline controls is bound to the ``tailscale_node`` role
(applied per guest); that role advertises ``tag:zone-<zone>`` for the guest's zone, so a zone is a tag here:

* ``tagOwners``: one entry per zone tag in use, owned by ``autogroup:admin`` (the tailnet's
  admins), so only an admin, or an auth key an admin made, can put a node in a zone;
* ``acls``, first the minimal default: admins reach every zone tag on SSH (port 22) only;
* then one rule per protocol of each flow the site model allows between two zones that both
  have tailnet nodes: the network IR's evaluated ``firewall.zone_to_zone`` rules, read through
  :func:`homelabnext.compute.zones.site_flows`, so the tailnet allows exactly what the IR allows
  between zones (tcp, udp, icmp; a flow with no protocols is any of them).  A zones-only site
  model has no flows, and the policy is the minimal default alone.
* the deploy's access, when the site declares ``tailnet.deploy`` (:mod:`homelabnext.tailnet`):
  the deploy tag in ``tagOwners`` with its declared owners (and each zone it reaches, so the
  policy names no tag without an owner), one rule from the tag to those zones on TCP 22, one
  rule per listed exception, and a ``tests`` block Tailscale runs on every policy change: the
  tag reaches each declared zone on 22 (and on each exception port), is refused on other ports
  and on every other tag of the policy, and no zone tag reaches the deploy tag.

A zone tag names every node of the zone, so a grant is narrowed to what **every** tailnet guest
of the destination zone admits (fail closed): a ``service_exceptions`` deny from the source zone
to a guest's address (the router evaluates those before the zone rules) removes those ports (all
of a protocol when it names none), and the guest's own ``firewall_rules.inbound_allow`` (default
drop) must admit the source zone for a protocol and port to stay in the grant, because tailnet
traffic is decrypted inside the guest where neither the router nor the hypervisor NIC firewall
sees it.  A guest with its NIC firewall off declares no inbound policy and admits everything.  An
allow exception adds nothing: a grant is never widened beyond the zone flow.

Not modelled: port-level denies between zones (the site validator refuses them),
traffic inside one zone, exit nodes and subnet routes (the role advertises neither).  Everything
not listed is denied by Tailscale itself.  The file is JSON, so any HuJSON reader accepts it; the
``//`` header lines are HuJSON comments.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from typing import Any

from homelabnext.compute.baselines import APPLY_GUEST, resolve
from homelabnext.compute.model import Fleet, Guest, HostException, ZoneFlow
from homelabnext.generators.safe import checked
from homelabnext.tailnet import ANY_PORT, SSH, ZONE_TAG_PREFIX

from ._text import HEADER

FILE = "tailscale-policy.hujson"
#: the role that puts a guest on the tailnet; it advertises ``ZONE_TAG_PREFIX + zone``
TAILSCALE_ROLE = "tailscale_node"
ADMINS = "autogroup:admin"
ADMIN_PORTS = (22,)
#: ports the ``tests`` block checks the deploy tag is refused on (those an exception allows aside)
PROBE_PORTS = (23, 80, 443, 3389, 8080)


def zone_tag(zone: str) -> str:
    return ZONE_TAG_PREFIX + zone


def tailnet_guests(fleet: Fleet) -> list[Guest]:
    """Guests that need a control bound to :data:`TAILSCALE_ROLE`, applied per guest."""
    bs = fleet.baselines
    if bs is None:
        return []
    bound = {c for c in bs.controls if bs.role(c) == TAILSCALE_ROLE and bs.apply(c) == APPLY_GUEST}
    return [g for g in fleet.sorted() if bound & set(resolve(g, bs).controls)]


def _dst(tag: str, ports: tuple[int, ...], proto: str | None) -> str:
    if proto == "icmp" or not ports:
        return f"{tag}:*"
    return f"{tag}:" + ",".join(str(p) for p in ports)


#: a port set: ``None`` is every port, else the ports (a protocol with none left is absent)
Ports = frozenset[int] | None
PROTOCOLS = ("tcp", "udp", "icmp")
ALL_PORTS = frozenset(range(1, 65536))


def _meet(a: Ports, b: Ports) -> Ports:
    if a is None:
        return b
    return a if b is None else a & b


def _span(ports: str | None) -> Ports:
    if not ports:
        return None
    lo, _, hi = ports.partition(":")
    return frozenset(range(int(lo), int(hi or lo) + 1))


def _admits(fleet: Fleet, source: str, zone: str) -> bool:
    """Whether an ``inbound_allow`` source covers every address of ``zone``."""
    if source == "any" or source == f"zone:{zone}":
        return True
    if source.startswith("zone:"):
        return False
    z = fleet.zones.zone(zone)
    try:
        return z is not None and z.network.subnet_of(ipaddress.ip_network(source, strict=False))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


def _inbound(fleet: Fleet, g: Guest, src: str) -> dict[str, Ports]:
    """What the guest's declared inbound policy admits from zone ``src``, per protocol (a
    protocol it does not admit is absent).  A guest that runs no NIC firewall declares none."""
    if not g.nic_firewall:
        return dict.fromkeys(PROTOCOLS)
    out: dict[str, Ports] = {}
    for r in g.firewall_rules:
        if r["proto"] in PROTOCOLS and _admits(fleet, str(r["source"]), src):
            more = None if r["proto"] == "icmp" else _span(r.get("ports"))
            have = out.get(r["proto"], frozenset())
            out[r["proto"]] = None if (more is None or have is None) else have | more
    return out


def _denied(exceptions: tuple[HostException, ...], g: Guest, src: str) -> dict[str, Ports]:
    """The router's deny exceptions from zone ``src`` to the guest's addresses, per protocol."""
    out: dict[str, Ports] = {}
    for e in exceptions:
        if e.action != "deny" or e.src != src or e.address not in g.addresses:
            continue
        for proto in PROTOCOLS if e.protocol == "any" else (e.protocol,):
            have = out.get(proto, frozenset())
            out[proto] = None if (not e.ports or have is None) else have | frozenset(e.ports)
    return out


def _granted(fleet: Fleet, f: ZoneFlow, dst_guests: list[Guest]) -> dict[str, Ports]:
    """What the grant for flow ``f`` may carry: the flow's own (protocol, port) pairs met with
    what every tailnet guest of the destination zone admits and the router does not deny."""
    base: dict[str, Ports] = {
        p: (frozenset(f.ports) if f.ports and p != "icmp" else None)
        for p in (f.protocols or PROTOCOLS)
    }
    for g in dst_guests:
        inbound = _inbound(fleet, g, f.src)
        denied = _denied(fleet.exceptions, g, f.src)
        for proto in list(base):
            if proto not in inbound:
                del base[proto]
                continue
            allowed = _meet(base[proto], inbound[proto])
            if proto in denied:
                if denied[proto] is None:
                    del base[proto]
                    continue
                allowed = (ALL_PORTS if allowed is None else allowed) - denied[proto]  # type: ignore[operator]
            if allowed is not None and not allowed:
                del base[proto]
            else:
                base[proto] = allowed
    return base


def _ports(ports: frozenset[int]) -> str:
    out: list[str] = []
    run = sorted(ports)
    i = 0
    while i < len(run):
        j = i
        while j + 1 < len(run) and run[j + 1] == run[j] + 1:
            j += 1
        out.append(str(run[i]) if i == j else f"{run[i]}-{run[j]}")
        i = j + 1
    return ",".join(out)


def policy(fleet: Fleet) -> dict[str, Any]:
    """The policy document (``tagOwners``, ``acls``) for :func:`render`."""
    zones = sorted({g.zone for g in tailnet_guests(fleet)})
    tags = [zone_tag(z) for z in zones]
    acls: list[dict[str, Any]] = []
    if tags:
        acls.append(
            {
                "action": "accept",
                "src": [ADMINS],
                "proto": "tcp",
                "dst": [_dst(t, ADMIN_PORTS, "tcp") for t in tags],
            }
        )
    by_zone: dict[str, list[Guest]] = {}
    for g in tailnet_guests(fleet):
        by_zone.setdefault(g.zone, []).append(g)
    for f in fleet.flows:
        if f.src not in zones or f.dst not in zones or f.src == f.dst:
            continue
        for proto, ports in _granted(fleet, f, by_zone[f.dst]).items():
            rule: dict[str, Any] = {"action": "accept", "src": [zone_tag(f.src)], "proto": proto}
            rule["dst"] = [
                f"{zone_tag(f.dst)}:" + ("*" if proto == "icmp" or ports is None else _ports(ports))
            ]
            if rule not in acls:
                acls.append(rule)
    owners: dict[str, list[str]] = {t: [ADMINS] for t in tags}
    doc: dict[str, Any] = {"tagOwners": owners, "acls": acls}
    dep = fleet.deploy
    if dep:
        for z in dep["zones"]:
            owners.setdefault(zone_tag(z), [ADMINS])
        owners[dep["tag"]] = list(dep["owners"])
        acls.extend(_deploy_rules(dep))
        doc["tests"] = _deploy_tests(dep, sorted(owners))
    return doc


def _deploy_rules(dep: Mapping[str, Any]) -> list[dict[str, Any]]:
    src = [dep["tag"]]
    rules = [
        {
            "action": "accept",
            "src": src,
            "proto": "tcp",
            "dst": [_dst(zone_tag(z), (SSH,), "tcp") for z in dep["zones"]],
        }
    ]
    for e in dep["exceptions"]:
        ports = () if e["ports"] == ANY_PORT else e["ports"]
        dst = [_dst(zone_tag(z), ports, "tcp") for z in e["zones"]]
        rules.append({"action": "accept", "src": src, "proto": "tcp", "dst": dst})
    return rules


def _deploy_tests(dep: Mapping[str, Any], all_tags: list[str]) -> list[dict[str, Any]]:
    """Tailscale policy tests: the deploy tag reaches exactly its zones on SSH (and listed
    exceptions), nothing else; no zone tag reaches it."""
    tag = dep["tag"]
    extra: dict[str, set[int] | None] = {}  # zone -> exception ports (None: every port)
    for e in dep["exceptions"]:
        for z in e["zones"]:
            if e["ports"] == ANY_PORT:
                extra[z] = None
            elif extra.get(z, ()) is not None:
                extra.setdefault(z, set()).update(e["ports"])  # type: ignore[union-attr]
    accept: list[str] = []
    deny: list[str] = []
    for z in dep["zones"]:
        t = zone_tag(z)
        more = extra.get(z, set())
        accept += [f"{t}:{p}" for p in (SSH, *sorted(more or ()))]
        if more is not None:
            deny += [f"{t}:{p}" for p in PROBE_PORTS if p not in more]
    reached = {zone_tag(z) for z in dep["zones"]}
    others = [t for t in all_tags if t not in reached and t != tag]
    deny += [f"{t}:{p}" for t in others for p in (SSH, *PROBE_PORTS)]
    tests: list[dict[str, Any]] = [{"src": tag, "proto": "tcp", "accept": accept, "deny": deny}]
    tests += [
        {"src": t, "proto": "tcp", "deny": [f"{tag}:{p}" for p in (SSH, *PROBE_PORTS)]}
        for t in all_tags
        if t.startswith(ZONE_TAG_PREFIX)
    ]
    return tests


def render(fleet: Fleet) -> dict[str, str]:
    doc = policy(fleet)
    guests = tailnet_guests(fleet)
    L = [
        f"// {HEADER}",
        "// Tailscale policy from the site model (ADR-0016 decision 7): one tag per zone,",
        "// admins on SSH, and the site's zone-to-zone allows between zones with tailnet nodes.",
    ]
    if not guests:
        L.append(f"// no guest needs a control bound to {TAILSCALE_ROLE}: nothing is reachable")
    else:
        for z in sorted({g.zone for g in guests}):
            names = ", ".join(g.name for g in guests if g.zone == z)
            L.append(f"//   {zone_tag(z)}: {names}")
        if not fleet.flows:
            L.append("// the site model lists no zone-to-zone allows: admins on SSH only")
    dep = fleet.deploy
    if dep:
        reach = ", ".join(zone_tag(z) for z in dep["zones"])
        L.append(f"// {dep['tag']} (the deploy, tailnet.deploy): SSH to {reach}")
        for e in dep["exceptions"]:
            where = ", ".join(zone_tag(z) for z in e["zones"])
            ports = "every port" if e["ports"] == ANY_PORT else ",".join(map(str, e["ports"]))
            reason = checked(e["reason"], "tailnet.deploy exception reason")
            L.append(f"//   and tcp {ports} to {where}: {reason}")
        empty = [z for z in dep["zones"] if z not in {g.zone for g in guests}]
        if empty:
            L.append(f"//   no tailnet node yet in: {', '.join(empty)}")
    for n, line in enumerate(L):  # each // line stays one comment line
        checked(line, f"{FILE} header line {n + 1}")
    L.append(json.dumps(doc, indent=2, ensure_ascii=True))
    return {FILE: "\n".join(L) + "\n"}
