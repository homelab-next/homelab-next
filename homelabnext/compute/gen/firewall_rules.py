# SPDX-License-Identifier: Apache-2.0
"""Per-guest firewall rules files (Proxmox-style ``[OPTIONS]`` / ``[RULES]`` text).

Every vm and lxc whose NIC firewall flag is on gets ``firewall/<vmid>.fw``: the hypervisor reads
guest rules from ``/etc/pve/firewall/<VMID>.fw``, so a file named after the guest would be
silently ignored.  Inbound is default **drop**; outbound follows ``firewall_rules.policy_out``
(``ACCEPT`` unless the guest asks for default-deny egress with ``DROP`` or ``REJECT``); then
exactly the guest file's ``inbound_allow`` and ``outbound_allow`` entries, in file order.  A guest
with no rules gets the policies and nothing else: silence is never an implicit allow.  Rule
sources and destinations are ``any``, ``zone:<id>`` (the zone's subnet from the site model, and
its ``subnet6`` too where the zone has one: one line per address family, an ICMP allow as ICMPv6
on the IPv6 line) or a CIDR.

Guest rules only take effect while the datacenter firewall is on (``enable: 1`` in the
``[OPTIONS]`` of ``cluster.fw``).  That file also holds the operator's own cluster rules, so it is
not generated; ``firewall/verify-datacenter.sh`` checks the switch and that every rendered file is
installed unchanged, and exits non-zero otherwise.

Guests whose flag is off carry a documented exemption; they get no rules file and are listed with
their reason in ``firewall/EXEMPTIONS.md`` so the exception stays visible in review.
"""

from __future__ import annotations

from homelabnext.compute.model import ComputeError, Fleet, Guest
from homelabnext.generators.safe import checked

from ._text import HEADER

#: one hypervisor node applies this output: ``hnx guests render --node`` may narrow it to one
PER_NODE = True


def resolve_addresses(fleet: Fleet, ref: str) -> list[str | None]:
    """A rule's ``any`` (``[None]``: no address match, either family), CIDR (as written), or
    ``zone:<id>``: the zone's subnet, then its ``subnet6`` (site 1.4) where it has one, so an allow
    naming a zone reaches the zone's IPv6 hosts too.  A ``subnet6`` that is not a zone prefix
    (:func:`homelabnext.network.validate.subnet6_problem`) is refused, never rendered."""
    if ref == "any":
        return [None]
    if not ref.startswith("zone:"):
        return [ref]
    from homelabnext.network.validate import subnet6_problem

    z = fleet.zones.zone(ref[5:])
    if z is None:
        raise ComputeError(f"{ref}: no such zone")
    out: list[str | None] = [str(z.network)]
    if z.subnet6 is not None:
        net, why = subnet6_problem(z.subnet6)
        if net is None:
            raise ComputeError(f"{ref}: the zone's subnet6 {z.subnet6!r} {why}")
        out.append(str(net))
    return out


def _rule_lines(fleet: Fleet, rule: dict, direction: str) -> list[str]:
    side, ref = ("-source", rule["source"]) if direction == "IN" else ("-dest", rule["dest"])
    out = []
    for addr in resolve_addresses(fleet, ref):
        for proto in _protocols(rule["proto"], addr):
            parts = [f"{direction} ACCEPT", f"-p {proto}"]
            if rule.get("ports"):
                parts.append(f"-dport {rule['ports']}")
            if addr:
                parts.append(f"{side} {addr}")
            parts.append("-log nolog")
            line = " ".join(parts) + f" # {rule['name']}"
            out.append(checked(line, f"firewall rule {rule['name']}"))
    return out


def _protocols(proto: str, addr: str | None) -> tuple[str, ...]:
    """The ``-p`` values one rule renders as: ICMP is ICMPv6 for an IPv6 address, and both for
    ``any`` (no address match, either family), so a ping allowed from anywhere is not IPv4 only."""
    if proto != "icmp":
        return (proto,)
    if addr is None:
        return ("icmp", "ipv6-icmp")
    return ("ipv6-icmp",) if ":" in addr else ("icmp",)


def fw_name(g: Guest) -> str:
    if g.vmid is None:
        raise ComputeError(f"{g.id}: firewall rules need placement.vmid (the file is <vmid>.fw)")
    return f"{g.vmid}.fw"


#: a guest with this tag is held to its own addresses and has its refused egress logged
IP_FILTER_TAG = "ip-filter"


def guest_file(fleet: Fleet, g: Guest) -> str:
    filtered = IP_FILTER_TAG in g.tags
    L = [
        f"# {HEADER}",
        f"# {g.id} on {g.node}",
        "[OPTIONS]",
        "enable: 1",
        *(["ipfilter: 1"] if filtered else []),
        "policy_in: DROP",
        f"policy_out: {g.policy_out}",
        "log_level_in: nolog",
    ]
    if g.policy_out != "ACCEPT":
        L.append(f"log_level_out: {'info' if filtered else 'nolog'}")
    if filtered:
        L += ["", "[IPSET ipfilter-net0]"]
        L += [checked(a, f"address of {g.id}") for a in g.addresses]
    L += ["", "[RULES]"]
    L += [line for r in g.firewall_rules for line in _rule_lines(fleet, dict(r), "IN")]
    L += [line for r in g.outbound_rules for line in _rule_lines(fleet, dict(r), "OUT")]
    return "\n".join(L) + "\n"


def verify_script(names: list[str]) -> str:
    L = [
        "#!/bin/sh",
        f"# {HEADER}",
        "# Guest .fw files are inert unless the datacenter firewall is on.  Run on a cluster node",
        "# (or point HNX_PVE_FIREWALL_DIR at a copy) after installing the files next to this script.",
        "set -eu",
        'FW_DIR="${HNX_PVE_FIREWALL_DIR:-/etc/pve/firewall}"',
        'HERE="$(cd "$(dirname "$0")" && pwd)"',
        "status=0",
        'if ! awk \'/^\\[/ { s = $0 } s == "[OPTIONS]" && /^enable:[ \\t]*1[ \\t]*$/ { ok = 1 }'
        ' END { exit !ok }\' "$FW_DIR/cluster.fw" 2>/dev/null; then',
        "  echo \"datacenter firewall is off: set 'enable: 1' under [OPTIONS] in $FW_DIR/cluster.fw\" >&2",
        "  status=1",
        "fi",
    ]
    if names:
        L.append(f"for f in {' '.join(names)}; do")
        L += [
            '  if ! cmp -s "$HERE/$f" "$FW_DIR/$f"; then',
            '    echo "$FW_DIR/$f is missing or differs from the render" >&2',
            "    status=1",
            "  fi",
            "done",
        ]
    L.append('exit "$status"')
    return "\n".join(L) + "\n"


def exemptions(fleet: Fleet) -> str:
    L = [f"<!-- {HEADER} -->", "# Firewall exemptions", ""]
    exempt = [g for g in fleet.iac() if not g.nic_firewall]
    if not exempt:
        L.append("None. Every rendered guest NIC has the firewall flag on.")
    for g in exempt:
        ex = g.firewall_exemption or {}
        review = f" Review by {ex['review_by']}." if ex.get("review_by") else ""
        reason = str(ex.get("reason", "no reason recorded")).rstrip(".")
        L.append(f"* `{g.id}` (node `{g.node}`): {reason}.{review}")
    return "\n".join(L).rstrip("\n") + "\n"


def render(fleet: Fleet) -> dict[str, str]:
    out = {"firewall/EXEMPTIONS.md": exemptions(fleet)}
    names = []
    for g in fleet.iac():
        if g.nic_firewall:
            name = fw_name(g)
            if f"firewall/{name}" in out:
                raise ComputeError(f"{g.id}: vmid {g.vmid} already has a firewall file")
            out[f"firewall/{name}"] = guest_file(fleet, g)
            names.append(name)
    out["firewall/verify-datacenter.sh"] = verify_script(sorted(names))
    return out
