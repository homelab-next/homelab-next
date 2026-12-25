# SPDX-License-Identifier: Apache-2.0
"""Guest model: the parsed, schema-valid view of ``guest.schema.json`` plus the zone interface.

This module does not import the site-model package: it codes against the small
:class:`ZoneLookup` protocol, which a stub, a plain mapping and the ``homelabnext.network.load_site``
reader (:func:`homelabnext.compute.zones.open_site`) all satisfy.  The rest of the compute package
does read the site through the network package (its loader, the IR's ``firewall_rules``, the
validator's IPv6 prefix rules), so there is one reader of a site, not two.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import cache
from typing import Any, Protocol, runtime_checkable

from homelabnext.conform.registry import CAPABILITIES

#: The eighteen core conformance capabilities (``hnx conform list``): the harness's own list,
#: re-exported, never a copy of it.  A guest's ``capability`` may be any of
#: :func:`guest_capabilities`, a wider set.
KNOWN_CAPABILITIES: tuple[str, ...] = CAPABILITIES


@cache
def guest_capabilities() -> frozenset[str]:
    """The ``cap:`` ids a guest may declare as its ``capability``: every capability the platform
    names, read from the one vocabulary the agent and MCP rules use
    (:func:`homelabnext.mcp.servers.known_capabilities`: the capability-class table
    ``homelabnext/agent/tool_classes.yml``, which classes every capability the registry, the
    conformance contracts, ``capabilities.yml`` and the module slots name, plus the core and
    extended conformance suites).  So an edge, DNS, backup or hypervisor guest declares
    ``cap:edge``, ``cap:dns``, ``cap:backup`` or ``cap:hypervisor`` instead of the nearest of the
    eighteen, and a capability added to the platform is a guest capability without a third list."""
    from homelabnext.mcp.servers import known_capabilities

    return frozenset(known_capabilities())


#: The capability inventory groups named in docs/role-interface.md section 5.  One that is a
#: capability's derived group (cap_secrets, cap_idp, ...) is bound to that capability's registry
#: row when the registry places one, and free to join when it places none; the others name no
#: registry capability and are always free to join (docs/role-interface.md, "Who may join a
#: group"): the guest file's review, not the registry check, gates joining them.
ROLE_GROUPS: tuple[str, ...] = (
    "cap_siem",
    "cap_lake",
    "cap_query",
    "cap_inference",
    "cap_edge",
    "cap_idp",
    "cap_secrets",
    "cap_orchestration",
    "cap_broker",
    "cap_cases",
    "cap_tip",
    "cap_monitoring",
    "cap_decision",
    "cap_nifi",
    # central defense products (ADR-0016 decision 7): the host a central control's role runs on
    "cap_sensor",
    "cap_scanner",
    "cap_backup",
)


def group_for_capability(capability: str) -> str:
    """``cap:lake-query`` -> ``cap_lake_query`` (the derived group every capability may use)."""
    return "cap_" + capability.removeprefix("cap:").replace("-", "_")


def allowed_groups() -> frozenset[str]:
    return frozenset(ROLE_GROUPS) | {group_for_capability(c) for c in guest_capabilities()}


@dataclass(frozen=True)
class ZoneInfo:
    """What the compute model needs to know about one network zone."""

    id: str
    subnet: str
    gateway: str | None = None
    dhcp_range: tuple[str, str] | None = None
    vlan_id: int | None = None
    #: the site model's ``egress.internet`` for the zone (``allow`` or ``deny``, enforced by the
    #: router); None when the source does not say
    internet: str | None = None
    #: the site model's ``subnet6`` (site 1.4): the zone's IPv6 prefix, or None when it gives none
    subnet6: str | None = None

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.subnet, strict=True)  # type: ignore[return-value]


@dataclass(frozen=True)
class ZoneFlow:
    """One zone-to-zone flow the site model allows (``firewall.zone_to_zone``, action allow).

    Empty ``protocols`` / ``ports`` mean any.  Read by :func:`homelabnext.compute.zones.site_flows`;
    the ``tailscale-acl`` target turns these into tailnet ACLs so remote access follows the
    site model."""

    src: str
    dst: str
    protocols: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class HostException:
    """One ``firewall.service_exceptions`` rule of the site model, evaluated by the network IR:
    ``action`` traffic from zone ``src`` to ``address`` (a host) on ``protocol`` (``any`` or one of
    tcp/udp/icmp) and ``ports`` (empty: every port).  The router evaluates these before the zone
    rules, so a deny here overrides a zone allow for that one host.  Read by
    :func:`homelabnext.compute.zones.exceptions_from_site` for the ``tailscale-acl`` target."""

    action: str
    src: str
    address: str
    protocol: str = "any"
    ports: tuple[int, ...] = ()


@runtime_checkable
class ZoneLookup(Protocol):
    """What the compute model asks of a site model: a zone by id, and every zone (validation holds
    a guest's ``network.extra_addresses`` against every zone, guests or none in it)."""

    def zone(self, zone_id: str) -> ZoneInfo | None: ...

    def all(self) -> list[ZoneInfo]: ...


@dataclass(frozen=True)
class Problem:
    where: str
    message: str

    def __str__(self) -> str:
        return f"{self.where}: {self.message}"


class ComputeError(Exception):
    def __init__(self, message: str, problems: Iterable[Problem | str] = ()):
        self.problems = [str(p) for p in problems]
        super().__init__(message + "".join(f"\n  - {p}" for p in self.problems))


class ComputeUnreadable(ComputeError):
    """An input file (site, guest, policies, nodes, keys, baselines) or the guest directory cannot
    be read or parsed: bad input (``hnx guests`` exit 2), not an invalid guest set (exit 1)."""


@dataclass(frozen=True)
class Guest:
    """A schema-valid guest.  ``raw`` is the document; properties give defaulted access."""

    raw: Mapping[str, Any] = field(repr=False)
    source: str = ""

    @property
    def id(self) -> str:
        return self.raw["id"]

    @property
    def name(self) -> str:
        return self.id.removeprefix("guest:")

    @property
    def kind(self) -> str:
        return self.raw["kind"]

    @property
    def provisioning(self) -> str:
        return self.raw["provisioning"]

    @property
    def node(self) -> str:
        return self.raw["placement"]["node"]

    @property
    def vmid(self) -> int | None:
        return self.raw["placement"].get("vmid")

    @property
    def vmid_scheme(self) -> str:
        return self.raw["placement"].get("vmid_scheme", "freeform")

    @property
    def ip(self) -> str:
        return self.raw["network"]["ip"]

    @property
    def extra_addresses(self) -> tuple[str, ...]:
        """(guest 1.6) The other addresses the guest sends from, as written; validation holds
        each to a canonical bare address (:func:`homelabnext.compute.validate`)."""
        return tuple(
            str(a.get("address", ""))
            for a in self.raw["network"].get("extra_addresses") or ()
            if isinstance(a, Mapping)
        )

    @property
    def addresses(self) -> tuple[str, ...]:
        """``network.ip`` first, then ``network.extra_addresses``: every address the guest sends
        from that the guest model knows."""
        return (self.ip, *self.extra_addresses)

    @property
    def zone(self) -> str:
        return self.raw["network"]["zone"]

    @property
    def capability(self) -> str:
        return self.raw["capability"]

    @property
    def groups(self) -> list[str]:
        return list(self.raw.get("capability_groups", []))

    @property
    def tags(self) -> list[str]:
        return list(self.raw.get("tags", []))

    @property
    def cpu(self) -> Mapping[str, Any]:
        return self.raw.get("resources", {}).get("cpu", {})

    @property
    def memory(self) -> Mapping[str, Any]:
        return self.raw.get("resources", {}).get("memory", {})

    @property
    def disks(self) -> list[Mapping[str, Any]]:
        return list(self.raw.get("resources", {}).get("disks", []))

    @property
    def image(self) -> Mapping[str, Any]:
        return self.raw.get("image", {})

    @property
    def cloudinit(self) -> Mapping[str, Any]:
        return self.raw.get("cloudinit", {})

    @property
    def network(self) -> Mapping[str, Any]:
        return self.raw["network"]

    @property
    def nic_firewall(self) -> bool:
        """Effective per-NIC firewall flag: on unless explicitly ``disabled`` (on by default)."""
        return self.network.get("firewall", "enabled") != "disabled"

    @property
    def firewall_exemption(self) -> Mapping[str, Any] | None:
        return self.network.get("firewall_exemption")

    @property
    def firewall_rules(self) -> list[Mapping[str, Any]]:
        """Inbound allow rules."""
        return list(self.raw.get("firewall_rules", {}).get("inbound_allow", []))

    @property
    def outbound_rules(self) -> list[Mapping[str, Any]]:
        """Outbound allow rules (meaningful with ``policy_out`` DROP or REJECT)."""
        return list(self.raw.get("firewall_rules", {}).get("outbound_allow", []))

    @property
    def policy_out(self) -> str:
        return self.raw.get("firewall_rules", {}).get("policy_out", "ACCEPT")

    @property
    def scope(self) -> str | None:
        """``in`` / ``out`` when the file says so, else None (see ``homelabnext.scope``)."""
        return self.raw.get("scope")

    @property
    def gpu(self) -> Mapping[str, Any] | None:
        return self.raw.get("gpu")

    @property
    def backup(self) -> Mapping[str, Any]:
        return self.raw.get("backup", {})

    @property
    def baseline(self) -> Mapping[str, Any]:
        """``baseline`` (1.3): ``names``/``add``/``remove`` or ``exemption``; {} when absent."""
        return self.raw.get("baseline", {})

    @property
    def lifecycle(self) -> Mapping[str, Any]:
        return self.raw.get("lifecycle", {})

    @property
    def shared_dirs(self) -> list[Mapping[str, Any]]:
        return list(self.raw.get("shared_dirs", []))

    @property
    def owners(self) -> Mapping[str, Any]:
        return self.raw["owners"]

    @property
    def backup_policy(self) -> str:
        return self.backup.get("policy", "none")

    @property
    def is_iac(self) -> bool:
        """Rendered into infrastructure-as-code output (terraform, libvirt, cloud-init)."""
        return self.provisioning == "terraform" and self.kind in ("vm", "lxc")


@dataclass(frozen=True)
class Fleet:
    """A validated set of guests plus everything the generators need besides them."""

    guests: tuple[Guest, ...]
    zones: ZoneLookup
    domain: str = "example.internal"
    keys: Mapping[str, str] = field(default_factory=dict)
    policies: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: node name -> {"firewall": "enabled"|"disabled"}; a node not listed runs a firewall.
    nodes: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: the baseline set (``_baselines.yml``, :mod:`homelabnext.compute.baselines`); None = no set,
    #: so no guest is required to declare a baseline
    baselines: Any = None
    #: the zone-to-zone flows the site model allows (empty: a zones-only site, or none read)
    flows: tuple[ZoneFlow, ...] = ()
    #: the site's service exceptions as host rules (empty: none, or no registry to resolve them)
    exceptions: tuple[HostException, ...] = ()
    #: the site's power facts (:func:`homelabnext.power.site_power`); None = the site has no
    #: ``power`` section, so nothing has to declare what feeds it
    power: Mapping[str, Any] | None = None
    #: the deploy's tailnet access (:func:`homelabnext.tailnet.site_deploy`: tag, owners, zones,
    #: exceptions); None = the site declares none, so the policy gives the deploy tag nothing
    deploy: Mapping[str, Any] | None = None
    #: addresses the site model gives something other than a guest
    #: (:func:`homelabnext.compute.zones.site_addresses`: its static DNS ``A`` records), address ->
    #: the names it holds; no guest may claim one as an extra address unless the name is its own
    site_addresses: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    #: the site's ``delegated_prefixes6`` (site 1.5) as read, unvalidated
    #: (:func:`homelabnext.compute.zones.site_delegated6`): the global-unicast IPv6 prefixes the
    #: site declares its own; None = it declares none.  Validation judges it (the site file is
    #: read without ``hnx site validate``), and anything it cannot read holds nothing as the lab's
    delegated6: Any = None
    #: with a service registry: registry host name -> the capabilities its rows serve, of every
    #: standing (ADR-0039 decision 7).  A guest on such a host may declare one of them, or its
    #: ``cap_<capability>`` group, even outside the platform vocabulary (a site's own capability
    #: names never enter the public class table); every other guest keeps the vocabulary check
    placement: Mapping[str, frozenset[str]] = field(default_factory=dict)
    #: with a service registry: registry host name -> the names of its stateful rows
    #: (:func:`homelabnext.compute.loader.registry_stateful`); a hypervisor that holds one cannot
    #: opt out of backup (ADR-0042 decision 1)
    stateful: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    #: guest name -> its place in the start order after a power cut
    #: (:func:`homelabnext.recovery.graph.machine_tiers`, ADR-0042 decision 7); a guest not named,
    #: or an empty mapping, gets none
    start_order: Mapping[str, int] = field(default_factory=dict)

    def node_firewall(self, node: str) -> bool:
        """Whether the node (hypervisor) itself enforces a firewall.  Unlisted = yes (safe default)."""
        return self.nodes.get(node, {}).get("firewall", "enabled") != "disabled"

    def native_vlan(self, node: str, bridge: str) -> int | None:
        """The VLAN id ``_nodes.yml`` declares as ``bridge``'s native (untagged) VLAN on ``node``
        (``native_vlans``; the bridge is ``default`` for the site's default bridge), or None."""
        return (self.nodes.get(node, {}).get("native_vlans") or {}).get(bridge)

    def sorted(self) -> list[Guest]:
        return sorted(self.guests, key=lambda g: g.id)

    def iac(self) -> list[Guest]:
        return [g for g in self.sorted() if g.is_iac]

    def manual(self) -> list[Guest]:
        return [g for g in self.sorted() if g.provisioning == "manual"]

    def zone(self, guest: Guest) -> ZoneInfo:
        info = self.zones.zone(guest.zone)
        if info is None:  # validate() would have said so; generators fail loudly, never guess
            raise ComputeError(f"{guest.id}: unknown zone {guest.zone!r}")
        return info

    def gateway(self, guest: Guest) -> str:
        gw = guest.network.get("gateway", "inherit")
        if gw == "inherit":
            zi = self.zone(guest)
            if not zi.gateway:
                raise ComputeError(f"{guest.id}: zone {zi.id!r} has no gateway to inherit")
            return zi.gateway
        return gw

    def prefix_len(self, guest: Guest) -> int:
        return self.zone(guest).network.prefixlen

    def fqdn(self, guest: Guest) -> str:
        return f"{guest.name}.{self.domain}"
