# SPDX-License-Identifier: Apache-2.0
"""ZoneLookup implementations: a mapping stub, a ``site.yml`` reader and a ``load_site`` adapter."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import (
    ComputeError,
    ComputeUnreadable,
    HostException,
    ZoneFlow,
    ZoneInfo,
    ZoneLookup,
)


class MappingZones:
    """A ZoneLookup over ready-made :class:`ZoneInfo` objects (tests, other tools)."""

    def __init__(self, zones: Iterable[ZoneInfo]):
        self._zones = {z.id: z for z in zones}

    def zone(self, zone_id: str) -> ZoneInfo | None:
        return self._zones.get(zone_id)

    def all(self) -> list[ZoneInfo]:
        """Every zone, in the order given."""
        return list(self._zones.values())


def zone_from_mapping(z: Mapping[str, Any]) -> ZoneInfo:
    """Build a ZoneInfo from a site-model style zone mapping (id, subnet, gateway, dhcp.range,
    subnet6)."""
    dhcp = z.get("dhcp") or {}
    rng = dhcp.get("range")
    return ZoneInfo(
        id=z["id"],
        subnet=z.get("subnet") or z["cidr"],
        gateway=z.get("gateway"),
        dhcp_range=(str(rng[0]), str(rng[1])) if rng else None,
        vlan_id=z.get("vlan_id"),
        internet=(z.get("egress") or {}).get("internet"),
        subnet6=z.get("subnet6"),
    )


class SiteAdapter:
    """Adapt a site-model object to ZoneLookup by duck typing.

    The object may offer ``zone(id)`` or a ``zones`` collection (mapping or list) whose items
    expose ``id``/``subnet``/``gateway``/``dhcp``/``vlan_id`` (and optionally ``subnet6``)
    attributes or keys.
    """

    def __init__(self, site: Any):
        self._site = site

    @staticmethod
    def _get(obj: Any, name: str) -> Any:
        return obj.get(name) if isinstance(obj, Mapping) else getattr(obj, name, None)

    def _convert(self, z: Any) -> ZoneInfo:
        if isinstance(z, ZoneInfo):
            return z
        dhcp = self._get(z, "dhcp")
        rng = self._get(dhcp, "range") if dhcp else None
        egress = self._get(z, "egress")
        return ZoneInfo(
            id=self._get(z, "id"),
            subnet=self._get(z, "subnet") or self._get(z, "cidr"),
            gateway=self._get(z, "gateway"),
            dhcp_range=(str(rng[0]), str(rng[1])) if rng else None,
            vlan_id=self._get(z, "vlan_id"),
            internet=self._get(egress, "internet") if egress else None,
            subnet6=self._get(z, "subnet6"),
        )

    def zone(self, zone_id: str) -> ZoneInfo | None:
        fn = getattr(self._site, "zone", None)
        found = fn(zone_id) if callable(fn) else None
        if found is None:
            zs = getattr(self._site, "zones", None)
            if isinstance(zs, Mapping):
                found = zs.get(zone_id)
            elif zs is not None:
                found = next((z for z in zs if self._get(z, "id") == zone_id), None)
        return None if found is None else self._convert(found)

    def all(self) -> list[ZoneInfo]:
        """Every zone the site's ``zones`` collection holds.  A site that offers only ``zone(id)``
        lists none, and validation says so when a guest needs every zone (extra addresses)."""
        zs = getattr(self._site, "zones", None)
        items = zs.values() if isinstance(zs, Mapping) else (zs or ())
        return [self._convert(z) for z in items]


def _site_error(exc: Exception) -> ComputeError:
    """The network loader's error as a compute error, keeping "cannot read" apart from "invalid"."""
    from homelabnext.network.loader import SiteUnreadable

    cls = ComputeUnreadable if isinstance(exc, SiteUnreadable) else ComputeError
    return cls(str(exc))


def read_site(path: str | Path) -> Mapping[str, Any]:
    """The site document, read once by the network model's own loader.

    ``homelabnext.network.load_site`` is the one reader of a site document, so a file that parses
    for ``hnx site`` parses here the same way (duplicate keys rejected, same error text).  This
    does not run the site validation: use ``hnx site validate`` for that.  Every ``site_*``
    reader below takes the path and reads it this way; :func:`site_facts` reads it once for all.
    """
    from homelabnext.network.loader import SiteError, load_site

    try:
        doc = load_site(path)
    except SiteError as exc:
        raise _site_error(exc) from exc
    if not isinstance(doc, Mapping) or not isinstance(doc.get("zones"), list):
        raise ComputeError(f"{path}: expected a mapping with a 'zones' list")
    return doc


def zones_from_site(doc: Mapping[str, Any]) -> tuple[ZoneLookup, str | None]:
    """The zones and the domain of a site document."""
    domain = (doc.get("site") or {}).get("domain")
    return MappingZones(zone_from_mapping(z) for z in doc["zones"]), domain


def open_site(path: str | Path) -> tuple[ZoneLookup, str | None]:
    """Read zones and the domain through the network model's own loader (:func:`read_site`)."""
    return zones_from_site(read_site(path))


#: the protocols a Tailscale rule can name (an IR rule for ``any`` covers them all)
TAILNET_PROTOCOLS = ("tcp", "udp", "icmp")


@dataclass
class _Decided:
    """First-match state of one protocol on one zone pair."""

    whole: str | None = None  # the action of the first rule matching every port
    ports: dict[int, str] = field(default_factory=dict)  # port -> the first matching action


def _ir_zone_rules(doc: Mapping[str, Any], zones: list[str]) -> list[Any]:
    """The network IR's own firewall rules for ``zone_to_zone``, in its evaluation order.

    ``homelabnext.network.ir`` builds the rules (protocol defaults, icmp beside ports, the
    ``to: any`` rules last); this only hands it the zone rules, so no registry is needed.
    """
    from homelabnext.network.ir import firewall_rules

    fw = doc.get("firewall") or {}
    z2z = [dict(r) for r in fw.get("zone_to_zone") or [] if isinstance(r, Mapping)]
    nets: defaultdict[str, str] = defaultdict(str, dict.fromkeys(zones, ""))
    try:
        return firewall_rules({"firewall": {"zone_to_zone": z2z}, "zones": []}, None, nets, {})
    except (KeyError, TypeError, ValueError) as exc:
        raise ComputeError(
            f"firewall.zone_to_zone: cannot read the rules ({exc!r}); check with hnx site validate"
        ) from exc


def flows_from_site(doc: Mapping[str, Any]) -> tuple[ZoneFlow, ...]:
    """The zone-to-zone traffic a site document allows, as flows between distinct zones.

    Derived from the network IR's evaluated rules (``homelabnext.network.ir``: first match wins,
    rules to a zone before rules to ``any``), never re-read from the document, so a flow allows
    exactly the (protocol, port) pairs the IR allows between the two zones, for tcp, udp and icmp.
    A zone pair whose three protocols are all allowed on every port is one flow with no
    protocols or ports (any).  ``service_exceptions`` (host-specific, to a service) are not zone
    flows and are not read.  An allow of a whole protocol after a port-level deny of it on the
    same pair (which the site validator refuses) cannot be written as allows and is an error.
    A rule to ``any`` never stands for a one-way zone (``egress.one_way``), which nothing reaches.
    """
    zones = [str(z["id"]) for z in doc.get("zones") or [] if isinstance(z, Mapping) and z.get("id")]
    # a one-way zone is never reached (the site validator refuses an allow to ``any`` on a site
    # that has one); this is read without that validation, so ``any`` never stands for it here
    one_way = {
        str(z["id"])
        for z in doc.get("zones") or []
        if isinstance(z, Mapping)
        and z.get("id")
        and isinstance(z.get("egress"), Mapping)
        and z["egress"].get("one_way")
    }
    state: dict[tuple[str, str], dict[str, _Decided]] = {}
    for rule in _ir_zone_rules(doc, zones):
        if rule.src.kind != "zone":
            continue
        if rule.dst.kind == "zone":
            dsts = [rule.dst.name]
        elif rule.dst.kind == "any":
            dsts = [z for z in zones if z not in one_way]
        else:
            continue
        protos = TAILNET_PROTOCOLS if rule.protocol == "any" else (rule.protocol,)
        for dst in dsts:
            if dst == rule.src.name:
                continue
            pair = state.setdefault(
                (rule.src.name, dst), {p: _Decided() for p in TAILNET_PROTOCOLS}
            )
            for proto in protos:
                d = pair.get(proto)
                if d is None or d.whole is not None:
                    continue
                if rule.ports:
                    for port in rule.ports:
                        d.ports.setdefault(port, rule.action)
                else:
                    d.whole = rule.action
    out: list[ZoneFlow] = []
    for (src, dst), pair in state.items():
        whole: list[str] = []
        ported: dict[tuple[int, ...], list[str]] = {}
        for proto, d in pair.items():
            if d.whole == "allow":
                denied = sorted(p for p, a in d.ports.items() if a == "deny")
                if denied:
                    raise ComputeError(
                        f"firewall.zone_to_zone: {src} -> {dst} allows {proto} on every port but "
                        f"{denied} after a port-level deny; a deny applies to the whole zone pair"
                    )
                whole.append(proto)
                continue
            allowed = tuple(sorted(p for p, a in d.ports.items() if a == "allow"))
            if allowed:
                ported.setdefault(allowed, []).append(proto)
        if len(whole) == len(TAILNET_PROTOCOLS):
            out.append(ZoneFlow(src, dst))
        elif whole:
            out.append(ZoneFlow(src, dst, tuple(whole)))
        out.extend(ZoneFlow(src, dst, tuple(protos), ports) for ports, protos in ported.items())
    return tuple(out)


def exceptions_from_site(doc: Mapping[str, Any], reg: Any) -> tuple[HostException, ...]:
    """The site's ``firewall.service_exceptions`` as host rules, from the network IR's own
    evaluation (:func:`homelabnext.network.ir.firewall_rules`): the host is the registry row's.
    Without a registry (or with no exceptions) there is nothing to read; an exception the registry
    cannot resolve is an error (``hnx site validate`` says which), never read as no exception."""
    from homelabnext.network.ir import firewall_rules

    fw = doc.get("firewall") or {}
    exc = [dict(e) for e in fw.get("service_exceptions") or [] if isinstance(e, Mapping)]
    if reg is None or not exc:
        return ()
    zones = [str(z["id"]) for z in doc.get("zones") or [] if isinstance(z, Mapping) and z.get("id")]
    nets: defaultdict[str, str] = defaultdict(str, dict.fromkeys(zones, ""))
    host_addr = {name: h.address for name, h in reg.hosts.items()}
    try:
        rules = firewall_rules(
            {"firewall": {"service_exceptions": exc, "zone_to_zone": []}, "zones": []},
            reg,
            nets,
            host_addr,
        )
    except (KeyError, TypeError, ValueError) as exc_:
        raise ComputeError(
            f"firewall.service_exceptions: cannot read the rules ({exc_!r}); "
            "check with hnx site validate"
        ) from exc_
    return tuple(
        HostException(
            r.action, r.src.name, r.dst.cidrs[0].split("/")[0], r.protocol, tuple(r.ports)
        )
        for r in rules
        if r.id.startswith("service_exceptions") and r.src.kind == "zone" and r.dst.cidrs
    )


def addresses_from_site(doc: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """The addresses a site document gives a name of its own, address -> the names: every static
    DNS ``A`` record (``dns.records.static``).  A value that is not an IPv4 address is skipped
    (``hnx site validate`` judges the record)."""
    import ipaddress

    out: dict[str, list[str]] = {}
    records = ((doc.get("dns") or {}).get("records") or {}).get("static") or []
    for r in records:
        if not isinstance(r, Mapping) or r.get("type") != "A":
            continue
        try:
            ip = ipaddress.ip_address(str(r.get("value", "")).strip())
        except ValueError:
            continue
        name = str(r.get("fqdn", "")).strip().lower().rstrip(".")
        out.setdefault(str(ip), []).append(name)
    return {a: tuple(sorted(set(n))) for a, n in out.items()}


def site_addresses(path: str | Path) -> dict[str, tuple[str, ...]]:
    """:func:`addresses_from_site` for a site file."""
    return addresses_from_site(read_site(path))


def site_delegated6(path: str | Path) -> Any:
    """The site's ``delegated_prefixes6`` (site 1.5) as written, or None when it declares none:
    returned unjudged, for compute validation to judge (an unusable value is a problem there,
    never read as "no declaration")."""
    return read_site(path).get("delegated_prefixes6")


def site_power(path: str | Path) -> dict[str, Any] | None:
    """The site's power facts (:func:`homelabnext.power.site_power`) for a site file, or None
    when it has no ``power`` section."""
    from homelabnext.power import site_power as facts

    return facts(read_site(path))


def site_flows(path: str | Path) -> tuple[ZoneFlow, ...]:
    """:func:`flows_from_site` for a site file."""
    return flows_from_site(read_site(path))


def site_deploy(path: str | Path) -> dict[str, Any] | None:
    """The deploy's tailnet access (:func:`homelabnext.tailnet.site_deploy`) for a site file, or
    None when it declares none; an invalid declaration is an error (the same rules as
    ``hnx site validate``), never read as "no deploy access"."""
    return deploy_from_site(read_site(path), path)


def deploy_from_site(doc: Mapping[str, Any], where: str | Path = "site") -> dict[str, Any] | None:
    """:func:`site_deploy` for a site document already read."""
    from homelabnext.tailnet import deploy_problems
    from homelabnext.tailnet import site_deploy as access

    problems = deploy_problems(doc)
    if problems:
        raise ComputeError(f"{where}: invalid tailnet.deploy", problems)
    return access(doc)


def site_facts(path: str | Path) -> dict[str, Any]:
    """Everything ``hnx guests`` takes from the site, from ONE read of the file (a SOPS-encrypted
    site is decrypted once): ``zones``, ``domain`` and the :func:`homelabnext.compute.load_fleet`
    keywords ``flows``, ``power``, ``deploy``, ``site_addresses`` and ``delegated6``."""
    from homelabnext.power import site_power as power

    doc = read_site(path)
    zones, domain = zones_from_site(doc)
    return {
        "doc": doc,
        "zones": zones,
        "domain": domain,
        "flows": flows_from_site(doc),
        "power": power(doc),
        "deploy": deploy_from_site(doc, path),
        "site_addresses": addresses_from_site(doc),
        "delegated6": doc.get("delegated_prefixes6"),
    }
