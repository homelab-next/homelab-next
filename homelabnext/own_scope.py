# SPDX-License-Identifier: Apache-2.0
"""Is this address, host or domain ours? A pure classifier over a site's list and its registry.

An agent that reads threat reports asks this before it calls an indicator an adversary's: a site's
own public address or domain in a report must never end up on a block list. The list is a YAML
file the site keeps::

    version: 1
    confirmed: "2026-01-31"   # when a person or a job last checked the list
    max_age_days: 30          # older than this, "not listed" is no answer
    domains: [example.com]    # each name, and every name under it
    names: [spare-host]       # bare host names the registry does not hold
    addresses: [203.0.113.7]  # addresses or CIDR ranges: public ones matter most; no-raw-endpoint: allow a documentation example
    registry: registry/services.yml   # optional: lab.domain, hosts, services
    guests: registry/guests/          # optional: each guest's name and addresses
    notes: ["what the list does not cover"]

Verdicts: ``ours`` (listed); ``not-public`` (a private, reserved or documentation address: it
names no one's internet host); ``not-listed`` (a public address or a name the list does not
hold); ``unchecked`` (no answer: the list is stale, or the text cannot be read as one address or
name); ``not-applicable`` (a file hash). Only ``not-listed`` says anything is not ours.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["OwnScope", "OwnScopeError", "build", "classify"]

MAX_INDICATOR = 2048
_HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_KEYS = {
    "version",
    "confirmed",
    "max_age_days",
    "domains",
    "names",
    "addresses",
    "registry",
    "guests",
    "notes",
}
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class OwnScopeError(ValueError):
    """The list or a registry file is missing something or malformed: nothing can be checked."""


@dataclass(frozen=True)
class OwnScope:
    confirmed: dt.date
    max_age_days: int
    domains: frozenset[str]
    names: frozenset[str]
    networks: tuple[Network, ...]
    notes: tuple[str, ...]

    def stale(self, today: dt.date) -> bool:
        return (today - self.confirmed).days > self.max_age_days


def _name(text: Any) -> str | None:
    """A host or domain name in its plain form (lower case, ASCII, no final dot), or None."""
    if not isinstance(text, str):
        return None
    name = text.strip().lower().removesuffix(".")
    try:
        name = name.encode("idna").decode("ascii") if not name.isascii() else name
    except UnicodeError:
        return None
    labels = name.split(".")
    if not name or len(name) > 253 or not all(_LABEL.fullmatch(x) for x in labels):
        return None
    return None if labels[-1].isdigit() or re.fullmatch(r"0x[0-9a-f]+", name) else name


def _network(text: Any, what: str) -> Network:
    try:
        return ipaddress.ip_network(str(text), strict=False)
    except ValueError:
        raise OwnScopeError(f"{what}: {text!r} is not an address or a range") from None


def _strings(doc: Mapping[str, Any], key: str) -> list[str]:
    value = doc.get(key) or []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise OwnScopeError(f"{key} is a list of strings")
    return value


def _mapping(value: Any, what: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise OwnScopeError(f"{what} is a mapping")
    return value


def build(doc: Any, registry: Any = None, guests: Iterable[tuple[str, Any]] = ()) -> OwnScope:
    """The scope of a list document, plus what ``registry`` and ``guests`` (``(path, document)``)
    name. Raises :class:`OwnScopeError` on anything it cannot read: a part that is skipped would
    make one of our own hosts look like a stranger's."""
    if not isinstance(doc, Mapping) or set(doc) - _KEYS or doc.get("version") != 1:
        raise OwnScopeError(f"the list is version 1 with the keys {sorted(_KEYS)}")
    try:
        confirmed = dt.date.fromisoformat(str(doc.get("confirmed")))
    except ValueError:
        raise OwnScopeError("confirmed is a date, YYYY-MM-DD") from None
    age = doc.get("max_age_days", 30)
    if type(age) is not int or age < 1:
        raise OwnScopeError("max_age_days is a positive integer")
    domains: set[str] = set()
    names: set[str] = set()
    networks: list[Network] = []

    def add_name(value: Any, into: set[str], what: str) -> None:
        name = _name(value)
        if name is None:
            raise OwnScopeError(f"{what}: {value!r} is not a host or domain name")
        into.add(name)

    for value in _strings(doc, "domains"):
        add_name(value, domains, "domains")
    for value in _strings(doc, "names"):
        add_name(value, names, "names")
    networks += [_network(v, "addresses") for v in _strings(doc, "addresses")]
    reg = _mapping(registry, "the registry")
    lab = _mapping(reg.get("lab"), "registry lab")
    if lab.get("domain"):
        add_name(lab["domain"], domains, "registry lab.domain")
    for host, body in _mapping(reg.get("hosts"), "registry hosts").items():
        add_name(host, names, "registry hosts")
        if address := _mapping(body, f"registry host {host}").get("address"):
            networks.append(_network(address, f"registry host {host}"))
    for service, body in _mapping(reg.get("services"), "registry services").items():
        add_name(service, names, "registry services")
        if public := _mapping(body, f"registry service {service}").get("public_hostname"):
            add_name(public, names, f"registry service {service}")
    for path, guest in guests:
        body = _mapping(guest, path)
        ident = str(body.get("id", ""))
        if ident.startswith("guest:"):
            add_name(ident.removeprefix("guest:"), names, path)
        network = _mapping(body.get("network"), f"{path} network")
        if ip := network.get("ip"):
            networks.append(_network(str(ip).split("/")[0], path))
        extra = network.get("extra_addresses") or []
        if not isinstance(extra, list):
            raise OwnScopeError(f"{path} network.extra_addresses is a list")
        for item in extra:
            address = _mapping(item, f"{path} extra address").get("address")
            if not address:
                raise OwnScopeError(f"{path} network.extra_addresses: each has an address")
            networks.append(_network(str(address).split("/")[0], path))
    if not domains and not networks:
        raise OwnScopeError("the list holds no domain and no address: nothing to compare with")
    return OwnScope(
        confirmed, age, frozenset(domains), frozenset(names), tuple(networks),
        tuple(_strings(doc, "notes")),
    )  # fmt: skip


def _host_of(text: str) -> str:
    """The host part of an indicator: a URL, ``user@host``, ``host:port`` or ``host/path``."""
    if "://" in text or "/" in text or "@" in text or text.startswith("["):
        try:
            url = text if "://" in text else "//" + text
            return urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            return ""
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        return host if port.isdigit() else ""
    return text


def _refang(text: str) -> str:
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", text.strip())
    text = text.replace("[:]", ":").replace("[://]", "://")
    return re.sub(r"^h(?:xx|XX)p", "http", text)


def classify(scope: OwnScope, indicator: str, today: dt.date) -> dict[str, str]:
    """``{indicator, kind, value, verdict, why}`` for one indicator."""

    def answer(kind: str, value: str, verdict: str, why: str) -> dict[str, str]:
        if verdict == "not-listed" and scope.stale(today):
            verdict, why = "unchecked", f"the list was confirmed {scope.confirmed}: too old"
        return {"indicator": indicator[:MAX_INDICATOR], "kind": kind, "value": value,
                "verdict": verdict, "why": why}  # fmt: skip

    text = _refang(indicator) if len(indicator) <= MAX_INDICATOR else ""
    for prefix in ("ip:", "domain:", "url:", "hash:", "host:"):
        if text.lower().startswith(prefix) and not text[len(prefix) :].startswith("//"):
            text = text[len(prefix) :]
            break
    if _HASH.fullmatch(text.lower()):
        return answer("hash", text.lower(), "not-applicable", "a file hash has no owner to check")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        host = _host_of(text)
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError:
            network = None
    if network is not None:
        first = network.network_address
        mapped = getattr(first, "ipv4_mapped", None)
        if mapped is not None and network.prefixlen >= 96:
            network = ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}", strict=False)
            first = network.network_address
        value = str(first) if network.num_addresses == 1 else str(network)
        for own in scope.networks:
            if own.version == network.version and own.overlaps(network):
                return answer("address", value, "ours", f"listed address or range {own}")
        if not (first.is_global and network.broadcast_address.is_global) or first.is_multicast:
            return answer("address", value, "not-public", "not an address of one internet host")
        return answer("address", value, "not-listed", "no listed address holds it")
    name = _name(host)
    if name is None:
        return answer("unknown", text[:200], "unchecked", "not readable as one address or name")
    for domain in sorted(scope.domains):
        if name == domain or name.endswith("." + domain):
            return answer("name", name, "ours", f"under the own domain {domain}")
    if name in scope.names:
        return answer("name", name, "ours", "a registry name")
    if "." not in name:
        return answer("name", name, "unchecked", "a bare word the registry does not name")
    return answer("name", name, "not-listed", "under no listed domain")
