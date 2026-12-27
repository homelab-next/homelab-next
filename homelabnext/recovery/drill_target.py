# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery drills target``: the conformance target of one drill instance, or a refusal
(ADR-0042 decision 3).

A drill runs a capability's suite against a restored copy of a registry row.  The row's
conformance target is re-pointed at that copy: only the row's binding is kept, a ``domain`` setting
becomes :data:`DRILL_DOMAIN` (which resolves nowhere, so an endpoint nobody gave fails instead of
reaching the lab), and each endpoint is handed to the suite in its override variable.

Everything else is refused, by name, before anything starts.  The rule is an allow list, so what
cannot be judged is refused:

* an endpoint is a ``scheme://host:port`` whose host is loopback, an address of a restore zone of
  the site, or a name ``drill-*`` or ``*.drill.invalid``; never a host name of the live registry
  or the site file;
* a setting holds no URL, no address outside loopback and the restore zones, no live host name, no
  other DNS name, and no secret but ``secret:drill/*`` (the drill's own store) that neither the
  live registry nor the site file names; a setting named like a credential holds only such a
  reference, and one naming an environment variable only ``HNX_SECRET_DRILL_*``;
* the adapter is one of this package's: what another one reads cannot be known.

A refusal never quotes a value it could not classify: it may be a password.
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import re
import sys
import urllib.parse
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..registry import model

#: the domain a rendered target's ``domain`` setting becomes: reserved, resolves nowhere
DRILL_DOMAIN = "drill.invalid"
#: the area of the drill's own secret store
DRILL_STORE = f"secret:{'drill/'}"
_ADAPTERS = "homelabnext.conform.adapters."
_DRILL_NAME = re.compile(r"^(drill-[a-z0-9-]+|[a-z0-9-]+(\.[a-z0-9-]+)*\.drill\.invalid)\Z")
_DNS_NAME = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z]{2,}\Z")
_CREDENTIAL_KEY = re.compile(r"(password|passwd|token|secret|credential|_key)\Z")
_SPLIT = re.compile(r"[\s,;=|@()<>{}'\"]+")


class Refused(Exception):
    """The target may not be used for a drill; ``problems`` name what and where."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Rendered:
    """A target file for one drill instance, and the endpoint variables that go with it."""

    capability: str
    doc: dict
    environment: dict[str, str]


def _strings(value: Any, where: str) -> Iterator[tuple[str, str, str]]:
    """``(where, key, string)`` of every string under ``value``, mapping keys included."""
    key = where.rsplit(".", 1)[-1]
    if isinstance(value, str):
        yield where, key, value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield where, "", str(k)
            yield from _strings(v, f"{where}.{k}")
    elif isinstance(value, list | tuple):
        for v in value:
            yield from ((w, key, s) for w, _, s in _strings(v, where))
    elif not isinstance(value, int | float | type(None)):
        yield where, key, f"secret:unjudged:{type(value).__name__}"


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``text`` spells, with or without a port, a prefix length or brackets."""
    text = text.split("/", 1)[0]
    candidates = [text.strip("[]")]
    head, sep, port = text.rpartition(":")
    if sep and port.isdigit():
        candidates.append(head.strip("[]"))
    for c in candidates:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            continue
        return getattr(ip, "ipv4_mapped", None) or ip
    return None


class _Live:
    """What the live registry and the site file name."""

    def __init__(self, registry: model.Registry, site: Mapping[str, Any] | None) -> None:
        self.restore: list[Any] = []
        self.addresses: dict[Any, str] = {}
        self.names: dict[str, str] = {}
        self.secrets: set[str] = set()
        for zone in (site or {}).get("zones", []):
            if zone.get("purpose") == "restore":
                self.restore.append(ipaddress.ip_network(zone["subnet"]))
        for host in registry.hosts.values():
            self._address(host.address, f"the registry host {host.name}")
            self.names[host.name.lower()] = "host"
        rows = registry.rows(*model.STANDINGS)
        for row in rows:
            if row.public_hostname:
                self.names[row.public_hostname.lower()] = "public hostname"
        services = {r.name: r for r in rows}
        self.secrets.update(ref for _, ref in model.service_secret_refs(services))
        self.secrets.update(
            r.metrics["auth"]["secret"]
            for r in rows
            if isinstance((r.metrics or {}).get("auth"), Mapping) and "secret" in r.metrics["auth"]
        )
        for where, key, text in _strings(site or {}, "site"):
            if text.startswith("secret:"):
                self.secrets.add(text)
                continue
            for token in _SPLIT.split(text.lower()):
                if ip := _ip(token):
                    self._address(str(ip), f"the site file ({where})")
                elif _DNS_NAME.match(token.rstrip(".")) or (
                    key in ("name", "hostname", "host") and token
                ):
                    self.names[token.rstrip(".")] = "site name"
        self.domain = registry.domain.lower()

    def _address(self, text: str, what: str) -> None:
        if ip := _ip(text):
            self.addresses.setdefault(ip, what)

    def address_problem(self, ip: Any) -> str | None:
        if ip.is_loopback or any(ip in net for net in self.restore):
            # a registry host is live wherever it is
            what = self.addresses.get(ip, "")
            return f"names a live address: {ip}, {what}" if "registry" in what else None
        if ip in self.addresses:
            return f"names a live address: {ip}, {self.addresses[ip]}"
        return f"names an address that is neither loopback nor in a restore zone: {ip}"

    def name_problem(self, name: str) -> str | None:
        name = name.rstrip(".")
        if name in self.names:
            return f"names a live {self.names[name]}: {name}"
        if name == self.domain or name.endswith("." + self.domain):
            return f"names a live name under {self.domain}: {name}"
        return None


def _setting_problems(where: str, key: str, text: str, live: _Live) -> Iterator[str]:
    if text.startswith("secret:"):
        if text in live.secrets:
            yield f"{where}: names a live secret: {text}"
        elif not text.startswith(DRILL_STORE) or ".." in text:
            yield f"{where}: names a secret outside the drill's store ({DRILL_STORE}*): {text}"
        return
    if _CREDENTIAL_KEY.search(key) and text:
        yield f"{where}: holds a value that is not a secret reference of the drill's store"
        return
    if key.endswith("_env") and not text.startswith("HNX_SECRET_DRILL_"):
        yield f"{where}: names an environment variable that is not the drill's (HNX_SECRET_DRILL_*)"
        return
    if "://" in text:
        yield f"{where}: holds a URL; a target names none"
        return
    if "secret:" in text:
        yield f"{where}: holds a secret reference inside other text"
        return
    for token in _SPLIT.split(text.lower()):
        token = token.strip(".:")
        if not token:
            continue
        ip = _ip(token)
        if ip is not None:
            if why := live.address_problem(ip):
                yield f"{where}: {why}"
            continue
        # every piece, so that a name behind a scheme-like prefix or a port is still read
        for part in filter(None, (p.strip(".") for p in re.split(r"[/:]", token))):
            ip = _ip(part)
            why = live.address_problem(ip) if ip is not None else live.name_problem(part)
            # an absolute path's file names look like DNS names; a live name in it is refused above
            unread = ip is None and why is None and not token.startswith("/")
            if unread and _DNS_NAME.match(part) and not part.endswith(".drill.invalid"):
                why = f"names a host that cannot be judged: {part}"
            if why:
                yield f"{where}: {why}"


def _endpoint(capability: str, url: str, live: _Live) -> str | None:
    """Why ``url`` cannot be the drill instance's endpoint, or None."""
    where = f"endpoint {capability}"
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return f"{where}: is not a URL"
    if (
        not (host and port and parts.scheme.isalpha())
        or "@" in parts.netloc
        or parts.path
        or parts.query
        or parts.fragment
        or any(c.isspace() for c in url)
    ):
        return f"{where}: is not scheme://host:port and nothing else"
    ip = _ip(host)
    if ip is not None:
        why = live.address_problem(ip)
    else:
        why = live.name_problem(host)
        if why is None and not _DRILL_NAME.match(host):
            why = f"names a host that is not the drill's (drill-* or *.drill.invalid): {host}"
    return f"{where}: {why}" if why else None


def render(
    registry: model.Registry,
    row_name: str,
    target: Mapping[str, Any],
    endpoints: Mapping[str, str],
    *,
    site: Mapping[str, Any] | None,
) -> Rendered:
    """The target of a drill of ``row_name`` against ``endpoints`` (``{capability: url}`` of the
    drill instance and of what it needs), from the row's conformance target.  :class:`Refused` for
    anything that reaches, or may reach, the live lab; ``site=None`` is a lab with no site file."""
    row = registry.row(row_name, *model.STANDINGS)
    if row is None:
        raise Refused([f"row {row_name}: not in the registry"])
    cap = row.capability
    binding = (target.get("capabilities") or {}).get(cap)
    if not isinstance(binding, Mapping):
        raise Refused([f"the target has no binding for the row's capability {cap}"])
    problems = []
    adapter = binding.get("adapter")
    if not (isinstance(adapter, str) and adapter.startswith(_ADAPTERS) and ":" in adapter):
        problems.append(
            f"capabilities.{cap}.adapter: not an adapter of {_ADAPTERS[:-1]}; a drill judges the "
            "restored product, never a fake or code it cannot judge"
        )
    unknown = sorted(set(binding) - {"adapter", "config", "features", "waive", "versions"})
    if unknown:
        problems.append(f"capabilities.{cap}: cannot judge the key(s) {', '.join(unknown)}")
    try:
        live = _Live(registry, site)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Refused([f"the site file cannot be judged ({type(exc).__name__})"]) from None
    config = copy.deepcopy(dict(binding.get("config") or {}))
    if "domain" in config:
        config["domain"] = DRILL_DOMAIN
    if "resolver" in config:
        problems.append(f"capabilities.{cap}.config.resolver: cannot be judged")
    for key, value in config.items():
        if key == "domain":
            continue
        for where, leaf, text in _strings(value, f"capabilities.{cap}.config.{key}"):
            problems += _setting_problems(where, leaf, text, live)
    for where, _, text in _strings(binding.get("waive") or {}, f"capabilities.{cap}.waive"):
        for token in _SPLIT.split(text.lower()):
            if ((ip := _ip(token.strip(".:"))) and live.address_problem(ip)) or (
                token.strip(".:") in live.names and "." in token.strip(".:")
            ):
                problems.append(f"{where}: names something live")
        if "secret:" in text:
            problems.append(f"{where}: holds a secret reference")
    if cap not in endpoints:
        problems.append(f"endpoint {cap}: not given")
    for name, url in sorted(endpoints.items()):
        if why := _endpoint(name, url, live):
            problems.append(why)
    if problems:
        raise Refused(problems)
    doc = {
        "name": f"drill-{row_name}",
        "capabilities": {cap: {**{k: v for k, v in binding.items() if k != "config"}}},
    }
    doc["capabilities"][cap]["config"] = config
    env = {model.env_var_name(name): url for name, url in sorted(endpoints.items())}
    return Rendered(cap, copy.deepcopy(doc), env)


def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--registry", required=True, type=Path, help="the live registry")
    ap.add_argument("--row", required=True, help="the registry row that is drilled")
    ap.add_argument("--target", required=True, type=Path, help="the row's conformance target")
    ap.add_argument(
        "--endpoint",
        action="append",
        default=[],
        metavar="CAPABILITY=URL",
        help="an endpoint of the drill instance (scheme://host:port); repeat for each",
    )
    site = ap.add_mutually_exclusive_group(required=True)
    site.add_argument("--site", type=Path, help="the site file")
    site.add_argument("--no-site", action="store_true", help="the lab has no site file")
    ap.add_argument("--out", type=Path, help="write the target here (default: standard output)")
    ap.add_argument("--env-out", type=Path, help="write the endpoint variables here (NAME=value)")


def command(args: argparse.Namespace) -> int:
    """Exit 0 rendered, 1 refused, 2 an unreadable or unusable input."""
    from .. import sops
    from .._yaml import safe_load

    try:
        registry = model.load(args.registry)
        target = safe_load(args.target.read_text(encoding="utf-8"))
        site = None if args.no_site else safe_load(sops.read_text(args.site))
        if not isinstance(target, Mapping) or not isinstance(site, Mapping | None):
            raise ValueError("the target and the site file are mappings")
        pairs = [e.partition("=") for e in args.endpoint]
        if not all(sep for _, sep, _ in pairs):
            raise ValueError("--endpoint is CAPABILITY=URL")
        out = render(registry, args.row, target, {c: u for c, _, u in pairs}, site=site)
    except Refused as exc:
        for problem in exc.problems:
            print(f"hnx recovery drills target: refused: {problem}", file=sys.stderr)
        return 1
    except (OSError, ValueError, yaml.YAMLError, sops.SopsError, model.RegistryError) as exc:
        print(f"hnx recovery drills target: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    text = yaml.safe_dump(out.doc, sort_keys=False)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.env_out:
        lines = "".join(f"{k}={v}\n" for k, v in out.environment.items())
        args.env_out.write_text(lines, encoding="utf-8")
    return 0
