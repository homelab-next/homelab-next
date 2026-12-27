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
  or the site file.  Loopback only on a port the caller names as the drill instance's, and that
  neither the live registry nor the lab's compose file publishes;
* a setting holds no URL, no address outside the restore zones (loopback by the endpoints' rule),
  no address in a short or numeric form, no live host name, no other DNS name (a relative path to
  a file of a known kind is a path), and no secret but ``secret:drill/*`` (the drill's own store)
  that neither the live registry nor the site file names; a setting named like a credential holds
  only such a reference, and one naming an environment variable only ``HNX_SECRET_DRILL_*``;
* ``features`` are plain names and ``versions`` are ``MAJOR.MINOR``;
* the adapter is a function or class defined in one of this package's adapter modules: what
  anything else reads cannot be known.

A refusal never quotes a value it could not classify: it may be a password.
"""

from __future__ import annotations

import argparse
import ast
import copy
import ipaddress
import os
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
_ADAPTER = re.compile(rf"^{re.escape(_ADAPTERS)}([a-z][a-z0-9_]*):([A-Za-z][A-Za-z0-9_]*)\Z")
_ADAPTER_DIR = Path(__file__).resolve().parents[1] / "conform" / "adapters"
#: the lab-in-a-box's compose file in a checkout: its published ports are the running lab's
LAB_COMPOSE = (
    Path(__file__).resolve().parents[2] / "compose" / "lab-in-a-box" / "docker-compose.yml"
)
_DRILL_NAME = re.compile(r"^(drill-[a-z0-9-]+|[a-z0-9-]+(\.[a-z0-9-]+)*\.drill\.invalid)\Z")
_DNS_NAME = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z]{2,}\Z")
#: looked for anywhere in a setting's key, case and separators ignored
_CREDENTIAL_KEY = re.compile(r"pass|pwd|secret|token|cred|key|auth|bearer|cookie|psk")
#: a numeric setting that may be large without being an address
_SIZE_KEY = re.compile(r"max|bytes|size|limit|timeout")
_NUMBER = r"(0x[0-9a-f]+|[0-9]+)"
_NUMERIC = re.compile(rf"^{_NUMBER}(\.{_NUMBER}){{0,3}}\Z")
_FEATURE = re.compile(r"^[a-z][a-z0-9_-]*\Z")
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
#: file names that no top-level domain ends like
_FILE_NAME = re.compile(r"\.(yaml|yml|json|pem|crt|cer|toml|conf|ini|txt)\Z")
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


def _values(
    value: Any, where: str, keys: tuple[str, ...] = ()
) -> Iterator[tuple[str, tuple[str, ...], str | int]]:
    """``(where, keys above it, value)`` of every string and whole number under ``value``,
    mapping keys included (with no keys above them)."""
    if isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)):
        yield where, keys, value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield where, (), str(k)
            yield from _values(v, f"{where}.{k}", (*keys, str(k)))
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _values(v, where, keys)
    elif not isinstance(value, float | bool | type(None)):
        yield where, keys, f"secret:unjudged:{type(value).__name__}"


def _port(token: str) -> int | None:
    _, sep, port = token.rpartition(":")
    return int(port) if sep and port.isascii() and port.isdigit() else None


def _short_form(token: str) -> bool:
    """Does ``token`` spell an address as ``inet_aton`` reads it, other than in four plain parts?"""
    head, sep, port = token.rpartition(":")
    if sep and port.isdigit():
        token = head
    if not _NUMERIC.match(token):
        return False
    if "." in token:
        return True
    if token.startswith("0x") or (len(token) > 1 and token.startswith("0")):
        return True
    return len(token) > 7 and int(token) >= 1 << 24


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

    def __init__(
        self,
        registry: model.Registry,
        site: Mapping[str, Any] | None,
        drill_ports: frozenset[int] = frozenset(),
        published: frozenset[int] | None = None,
    ) -> None:
        self.drill_ports, self.published = drill_ports, published
        self.ports = {r.port for r in registry.rows(*model.STANDINGS)}
        self.ports |= {
            r.metrics["port"]
            for r in registry.rows(*model.STANDINGS)
            if (r.metrics or {}).get("port")
        }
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
        for where, keys, text in _values(site or {}, "site"):
            key = keys[-1] if keys else ""
            if not isinstance(text, str):
                continue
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

    def loopback_problem(self, port: int | None) -> str | None:
        """Why loopback on ``port`` may be the running lab and not the drill's instance."""
        if port not in self.drill_ports:
            return f"names loopback on a port that is not the drill instance's: {port}"
        if self.published is None:
            return "names loopback, and the lab's published ports cannot be read"
        if port in self.published or port in self.ports:
            return f"names loopback on a port the lab publishes: {port}"
        return None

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


def _setting_problems(
    where: str, keys: tuple[str, ...], value: str | int, live: _Live
) -> Iterator[str]:
    plain = [re.sub(r"[^a-z0-9]", "", k.lower()) for k in keys]
    env = bool(plain) and plain[-1].endswith("env")
    credential = not env and any(_CREDENTIAL_KEY.search(k) for k in plain)
    if isinstance(value, int):
        if credential:
            yield f"{where}: holds a value that is not a secret reference of the drill's store"
        elif value >= 1 << 24 and not (plain and _SIZE_KEY.search(plain[-1])):
            yield f"{where}: holds a number that may be an address"
        return
    text = value
    if text.startswith("secret:"):
        if text in live.secrets:
            yield f"{where}: names a live secret: {text}"
        elif not text.startswith(DRILL_STORE) or ".." in text:
            yield f"{where}: names a secret outside the drill's store ({DRILL_STORE}*): {text}"
        return
    if credential and text:
        yield f"{where}: holds a value that is not a secret reference of the drill's store"
        return
    if env and not text.startswith("HNX_SECRET_DRILL_"):
        yield f"{where}: names an environment variable that is not the drill's (HNX_SECRET_DRILL_*)"
        return
    if "://" in text:
        yield f"{where}: holds a URL; a target names none"
        return
    if "secret:" in text:
        yield f"{where}: holds a secret reference inside other text"
        return
    for token in _SPLIT.split(text.lower()):
        token = token.rstrip(".:")
        if not token:
            continue
        for why in _token_problems(token, live):
            yield f"{where}: {why}"


def _token_problems(token: str, live: _Live) -> Iterator[str]:
    ip = _ip(token)
    if ip is not None and ip.is_loopback:
        if why := live.loopback_problem(_port(token)) or live.address_problem(ip):
            yield why
        return
    if ip is not None:
        if why := live.address_problem(ip):
            yield why
        return
    if _short_form(token):
        yield f"writes an address or a number in a form that cannot be judged: {token}"
        return
    # every piece, so that a name behind a scheme-like prefix or a port is still read
    pieces = [p.strip(".") for p in re.split(r"[/:]", token)]
    relative = not token.startswith("/") and ":" not in token and ".." not in token.split("/")
    for i, part in enumerate(pieces):
        if not part:
            continue
        ip = _ip(part)
        if ip is not None:
            why = live.loopback_problem(None) if ip.is_loopback else live.address_problem(ip)
        elif part == "localhost":
            why = live.loopback_problem(_port(token))
        else:
            why = live.name_problem(part)
        # an absolute path's file names, and a relative path's file, look like DNS names
        is_file = relative and i == len(pieces) - 1 and _FILE_NAME.search(part)
        if ip is None and why is None and not token.startswith("/") and not is_file:
            if _short_form(part):
                why = f"writes an address or a number in a form that cannot be judged: {part}"
            elif _DNS_NAME.match(part) and not part.endswith(".drill.invalid"):
                why = f"names a host that cannot be judged: {part}"
        if why:
            yield why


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
        why = live.address_problem(ip) or (live.loopback_problem(port) if ip.is_loopback else None)
    else:
        why = live.name_problem(host)
        if why is None and not _DRILL_NAME.match(host):
            why = f"names a host that is not the drill's (drill-* or *.drill.invalid): {host}"
    return f"{where}: {why}" if why else None


def published_ports(compose: Path, environ: Mapping[str, str] | None = None) -> frozenset[int]:
    """The host ports ``compose`` publishes, with its own defaults, those of the ``.env`` files
    beside it and ``environ``'s; :class:`ValueError` or :class:`OSError` when one cannot be read."""
    from .._yaml import safe_load

    settings = [dict(os.environ if environ is None else environ)]
    for name in (".env", ".env.example"):
        file = compose.with_name(name)
        if file.is_file():
            lines = file.read_text(encoding="utf-8").splitlines()
            pairs = (ln.split("#", 1)[0].partition("=") for ln in lines)
            settings.append({k.strip(): v.strip() for k, sep, v in pairs if sep})
    found: set[int] = set()
    services = safe_load(compose.read_text(encoding="utf-8"))["services"]
    for service in services.values():
        for entry in service.get("ports", []):
            for setting in [{}, *settings]:
                if isinstance(entry, Mapping):
                    text = f"{entry['published']}:0"
                else:
                    text = re.sub(
                        r"\$\{(\w+)(?::?-([^}]*))?\}",
                        lambda m, s=setting: s.get(m[1]) or m[2] or "",
                        str(entry),
                    )
                parts = text.split("/", 1)[0].rsplit(":", 2)
                if len(parts) < 2:
                    raise ValueError(f"{compose}: cannot read the port {entry!r}")
                found.add(int(parts[-2]))
    return frozenset(found)


def render(
    registry: model.Registry,
    row_name: str,
    target: Mapping[str, Any],
    endpoints: Mapping[str, str],
    *,
    site: Mapping[str, Any] | None,
    drill_ports: frozenset[int] = frozenset(),
    published: frozenset[int] | None = None,
) -> Rendered:
    """The target of a drill of ``row_name`` against ``endpoints`` (``{capability: url}`` of the
    drill instance and of what it needs), from the row's conformance target.  :class:`Refused` for
    anything that reaches, or may reach, the live lab; ``site=None`` is a lab with no site file.
    Loopback is accepted on ``drill_ports`` only, and only with ``published``
    (:func:`published_ports`), which it may not be among."""
    row = registry.row(row_name, *model.STANDINGS)
    if row is None:
        raise Refused([f"row {row_name}: not in the registry"])
    cap = row.capability
    binding = (target.get("capabilities") or {}).get(cap)
    if not isinstance(binding, Mapping):
        raise Refused([f"the target has no binding for the row's capability {cap}"])
    problems = []
    adapter = binding.get("adapter")
    if not (isinstance(adapter, str) and _defined_adapter(adapter)):
        problems.append(
            f"capabilities.{cap}.adapter: not a function or class of a module of "
            f"{_ADAPTERS[:-1]}; a drill judges the restored product, never a fake or code it "
            "cannot judge"
        )
    unknown = sorted(set(binding) - {"adapter", "config", "features", "waive", "versions"})
    if unknown:
        problems.append(f"capabilities.{cap}: cannot judge the key(s) {', '.join(unknown)}")
    try:
        live = _Live(registry, site, drill_ports, published)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Refused([f"the site file cannot be judged ({type(exc).__name__})"]) from None
    config, features, versions, waive = (
        binding.get(k) if binding.get(k) is not None else empty
        for k, empty in (("config", {}), ("features", []), ("versions", []), ("waive", {}))
    )
    shapes = ((config, Mapping), (features, list), (versions, list), (waive, Mapping))
    if not all(isinstance(v, t) for v, t in shapes):
        raise Refused([*problems, f"capabilities.{cap}: a key has a shape that cannot be judged"])
    config = copy.deepcopy(dict(config))
    if "domain" in config:
        config["domain"] = DRILL_DOMAIN
    if "resolver" in config:
        problems.append(f"capabilities.{cap}.config.resolver: cannot be judged")
    for key, value in config.items():
        if key == "domain":
            continue
        for where, keys, item in _values(value, f"capabilities.{cap}.config.{key}", (str(key),)):
            problems += _setting_problems(where, keys, item, live)
    for name in features:
        if not (isinstance(name, str) and _FEATURE.match(name) and not live.name_problem(name)):
            problems.append(f"capabilities.{cap}.features: not a plain feature name")
    if not all(isinstance(v, str) and _VERSION.match(v) for v in versions):
        problems.append(f"capabilities.{cap}.versions: not MAJOR.MINOR")
    for where, _, text in _values(waive, f"capabilities.{cap}.waive"):
        for token in _SPLIT.split(str(text).lower()):
            token = token.strip(".:")
            if ((ip := _ip(token)) and live.address_problem(ip)) or (
                "." in token and token in live.names
            ):
                problems.append(f"{where}: names something live")
        if "secret:" in str(text):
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


def _defined_adapter(adapter: str) -> bool:
    """Is ``adapter`` a public function or class that its module defines and binds no other way?
    Read from the source: nothing is imported or run."""
    found = _ADAPTER.match(adapter)
    if not found:
        return False
    module, name = found.groups()
    try:
        tree = ast.parse((_ADAPTER_DIR / f"{module}.py").read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return False
    defined = other = False
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.ClassDef) and node.name == name:
            defined = True
        elif isinstance(node, ast.Import | ast.ImportFrom):
            other |= any((a.asname or a.name) == name for a in node.names)
        else:
            other |= any(
                isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store)
                for n in ast.walk(node)
            ) and not isinstance(node, ast.FunctionDef | ast.ClassDef)
    return defined and not other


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
    ap.add_argument(
        "--drill-port",
        action="append",
        default=[],
        type=int,
        help="a port of the drill instance on loopback; repeat for each",
    )
    ap.add_argument(
        "--compose-file",
        type=Path,
        default=LAB_COMPOSE,
        help="the lab's compose file: a loopback port it publishes is refused",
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
        published = None
        if args.compose_file.is_file():
            published = published_ports(args.compose_file)
        out = render(
            registry,
            args.row,
            target,
            {c: u for c, _, u in pairs},
            site=site,
            drill_ports=frozenset(args.drill_port),
            published=published,
        )
    except Refused as exc:
        for problem in exc.problems:
            print(f"hnx recovery drills target: refused: {problem}", file=sys.stderr)
        return 1
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        yaml.YAMLError,
        sops.SopsError,
        model.RegistryError,
    ) as exc:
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
