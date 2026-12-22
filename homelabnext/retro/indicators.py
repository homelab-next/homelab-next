# SPDX-License-Identifier: Apache-2.0
"""Indicators: read a person's list, normalise each value, skip what must not be searched.

Skipped values keep their reason.  Private, loopback, link-local, documentation and other
non-public addresses are never searched (they match the lab's own traffic), nor are names and
networks on an ignore list, nor hashes the lake does not store (MD5, SHA-1).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from pathlib import Path
from urllib.parse import SplitResult, urlsplit, urlunsplit

from .model import Indicator, RetroError, Skipped

__all__ = ["Ignore", "load_ignore", "load_indicators", "normalise", "read_lines"]

MAX_LIST = 100_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = {32: "md5", 40: "sha1"}
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")
_TLD = re.compile(r"(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})\Z")
_NO_HASH_TYPE = "the lake does not store {kind} hashes; only sha256 can match"
_RESOLVER = "a big public resolver"
#: resolvers that half the Internet asks; a feed that lists one would match every host that does
PUBLIC_RESOLVERS = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "1.1.1.1",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "1.0.0.1",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "8.8.8.8",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "8.8.4.4",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "9.9.9.9",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "149.112.112.112",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "208.67.222.222",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "208.67.220.220",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "94.140.14.14",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "94.140.15.15",  # no-raw-endpoint: allow the list itself; scrub-allow: a public resolver's own address
        "2606:4700:4700::1111",  # scrub-allow: a public resolver's own address
        "2606:4700:4700::1001",  # scrub-allow: a public resolver's own address
        "2001:4860:4860::8888",  # scrub-allow: a public resolver's own address
        "2001:4860:4860::8844",  # scrub-allow: a public resolver's own address
        "2620:fe::fe",  # scrub-allow: a public resolver's own address
        "2620:fe::9",  # scrub-allow: a public resolver's own address
    )
)
RESOLVER_NAMES = (
    "dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
    "dns.adguard-dns.com",
)  # fmt: skip


class Ignore:
    """Names (a listed domain and everything under it) and networks that are never searched."""

    def __init__(self, domains: Iterable[str] = (), networks: Iterable[str] = ()):
        self.domains = tuple(sorted({_fold_domain(d) for d in domains if str(d).strip()}))
        nets = []
        for n in networks:
            try:
                nets.append(ipaddress.ip_network(str(n).strip(), strict=False))
            except ValueError:
                raise RetroError(f"ignore list: not a network: {str(n)[:80]!r}") from None
        self.networks = tuple(nets)

    def domain(self, name: str) -> bool:
        return any(name == d or name.endswith("." + d) for d in self.domains)

    def address(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(addr.version == n.version and addr in n for n in self.networks)


def _fold_domain(text: str) -> str:
    return str(text).strip().lower().rstrip(".")


def _refang(text: str) -> str:
    return text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def _public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """None when the address may be searched, else the reason it may not."""
    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        return "link-local address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_private:  # also covers the documentation ranges and shared address space
        return "private or documentation address"
    if addr.is_reserved:
        return "reserved address"
    return None


def _canonical_url(parts: SplitResult) -> str:
    """A URL as a request shows it: scheme and host in lower case, ``/`` for an empty path, no
    fragment (it is never sent)."""
    user, at, host = parts.netloc.rpartition("@")
    return urlunsplit(
        (parts.scheme.lower(), user + at + host.lower(), parts.path or "/", parts.query, "")
    )


def _resolver_name(name: str) -> bool:
    return any(name == d or name.endswith("." + d) for d in RESOLVER_NAMES)


def _domain(text: str) -> str | None:
    name = _fold_domain(text)
    if not name or len(name) > 253 or "." not in name:
        return None
    labels = name.split(".")
    if not all(_LABEL.match(x) for x in labels) or not _TLD.match(labels[-1]):
        return None
    return name


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text.strip().strip("[]"))
    except ValueError:
        return None


def normalise(raw: str, ignore: Ignore | None = None, *, source: str = "") -> Indicator | Skipped:
    """One value as an :class:`Indicator`, or a :class:`Skipped` that says why not.  The kind is
    read from the value: 64 hex digits, an address, ``scheme://``, else a domain."""
    ignore = ignore or Ignore()
    text = _refang(str(raw).strip())
    if not text:
        return Skipped(str(raw)[:80], "empty value")
    shown = text[:200]
    low = text.lower()
    if re.fullmatch(r"[0-9a-f]+", low) and len(low) in (*_HEX, 64):
        if len(low) in _HEX:
            return Skipped(shown, _NO_HASH_TYPE.format(kind=_HEX[len(low)]), "hash")
        return Indicator("sha256", low, source)
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return Skipped(shown, "not an http or https URL", "url")
        host = parts.hostname
        addr = _address(host)
        if addr is not None:
            why = _public(addr) or ("on the ignore list" if ignore.address(addr) else None)
        else:
            why = "on the ignore list" if ignore.domain(_fold_domain(host)) else None
        if why:
            return Skipped(shown, f"URL host: {why}", "url")
        return Indicator("url", _canonical_url(parts), source)
    addr = _address(text)
    if addr is not None:
        why = _public(addr)
        if why:
            return Skipped(shown, why, "ip")
        if ignore.address(addr):
            return Skipped(shown, "on the ignore list", "ip")
        if addr in PUBLIC_RESOLVERS:
            return Skipped(shown, _RESOLVER, "ip")
        return Indicator("ip", addr.compressed.lower(), source)
    name = _domain(text)
    if name is None:
        return Skipped(shown, "not a domain, address, sha256 or URL")
    if ignore.domain(name):
        return Skipped(shown, "on the ignore list", "domain")
    if _resolver_name(name):
        return Skipped(shown, _RESOLVER, "domain")
    return Indicator("domain", name, source)


def read_lines(path: str | Path) -> list[str]:
    """The values of a list file: one per line, ``#`` comments and blank lines left out."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RetroError(f"cannot read {path}: {exc}") from exc
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    if len(out) > MAX_LIST:
        raise RetroError(f"{path}: more than {MAX_LIST} values; split the list")
    return out


def load_ignore(
    path: str | Path | None, domains: Sequence[str] = (), networks: Sequence[str] = ()
) -> Ignore:
    """An ignore list from settings and an optional file (a line is a network when it parses as one)."""
    doms, nets = list(domains), list(networks)
    if path:
        for line in read_lines(path):
            (nets if _is_network(line) else doms).append(line)
    return Ignore(doms, nets)


def _is_network(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def load_indicators(
    path: str | Path, ignore: Ignore | None = None
) -> tuple[list[Indicator], list[Skipped]]:
    """A list file as (indicators, skipped); a repeated value is kept once."""
    found: dict[tuple[str, str], Indicator] = {}
    skipped: list[Skipped] = []
    for line in read_lines(path):
        r = normalise(line, ignore)
        if isinstance(r, Skipped):
            skipped.append(r)
        else:
            found.setdefault((r.kind, r.value), r)
    return list(found.values()), skipped
