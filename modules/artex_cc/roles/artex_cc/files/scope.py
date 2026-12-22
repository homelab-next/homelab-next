# SPDX-License-Identifier: Apache-2.0
"""Pure scope classifier for ARTEX-CC: load ``scope.yml``, classify one IP or CIDR.

A scope.yml names three classes:

* ``target`` -- destinations the assessment engine MAY replicate methods against. Private IP
  space (RFC1918), the operator's own AWS account ids, and the ephemeral range slice.
* ``trusted`` -- the fleet's own production. Agents may READ here but never run replication
  methods against. Precedence over ``target``: a trusted CIDR carved out of a target CIDR is
  classified ``trusted``.
* ``excluded`` -- everything else. Refused at the PVE firewall and at the API middleware.

:class:`ScopeClassifier` is pure logic (no I/O past the one YAML read in :meth:`from_path`):
no network, no clock, no filesystem beyond the configured file.

Classification order is ``trusted`` -> ``target`` -> ``excluded.cidrs`` -> ``"unscoped"``.
The last case names an input the loaded scope cannot place: a malformed scope file with no
catch-all, or a destination outside every listed class. Callers decide what to do with it
(the design's firewall layer is default-deny, so in production ``unscoped`` means ``refused``,
but the classifier does not make that call -- it just names what the file says).

An ``aws_account_ids`` list is carried on the ``target`` class as metadata: it is not used by
:meth:`classify` (STS verification happens at the API middleware layer); it is returned by
:meth:`show` so an agent can see the intended target accounts without guessing.

Role-internal module (``modules/artex_cc/roles/artex_cc/files/scope.py``), no imports beyond
the standard library and ``yaml``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "SCOPE_CLASSES",
    "ScopeClass",
    "ScopeClassifier",
    "ScopeError",
    "iter_cidrs",
]

#: the three scope classes, in the precedence order :meth:`ScopeClassifier.classify` walks
SCOPE_CLASSES: tuple[str, ...] = ("trusted", "target", "excluded")

#: the value :meth:`ScopeClassifier.classify` returns when the loaded scope cannot place an input
UNSCOPED = "unscoped"


class ScopeError(Exception):
    """The scope file cannot be loaded (missing, unreadable, malformed, unknown class)."""


IpLike = ipaddress.IPv4Address | ipaddress.IPv6Address
NetLike = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class ScopeClass:
    """One class from scope.yml: its CIDR list and any class-specific metadata."""

    name: str
    cidrs: tuple[NetLike, ...] = ()
    aws_account_ids: tuple[str, ...] = ()
    note: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """A JSON-serialisable view for :meth:`ScopeClassifier.show`."""
        out: dict[str, Any] = {"cidrs": [str(c) for c in self.cidrs]}
        if self.aws_account_ids:
            out["aws_account_ids"] = list(self.aws_account_ids)
        if self.note is not None:
            out["note"] = self.note
        return out


def _parse_cidr(value: str) -> NetLike:
    """``ip_network(strict=False)``, with a ScopeError on anything that will not parse."""
    try:
        return ipaddress.ip_network(value, strict=False)
    except (TypeError, ValueError) as exc:
        raise ScopeError(f"not a valid CIDR: {value!r}") from exc


def _collect_cidrs(block: Mapping[str, Any], key: str = "cidrs") -> tuple[NetLike, ...]:
    """Turn a class block's cidrs list (with an optional ``range_slice``) into a tuple."""
    out: list[NetLike] = []
    for raw in block.get(key) or []:
        out.append(_parse_cidr(str(raw)))
    # target carries an ephemeral ``range_slice`` as a bare CIDR string; treat it as
    # another target CIDR so an IP inside the slice classifies ``target`` without extra fuss.
    slice_ = block.get("range_slice")
    if slice_:
        out.append(_parse_cidr(str(slice_)))
    return tuple(out)


@dataclass(frozen=True)
class ScopeClassifier:
    """The loaded scope: three classes, used to classify one input per call."""

    classes: tuple[ScopeClass, ScopeClass, ScopeClass] = field()

    def __post_init__(self) -> None:
        names = tuple(c.name for c in self.classes)
        if names != SCOPE_CLASSES:
            raise ScopeError(f"classes must be exactly {SCOPE_CLASSES!r} in order; got {names!r}")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> ScopeClassifier:
        """Build from a parsed scope.yml mapping (``classes`` key is required)."""
        if not isinstance(data, Mapping):
            raise ScopeError("scope must be a mapping at the top level")
        classes = data.get("classes")
        if not isinstance(classes, Mapping):
            raise ScopeError("scope must have a ``classes`` mapping")
        unknown = set(classes.keys()) - set(SCOPE_CLASSES)
        if unknown:
            raise ScopeError(
                f"unknown scope classes: {sorted(unknown)!r} (allowed: {SCOPE_CLASSES!r})"
            )
        missing = [n for n in SCOPE_CLASSES if n not in classes]
        if missing:
            raise ScopeError(f"scope missing required classes: {missing!r}")
        built: list[ScopeClass] = []
        for name in SCOPE_CLASSES:
            block = classes[name]
            if block is None:
                block = {}
            if not isinstance(block, Mapping):
                raise ScopeError(f"class {name!r} must be a mapping or null")
            built.append(
                ScopeClass(
                    name=name,
                    cidrs=_collect_cidrs(block),
                    aws_account_ids=tuple(str(a) for a in block.get("aws_account_ids") or []),
                    note=(str(block["note"]) if "note" in block else None),
                )
            )
        return cls(classes=tuple(built))  # type: ignore[arg-type]

    @classmethod
    def from_path(cls, path: str | Path) -> ScopeClassifier:
        """Read ``path`` as YAML and build."""
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {p}: {exc}") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ScopeError(f"scope file {p} is not valid YAML: {exc}") from exc
        return cls.from_mapping(data or {})

    def show(self) -> dict[str, dict[str, Any]]:
        """The three classes as a JSON-serialisable mapping (for ``scope_show``)."""
        return {c.name: c.as_dict() for c in self.classes}

    def classify(self, dest: str) -> str:
        """Return the class ``dest`` belongs in, or ``"unscoped"``.

        ``dest`` is a single IP address or a CIDR. Precedence is ``trusted`` before
        ``target`` before ``excluded``: a trusted subnet carved out of a wider target CIDR
        classifies ``trusted`` (the overlay's real scope.yml has exactly this shape, with
        trusted fleet subnets inside the target RFC1918 supernets).

        A CIDR input is classified ``X`` only when it is fully a subnet of some CIDR in
        class ``X``. An input that partially overlaps a class, or that overlaps more than
        one class without being contained in any, is refused with :class:`ScopeError`: the
        caller must split the input and retry.

        An input that is neither an IP nor a CIDR raises :class:`ScopeError`.
        """
        net = _parse_cidr(dest)
        contained_in: list[str] = []
        overlapping_in: list[str] = []
        for cls_ in self.classes:
            is_contained = any(net.version == c.version and net.subnet_of(c) for c in cls_.cidrs)
            has_overlap = is_contained or any(
                net.version == c.version and net.overlaps(c) for c in cls_.cidrs
            )
            if is_contained:
                contained_in.append(cls_.name)
            if has_overlap:
                overlapping_in.append(cls_.name)
        if contained_in:
            # trusted > target > excluded: iterate in SCOPE_CLASSES order
            for pref in SCOPE_CLASSES:
                if pref in contained_in:
                    return pref
        if len(overlapping_in) >= 2:
            raise ScopeError(
                f"{dest!r} spans scope classes {overlapping_in!r}; split the input and try again"
            )
        if len(overlapping_in) == 1:
            raise ScopeError(
                f"{dest!r} is only partly in class {overlapping_in[0]!r}; "
                "split the input and try again"
            )
        return UNSCOPED

    def as_text(self, dest_class: str, dest: str) -> str:
        """Human-friendly one-line classification result for log lines and tool returns."""
        return f"{dest} -> {dest_class}"

    def aws_account_ids(self) -> tuple[str, ...]:
        """All AWS account ids on the ``target`` class (metadata for the API middleware)."""
        for cls_ in self.classes:
            if cls_.name == "target":
                return cls_.aws_account_ids
        return ()


def iter_cidrs(classifier: ScopeClassifier) -> Iterable[tuple[str, NetLike]]:
    """Yield ``(class_name, cidr)`` for every CIDR in every class (for diagnostics)."""
    for cls_ in classifier.classes:
        for cidr in cls_.cidrs:
            yield cls_.name, cidr
