# SPDX-License-Identifier: Apache-2.0
"""Contract versions of a suite and its protocol (ADR-0041 decisions 1 and 3).

A *contract version* is ``MAJOR.MINOR``.  A check says which minor it arrived in (``since``) and
which major removes it (``until``); a protocol module says the same of its members, data types,
constants and fields with two maps, ``SINCE`` and ``UNTIL``, of name (``"ClassName.member"``,
``"TypeName"``, ``"TypeName.field"``, ``"CONSTANT"``) to version.  This module reads
those tags; it keeps no state, so a lock (a later step) can replace :func:`minors` without
touching the callers.
"""

from __future__ import annotations

import importlib
import re
import typing
from types import ModuleType
from typing import Any

from .core import Suite

__all__ = [
    "member_tags",
    "minors",
    "missing_members",
    "parse",
    "patch_of",
    "protocol_members_at",
    "suite_ceiling",
    "validate",
]

_CONTRACT = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_TAGGED = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$")
_FULL = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?$")


def parse(version: str, *, contract: bool = False) -> tuple[int, int]:
    """``(major, minor)`` of ``"M.N"`` or ``"M.N.P"``; with ``contract=True`` only ``"M.N"`` is
    accepted.  Anything else is a ``ValueError``."""
    m = (_CONTRACT if contract else _FULL).match(version if isinstance(version, str) else "")
    if m is None:
        want = "MAJOR.MINOR" if contract else "MAJOR.MINOR[.PATCH]"
        raise ValueError(f"version {version!r} is not {want}")
    return int(m.group(1)), int(m.group(2))


def patch_of(version: str) -> int:
    """The PATCH part of ``"M.N"`` (0) or ``"M.N.P"``; anything else is a ``ValueError``."""
    parse(version)
    parts = version.split(".")
    return int(parts[2]) if len(parts) == 3 else 0


def suite_ceiling(suite: Suite) -> str:
    """The newest contract version of ``suite``: the first two parts of ``Suite.version``."""
    major, minor = parse(suite.version)
    return f"{major}.{minor}"


def _protocol(suite: Suite) -> tuple[ModuleType, str] | None:
    if not suite.protocol:
        return None
    mod_name, _, attr = suite.protocol.partition(":")
    try:
        return importlib.import_module(mod_name), attr
    except ImportError as exc:
        raise ValueError(f"{suite.name}: protocol module {mod_name!r} cannot be imported") from exc


def _maps(module: ModuleType) -> tuple[dict[str, str], dict[str, str]]:
    since = dict(getattr(module, "SINCE", {}) or {})
    until = dict(getattr(module, "UNTIL", {}) or {})
    for table in (since, until):
        for name, v in table.items():
            parse(v, contract=True)
            if not isinstance(name, str) or not _TAGGED.match(name):
                raise ValueError(f"{module.__name__}: {name!r} is not a Name or Class.member")
    return since, until


def member_tags(module: ModuleType) -> tuple[dict[str, str], dict[str, str]]:
    """The ``SINCE`` and ``UNTIL`` maps of a protocol module (qualified name to version)."""
    return _maps(module)


def minors(suite: Suite) -> list[str]:
    """The contract minors some tag names, oldest first: the base ``1.0``, every check's
    ``since`` and ``severity_since`` and every protocol ``SINCE``.  A minor nothing names is not
    a version a provider can claim."""
    named = {(1, 0)}
    for spec in suite._specs.values():
        named.add(parse(spec.since))
        named.update(parse(v) for v in (spec.severity_since or {}).values())
    proto = _protocol(suite)
    if proto is not None:
        since, _ = _maps(proto[0])
        named.update(parse(v) for v in since.values())
    return [f"{a}.{b}" for a, b in sorted(named)]


def validate(suite: Suite, version: str) -> None:
    """Refuse a contract version the suite cannot run at (``ValueError``): not ``MAJOR.MINOR``,
    above ``Suite.version``, or a minor no ``since`` names."""
    parse(version, contract=True)
    if parse(version) > parse(suite.version):
        raise ValueError(
            f"{suite.name}: contract version {version} is above the suite's {suite.version}"
        )
    if version not in minors(suite):
        raise ValueError(
            f"{suite.name}: no check or protocol member names contract version {version}; "
            f"known: {', '.join(minors(suite))}"
        )


def _members(proto: Any) -> set[str]:
    getter = getattr(typing, "get_protocol_members", None)
    if getter is not None:
        return set(getter(proto))
    return set(typing._get_protocol_attrs(proto))  # type: ignore[attr-defined]  # Python 3.11


def protocol_members_at(
    protocol_module: ModuleType, version: str, name: str | None = None
) -> frozenset[str]:
    """Qualified names (``"Class.member"``) of the Protocol members that exist at ``version``:
    ``SINCE`` at most it, ``UNTIL`` above it.  ``name`` limits the answer to one Protocol class
    of the module.  A ``SINCE`` or ``UNTIL`` key that names no member of one of the module's
    Protocol classes is a ``ValueError``; the keys of types, constants and fields are checked
    where the surface is extracted (``surface.extract``)."""
    v = parse(version, contract=True)
    since, until = _maps(protocol_module)
    out: set[str] = set()
    known: set[str] = set()
    classes: set[str] = set()
    for cls_name, cls in vars(protocol_module).items():
        if not (isinstance(cls, type) and getattr(cls, "_is_protocol", False)):
            continue
        if cls.__module__ != protocol_module.__name__:
            continue
        classes.add(cls_name)
        for member in _members(cls):
            qual = f"{cls_name}.{member}"
            known.add(qual)
            if name is not None and cls_name != name:
                continue
            if parse(since.get(qual, "1.0")) <= v and (qual not in until or v < parse(until[qual])):
                out.add(qual)
    tagged = {n for n in {*since, *until} if "." in n and n.partition(".")[0] in classes}
    stray = sorted(tagged - known)
    if stray:
        raise ValueError(f"{protocol_module.__name__}: SINCE/UNTIL name no member: {stray}")
    return frozenset(out)


def missing_members(subject: Any, suite: Suite, version: str) -> list[str]:
    """Members the suite's protocol requires of ``subject`` at ``version`` that it lacks (the
    protocol check of ADR-0041 decision 3: a member newer than ``version`` is not required, one
    that ``version`` has already removed is not either)."""
    proto = _protocol(suite)
    if proto is None:
        return []
    module, attr = proto
    return sorted(
        qual
        for qual in protocol_members_at(module, version, attr)
        if not hasattr(subject, qual.split(".", 1)[1])
    )
