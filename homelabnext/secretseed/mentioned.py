# SPDX-License-Identifier: Apache-2.0
"""``mentioned`` of ``secrets.yml``: names the files write down and nothing reads (ADR-0045 step
15), such as an old name in a lesson or a token a design has not been built for.

Such a name needs no rule and no owner, and ``seed``, ``rotate`` and ``audit`` leave it alone.
So that the key cannot hide a credential, a name is set aside only while nothing says it is one,
and ``plan --strict`` refuses the entry otherwise.

Whether a file *reads* a name is judged from where it was found (:func:`read_at`), by path and
shape, not by running anything: a reader written some other way is not seen.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import Spec
    from .owners import Owners

#: folders whose files a role, a play or the inventory reads
_READER_DIRS = frozenset(
    {"roles", "defaults", "vars", "tasks", "handlers", "templates", "playbooks"}
    | {"group_vars", "host_vars"}
)
_READER_SUFFIXES = frozenset({".j2", ".service", ".timer"})
#: the lookup itself, or a setting that takes a reference (``..._ref:``)
_READER_LINE = re.compile(r"""hnx_secret|_refs?["']?\s*:|_secret_name["']?\s*:""")
#: a play (a list whose items have ``hosts``) or a gateway spec (``admin_key``)
_PLAY_KEY = re.compile(r"(?m)^(?:- |  )(?:ansible\.builtin\.)?(?:hosts|import_playbook):")
_ADMIN_KEY = re.compile(r"(?m)^admin_key:")
_WHERE = re.compile(r"(?P<file>.+):(?P<line>\d+)\Z")


def read_at(where: Iterable[str]) -> str | None:
    """The first ``file:line`` of ``where`` that reads the name, or None."""
    for place in where:
        if not (hit := _WHERE.match(place)):
            continue  # not a place in a file (the spec's ``also``, say): an owner's matter
        path = Path(hit["file"])
        if path.suffix in _READER_SUFFIXES or _READER_DIRS & set(path.parts[:-1]):
            return place
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return place  # it cannot be judged: taken as a reader
        line = text.splitlines()[int(hit["line"]) - 1]
        if _READER_LINE.search(line) or _whole_file_reads(text):
            return place
    return None


def _whole_file_reads(text: str) -> bool:
    content = (x for x in text.splitlines() if x.strip() and not x.startswith(("#", "---")))
    a_list = next(content, "").startswith("- ")
    return bool(a_list and _PLAY_KEY.search(text)) or bool(_ADMIN_KEY.search(text))


def marks(spec: Spec, name: str) -> list[str]:
    """What the spec itself says that makes ``name`` a credential."""
    out = []
    if spec.matched(name):
        out.append("a rule")
    if name in spec.also or name in spec.drill:
        out.append("an owner (the spec's also or drill)")
    if any(fnmatch.fnmatchcase(name, e.match) for e in spec.exceptions):
        out.append("a standing exception")
    if spec.copied(name, own=True):
        out.append("a copy for people asked by name")
    return out


def _owned(owners: Owners, name: str) -> list[str]:
    """Its declared owners and verifiers.  Not the admin key's env-var names, which no file of
    the lab need declare."""
    found = set(owners.named.get(name, ())) | owners.verified.get(name, set())
    area, sep, _ = name.partition("/")
    if sep and area in owners.modules:
        found.add(f"module:{area}")
    if owners.declared_admin(name):
        found.add("deploy")
    return sorted(found)


def against(spec: Spec, name: str, where: Iterable[str], owners: Owners | None = None) -> list[str]:
    """Why ``name`` may not be set aside; empty when it may."""
    out = marks(spec, name)
    if owners is not None and (who := _owned(owners, name)):
        out.append(f"an owner ({', '.join(who)})")
    if place := read_at(where):
        out.append(f"a reader ({place})")
    return out


def set_aside(
    spec: Spec, found: Mapping[str, list[str]], owners: Owners | None = None
) -> dict[str, str]:
    """``{name: why}`` of the names of ``found`` that are only mentioned."""
    return {
        name: why
        for name, where in found.items()
        if (why := spec.mention(name)) is not None and not against(spec, name, where, owners)
    }


def problems(spec: Spec, found: Mapping[str, list[str]], owners: Owners) -> list[str]:
    """What ``plan --strict`` refuses of the ``mentioned`` entries."""
    out = []
    for match, _ in spec.mentioned:
        hits = [n for n in found if fnmatch.fnmatchcase(n, match)]
        if not hits:
            out.append(f"mentioned {match!r} matches no name any more: remove it")
        for name in hits:
            if reasons := against(spec, name, found[name], owners):
                out.append(
                    f"mentioned {match!r} catches secret:{name}, which has "
                    f"{' and '.join(reasons)}: a credential cannot be set aside"
                )
    return out
