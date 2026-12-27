# SPDX-License-Identifier: Apache-2.0
"""Label carriers (ADR-0040 decision 3, plan step 9): how each kind of object a module creates
outside its own directory says which module it belongs to.

One carrier per kind, kept here and nowhere else (:data:`CARRIERS`).  A **generator** stamps the
label when it renders the object; a manifest or a contributed file never carries one
(:func:`authored_label_problems`, run by the loader), so a forged label cannot get another
module's object collected.  Objects the core or the site own carry a reserved label
(:data:`RESERVED_CORE`, :data:`RESERVED_SITE`), stamped by their generators too.

``dashboards`` and ``alert_rules`` have no carrier yet: ADR-0040 ties both to the first provider
of that kind being a module, and neither is a contribution key today (:data:`DEFERRED_KINDS`).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from homelabnext.schemas.module_manifest import RESERVED_IDS, SLUG

__all__ = [
    "BUILTIN",
    "CARRIERS",
    "DEFERRED_KINDS",
    "KEY_KINDS",
    "LABEL_KEYS",
    "NO_EXTERNAL_OBJECT_KEYS",
    "OWNERS_NOT_MODULES",
    "RESERVED_CORE",
    "RESERVED_SITE",
    "Carrier",
    "authored_label_problems",
    "comment_label",
    "is_module_id",
    "owner_value",
]

#: the labels of objects the core's generators and the site's own files own
RESERVED_CORE = "hnx:core"
RESERVED_SITE = "hnx:site"
#: the label of an object the provider's product ships (a default client, the zone's own record):
#: read as such by the census, listed by the provider, owned by no module
BUILTIN = "builtin"
#: every label that names no module and is no problem
OWNERS_NOT_MODULES = frozenset({RESERVED_CORE, RESERVED_SITE, BUILTIN})
# ``core`` and ``site`` are already reserved module ids (homelabnext.schemas.module_manifest),
# so ``hnx:<id>`` never collides with a reserved label

#: the keys a label is written under: the SSO client attribute, the alert-rule label, and the
#: DNS record's ownership marker.  Nothing authored may carry one
LABEL_KEYS = frozenset({"hnx.module", "hnx_module", "hnx-module"})

#: a rule comment as a generator writes it: ``hnx:<id>``
_COMMENT = re.compile(r"(?<![\w:-])hnx:[a-z][a-z0-9_-]*")


@dataclass(frozen=True)
class Carrier:
    """How one kind of object carries its module id: ``how`` says where the label sits, ``key``
    the label key where there is one, ``stamped_by`` the code that writes it."""

    kind: str
    how: str
    key: str | None
    stamped_by: str


CARRIERS: dict[str, Carrier] = {
    c.kind: c
    for c in (
        Carrier(
            "sso_clients",
            "a client attribute",
            "hnx.module",
            "homelabnext.generators.builtin.idp_realm",
        ),
        Carrier(
            "dns_records",
            "the managed-record ownership marker the dns provider keeps",
            "hnx-module",
            "homelabnext.generators.builtin.dns_zone",
        ),
        Carrier(
            "firewall_rules",
            "a per-module, per-role chain and an `hnx:<id>` rule comment on its jump rule",
            None,
            "homelabnext.modules.egress",
        ),
        Carrier(
            "secrets",
            "the `secret:<id>/` namespace and a metadata key",
            "hnx_module",
            "homelabnext.modules.secret_labels",
        ),
        Carrier(
            "lake_tables",
            "the `table:<id_>.` namespace",
            None,
            "homelabnext.modules.loader",
        ),
        Carrier("timers", "the bound unit name", None, "homelabnext.generators.fleet_units"),
    )
}

#: the kinds ADR-0040 names whose carrier waits for the first provider of the kind to be a module
DEFERRED_KINDS = frozenset({"dashboards", "alert_rules"})

#: each contribution key that makes objects outside the module's directory, and the kinds it makes
KEY_KINDS: dict[str, tuple[str, ...]] = {
    "services": ("sso_clients", "dns_records", "firewall_rules"),
    "scheduler_jobs": ("timers",),
    "lake_tables": ("lake_tables",),
}

#: every other contribution key: what it makes lives in the module's own directory, or in a core
#: registry the core builds from it (and names by the module's id), not in another system
NO_EXTERNAL_OBJECT_KEYS = frozenset(
    {
        "roles",
        "status_sources",
        "notify_pairs",
        "preflight",
        "mcp_servers",
        "agents",
        "invariants",
        "entry_points",
        "detections",
        "workflow_packs",
        "docs",
        "shared_config",
    }
)


def owner_value(owner: str | None, reserved: str = RESERVED_SITE) -> str:
    """The value a label key holds: the module id, or ``reserved`` (:data:`RESERVED_CORE` or
    :data:`RESERVED_SITE`) for an object no module owns."""
    return owner if owner else reserved


def is_module_id(value: str) -> bool:
    """Whether ``value`` can be a module's id, by the manifest schema's own pattern."""
    return (
        len(value) <= 48
        and re.fullmatch(SLUG, value) is not None
        and value not in RESERVED_IDS
        and not value.endswith("-shadow")
    )


def comment_label(owner: str | None, reserved: str = RESERVED_SITE) -> str:
    """The rule comment of an object: ``hnx:<id>``, or the reserved label."""
    return f"hnx:{owner}" if owner else reserved


def _walk(value: Any, where: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str) and k in LABEL_KEYS:
                yield f"{where}.{k}", f"the label key {k!r}"
            yield from _walk(v, f"{where}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from _walk(v, f"{where}[{i}]")
    elif isinstance(value, str):
        m = _COMMENT.search(value)
        if m:
            yield where, f"the label comment {m.group(0)!r}"


def authored_label_problems(value: Any, where: str = "") -> list[str]:
    """Every label a manifest or a contributed file wrote itself.  Labels are the generators'."""
    return [
        f"{at or '(root)'}: carries {what}; labels are stamped by generators only (ADR-0040)"
        for at, what in _walk(value, where)
    ]
