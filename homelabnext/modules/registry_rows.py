# SPDX-License-Identifier: Apache-2.0
"""Registry equality: each selected module's contributed service rows appear, identically, in the
lab's registry (``lab/services.yml``; docs/modules/registry-rows.md, "Registry rows: checked, not
generated").

The operator chose to keep the lab registry hand-written and to *check* it against the modules
rather than generate it from the selection.  So the registry stays the one file every generator
reads, and this check is what keeps it from drifting from the modules it claims to run.

A contributed row is what the module ships (``contributes.services``); the row the lab registry
must carry is that row **as bound by the site** (:func:`expected_rows`):

* a provider's row is keyed by its slot and is renamed to each instance the site selects of that
  provider for that slot; its ``version`` is the provider's ``product.version`` (a provider's row
  never repeats it), or the instance's ``product_version`` when the site's selection gives one;
* a feature's or core module's row keeps its name;
* ``host`` names one of the module's host roles; the site's placement maps it to a site host, and
  that host's registry name is its guest's name (``hosts.<name>.guest: guest:<id>``, the guest
  registry fragment's own key) or, for a stand-in host, the site host's name.

:func:`row_problems` then names every difference, field by field: a row the registry lacks, a
field whose value differs, a field one side has and the other does not.  The fields in
:data:`SITE_FIELDS` are the lab's own facts about a row (a generic module cannot know them) and are
compared only when the module's row sets them; the fields in :data:`SITE_BOUND_FIELDS`
(``public_hostname``, ``edge_tls``) must be present when the module's row declares them, with
whatever value the site gives.  A contributed ``health.path`` may name a site segment ``:name``
(an IdP's realm): the registry's path must then be the same path with that segment filled.  A host role the site does not place is a problem
of its own (the registry's ``host`` cannot be judged), and the other fields are still compared.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from homelabnext.modules.providers import instance_version

Doc = dict[str, Any]

__all__ = ["SITE_BOUND_FIELDS", "SITE_FIELDS", "Expected", "expected_rows", "row_problems"]

#: the fields of a registry row that are the lab's, not the module's: compared only when the
#: module's row sets them.  ``standing`` (ADR-0039: whether this row is the capability's primary,
#: an eval, retiring or legacy, with its ``until`` and ``why``), ``backup_job`` (the lab's backup
#: schedule), ``scope`` (the writer-tool scope, which only narrows what agents file about the
#: schedule), ``scope`` (the writer-tool scope, which only narrows what agents file about the
#: service), ``status_sources`` (what the site's status hub collects about the row: the site
#: decides what it watches, a module need not know the hub) and ``credentials`` (the secret names
#: the site's row holds and verifies).  Never ``clients``: extra zones widen who may reach the
#: service (firewall edges, the agent access map), so a registry that adds them differs from the
#: module, and the module must say so too
SITE_FIELDS = frozenset(
    {"standing", "backup_job", "scope", "status_sources", "fleet_stop_dir", "credentials"}
)

#: the fields whose *value* is the site's but whose *presence* is the module's: a module that
#: publishes a row (an IdP's sign-in pages) declares ``public_hostname`` (and, for a ``tls:
#: internal`` or ``mtls`` row, ``edge_tls``) with an example value, which makes the row public in
#: every check a module's rows meet (``grants.public_routes``, a public route needs auth); the
#: site's registry must then carry the field with its own value (its domain, its CA's secret
#: name), whatever it is.  A row whose module does not declare the field stays compared as any
#: other, so a site can never make a module's internal row public
SITE_BOUND_FIELDS = frozenset({"public_hostname", "edge_tls"})

#: single sign-on is the site's choice for a row whose module keeps its own accounts: a registry
#: row may add ``oidc`` (its own callbacks, service schema 2.13; the registry checks they name the
#: row's own host and port) and, with it, ``auth: idp`` where the module's row says ``auth: own``
#: (the IdP's realm then renders a client for it; the module's local accounts stay).  Only that
#: one step: ``auth: idp`` without ``oidc``, or over a module's ``none``/``mtls``, stays a
#: difference, and a module that declares ``oidc`` itself is compared as any other field
SITE_SIGN_IN_FROM, SITE_SIGN_IN_TO = "own", "idp"

#: the longest value a problem prints before it is cut (a row's field can be a large mapping)
SHOWN = 120


@dataclass(frozen=True)
class Expected:
    """One row the lab registry must carry: its registry ``name``, the ``module`` that
    contributes it (``instance`` for a provider's), the module's own row name ``source`` and the
    ``row`` as the site binds it.  ``unplaced`` names the host role when the site places it on no
    host (``row['host']`` is then the role, which no registry host is).  ``version_from`` says
    where a provider row's ``version`` comes from."""

    name: str
    module: str
    instance: str | None
    source: str
    row: Doc
    unplaced: str | None = None
    version_from: str | None = None

    @property
    def who(self) -> str:
        if self.instance is None or self.instance == self.module:
            return self.module
        return f"{self.module} (instance {self.instance})"


def _registry_host(site: Doc, host: str) -> str:
    """The registry's name for site host ``host``: its guest's name, or the site host's own."""
    hosts = site.get("hosts")
    h = hosts.get(host) if isinstance(hosts, Mapping) else None
    ref = h.get("guest") if isinstance(h, Mapping) else None
    if isinstance(ref, str) and ref.startswith("guest:"):
        return ref.removeprefix("guest:")
    return host


def _bind(
    site: Doc, row: Doc, placement: Mapping[str, Any], version: str | None
) -> tuple[Doc, str | None]:
    out = dict(row)
    if version is not None:
        out["version"] = version
    role = row.get("host")
    target = (
        placement.get(role) if isinstance(placement, Mapping) and isinstance(role, str) else None
    )
    if isinstance(target, str):
        out["host"] = _registry_host(site, target)
        return out, None
    return out, str(role)


def expected_rows(
    site: Doc, sel: Mapping[str, Doc], rows: Mapping[str, Mapping[str, Doc]]
) -> Iterator[Expected]:
    """Every row the lab registry must carry for the selection: ``sel`` the selected modules
    (:func:`homelabnext.modules.rules.selected`), ``rows`` each module's contributed rows by row
    name (the loader's ``Inputs.rows``)."""
    for slot, lines in sorted((site.get("slots") or {}).items()):
        if not isinstance(lines, list):
            continue  # none or pass-through: nothing is contributed
        for line in lines:
            if not isinstance(line, Mapping):
                continue  # the selection schema refuses it
            mid, inst = line.get("provider"), line.get("instance")
            m = sel.get(mid) if isinstance(mid, str) else None
            if not isinstance(m, Mapping) or not isinstance(inst, str):
                continue  # the site rules report it
            row = rows.get(mid, {}).get(slot)
            if not isinstance(row, Mapping):
                continue  # this provider contributes no row for the slot
            product = m.get("product")
            version, source = None, None
            if isinstance(product, Mapping):
                version, by_site = instance_version(dict(line), dict(product))
                source = (
                    "the site's selection, product_version"
                    if by_site
                    else "the module's product.version"
                )
            bound, unplaced = _bind(site, dict(row), line.get("placement") or {}, version)
            yield Expected(inst, mid, inst, slot, bound, unplaced, source)
    for section in ("features", "core"):
        for mid, entry in sorted((site.get(section) or {}).items()):
            if mid not in sel:
                continue
            placement = (entry.get("placement") or {}) if isinstance(entry, Mapping) else {}
            for name, row in sorted(rows.get(mid, {}).items()):
                if isinstance(row, Mapping):
                    bound, unplaced = _bind(site, dict(row), placement, None)
                    yield Expected(name, mid, None, name, bound, unplaced)
    # a core module is selected on every site, placed or not
    for mid in sorted(sel):
        if (
            isinstance(sel[mid], Mapping)
            and sel[mid].get("kind") == "core"
            and mid not in (site.get("core") or {})
        ):
            for name, row in sorted(rows.get(mid, {}).items()):
                if isinstance(row, Mapping):
                    bound, unplaced = _bind(site, dict(row), {}, None)
                    yield Expected(name, mid, None, name, bound, unplaced)


def _shown(value: Any) -> str:
    """A value as a problem prints it: JSON with sorted keys (every control character escaped,
    so a planted value cannot carry a line break or a terminal escape), cut at :data:`SHOWN`."""
    if value is _ABSENT:
        return "(absent)"
    try:
        text = json.dumps(value, sort_keys=True, ensure_ascii=True, default=str)
    except (TypeError, ValueError, RecursionError):
        text = repr(type(value).__name__)
    return text if len(text) <= SHOWN else text[: SHOWN - 3] + "..."


def _name(text: str) -> str:
    s = str(text)
    plain = s and s.isascii() and all(c.isalnum() or c in "-_." for c in s)
    return s if plain else json.dumps(s, ensure_ascii=True)


_ABSENT = object()


def _site_bound_ok(field: str, value: Any) -> bool:
    """The site's value of a site-bound field has the field's shape: a non-empty host name, or a
    mapping naming the CA by a secret reference (the registry schema checks the rest)."""
    if field == "public_hostname":
        return isinstance(value, str) and bool(value.strip())
    return isinstance(value, Mapping) and str(value.get("ca", "")).startswith("secret:")


def _site_sign_in(field: str, row: Mapping[str, Any], have: Mapping[str, Any]) -> bool:
    """The registry signs a module's own-accounts row in through the site's IdP
    (:data:`SITE_SIGN_IN_FROM`): ``oidc`` the module does not declare, and the ``auth`` step it
    carries, are the site's."""
    if "oidc" in row or not isinstance(have.get("oidc"), Mapping) or not have["oidc"]:
        return False
    if field == "oidc":
        return True
    return (
        field == "auth"
        and row.get("auth") == SITE_SIGN_IN_FROM
        and have.get("auth") == SITE_SIGN_IN_TO
    )


#: a whole path segment of a contributed health path that is the site's (``:realm``, the route
#: parameter form, which the row schema's path characters allow): the module knows the path's
#: shape, the site names the segment (an IdP's health is its realm's discovery document, and the
#: realm's name is the site's)
_SITE_SEGMENT = re.compile(r"(?<=/):[a-z][a-z0-9_-]*(?=/|\Z)")


def _path_matches(want: str, got: str) -> bool:
    """``got`` is ``want`` with each ``:name`` segment filled by one path segment that is not
    itself a parameter."""
    parts = _SITE_SEGMENT.split(want)
    pattern = "[^/:][^/]*".join(re.escape(p) for p in parts)
    return re.fullmatch(pattern, got) is not None


def _same(field: str, a: Any, b: Any) -> bool:
    if field == "version" and a is not _ABSENT and b is not _ABSENT:
        return str(a) == str(b)  # an unquoted YAML version reads as a number
    if (
        field == "health"
        and isinstance(a, Mapping)
        and isinstance(b, Mapping)
        and isinstance(a.get("path"), str)
        and isinstance(b.get("path"), str)
        and _SITE_SEGMENT.search(a["path"])
    ):
        rest_a = {k: v for k, v in a.items() if k != "path"}
        rest_b = {k: v for k, v in b.items() if k != "path"}
        return rest_a == rest_b and _path_matches(a["path"], b["path"])
    return a == b


def row_problems(
    site: Doc, sel: Mapping[str, Doc], rows: Mapping[str, Mapping[str, Doc]], registry: Any
) -> list[str]:
    """A problem for every difference between the rows the selection's modules contribute (as
    the site binds them, :func:`expected_rows`) and the lab registry's ``services``."""
    services = registry.get("services") if isinstance(registry, Mapping) else None
    if not isinstance(services, Mapping):
        return ["the lab registry has no services mapping: no contributed row could be compared"]
    out: list[str] = []
    for e in expected_rows(site, sel, rows):
        where = f"services.{_name(e.name)}"
        src = "" if e.source == e.name else f" (its row {_name(e.source)})"
        if e.unplaced is not None:
            out.append(
                f"{where}: {e.who}'s host role {_name(e.unplaced)} is placed on no site host, "
                "so the registry row's host cannot be compared"
            )
        have = services.get(e.name)
        if not isinstance(have, Mapping):
            out.append(
                f"{where}: {e.who} contributes this row{src}, but the lab registry has no such "
                "row (copy it as the site binds it)"
            )
            continue
        for field in sorted({*e.row, *have}, key=str):
            if field == "host" and e.unplaced is not None:
                continue
            if field in SITE_FIELDS and field not in e.row:
                continue
            want, got = e.row.get(field, _ABSENT), have.get(field, _ABSENT)
            if _site_sign_in(field, e.row, have):
                continue
            if field in SITE_BOUND_FIELDS and want is not _ABSENT:
                if got is _ABSENT:
                    out.append(
                        f"{where}.{_name(field)}: {e.who} declares one{src} (its value is the "
                        "site's), the lab registry has (absent)"
                    )
                elif not _site_bound_ok(field, got):
                    out.append(
                        f"{where}.{_name(field)}: {e.who} declares one{src}, the lab registry has "
                        f"{_shown(got)}, which is not one (a host name; a mapping with a ca)"
                    )
                continue
            if not _same(field, want, got):
                if field == "version" and e.version_from is not None:
                    src += f" (from {e.version_from})"
                out.append(
                    f"{where}.{_name(field)}: {e.who} contributes {_shown(want)}{src}, "
                    f"the lab registry has {_shown(got)}"
                )
    return out
