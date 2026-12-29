# SPDX-License-Identifier: Apache-2.0
"""The owner map (ADR-0045 decision 2) and the names only a generator computes (decision 3), for
``hnx secrets plan --registry / --profiles / --strict``.

One owning principal per name, from the declarations the lab already makes:

* ``service:<row>``: a registry row's ``credentials.holds``, ``front_door.secret`` and status
  sources' ``auth.secret``, and the IdP client secret the realm generator computes for it;
* ``profile:<id>``: the gateway key the gateway renderer derives from a compiled profile;
* ``site``: a name in a site document (``site_version``) among the files;
* ``deploy``: the spec's ``also`` names, and a gateway's admin key, which no service holds;
* ``module:<id>``: a name under ``secret:<id>/`` of a module whose ``module.yml`` is among the
  files, when nothing above names it.

Names only: no value is read, and the errors name files, never what is in them.
"""

from __future__ import annotations

import glob
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from homelabnext import sops
from homelabnext._yaml import safe_load
from homelabnext.generators.builtin import realm_client_refs
from homelabnext.generators.llm_gateway import profile_key_ref
from homelabnext.modules import labels as module_labels
from homelabnext.registry.model import (
    GATEWAY_ADMIN_REFS,
    RegistryError,
    build_registry,
    declared_secret_refs,
    held_secrets,
    read_registry_doc,
    secret_env_name,
    service_secret_refs,
)

from . import NAME, REF, SeedConfigError, _files

SITE, DEPLOY, UNOWNED = "site", "deploy", "unowned"


@dataclass
class Owners:
    """Who owns each name (without ``secret:``), and the names to add to the plan."""

    named: dict[str, set[str]] = field(default_factory=dict)
    modules: set[str] = field(default_factory=set)
    #: who checks callers against a name (a row's ``credentials.verifies``)
    verified: dict[str, set[str]] = field(default_factory=dict)
    #: every name the admin key is delivered under, as its environment variable
    admin: set[str] = field(
        default_factory=lambda: {secret_env_name(r) for r in GATEWAY_ADMIN_REFS}
    )
    specs_admin: set[str] = field(default_factory=set)  # those a scanned gateway spec declares
    computed: dict[str, list[str]] = field(default_factory=dict)  # a generator's, always listed
    declared: dict[str, list[str]] = field(default_factory=dict)  # the registry's, if not found

    def add(self, name: str, owner: str) -> None:
        self.named.setdefault(name.removeprefix("secret:"), set()).add(owner)

    def is_admin(self, name: str) -> bool:
        return secret_env_name(name) in self.admin

    def declared_admin(self, name: str) -> bool:
        """Whether a gateway spec among the files declares ``name`` its admin key."""
        return secret_env_name(name) in self.specs_admin

    def of(self, name: str) -> list[str]:
        """The owners of ``name``: none, one, or several (two principals, which is a finding)."""
        found = self.named.get(name, set())
        if not found and self.is_admin(name):
            return [DEPLOY]
        area, sep, _ = name.partition("/")
        if not found and sep and area in self.modules:
            return [f"module:{area}"]
        return sorted(found)

    def extend(self, found: Mapping[str, list[str]]) -> dict[str, list[str]]:
        """``found`` (a scan's) with every generated name and every name of the registry."""
        out = {n: list(where) for n, where in found.items()}
        for name, where in self.declared.items():
            out.setdefault(name, list(where))
        for name, where in self.computed.items():
            out.setdefault(name, []).extend(where)
        return dict(sorted(out.items()))


def _registry(owners: Owners, path: str) -> None:
    try:
        doc = read_registry_doc(sops.read_text(Path(path)))
        reg = build_registry(doc)
    except (OSError, sops.SopsError):
        raise SeedConfigError(f"--registry {path}: cannot be read") from None
    except RegistryError:  # its own message can quote the file: `registry validate` shows it
        raise SeedConfigError(
            f"--registry {path}: not a valid registry (hnx registry validate {path} says why)"
        ) from None
    services = doc["services"]
    for ref, rows in held_secrets(services).items():
        for row in rows:
            owners.add(ref, f"service:{row}")
    for row, service in services.items():
        for ref in (service.get("credentials") or {}).get("verifies", ()):
            owners.verified.setdefault(ref.removeprefix("secret:"), set()).add(f"service:{row}")
    for where, ref in [*service_secret_refs(services), *declared_secret_refs(services)]:
        owners.declared.setdefault(ref.removeprefix("secret:"), [f"{path}: {where}"])
    for row, ref in realm_client_refs(reg).items():
        owners.add(ref, f"service:{row}")
        owners.computed.setdefault(ref.removeprefix("secret:"), []).append(
            f"the IdP realm generator: {row}'s client"
        )


def _profiles(owners: Owners, pattern: str) -> None:
    matches = sorted(glob.glob(pattern))
    if not matches:
        raise SeedConfigError(f"--profiles {pattern!r} matches no file")
    for path in matches:
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            raise SeedConfigError(f"--profiles: {path}: cannot be read as JSON") from None
        pid = doc.get("id") if isinstance(doc, dict) else None
        ref = profile_key_ref(pid) if isinstance(pid, str) and pid.startswith("profile:") else ""
        name = ref.removeprefix("secret:")
        if not ref or pid == "profile:" or not NAME.match(name):
            raise SeedConfigError(
                f"--profiles: {path}: not a compiled agent profile (its id is profile:<slug>)"
            )
        owners.add(name, pid)
        owners.computed.setdefault(name, []).append(f"the gateway renderer: {path}")


def _refs(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for v in value.values():
            yield from _refs(v)
    elif isinstance(value, list):
        for v in value:
            yield from _refs(v)
    elif isinstance(value, str):
        yield from (m.group(1) for m in REF.finditer(value))


def _documents(owners: Owners, paths: Iterable[str]) -> None:
    """The site documents, module manifests and gateway specs among the scanned files.  One that
    does not parse declares nothing, so its names stay unowned."""
    for f in _files(Path(p) for p in paths):
        if f.suffix not in (".yml", ".yaml"):
            continue
        try:
            text = f.read_text(encoding="utf-8")
            manifest = f.name == "module.yml"
            if not (manifest or "site_version" in text or "admin_key" in text):
                continue
            doc = safe_load(text)
        except Exception:  # not a document of ours: scan() has read its names already
            continue
        if not isinstance(doc, dict):
            continue
        if "site_version" in doc:
            for name in _refs(doc):
                owners.add(name, SITE)
        mid = doc.get("id")
        ours = manifest and "manifest_version" in doc and isinstance(mid, str)
        if ours and module_labels.is_module_id(mid):
            owners.modules.add(mid)
        key = doc.get("admin_key")
        if "roles" in doc and isinstance(key, str) and key.startswith("secret:"):
            owners.admin.add(secret_env_name(key))
            owners.specs_admin.add(secret_env_name(key))


def collect(
    paths: Iterable[str],
    also: Iterable[str],
    registry: str | None = None,
    profiles: Iterable[str] = (),
) -> Owners:
    owners = Owners()
    _documents(owners, paths)
    for name in also:
        owners.add(name, DEPLOY)
    if registry:
        _registry(owners, registry)
    for pattern in profiles:
        _profiles(owners, pattern)
    return owners
