# SPDX-License-Identifier: Apache-2.0
"""Adapters: how planes talk to the world.

Every probe reads through one of these, never through ``subprocess`` or a socket, so the whole
audit runs offline against fakes.  The shipped implementations are snapshot-backed (a JSON file
an operator's own exporter writes); a live adapter implements the same small methods.  A method
that cannot answer raises :class:`Unreachable`; a plane with no adapter at all is SKIP.
Adapters are read-only by construction: no method mutates anything, and ``secret_names`` returns
NAMES only, so a value can never reach the audit.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from homelabnext.swap.decommission import MAX_BYTES, SKIP_DIRS

from .model import Unreachable


class Tree(Protocol):
    def files(self) -> Iterator[tuple[str, str]]:
        """Yield ``(relative posix path, text)`` for every readable text file."""


class DirTree:
    """Read-only walk of real directories.

    With one root, paths are relative to it.  With several, each path is prefixed with its
    root's name (``src/playbooks/site.yml``, ``overlay/playbooks/site.yml``; a repeated name
    gets ``.2``, ``.3``), so two roots' files of the same relative path both reach the planes
    instead of one silently replacing the other."""

    def __init__(self, *roots: str | Path) -> None:
        self.roots = [Path(r) for r in roots]
        for r in self.roots:
            if not r.exists():
                raise FileNotFoundError(f"scan root {r} does not exist")
        self.labels: list[str] = []
        if len(self.roots) > 1:
            for r in self.roots:
                base = r.resolve().name or "root"
                label, n = base, 1
                while label in self.labels:
                    n += 1
                    label = f"{base}.{n}"
                self.labels.append(label)

    def files(self) -> Iterator[tuple[str, str]]:
        for i, root in enumerate(self.roots):
            prefix = f"{self.labels[i]}/" if self.labels else ""
            paths = [root] if root.is_file() else sorted(root.rglob("*"))
            for p in paths:
                rel_parts = p.relative_to(root).parts if root.is_dir() else ()
                if any(part in SKIP_DIRS for part in rel_parts):
                    continue
                if not p.is_file() or p.is_symlink():
                    continue
                try:
                    if p.stat().st_size > MAX_BYTES:
                        continue
                    text = p.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
                yield prefix + rel, text


class MemTree:
    """In-memory tree for tests."""

    def __init__(self, files: Mapping[str, str]) -> None:
        self._files = files  # by reference: tests may edit the tree after wiring

    def files(self) -> Iterator[tuple[str, str]]:
        yield from sorted(self._files.items())


class Hypervisor(Protocol):
    def guest_config(self, vmid: int) -> str | None: ...
    def firewall_files(self, vmid: int) -> list[str]: ...
    def volumes(self, vmid: int) -> list[str]: ...
    def backup_jobs(self) -> list[dict[str, Any]]: ...  # {"id": str, "vmids": [int]}
    def ha_resources(self) -> list[str]: ...  # e.g. "vm:180"
    def mappings(self) -> list[dict[str, Any]]: ...  # {"id","kind","description","users":[vmid]}
    def snippets(self) -> list[str]: ...  # cloud-init snippet file names


class _Section:
    """Base for snapshot sections: ``{"unreachable": "why"}`` makes every call raise."""

    def __init__(self, data: Mapping[str, Any]) -> None:
        self.data = data

    def _get(self, key: str) -> Any:
        if "unreachable" in self.data:
            raise Unreachable(str(self.data["unreachable"]))
        # an exporter that could not collect ONE key says so here (the rest stays usable)
        gaps = self.data.get("unmeasured")
        if isinstance(gaps, dict) and key in gaps:
            raise Unreachable(f"{key}: {gaps[key]}")
        if key not in self.data:
            # a present section without its key (a mistyped key, an exporter that changed
            # shape) was not measured: SKIP, never an empty list that reads as CLEAN
            raise Unreachable(f"snapshot section has no {key!r}")
        return self.data[key]


class SnapshotHypervisor(_Section):
    def guest_config(self, vmid: int) -> str | None:
        cfgs = self._get("guest_configs")
        return cfgs.get(str(vmid)) if isinstance(cfgs, dict) else None

    def firewall_files(self, vmid: int) -> list[str]:
        return [f for f in self._get("firewall_files") if Path(f).stem == str(vmid)]

    def volumes(self, vmid: int) -> list[str]:
        """Volume ids and ZFS names belonging to ``vmid``: its disks (``vm-N-``, ``subvol-N-``)
        and its backups (``vzdump-qemu-N-``, PBS ``backup/vm/N/``)."""
        own = re.compile(
            rf"(vm-{vmid}-|subvol-{vmid}-|vzdump-(qemu|lxc)-{vmid}-|backup/(vm|ct)/{vmid}/)"
        )
        return [v for v in self._get("volumes") if own.search(v)]

    def all_volumes(self) -> list[str]:
        return list(self._get("volumes"))

    def backup_jobs(self) -> list[dict[str, Any]]:
        return list(self._get("backup_jobs"))

    def ha_resources(self) -> list[str]:
        return list(self._get("ha"))

    def mappings(self) -> list[dict[str, Any]]:
        return [m for m in self._get("mappings") if isinstance(m, dict)]

    def snippets(self) -> list[str]:
        return [str(x) for x in self._get("snippets")]


class SnapshotList(_Section):
    """A flat list of records or strings under one key."""

    def __init__(self, data: Mapping[str, Any], key: str) -> None:
        super().__init__(data)
        self.key = key

    def entries(self) -> list[Any]:
        return list(self._get(self.key))


@dataclass
class Adapters:
    """Everything a probe may ask the outside world.  ``None`` = not configured = SKIP."""

    tree: Tree | None = None
    hypervisor: Hypervisor | None = None
    siem: SnapshotList | None = None  # agent roster
    monitoring: SnapshotList | None = None  # scrape/probe targets
    secrets: SnapshotList | None = None  # secret NAMES
    dns: SnapshotList | None = None
    edr: SnapshotList | None = None  # endpoint-agent (EDR) client roster
    proxy: SnapshotList | None = None
    dhcp: SnapshotList | None = None
    claimed: set[str] = field(default_factory=set)  # paths already reported by a dedicated plane
    # names of other guests known to exist (snapshot ``guests``; host_vars stems are added by the
    # secret-names plane), so a sibling's secrets are never listed for deletion
    known_guests: frozenset[str] = frozenset()

    @classmethod
    def from_snapshot(cls, doc: Mapping[str, Any], tree: Tree | None = None) -> Adapters:
        def lst(sec: str, key: str) -> SnapshotList | None:
            return SnapshotList(doc[sec], key) if sec in doc else None

        guests = doc.get("guests") or []
        if not isinstance(guests, (list, tuple)) or not all(isinstance(g, str) for g in guests):
            raise ValueError("snapshot 'guests' must be a list of guest-name strings")
        return cls(
            tree=tree,
            hypervisor=SnapshotHypervisor(doc["hypervisor"]) if "hypervisor" in doc else None,
            siem=lst("siem", "agents"),
            monitoring=lst("monitoring", "targets"),
            secrets=lst("secrets", "names"),
            dns=lst("dns", "records"),
            edr=lst("edr", "clients"),
            proxy=lst("proxy", "routes"),
            dhcp=lst("dhcp", "reservations"),
            known_guests=frozenset(guests),
        )

    @classmethod
    def from_file(cls, path: str | Path, tree: Tree | None = None) -> Adapters:
        return cls.from_snapshot(json.loads(Path(path).read_text("utf-8")), tree)
