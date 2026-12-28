# SPDX-License-Identifier: Apache-2.0
"""The module loader (ADR-0027 follow-up 9; docs/modules.md, "What the loader checks").

It finds the manifests, refuses what cannot be loaded and runs every rule with every input the
rules need, so no rule is skipped because a caller forgot an argument:

1. **Discovery** (:func:`discover`): ``<id>/module.yml`` under the public ``modules/`` tree, a
   fixture root (the fictional ``examples/modules/``, for the contract tests and ``make``) and an
   overlay's ``lab/modules/``.  A manifest that cannot be read, a symbolic-link module directory
   or manifest, a directory whose name is not its manifest's id, a reserved id, an id under two
   shipped roots and an overlay module that shadows a shipped id are refused.
2. **Per manifest**: the manifest validates against ``platform/module`` before any rule reads it
   (the rules assume a schema-valid document).  Every contributed file is a regular file inside
   the module, reached through no symbolic link, with one link (a hard link could alias a file
   outside the module).  A module with a file that fails is not read further.  The kinds that
   have a record type are validated against it (:data:`VALIDATED_KINDS`); the others are
   checked for containment only, and the report says which.  Then
   :func:`homelabnext.modules.rules.module_problems`.
3. **Across manifests**: :func:`~homelabnext.modules.rules.tree_problems`, and no module id,
   feature or core service row, MCP server id, agent key, table, table namespace or notify pair
   title that is one of the core's own names (:class:`CoreNames`).
4. **Per site** (with a selection): the selection validates against ``platform/module_selection``,
   then :func:`~homelabnext.modules.rules.site_problems` with the rows, units, privileged units and
   model roles built here and the core registry's rows (each incumbent names one), no provider instance that takes a core service name for another
   capability, one declaration per notify pair problem title and a recovery that names no other
   title (:func:`pair_problems`), and
   :func:`homelabnext.modules.supply.lock_problems` for the selected modules (a
   fetched module without a lock is refused; an in-tree-only site needs none).
5. **Two-way, against what runs** (with an inventory, ``platform/module_inventory``): every
   running unit, service row, MCP server, agent and table bound to a module id is declared by
   that module, which the site selects, and every declared one runs; with the inventory's
   ``notify_pairs``, the same for the running notifier's recovery pairs, compared by both titles.

What was not checked is a note in the report, never a pass.  Every file is read the same way
(:func:`read_bytes`): opened without blocking, a regular file only, at most :data:`MAX_BYTES`;
YAML with duplicate keys and aliases refused, and a document nested too deeply refused.  The
files of one module, and of the whole run, are held to a :class:`Budget`, and each contributed
file is read and parsed once per run (:class:`ModuleReader`), so a planted tree cannot stall
the run.  A file that breaks any of these is a named problem, never a skip and never an internal
error.
"""

from __future__ import annotations

import datetime as dt
import itertools
import json
import os
import re
import stat
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from homelabnext import _paths, paths, tlp
from homelabnext._schema_text import safe_message
from homelabnext._yaml import UniqueKeyLoader
from homelabnext.modules import claims, labels, mounts, storage, supply
from homelabnext.modules import guest_hosts as gh
from homelabnext.modules import patches as pt
from homelabnext.modules import registry_rows as rr
from homelabnext.modules import rules as mr
from homelabnext.schemas.module_manifest import RESERVED_IDS

Doc = dict[str, Any]

__all__ = [
    "MAX_BYTES",
    "MODULE_BYTES",
    "RUN_BYTES",
    "VALIDATED_KINDS",
    "Budget",
    "CoreNames",
    "LoaderError",
    "ModuleReader",
    "Problem",
    "Report",
    "Tree",
    "Unreadable",
    "check",
    "contributed_files",
    "core_mcp_records",
    "core_names",
    "core_table_names",
    "core_units",
    "discover",
    "inputs",
    "labelled_problems",
    "load_input",
    "load_json",
    "load_yaml",
    "pair_problems",
    "path_has_symlink",
    "read_bytes",
    "read_tree_file",
    "running_pair_problems",
    "running_problems",
    "unread_labelled",
]

#: the largest file the loader reads (a manifest, a record, the selection, the inventory, the role
#: table, the registry, the lock; one cap for all): a larger one is refused, never skipped
MAX_BYTES = 1_000_000  # no input needs more: the largest example (services.yml) is 13 kB
#: what one module's files, and the whole run's, may add up to; refused once spent (a parse of
#: dense YAML runs at well under a megabyte a second, so these bound the run's time)
MODULE_BYTES = 2_000_000
RUN_BYTES = 8_000_000
#: the most entries a core catalog directory (the MCP catalog, the OCSF tables) may hold: a larger
#: one is refused, never read in part (the core's are a few dozen)
MAX_CATALOG_FILES = 1_000
#: files a fixture root's modules may name without shipping (the fictional examples carry no
#: Ansible): never exempt for the public tree or an overlay
FIXTURE_UNSHIPPED = ("roles/", "playbooks/")
#: where a module's Ansible roles live: ``roles/<name>``, a directory (the apply path runs the
#: module's roles from its ``roles/``, by path or by name, so every entry there is held to the
#: same rules whether or not a playbook names it today)
ROLES_DIR = "roles"
#: the most entries one module's ``roles/`` tree may hold, and how deep it may nest: a walk past
#: either is refused, never cut short (a role has tens of files, a few levels deep)
MAX_ROLE_ENTRIES = 5_000
MAX_ROLE_DEPTH = 12
#: the kinds of what runs that the two-way check compares, as the inventory names them
INVENTORY_KINDS = ("units", "rows", "mcp_servers", "agents", "tables")
#: the kinds of labelled objects a module creates in another system, read through the owning
#: provider's read API (ADR-0040 decision 3, plan step 10); each is judged by its label
#: (:func:`labelled_problems`), not by a declared name
LABELLED_KINDS = ("sso_clients", "dns_records", "firewall_rules", "secrets")
#: every kind an inventory can name in ``not_gathered``
GATHERABLE_KINDS = (*INVENTORY_KINDS, "volumes", *LABELLED_KINDS)
#: contributed kinds validated against a record type (the rest are checked for containment only)
VALIDATED_KINDS = (
    "mcp_servers",  # platform/mcp_server
    "services",  # platform/service rows
    "prompts",  # agent/prompt_template
    "lake_tables",  # platform/lake_table
    "interfaces",  # a JSON Schema, in the owner's $id namespace
    "scheduler_jobs",  # the fleet_units validator (module_problems)
    "detections",  # a Sigma rule (homelabnext.detections.sigma)
)


class LoaderError(ValueError):
    """An input that cannot be read at all (a usage error, exit 2)."""


class Unreadable(ValueError):
    """A file the loader refuses to read: not a regular file, too large, not UTF-8, not valid
    YAML or JSON, with an alias, or nested too deeply."""


def _shown(text: str) -> str:
    """An untrusted name as it is printed: as is when it is a plain identifier, else quoted with
    every control character escaped, so it cannot carry a terminal escape, a line break or a CI
    workflow command."""
    s = str(text)
    plain = s and all(c.isalnum() or c in "-_.:/@+ " for c in s) and not s.startswith("::")
    return s if plain and s.isascii() else repr(s)


def _clipped(name: str, owner: str | None = None, keep: int = 8, longest: int = 16) -> str:
    """An MCP server name a host reported, as a problem prints it: it passes the name shape, so it
    may be a secret pasted where a name belongs.  The part after the owning module's id (the whole
    name when no module owns it) is printed whole up to ``longest`` characters; a longer part shows
    only its first ``keep`` and the name's length.  The owner's id stays whole: it says which
    module the name was bound to."""
    s = str(name)
    head = f"{owner}-" if owner and s.startswith(f"{owner}-") else ""
    rest = s[len(head) :]
    if len(rest) <= longest:
        return _shown(s)
    return f"{_shown(head + rest[:keep])}... ({len(s)} chars)"


@dataclass(frozen=True, order=True)
class Problem:
    where: str  # a module id, ``site``, ``lock``, ``running``, ``registry`` or a file
    message: str

    def __str__(self) -> str:
        line = f"{_shown(self.where)}: {self.message}"
        return "".join(c if c.isprintable() else repr(c)[1:-1] for c in line)


@dataclass
class Tree:
    """The discovered manifests: ``mods`` (id -> manifest), ``dirs`` (id -> directory) and
    ``origin`` (id -> ``public``, ``fixture`` or ``overlay``)."""

    mods: dict[str, Doc] = field(default_factory=dict)
    dirs: dict[str, Path] = field(default_factory=dict)
    origin: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class CoreNames:
    """Names the core itself uses, which no module may take, each read from a source the core
    already has (:func:`core_names`), never from a list kept for this check:

    * ``ids``: the reserved ids (:data:`homelabnext.schemas.module_manifest.RESERVED_IDS`);
    * ``rows``: the service rows of the core registry (``services.yml``), each with its capability,
      ``non_primary`` those whose standing is eval, retiring or legacy (ADR-0039), and
      ``rows_known`` says the registry was read (a site's incumbents are judged against it);
    * ``mcp_servers``: the ids of the core's MCP catalog (``mcp/`` beside the registry), and
      ``mcp_instances`` each one's instance template (a running name bound to no module must be
      one of these, when ``mcp_known``);
    * ``agents``: the agent keys of the keyring's agent principals (``profile:<key>``), the
      generated map of every principal (``hnx agent keyring build``);
    * ``tables`` and ``table_namespace``: the core's OCSF tables (``schemas/ocsf``) and the lake
      namespace they live in (:data:`homelabnext.lake.tables.CORE_NAMESPACE`);
    * ``pairs``: the core's own notify pairs, problem title to recovery title
      (:data:`homelabnext.notify.core_pairs.CORE_PAIRS`, the list the core registers from);
    * ``units`` and ``unit_families``: the core's own fleet units (``hnx-<name>``, the name
      without the prefix), and the prefixes of the families a core role installs one unit of per
      instance (``<prefix>-<instance>``), read from the core's roles and generators
      (:func:`core_units`); ``units_known`` says they were read.  A running ``hnx-*`` unit that is
      neither a module's nor one of these is a problem."""

    ids: frozenset[str] = frozenset(RESERVED_IDS)
    rows: Mapping[str, str] = field(default_factory=dict)  # row name -> capability
    non_primary: frozenset[str] = frozenset()  # rows whose standing is not primary
    rows_known: bool = False
    mcp_servers: frozenset[str] = frozenset()
    agents: frozenset[str] = frozenset()
    tables: frozenset[str] = frozenset()  # table:<namespace>.<name>
    table_namespace: str | None = None
    pairs: Mapping[str, str] = field(default_factory=dict)  # problem title -> recovery title
    units: frozenset[str] = frozenset()  # hnx-<name>: the name
    unit_families: frozenset[str] = frozenset()  # hnx-<prefix>-<instance>: "<prefix>-"
    units_known: bool = False
    #: each core MCP record's instance template (``instance:``, default ``{id}``), by id;
    #: ``mcp_known`` says the core's MCP catalog was read
    mcp_instances: Mapping[str, str] = field(default_factory=dict)
    mcp_known: bool = False

    def is_mcp(self, name: str) -> bool:
        """``name`` is a name a client registers for one of the core's MCP records: its id, or
        an instance of it (:func:`instance_pattern`)."""
        return any(instance_pattern(i, t).fullmatch(name) for i, t in self.mcp_instances.items())

    def is_unit(self, name: str) -> bool:
        """``name`` (``hnx-`` left off) is one of the core's own units, or of a core family."""
        return name in self.units or any(
            name.startswith(f) and len(name) > len(f) for f in self.unit_families
        )


@dataclass
class Report:
    problems: list[Problem]
    notes: list[str]  # what was not checked, and why
    #: the selection as the rules judged it: hosts that reference a guest carry the kind,
    #: capacity and addresses resolved from their guest records (None without a valid site)
    site: Doc | None = None
    #: what is owed but not refused: each planned core slot (``planned``), its why and review
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


# ----------------------------------------------------------------------------- reading


def read_bytes(path: str | Path, *, follow: bool = True) -> bytes:
    """A regular file's bytes, at most :data:`MAX_BYTES`.  It is opened without blocking (a FIFO
    or a device is refused, never waited on) and, with ``follow=False``, never through a final
    symbolic link."""
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    if not follow:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise Unreadable(f"cannot be opened ({exc.strerror})") from None
    return _read_fd(fd)


def _read_fd(fd: int) -> bytes:
    """A regular file's bytes from an open descriptor (closed here), at most
    :data:`MAX_BYTES`."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Unreadable("not a regular file")
        if st.st_size > MAX_BYTES:
            raise Unreadable(f"over {MAX_BYTES} bytes")
        chunks, size = [], 0
        while chunk := os.read(fd, 1 << 20):
            size += len(chunk)
            if size > MAX_BYTES:
                raise Unreadable(f"over {MAX_BYTES} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def path_has_symlink(root: str | Path, rel: str) -> bool:
    """True when ``root`` itself, or any component of ``rel`` under it, is a symbolic link."""
    cur = Path(root)
    if cur.is_symlink():
        return True
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def containment_root(base: str | Path) -> Path:
    """The default root :func:`read_contained` keeps a path inside: the nearest directory, from
    ``base`` up to (and no higher than) the caller's working directory, that holds a ``.git``
    entry (a checkout; a change cannot commit a ``.git``, and a dotfiles checkout in a home
    directory above the working directory is never reached); else this package's own verified
    source checkout (:func:`homelabnext.paths.checkout_root`, which a ``git archive`` export
    also is) when it holds ``base``; else ``base`` itself.  Nothing is asked of git: a directory a
    change controls could otherwise name a root of its choosing (a planted bare-repository layout
    makes ``git rev-parse --show-toplevel`` answer ``/``).  A root of ``/`` is refused by
    :func:`read_contained` whichever way it was chosen."""
    target = Path(os.path.abspath(base))
    here = Path(os.path.abspath(os.getcwd()))
    if target == here or here in target.parents:
        for d in (target, *target.parents):
            if os.path.lexists(d / ".git"):
                return d
            if d == here:
                break
    own = paths.checkout_root()
    if own is not None:
        own = Path(os.path.abspath(own))
        if target == own or own in target.parents:
            return own
    return target


def read_contained(base: str | Path, rel: str, root: str | Path | None = None) -> bytes:
    """The bytes of ``rel``, a path relative to directory ``base``, that must stay inside
    ``root`` (default :func:`containment_root`).  ``..`` is allowed while the normalised path
    stays inside the root; an absolute ``rel``, a path that leaves the root, and a symbolic link
    on any component between the root and the file (the file included) are refused with
    :class:`Unreadable`, as is anything :func:`read_bytes` refuses.  The walk opens each
    component relative to the one before with ``O_NOFOLLOW``, so a link swapped in after a check
    is refused too."""
    if Path(rel).is_absolute():
        raise Unreadable("an absolute path (give one relative to the file that names it)")
    root = Path(os.path.abspath(root)) if root is not None else containment_root(base)
    if root == Path(root.anchor):
        raise Unreadable(f"the root {root} is a filesystem root: give the checkout instead")
    target = Path(os.path.normpath(os.path.join(os.path.abspath(base), rel)))
    try:
        parts = target.relative_to(root).parts
    except ValueError:
        raise Unreadable(
            f"outside the root {root}: pass --root <checkout> or run from the checkout"
        ) from None
    if not parts:
        raise Unreadable("not a regular file")

    cloexec = getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dirflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow | cloexec
    try:
        fd = os.open(root, dirflags)  # O_NOFOLLOW: the root itself is no link either
    except OSError as exc:
        if os.path.islink(root):
            raise Unreadable("a symbolic link on its path") from None
        raise Unreadable(f"cannot be opened ({exc.strerror})") from None
    try:
        for n, part in enumerate(parts[:-1], start=1):
            try:
                nxt = os.open(part, dirflags, dir_fd=fd)
            except OSError as exc:
                raise Unreadable(_open_failure(root, parts[:n], exc)) from None
            os.close(fd)
            fd = nxt
        try:
            ffd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | nofollow | cloexec, dir_fd=fd)
        except OSError as exc:
            raise Unreadable(_open_failure(root, parts, exc)) from None
    finally:
        os.close(fd)
    return _read_fd(ffd)


def _open_failure(root: Path, parts: tuple[str, ...], exc: OSError) -> str:
    """Why an ``O_NOFOLLOW`` open of ``root/parts`` failed: a link there, or the OS error."""
    if os.path.islink(os.path.join(root, *parts)):
        return "a symbolic link on its path"
    return f"cannot be opened ({exc.strerror})"


def read_tree_file(root: str | Path, rel: str) -> bytes | str | None:
    """The working-tree bytes of ``rel`` under ``root`` (read like :func:`read_bytes` with
    ``follow=False``), None when it is absent, or why it cannot be read: a symbolic link anywhere
    on its path, or a file :func:`read_bytes` refuses."""
    if path_has_symlink(root, rel):
        return "a symbolic link on its path"
    p = Path(root) / rel
    if not os.path.lexists(p):
        return None
    try:
        return read_bytes(p, follow=False)
    except (Unreadable, OSError) as exc:
        return f"cannot be read ({exc})"


class _Loader(UniqueKeyLoader):
    """Duplicate keys refused (UniqueKeyLoader), and aliases refused outright: no manifest or
    record needs one, and an alias is how a small file expands into a huge document."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            ev = self.peek_event()
            raise yaml.composer.ComposerError(None, None, "an alias (refused)", ev.start_mark)
        return super().compose_node(parent, index)


class Budget:
    """The bytes a run may read: :data:`MODULE_BYTES` per module and :data:`RUN_BYTES` in all,
    refused (:class:`Unreadable`) once spent."""

    def __init__(self, per_module: int | None = None, per_run: int | None = None) -> None:
        self.per_module = MODULE_BYTES if per_module is None else per_module
        self.per_run = RUN_BYTES if per_run is None else per_run
        self.spent: dict[str, int] = {}
        self.total = 0

    def charge(self, key: str, n: int) -> None:
        self.spent[key] = self.spent.get(key, 0) + n
        self.total += n
        if self.spent[key] > self.per_module:
            raise Unreadable(f"its files add up to over {self.per_module} bytes")
        if self.total > self.per_run:
            raise Unreadable(f"the run's files add up to over {self.per_run} bytes")


def _decoded(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Unreadable("not UTF-8") from None


def _text(path: str | Path, follow: bool) -> str:
    return _decoded(read_bytes(path, follow=follow))


def load_yaml(path: str | Path, *, follow: bool = True) -> Any:
    """A YAML file read safely (:func:`read_bytes`): duplicate keys and aliases refused, and a
    document nested too deeply refused; each as :class:`Unreadable`."""
    return parse_yaml(_text(path, follow))


def _in_public_tree(mod_dir: Path) -> bool:
    """Whether the module sits in this checkout's own ``modules/`` (never an example or overlay)."""
    root = paths.checkout_root()
    return root is not None and Path(mod_dir).resolve().parent == (root / "modules").resolve()


STAGING_PROOF_ALLOW = "tools/staging_proof.allow.yml"


def _staging_proof_allowed() -> dict[str, str]:
    """Module id to reason, from the checkout's ``tools/staging_proof.allow.yml`` (ADR-0008
    decision 3); empty outside a checkout."""
    root = paths.checkout_root()
    if root is None or not (root / STAGING_PROOF_ALLOW).is_file():
        return {}
    doc = load_yaml(root / STAGING_PROOF_ALLOW)
    return {e["module"]: e["reason"] for e in doc.get("allow", [])}


#: the counted list of private datasets with no recovery entry, of private modules with no backup
#: or restore playbook, of private modules that keep data no dataset declares, and of mounts no
#: dataset and no not_state entry names (ADR-0040 decision 1; tools/allowlist_ratchet.py counts it)
MODULE_STATE_ALLOW = "tools/module_state.allow.yml"
#: one module's entries of it: dataset ids, lifecycle steps, an undeclared entry, mounts, crossings
_Debt = tuple[set[str], set[str], bool, set[tuple[str | None, str]], set[str]]


def _module_state_allowed(root: Path) -> dict[str, _Debt] | None:
    """Module id to (dataset ids, lifecycle steps, has an undeclared entry, mounts, crossings) of the
    ``tools/module_state.allow.yml`` of the tree at ``root``; None when that tree has none.  An
    entry names a module, a reason and exactly one of ``dataset``, ``lifecycle`` (a list of
    ``backup`` and ``restore``, not empty), ``undeclared`` (one line: what the module keeps and
    where), ``mount`` (a path, volume name or unresolved expression, as the check prints it) and
    ``crossing`` (another module's storage it reaches, as the check prints it).
    An expression's entry also names the role ``file`` the check prints it for."""
    path = root / MODULE_STATE_ALLOW
    if not path.is_file():
        return None
    try:
        # the tree's own file, so not under the size cap on a module's files
        doc = parse_yaml(path.read_text(encoding="utf-8"))
        entries = doc.get("allow", [])
    except (OSError, UnicodeDecodeError, Unreadable, AttributeError) as exc:
        raise LoaderError(f"{path}: {exc}") from None
    out: dict[str, _Debt] = {}
    for e in entries:
        if not _state_entry(e):
            raise LoaderError(
                f"{path}: an entry is a module, a reason and one of dataset, lifecycle, "
                "undeclared, mount (with file for an expression) and crossing"
            )
        datasets, hooks, undeclared, mounted, crossed = out.get(
            e["module"], (set(), set(), False, set(), set())
        )
        if "crossing" in e:
            crossed.add(e["crossing"])
        elif "mount" in e:
            mounted.add((e.get("file"), e["mount"]))
        elif "dataset" in e:
            datasets.add(e["dataset"])
        elif "lifecycle" in e:
            hooks.update(e["lifecycle"])
        else:
            undeclared = True
        out[e["module"]] = (datasets, hooks, undeclared, mounted, crossed)
    return out


def _state_entry(e: Any) -> bool:
    """Whether ``e`` is one well-formed entry of ``tools/module_state.allow.yml``."""

    def text(v: Any) -> bool:
        return isinstance(v, str) and bool(v.strip())

    kinds = ("dataset", "lifecycle", "undeclared", "mount", "crossing")
    if not isinstance(e, dict) or set(e) - {"module", "reason", "file", *kinds}:
        return False
    if not text(e.get("module")) or not text(e.get("reason")) or sum(k in e for k in kinds) != 1:
        return False
    if "file" in e and not ("mount" in e and text(e["file"])):
        return False
    if "lifecycle" in e:
        steps = e["lifecycle"]
        return isinstance(steps, list) and bool(steps) and all(s in mr.PRIVATE_HOOKS for s in steps)
    return text(e.get("dataset", e.get("undeclared", e.get("mount", e.get("crossing")))))


class _StateDebt:
    """Which ``tools/module_state.allow.yml`` judges which module: the list of the tree the module
    is in (the parent of its root), never of the installed package.  An overlay module is never
    excused.  A fixture root without a list of its own (its copies of public modules are judged as
    the public ones are) takes the source checkout's, where there is one."""

    def __init__(self, tree: Tree) -> None:
        self._tree = tree
        self._lists: dict[Path, dict[str, _Debt] | None] = {}
        #: public trees that need a list and have none: one problem each, not one per module
        self.missing = sorted(
            {
                d.parent.parent
                for n, d in tree.dirs.items()
                if tree.origin[n] == "public"
                and tree.mods[n].get("state") == "private"
                and self._of(d.parent.parent) is None
            }
        )

    def _of(self, root: Path) -> dict[str, _Debt] | None:
        if root not in self._lists:
            self._lists[root] = _module_state_allowed(root)
        return self._lists[root]

    def excused(self, name: str) -> _Debt | None:
        """The module's entries (empty when it has none), or None when its tree's list is
        missing, so its state rules cannot be judged."""
        origin, root = self._tree.origin[name], self._tree.dirs[name].parent.parent
        debt = None
        if origin != "overlay":
            if origin == "public" and root in self.missing:
                return None
            debt = self._of(root)
            checkout = paths.checkout_root()
            if debt is None and origin == "fixture" and checkout is not None:
                debt = self._of(checkout)
        return (debt or {}).get(name, (set(), set(), False, set(), set()))


def parse_yaml(text: str) -> Any:
    """YAML text with duplicate keys and aliases refused and deep nesting refused."""
    from homelabnext._yaml import ExpansionRefused, NestedTooDeeply

    try:
        return yaml.load(text, Loader=_Loader)
    except NestedTooDeeply:
        raise Unreadable("nested too deeply") from None
    except ExpansionRefused as exc:
        raise Unreadable(str(getattr(exc, "problem", "") or exc)) from None
    except yaml.YAMLError as exc:
        raise Unreadable(
            f"not valid YAML ({exc.__class__.__name__}: {getattr(exc, 'problem', '') or exc})"
        ) from None
    except RecursionError:
        raise Unreadable("nested too deeply") from None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        twice = sorted({k for k, _ in pairs if sum(k == other for other, _ in pairs) > 1})
        raise Unreadable(f"not valid JSON (duplicate key {twice[0]!r})")
    return out


def load_input(path: str | Path, budget: Budget | None = None, *, unique_keys: bool = False) -> Any:
    """A site input (the selection, the inventory, the role table, the registry, the lock, the
    slot registry): JSON by its suffix, else YAML, read safely and charged to the run's budget.
    YAML always refuses a duplicate key; JSON does with ``unique_keys`` (a swap record)."""
    data = read_bytes(path)
    if budget is not None:
        budget.charge("inputs", len(data))
    text = _decoded(data)
    if Path(path).suffix != ".json":
        return parse_yaml(text)
    try:
        return json.loads(text, object_pairs_hook=_unique if unique_keys else None)
    except Unreadable:  # a duplicate key, said as such
        raise
    except ValueError as exc:
        raise Unreadable(f"not valid JSON ({exc.__class__.__name__})") from None
    except RecursionError:
        raise Unreadable("nested too deeply") from None


def load_json(path: str | Path) -> Any:
    """A JSON file read safely (:func:`read_bytes`), a document nested too deeply refused."""
    text = _text(path, True)
    try:
        return json.loads(text)
    except ValueError as exc:
        raise Unreadable(f"not valid JSON ({exc.__class__.__name__})") from None
    except RecursionError:
        raise Unreadable("nested too deeply") from None


def _schema(*parts: str) -> Doc:
    return json.loads(paths.schema_file(*parts).read_text(encoding="utf-8"))


def _errors(schema: Doc, doc: Any) -> list[str]:
    import jsonschema

    from homelabnext.schema_registry import schema_registry

    v = jsonschema.Draft202012Validator(schema, registry=schema_registry())
    try:
        errs = sorted(v.iter_errors(doc), key=lambda e: [str(p) for p in e.absolute_path])
    except RecursionError:
        return ["$: nested too deeply to validate"]
    return [f"{'/'.join(map(str, e.absolute_path)) or '$'}: {safe_message(e)}" for e in errs]


# ----------------------------------------------------------------------------- discovery


def discover(
    public: Path | None = None,
    fixtures: Path | None = None,
    overlay: Path | None = None,
    budget: Budget | None = None,
) -> tuple[Tree, list[Problem]]:
    """Every ``<id>/module.yml`` under the given roots (``overlay`` is the overlay checkout: its
    ``lab/modules/`` is read).  A manifest that cannot be read, a symbolic-link module directory
    or manifest, an id that is not its directory, a reserved id, an id under two shipped roots,
    or (from the overlay) an id that shadows a shipped one is refused and left out of the tree."""
    tree, out = Tree(), []
    budget = budget or Budget()
    roots = [("public", public), ("fixture", fixtures)]
    if overlay is not None:
        roots.append(("overlay", overlay / "lab" / "modules"))
    for origin, root in roots:
        if root is None or not root.is_dir():
            continue
        for d in sorted(root.iterdir()):
            mf = d / "module.yml"
            if not os.path.lexists(mf):
                continue
            name = d.name
            if d.is_symlink() or mf.is_symlink():
                out.append(Problem(name, "a symbolic-link module directory or module.yml"))
                continue
            try:
                if mf.lstat().st_nlink > 1:
                    raise Unreadable("a hard link (it may alias a file outside the module)")
                data = read_bytes(mf, follow=False)
                budget.charge(name, len(data))
                doc = parse_yaml(_decoded(data))
            except Unreadable as exc:
                out.append(Problem(name, f"module.yml: {exc}"))
                continue
            if not isinstance(doc, dict):
                out.append(Problem(name, "module.yml is not a mapping"))
                continue
            if doc.get("id") != name:
                out.append(
                    Problem(name, f"the manifest's id {doc.get('id')!r:.60} is not its directory")
                )
                continue
            if name in RESERVED_IDS:
                out.append(Problem(name, "a reserved id"))
                continue
            if name in tree.mods:
                if origin == "overlay":
                    why = f"an overlay module shadows the {tree.origin[name]} module of that id"
                else:
                    why = f"defined under both the {tree.origin[name]} and {origin} roots"
                out.append(Problem(name, why))
                continue
            tree.mods[name], tree.dirs[name], tree.origin[name] = doc, d, origin
    return tree, out


# ----------------------------------------------------------------------------- per manifest


def contributed_files(doc: Doc) -> Iterator[tuple[str, str]]:
    """``(contribution key, module-relative path)`` for every file a manifest names."""
    c = doc.get("contributes", {})
    for key, entries in c.items():
        for e in entries:
            if isinstance(e, dict):
                for f in ("file", "charter", "spec", "context_manifest", "evals"):
                    if f in e:
                        yield key, e[f]
                yield from (("prompts", f) for f in e.get("prompts", {}).values())
    for i in doc.get("interfaces", []):
        if "schema" in i:
            yield "interfaces", i["schema"]
    for e in doc.get("provides", {}).get("slots", {}).values():
        if "conformance" in e:
            yield "conformance", e["conformance"]["target"]


def _contained(mod_dir: Path, rel: str) -> str | None:
    """Why ``rel`` is not a contained regular file of the module, or None."""
    why = _paths.escape(mod_dir, rel, links=_paths.NO_LINKS)
    if why == _paths.LINK:
        return "reached through a symbolic link"
    p = mod_dir / rel
    try:
        st = p.lstat()
    except OSError:
        return "not a regular file in the module"
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file in the module"
    if st.st_nlink > 1:
        return "a hard link (it may alias a file outside the module)"
    if why:
        return "outside the module"
    return None


def lifecycle_playbooks(doc: Doc) -> Iterator[str]:
    """The module-relative path of every lifecycle playbook a manifest names (what the apply
    path runs on a host, as root)."""
    for step in ("install", "upgrade", "backup", "restore", "remove"):
        e = doc.get("lifecycle", {}).get(step)
        if isinstance(e, dict) and isinstance(e.get("playbook"), str):
            yield e["playbook"]


def _walk_problem(top: Path, shown: str) -> str | None:
    """Why the tree under directory ``top`` is not plain (``shown`` names ``top`` in the
    message), or None: every entry a directory or a single-link regular file, no symbolic link
    anywhere (a role or playbook runs as root, and a link inside it can point at any file on the
    controller), at most :data:`MAX_ROLE_ENTRIES` entries and :data:`MAX_ROLE_DEPTH` levels.
    Nothing is followed and nothing is read; entries are visited in name order, so the first
    problem named is the same on every run."""
    seen = 0
    stack: list[tuple[Path, str, int]] = [(top, shown, 0)]
    while stack:
        d, label, depth = stack.pop()
        try:
            with os.scandir(d) as it:
                # never hold more than the cap: one entry past what is left is enough to refuse
                entries = list(itertools.islice(it, MAX_ROLE_ENTRIES - seen + 1))
        except OSError as exc:
            return f"{label}: cannot be listed ({exc.strerror})"
        if seen + len(entries) > MAX_ROLE_ENTRIES:
            return f"{shown}: more than {MAX_ROLE_ENTRIES} entries"
        entries.sort(key=lambda e: e.name)
        subdirs = []
        for e in entries:
            seen += 1
            here = f"{label}/{_shown(e.name)}"
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                return f"{here}: cannot be read"
            if stat.S_ISLNK(st.st_mode):
                return f"{here}: a symbolic link (a role runs as root; ship the file itself)"
            if stat.S_ISDIR(st.st_mode):
                if depth + 1 >= MAX_ROLE_DEPTH:
                    return f"{here}: nested more than {MAX_ROLE_DEPTH} levels"
                subdirs.append((Path(e.path), here, depth + 1))
            elif not stat.S_ISREG(st.st_mode):
                return f"{here}: not a regular file or a directory"
            elif st.st_nlink > 1:
                return f"{here}: a hard link (it may alias a file outside the module)"
        stack.extend(reversed(subdirs))
    return None


def _role_problems(doc: Doc, mod_dir: Path) -> list[str]:
    """Each contributed role is a directory ``roles/<name>`` of the module, reached through no
    symbolic link and inside it; and the module's ``roles/`` tree (what the apply path runs
    roles from) holds only the contributed roles, with no symbolic link, special
    file or hard link anywhere under it (:func:`_walk_problem`)."""
    out: list[str] = []
    listed: set[str] = set()
    for e in doc.get("contributes", {}).get("roles", []):
        rel = e["file"]
        parts = rel.removesuffix("/").split("/")  # the schema allows a directory's slash
        if len(parts) != 2 or parts[0] != ROLES_DIR or parts[1] in ("", ".", ".."):
            out.append(
                f"{rel}: a role is the directory {ROLES_DIR}/<name> of the module (the apply "
                f"path runs roles from {ROLES_DIR}/)"
            )
            continue
        listed.add(parts[1])
    top = mod_dir / ROLES_DIR
    if not os.path.lexists(top):
        out += [f"{ROLES_DIR}/{r}: not a role directory in the module" for r in sorted(listed)]
        return out
    if top.is_symlink():
        return [*out, f"{ROLES_DIR}: reached through a symbolic link"]
    if not stat.S_ISDIR(top.lstat().st_mode):
        return [*out, f"{ROLES_DIR}: not a directory"]
    if not top.resolve().is_relative_to(mod_dir.resolve()):
        return [*out, f"{ROLES_DIR}: outside the module"]
    try:
        with os.scandir(top) as it:
            present = {
                e.name: e.stat(follow_symlinks=False).st_mode
                for e in itertools.islice(it, MAX_ROLE_ENTRIES + 1)
            }
    except OSError as exc:
        return [*out, f"{ROLES_DIR}: cannot be listed ({exc.strerror})"]
    if len(present) > MAX_ROLE_ENTRIES:
        return [*out, f"{ROLES_DIR}: more than {MAX_ROLE_ENTRIES} entries"]
    for name in sorted(listed):
        mode = present.get(name)
        if mode is not None and stat.S_ISLNK(mode):
            out.append(f"{ROLES_DIR}/{name}: reached through a symbolic link")
        elif mode is None or not stat.S_ISDIR(mode):
            out.append(f"{ROLES_DIR}/{name}: not a role directory in the module")
    for name in sorted(set(present) - listed):
        out.append(
            f"{ROLES_DIR}/{_shown(name)}: not a contributed role (everything under {ROLES_DIR}/ "
            "is where the apply path runs roles from; list it under contributes.roles or "
            "remove it)"
        )
    if out:
        return out
    why = _walk_problem(top, ROLES_DIR)
    return [why] if why else []


def _file_problems(doc: Doc, mod_dir: Path, fixture: bool) -> tuple[list[str], bool]:
    """(problems, whether the fixture exemption applied) for every contributed file, every
    lifecycle playbook and the module's roles (:func:`_role_problems`)."""
    out, exempt = [], False
    files = [(k, rel) for k, rel in contributed_files(doc) if k != "roles"]
    files += [("lifecycle", rel) for rel in lifecycle_playbooks(doc)]
    for _, rel in files:
        if fixture and rel.startswith(FIXTURE_UNSHIPPED):
            exempt = True
            continue
        why = _contained(mod_dir, rel)
        if why:
            out.append(f"{rel}: {why}")
    roles = [e["file"] for e in doc.get("contributes", {}).get("roles", [])]
    if (
        fixture
        and roles
        and all(r.startswith(FIXTURE_UNSHIPPED) for r in roles)
        and not (os.path.lexists(mod_dir / ROLES_DIR))
    ):
        exempt = True
    else:
        out += _role_problems(doc, mod_dir)
    return out, exempt


class ModuleReader:
    """The ``load`` the rules read contributed files with: only a contained regular file of one
    of the tree's modules (:func:`_contained`), read safely (:func:`read_bytes`, never through a
    final link), charged to the module's and the run's :class:`Budget`, and parsed once per run
    (the rules read some files more than once)."""

    def __init__(self, tree: Tree, budget: Budget | None = None) -> None:
        self._dirs = sorted(tree.dirs.items(), key=lambda kv: -len(str(kv[1])))
        self.budget = budget or Budget()
        self._texts: dict[Path, str] = {}
        self._docs: dict[Path, Any] = {}

    def text(self, path: Path) -> str:
        p = Path(path)
        if p in self._texts:
            return self._texts[p]
        for mid, d in self._dirs:
            if p.is_relative_to(d):
                rel = p.relative_to(d).as_posix()
                why = _contained(d, rel)
                if why:
                    raise Unreadable(f"{rel}: {why}")
                data = read_bytes(p, follow=False)
                self.budget.charge(mid, len(data))
                self._texts[p] = _decoded(data)
                return self._texts[p]
        raise Unreadable(f"{p}: outside every module")

    def __call__(self, path: Path) -> Any:
        p = Path(path)
        if p not in self._docs:
            self._docs[p] = parse_yaml(self.text(p))
        return self._docs[p]


def module_reader(tree: Tree, budget: Budget | None = None) -> ModuleReader:
    return ModuleReader(tree, budget)


def _timer_unit_problems(mid: str, doc: Doc, mod_dir: Path) -> tuple[list[str], list[str]]:
    """A ``timer:`` job's ``unit`` is a timer its role names (a unit file, a template or a task).
    Where the role builds names the evaluator cannot resolve, a note instead of a problem."""
    out: list[str] = []
    notes: list[str] = []
    for job in doc.get("contributes", {}).get("scheduler_jobs", []):
        if "unit" not in job:
            continue
        role = job["timer"].removeprefix("timer:").split("/", 1)[0]
        names, unread = mounts.timer_names(mid, mod_dir, role)
        if job["unit"] in names:
            continue
        said = f"{job['timer']}: unit {job['unit']} is not a timer role:{role} names"
        if unread:
            notes.append(f"{mid}: {said}, but some of its names cannot be resolved")
        else:
            out.append(said)
    return out, notes


def _record_problems(doc: Doc, mod_dir: Path, load) -> list[str]:
    """Each contributed file of a :data:`VALIDATED_KINDS` kind validates against its record type;
    files the rules index into have the shape they index."""
    out: list[str] = []
    c, mid = doc.get("contributes", {}), doc["id"]
    from homelabnext.decommission.planes import MODULE_PLANES, PLANES

    out += labels.authored_label_problems(doc, "module.yml")

    known = set(PLANES) | MODULE_PLANES
    audit = doc.get("lifecycle", {}).get("remove", {}).get("audit", [])
    unknown = sorted({a for a in audit if a not in known})
    if unknown:
        out.append(
            f"lifecycle.remove.audit: unknown decommission plane(s) {', '.join(unknown)} "
            f"(known: {', '.join(sorted(known))})"
        )

    def read(rel: str) -> Any:
        try:
            return load(mod_dir / rel)
        except Unreadable as exc:
            out.append(f"{rel}: {exc}")
            return _UNREAD

    def each(entries, schema, what):
        for e in entries:
            rec = read(e)
            if rec is _UNREAD:
                continue
            out.extend(f"{e}: {what}: {m}" for m in _errors(schema, rec))
            yield e, rec

    mcp = _schema("platform", "mcp_server.schema.json")
    for e, rec in each([x["file"] for x in c.get("mcp_servers", [])], mcp, "MCP record"):
        if not isinstance(rec, dict) or rec.get("id") != Path(e).stem:
            out.append(f"{e}: an MCP record's id is its file name")
    service = _schema("platform", "service.json")
    row_schema = {"$ref": service["$id"] + "#/$defs/service"}
    for e in [x["file"] for x in c.get("services", [])]:
        doc_rows = read(e)
        if doc_rows is _UNREAD:
            continue
        out += labels.authored_label_problems(doc_rows, e)
        rows = doc_rows.get("services") if isinstance(doc_rows, dict) else None
        if not isinstance(rows, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) for k, v in rows.items()
        ):
            out.append(f"{e}: not a services mapping of row name to row")
            continue
        for name, r in rows.items():
            if doc["kind"] == "provider":
                if "version" in r:
                    out.append(
                        f"{e}: {name}: a provider's row takes its version from product.version"
                    )
                r = {**r, "version": str(doc.get("product", {}).get("version"))}
            out.extend(f"{e}: {name}: {m}" for m in _errors(row_schema, r))
    for job in c.get("scheduler_jobs", []):
        if "file" not in job:
            continue
        units = read(job["file"])
        out += labels.authored_label_problems(units, job["file"])
        if units is not _UNREAD and not (
            isinstance(units, list) and all(isinstance(u, dict) for u in units)
        ):
            out.append(f"{job['file']}: not a list of unit specs")
    prompts = [f for a in c.get("agents", []) for f in a.get("prompts", {}).values()]
    list(each(prompts, _schema("agent", "prompt_template.schema.json"), "prompt template"))
    table = _schema("platform", "lake_table.schema.json")
    for e, rec in each([x["file"] for x in c.get("lake_tables", [])], table, "lake table"):
        if isinstance(rec, dict) and rec.get("owner") != mid:
            out.append(f"{e}: a lake table's owner is the module")
        out += _table_label_problems(e, rec, doc)
    for e in [x["file"] for x in c.get("detections", [])]:
        if read(e) is _UNREAD:
            continue
        from homelabnext.detections.sigma import RuleError, load_rule

        try:
            load_rule(mod_dir / e, text=load.text(mod_dir / e))
        except RuleError as exc:
            out.append(f"{e}: not a Sigma rule ({str(exc).rsplit(': ', 1)[-1]})")
    for i in doc.get("interfaces", []):
        if "schema" not in i:
            continue
        s = read(i["schema"])
        if s is _UNREAD:
            continue
        import jsonschema

        try:
            jsonschema.Draft202012Validator.check_schema(s)
        except jsonschema.exceptions.SchemaError as exc:
            out.append(f"{i['schema']}: not a JSON Schema ({safe_message(exc)})")
            continue
        if not isinstance(s, dict) or f"/modules/{mid}/" not in str(s.get("$id", "")):
            out.append(f"{i['schema']}: its $id is not in the owning module's namespace")
    return out


_UNREAD = object()


def _unvalidated_kinds(mods: Mapping[str, Doc]) -> list[str]:
    """The contributed kinds present that have no record type the loader validates."""
    kinds = {k for m in mods.values() for k, _ in contributed_files(m)}
    return sorted(kinds - set(VALIDATED_KINDS))


# ----------------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class Inputs:
    """What the site rules and the generators read from the manifests' contributed files."""

    rows: dict[str, dict[str, Doc]]
    units: dict[str, set[str]]
    privileged_units: dict[str, set[str]]


def inputs(tree: Tree, load=None) -> Inputs:
    """Rows, unit names and privileged unit names per module (each from its contributed files,
    read with ``load``, by default :func:`module_reader`)."""
    load = load or module_reader(tree)
    rows, units, priv = {}, {}, {}
    for n, m in tree.mods.items():
        d = tree.dirs[n]
        rows[n] = mr._rows(m, d, load)
        units[n] = mr._units(m, d, load)
        priv[n] = mr._privileged_units(m, d, load)
    return Inputs(rows, units, priv)


def core_names(
    services: Any,
    *,
    mcp: Iterable[tuple[str, Any]] | None = None,
    keyring: Any = None,
    tables: Iterable[str] | None = None,
    table_namespace: str | None = None,
    pairs: Mapping[str, str] | None = None,
    units: tuple[Iterable[str], Iterable[str]] | None = None,
) -> tuple[CoreNames, list[Problem]]:
    """The core's names from the sources it already has: its service registry (``services.yml``;
    None: the reserved ids only), its MCP catalog's records (``(file name, record)``, as
    :func:`core_mcp_records` reads them), the keyring (its agent principals) and the names of its
    OCSF tables in ``table_namespace``, its notify pairs (problem title to recovery title) and
    its own fleet units (``(names, family prefixes)``, as :func:`core_units` reads them; None:
    not read).  A source that is malformed is a ``registry`` problem, never a silently smaller
    set."""
    out: list[Problem] = []
    names: dict[str, str] = {}
    non_primary: set[str] = set()
    if services is not None:
        rows = services.get("services") if isinstance(services, dict) else None
        if not isinstance(rows, dict):
            out.append(Problem("registry", "services is not a mapping of row name to row"))
        else:
            for k, v in rows.items():
                if not isinstance(k, str) or not isinstance(v, dict):
                    out.append(
                        Problem("registry", f"service row {_shown(k)} is not a named mapping")
                    )
                    continue
                names[k] = str(v.get("capability", ""))
                # the registry's own reading (registry.model.standing_of): a missing or empty
                # standing is primary; a standing that is no mapping is never read as primary
                standing = v.get("standing") or {}
                if not isinstance(standing, dict) or standing.get("tier", "primary") != "primary":
                    non_primary.add(k)
    mcp_ids: set[str] = set()
    mcp_instances: dict[str, str] = {}
    for fname, rec in mcp or ():
        # the id as the catalog's own loader takes it: the record's, else the file's stem; the
        # catalog's integrity check requires the two to agree
        stem = Path(fname).stem
        if not isinstance(rec, dict):
            out.append(Problem("registry", f"mcp/{_shown(fname)}: a record must be a mapping"))
            continue
        sid = rec.get("id")
        if sid is not None and (not isinstance(sid, str) or not sid):
            out.append(Problem("registry", f"mcp/{_shown(fname)}: an id that is not a string"))
            continue
        sid = sid or stem
        if sid != stem:
            why = f"mcp/{_shown(fname)}: id {_shown(sid)} is not the file name"
            out.append(Problem("registry", why))
        mcp_ids.add(sid)
        template = rec.get("instance")
        template = template if isinstance(template, str) and template else "{id}"
        if why := template_problem(template):
            out.append(Problem("registry", f"mcp/{_shown(fname)}: {why}"))
        mcp_instances[sid] = template
    agents: set[str] = set()
    if keyring is not None:
        principals = keyring.get("principals") if isinstance(keyring, dict) else None
        if not isinstance(principals, list):
            out.append(Problem("registry", "the keyring's principals is not a list"))
        else:
            for p in principals:
                name = p.get("principal") if isinstance(p, dict) else None
                if not isinstance(name, str):
                    out.append(Problem("registry", "a keyring principal without a name"))
                    continue
                if p.get("kind") == "agent" and name.startswith("profile:"):
                    agents.add(name.removeprefix("profile:"))
    core_tables = frozenset(f"table:{table_namespace}.{t}" for t in tables or ())
    return (
        CoreNames(
            rows=names,
            non_primary=frozenset(non_primary),
            rows_known=services is not None,
            mcp_servers=frozenset(mcp_ids),
            agents=frozenset(agents),
            tables=core_tables if table_namespace else frozenset(),
            table_namespace=table_namespace,
            pairs=dict(pairs or {}),
            units=frozenset(units[0]) if units is not None else frozenset(),
            unit_families=frozenset(units[1]) if units is not None else frozenset(),
            units_known=units is not None,
            mcp_instances=mcp_instances,
            mcp_known=mcp is not None,
        ),
        out,
    )


def _catalog(directory: str | Path, what: str) -> tuple[list[Path], list[Problem]]:
    """The entries of a core catalog directory, sorted by name: a directory that is a symbolic
    link, is missing or holds more than :data:`MAX_CATALOG_FILES` entries is a ``registry``
    problem (nothing of it is read)."""
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        return [], [Problem("registry", f"{what} {root.name}/ is not a directory")]
    entries: list[Path] = []
    for f in root.iterdir():
        entries.append(f)
        if len(entries) > MAX_CATALOG_FILES:
            why = f"{what} {root.name}/ holds over {MAX_CATALOG_FILES} entries"
            return [], [Problem("registry", why)]
    return sorted(entries, key=lambda p: p.name), []


def _catalog_read(f: Path, budget: Budget | None) -> bytes:
    data = read_bytes(f, follow=False)
    if budget is not None:
        budget.charge("inputs", len(data))
    return data


def core_mcp_records(
    directory: str | Path, budget: Budget | None = None
) -> tuple[list[tuple[str, Any]], list[Problem]]:
    """The core MCP catalog's records (every ``*.yml`` in ``directory``), each read like any
    other input (:func:`read_bytes` without following a final link, charged to ``budget``).  A
    record that cannot be read, another record-like file (``*.yaml``, ``*.json``, any case: the
    catalog's own loader, :func:`homelabnext.mcp.servers.load`, refuses them too), or a directory
    that is a symbolic link, missing or over :data:`MAX_CATALOG_FILES` entries is a ``registry``
    problem."""
    entries, out = _catalog(directory, "the MCP catalog")
    recs: list[tuple[str, Any]] = []
    for f in entries:
        if f.suffix != ".yml":
            if f.suffix.lower() in (".yml", ".yaml", ".json"):
                why = f"mcp/{_shown(f.name)}: a record file is <id>.yml; this one is not read"
                out.append(Problem("registry", why))
            continue
        try:
            recs.append((f.name, parse_yaml(_decoded(_catalog_read(f, budget)))))
        except Unreadable as exc:
            out.append(Problem("registry", f"mcp/{_shown(f.name)}: {exc}"))
    return recs, out


def core_table_names(
    directory: str | Path, budget: Budget | None = None
) -> tuple[list[str], list[Problem]]:
    """The names of the core's OCSF tables: every ``*.v*.json`` subset in ``directory`` (as
    :func:`homelabnext.lake.tables.load_schemas` reads them), each read like any other input.  A
    subset that cannot be read or parsed, or a directory that is a symbolic link, missing, over
    :data:`MAX_CATALOG_FILES` entries or without a subset, is a ``registry`` problem."""
    from homelabnext.lake.errors import LakeError
    from homelabnext.lake.tables import schema_from_json

    entries, out = _catalog(directory, "the OCSF tables")
    names: list[str] = []
    for f in entries:
        if not (f.suffix == ".json" and ".v" in f.stem):
            continue
        try:
            doc = json.loads(_decoded(_catalog_read(f, budget)))
            names.append(schema_from_json(doc).name)
        except (Unreadable, ValueError, LakeError, KeyError, TypeError, AttributeError) as exc:
            out.append(Problem("registry", f"ocsf/{_shown(f.name)}: {exc}"))
    if not names and not out:
        out.append(Problem("registry", "the OCSF tables: no subset (*.v*.json)"))
    return sorted(names), out


#: an Ansible task's ``dest:`` that installs a core unit file: ``.../hnx-<name>.service``,
#: ``.timer`` or ``.{{ item }}`` (a loop over both), or ``.../hnx-<prefix>-{{ ... }}.service``
#: (``.socket``, or the template ``@.service`` its connections start), a family with one unit per
#: instance
_DEST_UNIT = re.compile(
    r"""^[ \t-]*dest:[ \t]*["']?[^"'\n#]*/hnx-"""
    r"""(?:(?P<family>[a-z0-9][a-z0-9-]*-)\{\{[^}\n]*\}\}(?:@?\.service|\.socket)"""
    r"""|(?P<name>[a-z0-9][a-z0-9-]*)\.(?:service|timer|\{\{[ \t]*item[ \t]*\}\}))["']?[ \t]*$""",
    re.M,
)


def core_units(
    roles: str | Path, budget: Budget | None = None
) -> tuple[frozenset[str], frozenset[str], list[Problem]]:
    """The core's own fleet units, read from what installs them, never from a list kept for this
    check: every unit file a core role's tasks install (a ``dest:`` naming ``hnx-<name>.service``,
    ``.timer`` or ``.{{ item }}``; ``hnx-<prefix>-{{ ... }}.service`` is a family, one unit per
    instance), and the units the core's generators write (:data:`homelabnext.modules.egress.UNIT`,
    :data:`homelabnext.compute.gen.node_mirror.UNIT`).  Returns ``(names, family prefixes,
    problems)``; ``roles`` is the core's ``ansible/roles``, each task file read like any other
    input.  A roles directory that is a symbolic link, missing or over
    :data:`MAX_CATALOG_FILES` roles, or a task file that cannot be read, is a ``registry``
    problem."""
    from homelabnext.compute.gen import node_mirror
    from homelabnext.modules import egress

    names = {egress.UNIT, node_mirror.UNIT}
    families: set[str] = set()
    entries, out = _catalog(roles, "the core's roles")
    for role in entries:
        tasks = role / "tasks"
        if role.is_symlink() or not role.is_dir() or tasks.is_symlink() or not tasks.is_dir():
            continue
        files, found = _catalog(tasks, f"role {role.name}'s tasks")
        out += found
        for f in files:
            if f.suffix not in (".yml", ".yaml"):
                continue
            try:
                text = _decoded(_catalog_read(f, budget))
            except Unreadable as exc:
                out.append(Problem("registry", f"role {_shown(role.name)}/{_shown(f.name)}: {exc}"))
                continue
            for m in _DEST_UNIT.finditer(text):
                if m["family"]:
                    families.add(m["family"])
                else:
                    names.add(m["name"])
    return frozenset(names), frozenset(families), out


def _table_label_problems(where: str, rec: Any, doc: Doc) -> list[str]:
    """ADR-0033 decision 5: a lake table's ``tlp`` is the most restrictive label a row may carry,
    so a dataset of the module that names the table (kind ``lake-table``) cannot be labelled
    above it (a table with no ``tlp`` is red, which holds every label)."""
    if not (isinstance(rec, dict) and "tlp" in rec):
        return []
    try:
        ceiling = tlp.parse(rec["tlp"])
    except ValueError:
        return []  # the record's schema has already refused a label that is not canonical
    out = []
    for ds in doc.get("data", []):
        if ds.get("table") != rec.get("id"):
            continue
        label, _ = mr.dataset_label(ds)
        if label > ceiling:
            out.append(
                f"{where}: dataset {ds.get('id')} is labelled {label}, above its table's tlp "
                f"{ceiling}"
            )
    return out


def _module_tables(m: Doc, d: Path, load) -> set[str]:
    """The tables a module names as its own: its ``data`` tables and its lake table records."""
    out = {x["table"] for x in m.get("data", []) if "table" in x}
    for e in m.get("contributes", {}).get("lake_tables", []):
        try:
            rec = load(d / e["file"])
        except Unreadable:
            continue  # a record that cannot be read fails where the rules load it
        if isinstance(rec, dict) and isinstance(rec.get("id"), str):
            out.add(rec["id"])
    return out


def _core_problems(tree: Tree, ins: Inputs, core: CoreNames, load=None) -> list[Problem]:
    load = load or module_reader(tree)
    out = []
    for n in sorted(tree.mods):
        m, d = tree.mods[n], tree.dirs[n]
        if n in core.rows:
            out.append(Problem(n, "the module id is a core service name"))
        if core.table_namespace and mr.us(n) == core.table_namespace:
            out.append(
                Problem(n, f"the module's table namespace is the core's ({core.table_namespace})")
            )
        out += [
            Problem(n, f"MCP server {i} is a core MCP server id")
            for i in sorted(mr._mcp_ids(m, d, load) & core.mcp_servers)
        ]
        out += [
            Problem(n, f"agent {k} is a core agent key")
            for k in sorted({a["key"] for a in mr._agents(m)} & core.agents)
        ]
        out += [
            Problem(n, f"table {t} is a core table")
            for t in sorted(_module_tables(m, d, load) & core.tables)
        ]
        out += [
            Problem(n, f"unit {u} is a core unit")
            for u in sorted(ins.units.get(n, set()))
            if core.is_unit(u)
        ]
        core_titles = {*core.pairs, *core.pairs.values()}
        for pr in _pairs(m):
            for which in ("problem", "recovery"):
                if pr[which] in core_titles:
                    why = f"notify pair {_title(pr['problem'])}: its {which} title is a core title"
                    out.append(Problem(n, why))
        if m["kind"] == "provider":
            continue
        out += [
            Problem(n, f"service row {r} is a core service name")
            for r in sorted(set(ins.rows.get(n, {})) & set(core.rows))
        ]
    return out


def planned_reach(site: Doc, sel: Mapping[str, Doc]) -> dict[str, list[str]]:
    """Per selected module, the planned slots it requires or prefers (a hard requirement is also
    a problem; a preference falls back while the slot is planned)."""
    plans = set(mr.planned(site))
    out: dict[str, list[str]] = {}
    for n, m in sel.items():
        caps = {r["cap"][4:] for r in m["requires"].get("capabilities", [])}
        caps |= {p["cap"][4:] for p in m.get("prefers", {}).get("capabilities", [])}
        got = sorted(caps & plans)
        if got:
            out[n] = got
    return out


def incumbent_reach(site: Doc, sel: Mapping[str, Doc]) -> dict[str, list[str]]:
    """Per selected module with a host role, the incumbent slots it requires or prefers (``dns``
    for every one when ``dns`` is an incumbent): the egress render opens no path to them."""
    inc = set(mr.incumbents(site)) - set(site.get("slots", {}))
    out: dict[str, list[str]] = {}
    for n, m in sel.items():
        if not mr._hosts(m):
            continue
        caps = {r["cap"][4:] for r in m["requires"].get("capabilities", [])}
        caps |= {p["cap"][4:] for p in m.get("prefers", {}).get("capabilities", [])}
        got = sorted((caps | {"dns"}) & inc)
        if got:
            out[n] = got
    return out


def _instance_problems(site: Doc, core: CoreNames) -> list[Problem]:
    """A provider instance named like a core service row is that row, so the row's capability
    must be one of the slots the instance fills (``inference`` filling ``cap:inference``)."""
    fills: dict[str, set[str]] = {}
    for slot, v in site.get("slots", {}).items():
        for c in v if isinstance(v, list) else []:
            fills.setdefault(c["instance"], set()).add(slot)
    return [
        Problem("site", f"instance {i} takes the core service name of {core.rows[i]}")
        for i in sorted(fills)
        if i in core.rows and core.rows[i] not in fills[i]
    ]


# ----------------------------------------------------------------------------- two-way, running


def _declared(
    tree: Tree, ins: Inputs, site: Doc, sel: Mapping[str, Doc], load
) -> dict[str, dict[str, str]]:
    """Per inventory kind, ``{name: module}`` for what the selected modules declare.  A
    provider's service row is the instance the site names, not its slot key."""
    out: dict[str, dict[str, str]] = {k: {} for k in INVENTORY_KINDS}
    chosen = [c for v in site.get("slots", {}).values() if isinstance(v, list) for c in v]
    for n, m in sel.items():
        d = tree.dirs[n]
        out["units"].update(dict.fromkeys(ins.units[n], n))
        if m["kind"] == "provider" and ins.rows[n]:
            out["rows"].update({c["instance"]: n for c in chosen if c["provider"] == n})
        elif m["kind"] != "provider":
            out["rows"].update(dict.fromkeys(ins.rows[n], n))
        out["mcp_servers"].update(dict.fromkeys(mr._mcp_ids(m, d, load), n))
        out["agents"].update({a["key"]: n for a in mr._agents(m)})
        # one definition of a module's tables for the running check and the core-collision check:
        # a lake table declared only as a ``contributes.lake_tables`` record is as declared as
        # one named in ``data``
        out["tables"].update(dict.fromkeys(_module_tables(m, d, load), n))
    return out


def _bound_to(kind: str, name: str, ids: set[str]) -> str | None:
    """The module a running name is bound to (``table:<id_>.<name>``; ``<id>`` or ``<id>-...``)."""
    if kind == "tables":
        schema = name.removeprefix("table:").split(".", 1)[0]
        return next((i for i in sorted(ids) if mr.us(i) == schema), None)
    return mr._owner(name, ids, "-")


#: a placeholder in a catalog record's instance template (``{id}``, ``{profile}``, a parameter)
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def instance_pattern(sid: str, template: str) -> re.Pattern[str]:
    """The names a client registers for a catalog record (``platform/mcp_server``): its
    ``instance`` template (default ``{id}``), with ``{id}`` the record's id and every other
    placeholder (``{profile}``, ``{lane}``, ``{home}``, a parameter) one or more inventory-name
    segments.  A name a client registers is matched back to its record by this, never guessed
    from a prefix (and a template that begins with any other placeholder matches nothing: see
    :func:`template_problem`)."""
    if template_problem(template):
        return re.compile(r"(?!)")
    out, last = [], 0
    for m in _PLACEHOLDER.finditer(template):
        out.append(re.escape(template[last : m.start()]))
        out.append(re.escape(sid) if m[1] == "id" else r"[a-z0-9]+(?:-[a-z0-9]+)*")
        last = m.end()
    out.append(re.escape(template[last:]))
    return re.compile("".join(out))


def template_problem(template: str) -> str | None:
    """Why an instance template cannot be matched back to its record, or None: one that begins
    with a placeholder other than ``{id}`` (``{profile}-x``) would claim any name ending in its
    tail."""
    m = _PLACEHOLDER.match(template)
    if m and m[1] != "id":
        return f"instance template {_shown(template)} begins with a placeholder other than {{id}}"
    return None


def _literal_prefix(sid: str, template: str) -> int:
    """How much of a name a template fixes before its first placeholder other than ``{id}``: the
    longer, the more specific (the tie-break between two records that match one name)."""
    m = next((m for m in _PLACEHOLDER.finditer(template) if m[1] != "id"), None)
    head = template if m is None else template[: m.start()]
    return len(head.replace("{id}", sid))


def _mcp_instances(doc: Doc, mod_dir: Path, load) -> dict[str, str]:
    """A module's MCP records' instance templates, by id (an unreadable record fails where
    module_problems loads it)."""
    out: dict[str, str] = {}
    for e in doc.get("contributes", {}).get("mcp_servers", []):
        try:
            rec = load(mod_dir / e["file"])
            template = rec.get("instance")
            out[rec["id"]] = template if isinstance(template, str) and template else "{id}"
        except Exception:
            continue
    return out


def _running_mcp(
    tree: Tree,
    sel: Mapping[str, Doc],
    running: set[str],
    declared: Mapping[str, str],
    load,
    core: CoreNames | None,
) -> list[Problem]:
    """The MCP server names the installed clients register, against the selected modules'
    records: a name is a record's when its instance template matches it
    (:func:`instance_pattern`).  A name bound by its prefix to a module is matched against that
    module's records only (another module's template never claims it); a name bound to no module
    against every selected record.  Of several records that match one name, an exact id wins, then
    the template that fixes the longest prefix; a name still matched by several is ambiguous.  A
    name no record matches is judged as any other kind's: bound by its module prefix, else the
    core's, which (when the core's catalog was read) must be one of the core's records."""
    records: dict[str, tuple[str, str, re.Pattern[str]]] = {}
    out = []
    for n in sel:
        for sid, t in _mcp_instances(sel[n], tree.dirs[n], load).items():
            if sid not in declared:
                continue
            if why := template_problem(t):
                out.append(Problem(n, f"mcp_servers {sid}: {why}"))
                continue
            records[sid] = (n, t, instance_pattern(sid, t))
    ids = set(tree.mods)
    seen: set[str] = set()
    for name in sorted(running):
        owner = _bound_to("mcp_servers", name, ids)
        hits = {
            sid
            for sid, (n, _, p) in records.items()
            if (owner is None or n == owner) and p.fullmatch(name)
        }
        if hits:
            exact = {sid for sid in hits if sid == name}
            if exact:
                hits = exact
            else:
                best = max(_literal_prefix(sid, records[sid][1]) for sid in hits)
                hits = {sid for sid in hits if _literal_prefix(sid, records[sid][1]) == best}
            if len(hits) == 1:
                seen |= hits
            else:
                shown = _clipped(name, owner)
                why = f"mcp_servers {shown} is ambiguous: {', '.join(sorted(hits))} all match it"
                out.append(Problem("running", why))
            continue
        if owner is None:
            if core is not None and core.mcp_known and not core.is_mcp(name):
                why = f"mcp_servers {_clipped(name)} runs but is no module's or the core's"
                out.append(Problem("running", why))
            continue
        shown = _clipped(name, owner)
        if owner not in sel:
            why = f"mcp_servers {shown} runs for {owner}, which the site does not select"
        else:
            why = f"mcp_servers {shown} runs but {owner} declares no such entry"
        out.append(Problem("running", why))
    for sid in sorted(set(declared) - seen):
        why = f"mcp_servers {sid} ({declared[sid]}) is declared but not running"
        out.append(Problem("running", why))
    return out


def _title(text: str) -> str:
    """A notify title as it is printed: always quoted (a title has spaces and colons), with every
    control character escaped."""
    return repr(str(text))


def _pairs(m: Doc) -> list[Doc]:
    return m.get("contributes", {}).get("notify_pairs", [])


def pair_problems(sel: Mapping[str, Doc]) -> list[Problem]:
    """The notifier keys its pairs by problem title (:class:`homelabnext.notify.core.Notifier`),
    so across the selected modules a problem title is declared once.  Every title names one
    thing: a recovery is not its own problem's title, another pair's problem title, or another
    pair's recovery (so a recovery page always says which alert cleared).  The core's own titles
    are refused per module (:class:`CoreNames`)."""
    seen: dict[str, str] = {}
    problems = {pr["problem"] for m in sel.values() for pr in _pairs(m)}
    recoveries: dict[str, tuple[str, str]] = {}  # recovery -> (module, problem)
    out = []
    for n in sorted(sel):
        for pr in _pairs(sel[n]):
            title, rec = pr["problem"], pr["recovery"]
            what = f"notify pair {_title(title)}"
            if rec == title:
                out.append(Problem(n, f"{what}: the recovery is its own title"))
            elif rec in problems:
                out.append(Problem(n, f"{what}: the recovery {_title(rec)} is a problem title"))
            if title in seen:
                other = seen[title]
                why = f"{what} is also declared by {other}"
                out.append(Problem(n, why if other != n else f"{what} twice"))
                continue
            seen[title] = n
            if rec in recoveries and rec != title:
                other, ptitle = recoveries[rec]
                why = f"{what}: the recovery {_title(rec)} is also {other}'s for {_title(ptitle)}"
                out.append(Problem(n, why))
            recoveries.setdefault(rec, (n, title))
    return out


def running_pair_problems(
    tree: Tree, sel: Mapping[str, Doc], running: list[Doc], core: CoreNames | None = None
) -> list[Problem]:
    """The running notifier's pairs (``{problem, recovery, module?}``) against the selected
    modules' declared ones, compared exactly (both titles): a pair bound to a module is declared
    by that module, which the site selects, with the same recovery; every declared pair runs.  A
    pair bound to no module must be one of the core's own (:attr:`CoreNames.pairs`, when
    ``core`` knows them), with the same recovery: any other runs but is no module's or the
    core's."""
    declared = {n: {p["problem"]: p["recovery"] for p in _pairs(m)} for n, m in sel.items()}
    out = []
    seen: set[tuple[str, str]] = set()
    titles: set[str] = set()
    for r in running:
        title, mid = r["problem"], r.get("module")
        what = f"notify pair {_title(title)}"
        if title in titles:
            out.append(Problem("running", f"{what} runs twice (the notifier holds one per title)"))
        titles.add(title)
        if mid is None:
            if core is not None and core.pairs and core.pairs.get(title) != r["recovery"]:
                why = (
                    f"{what} with recovery {_title(r['recovery'])} runs but is no module's or "
                    "the core's"
                )
                out.append(Problem("running", why))
            continue
        seen.add((mid, title))
        if mid not in tree.mods:
            out.append(Problem("running", f"{what} runs for {mid}, which is no module"))
        elif mid not in sel:
            out.append(Problem("running", f"{what} runs for {mid}, which the site does not select"))
        elif title not in declared[mid]:
            out.append(Problem("running", f"{what} runs but {mid} declares no such pair"))
        elif r["recovery"] != declared[mid][title]:
            why = (
                f"{what} runs with recovery {_title(r['recovery'])} but {mid} declares "
                f"{_title(declared[mid][title])}"
            )
            out.append(Problem("running", why))
    for n in sorted(declared):
        for title in sorted(declared[n]):
            if (n, title) not in seen:
                why = f"notify pair {_title(title)} ({n}) is declared but not running"
                out.append(Problem("running", why))
    return out


#: the socket a service row answers on, by its protocol (``dns`` on either)
_ROW_SOCKETS = {"udp": ("udp",), "dns": ("udp", "tcp")}


def _placed_rows(
    ins: Inputs, site: Doc, sel: Mapping[str, Doc]
) -> list[tuple[str, str, Doc, str | None]]:
    """``(module, row name, row, site host or None)`` for every service row a selected module
    declares: a provider's under each instance the site names, on the host that entry's own
    placement gives the row's host role; a feature's or core module's under its own name, on the
    host its ``placement`` gives."""
    out = []
    chosen = [
        (slot, c) for slot, v in site.get("slots", {}).items() if isinstance(v, list) for c in v
    ]
    for n, m in sorted(sel.items()):
        rows = ins.rows.get(n, {})
        if not rows:
            continue
        if m["kind"] == "provider":
            for slot, c in chosen:
                row = rows.get(slot) if c["provider"] == n else None
                if isinstance(row, dict):
                    host = c.get("placement", {}).get(row.get("host", ""))
                    out.append((n, c["instance"], row, host))
        else:
            sec = "features" if m["kind"] == "feature" else "core"
            placed = site.get(sec, {}).get(n, {}).get("placement", {})
            for name, row in sorted(rows.items()):
                out.append((n, name, row, placed.get(row.get("host", ""))))
    return out


def listening_problems(
    ins: Inputs, site: Doc, sel: Mapping[str, Doc], listening: list[Doc]
) -> tuple[list[Problem], list[str]]:
    """Each selected module's service row against the sockets its placed host listens on (the
    inventory's ``listening``, gathered from the kernel's socket tables): a row whose host does
    not listen on its port (TCP; UDP for ``udp``, either for ``dns``) on an address other hosts can
    reach is declared but not answering; a socket bound only to loopback (``@lo``) answers no
    other host.  Derived, so it is one way only: a port another program holds reads as the row
    answering, and a row nobody declared is never seen.  A row's site host is the census host of
    that name, or the one whose first DNS label it is, either compared case-insensitively; a row
    placed on no census host, or on a name two census hosts share as a first label, is noted and
    not judged."""
    by_name = {h["host"].lower(): set(h["sockets"]) for h in listening}
    shown = {h["host"].lower(): h["host"] for h in listening}
    by_label: dict[str, list[str]] = {}
    for h in by_name:
        by_label.setdefault(h.split(".", 1)[0], []).append(h)
    problems, unjudged = [], []
    for n, name, row, host in _placed_rows(ins, site, sel):
        if host is None:
            unjudged.append(f"{name} ({n}): no placement for host role {row.get('host')}")
            continue
        key = host.lower()
        census = key if key in by_name else None
        if census is None:
            match = by_label.get(key, [])
            if len(match) != 1:
                why = (
                    "no census host has that name"
                    if not match
                    else "two census hosts share that name"
                )
                unjudged.append(f"{name} ({n}) on {host}: {why}")
                continue
            census = match[0]
        port = row.get("port")
        wanted = [f"{p}/{port}" for p in _ROW_SOCKETS.get(row.get("protocol", ""), ("tcp",))]
        held = by_name[census]
        if any(w in held for w in wanted):
            continue
        lo = [w for w in wanted if f"{w}@lo" in held]
        tail = f" (only on loopback: {' or '.join(lo)})" if lo else ""
        problems.append(
            Problem(
                "running",
                f"rows {name} ({n}) is declared on {host} but {shown[census]} listens on no "
                f"{' or '.join(wanted)}{tail}",
            )
        )
    notes = []
    if unjudged:
        notes.append("service rows not judged by what listens: " + "; ".join(unjudged))
    return problems, notes


def lab_table_namespaces(site: Doc) -> set[str] | None:
    """The namespaces the selection declares as the lab's own (``lab_table_namespaces``), or
    None when it declares none (the key absent): then a table in a namespace no module id binds,
    outside the core's, is not judged."""
    if "lab_table_namespaces" not in site:
        return None
    return {e["namespace"] for e in site["lab_table_namespaces"] or [] if isinstance(e, dict)}


def _unbound_table(name: str, site: Doc, core: CoreNames | None) -> list[Problem]:
    """A gathered table bound to no module id: in the core's namespace it must be one of the
    core's OCSF tables (when ``core`` knows them); in any other it must be in one of the lab's
    own namespaces, when the selection declares them.  Without the core's names the core's
    namespace is :data:`homelabnext.lake.tables.CORE_NAMESPACE` and a table in it is not judged."""
    schema = name.removeprefix("table:").split(".", 1)[0]
    ns = core.table_namespace if core is not None else None
    if schema == (ns or _core_namespace()):
        if ns and name not in core.tables:
            why = f"tables {name} is in the core's namespace but is no core table"
            return [Problem("running", why)]
        return []
    lab = lab_table_namespaces(site)
    if lab is None or schema in lab:
        return []
    why = f"tables {name} runs in namespace {schema}, which is no module's, the core's or the lab's"
    return [Problem("running", why)]


def _core_namespace() -> str:
    from homelabnext.lake.tables import CORE_NAMESPACE

    return CORE_NAMESPACE


def running_problems(
    tree: Tree,
    ins: Inputs,
    site: Doc,
    sel: Mapping[str, Doc],
    inventory: Doc,
    load=None,
    core: CoreNames | None = None,
) -> list[Problem]:
    """Every running name bound to a module id is declared by that module, which the site
    selects; every declared name runs.  A unit bound to no module id must be one of the core's
    own (:attr:`CoreNames.units`, when ``core`` knows them): any other ``hnx-*`` unit runs but is
    no module's or the core's, and so must an MCP server name (:func:`_running_mcp`, which
    matches a name back to its record by the record's instance template).  A table bound to no
    module id that sits in the core's namespace (:attr:`CoreNames.table_namespace`) must be one
    of the core's OCSF tables; one in any other namespace must be in one of the lab's own (the
    selection's ``lab_table_namespaces``), when the selection declares them: without the list it
    is not judged (:func:`_unbound_table`).  Another kind's name bound to no module id is the
    core's and is not judged here.  A kind the inventory names in
    ``not_gathered`` is not compared.  With the inventory's ``notify_pairs``, the same for
    recovery pairs (:func:`running_pair_problems`)."""
    load = load or module_reader(tree)
    declared = _declared(tree, ins, site, sel, load)
    ids = set(tree.mods)
    skipped = set(inventory.get("not_gathered", []))
    out = []
    for kind in INVENTORY_KINDS:
        if kind in skipped:
            continue
        running = set(inventory.get(kind, []))
        if kind == "mcp_servers":
            out += _running_mcp(tree, sel, running, declared[kind], load, core)
            continue
        for name in sorted(running - set(declared[kind])):
            owner = _bound_to(kind, name, ids)
            if owner is None:
                known = kind == "units" and core is not None and core.units_known
                if known and not core.is_unit(name):
                    why = f"units {name} runs but is no module's or the core's"
                    out.append(Problem("running", why))
                if kind == "tables":
                    out += _unbound_table(name, site, core)
                continue
            if owner not in sel:
                why = f"{kind} {name} runs for {owner}, which the site does not select"
            else:
                why = f"{kind} {name} runs but {owner} declares no such entry"
            out.append(Problem("running", why))
        for name in sorted(set(declared[kind]) - running):
            why = f"{kind} {name} ({declared[kind][name]}) is declared but not running"
            out.append(Problem("running", why))
    if isinstance(inventory.get("notify_pairs"), list):
        out += running_pair_problems(tree, sel, inventory["notify_pairs"], core)
    out += labelled_problems(sel, inventory)
    out += volume_problems(tree, site, sel, inventory)[0]
    return out


def _project_owner(project: str, ids: set[str]) -> str | None:
    """The module a compose project is: bound by its name as a unit is, else the module whose id
    differs from it in hyphens only (a core role and the module that wraps it spell one apart)."""
    bare = project.replace("-", "")
    return _bound_to("units", project, ids) or next(
        (i for i in sorted(ids) if i.replace("-", "") == bare), None
    )


def _within(path: str, roots: Iterable[str]) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def volume_problems(
    tree: Tree, site: Doc, sel: Mapping[str, Doc], inventory: Doc
) -> tuple[list[Problem], list[str]]:
    """Every mount and named volume the hosts report (``inventory["volumes"]``, ADR-0040 plan
    step 4) is one a selected module declares (a dataset or a ``not_state`` entry, as
    :func:`homelabnext.modules.mounts.judge` reads them), or one the site lists under
    ``lab_volumes``.  A mount listed as a known gap (``mount:`` in
    ``tools/module_state.allow.yml``) is noted, not reported as a stray, and so is an anonymous
    volume of a selected module's container (by its compose project).  A host that was not
    gathered, whole or in part, is noted and never taken for clean.  The problems, and notes."""
    if "volumes" in inventory.get("not_gathered", []) or "volumes" not in inventory:
        return [], []
    debt = _StateDebt(tree)
    named: dict[str, set[str]] = {}
    gaps: dict[str, set[str]] = {}
    for n in sorted(sel):
        if n in tree.mods:
            named[n] = set(mounts.declared(tree.mods[n]))
            gaps[n] = {m for _, m in (debt.excused(n) or (set(), set(), False, set(), set()))[3]}
    paths = {p for v in named.values() for p in v if p.startswith("/")}
    gap_paths = {p for v in gaps.values() for p in v if p.startswith("/")}
    roots = {r: n for n in sorted(tree.mods) for r in mounts.data_roots(n)}
    selected = {r for r, n in roots.items() if n in sel}
    exports = {f"{r}/export" for r in selected}
    listed = {e["name"] for e in site.get("lab_volumes") or [] if isinstance(e, dict)}
    out: list[Problem] = []
    known: set[str] = set()
    notes: list[str] = []
    unused = 0

    def judged(item: Doc) -> tuple[bool, str | None]:
        """Whether the item is accounted for, and the module it is bound to."""
        kind, name = item["kind"], item["name"]
        project = item.get("project")
        owner = _project_owner(project, set(tree.mods)) if project else None
        if name in listed:
            return True, owner
        if kind in ("folder", "mount", "bind"):
            owner = next((n for r, n in roots.items() if _within(name, (r,))), None)
            if kind == "folder":
                # a selected module's data root, or a folder on the way to a declared path
                ok = name in selected or any(_within(p, (name,)) for p in paths)
            else:
                # a mount at a module's root is its disk cap (homelabnext.modules.limits)
                ok = _within(name, paths | exports) or (kind == "mount" and name in selected)
            if not ok and name in gap_paths:
                known.add(name)
                ok = True
            return ok, owner
        if kind == "volume":
            device = item.get("device")
            if device is not None and _within(device, paths):
                return True, owner
            # a compose volume's short name is its project's module's word only: under a
            # project that is no module's, a left-over "oldapp_state" must not pass as "state".
            # A volume with no project was made by hand or by a role, under the name the
            # manifest declares (what mounts.judge reads), so that name may be any module's
            words = {name} | ({item["volume"]} if owner and "volume" in item else set())
            who = [owner] if owner else list(named)
            if any(words & named.get(n, set()) for n in who):
                return True, owner
            if any(words & gaps.get(n, set()) for n in who) or device in gap_paths:
                known.add(name)
                return True, owner
        return False, owner

    for entry in inventory["volumes"]:
        host = entry["host"]
        notes += [f"volumes on {host} not compared in whole: {why}" for why in entry["unread"]]
        unused += entry["unused_anonymous"]
        for item in entry["found"]:
            ok, owner = judged(item)
            if ok:
                continue
            what = f"{item['kind']} {item['name']}"
            if item["kind"] == "anonymous":
                box, target = item.get("container", "?"), item.get("target", "?")
                if owner in sel:
                    notes.append(
                        f"volumes on {host}: container {box} of {owner} writes into an unnamed "
                        f"volume at {target}: name it or declare it"
                    )
                    continue
                what += f" (container {box}, image {item.get('image', '?')})"
            if owner is not None and owner not in sel:
                why = f"is {owner}'s, which the site does not select"
            else:
                why = "is declared by no selected module"
            out.append(
                Problem(
                    "running",
                    f"volumes {what} on {host} {why}; to keep it, list it under lab_volumes "
                    "in the selection with why",
                )
            )
    if known:
        notes.append(
            f"{len(known)} running mount(s) or volume(s) are known gaps (mount: entries in "
            f"{MODULE_STATE_ALLOW}), not reported as strays"
        )
    if unused:
        notes.append(
            f"{unused} anonymous volume(s) that no container uses: counted, not judged (their "
            "names are random)"
        )
    return out, notes


def unread_labelled(inventory: Doc) -> list[str]:
    """The labelled kinds the inventory did not read: named in ``not_gathered``, or with no list
    under ``labelled`` (an inventory made before the census read them).  Never read as clean."""
    skipped = set(inventory.get("not_gathered", []))
    held = inventory.get("labelled")
    held = held if isinstance(held, Mapping) else {}
    return [k for k in LABELLED_KINDS if k in skipped or k not in held]


def labelled_problems(sel: Mapping[str, Doc], inventory: Doc) -> list[Problem]:
    """Every object of a labelled kind (``inventory["labelled"]``, per kind a list of
    ``{name, label?}``) is owned: its label is a module the site selects, a reserved owner
    (``hnx:core``, ``hnx:site``) or ``builtin`` (a provider's own default).  A label naming a
    module the site does not select is a leftover; no label at all is an object nothing
    generated.  A kind the inventory did not read (:func:`unread_labelled`) is not judged."""
    out: list[Problem] = []
    unread = set(unread_labelled(inventory))
    for kind in LABELLED_KINDS:
        if kind in unread:
            continue
        for obj in sorted(inventory["labelled"][kind], key=lambda o: o["name"]):
            label, name = obj.get("label"), obj["name"]
            if label is None:
                why = f"{kind} {name} carries no module, reserved or builtin label"
            elif label in labels.OWNERS_NOT_MODULES or label in sel:
                continue
            else:
                why = f"{kind} {name} is labelled {label}, which the site does not select"
            out.append(Problem("running", why))
    return out


def _storage_problems(
    tree: Tree, debt: _StateDebt, site: Doc | None, known: set[str], read, texts
) -> tuple[list[Problem], int]:
    """No module reads or writes another module's storage (ADR-0040 decision 2,
    :mod:`homelabnext.modules.storage`).  An exception is the public tree's counted list, or the
    site's ``grants.storage``, each entry with why.  A module whose tree has no such list is not
    judged, as for the other state rules: a crossing it lists would be refused."""
    grants = site.get("grants") if isinstance(site, Mapping) else None
    listed = grants.get("storage") if isinstance(grants, Mapping) else None
    granted = {
        str(n): {e["what"] for e in v if isinstance(e, Mapping) and isinstance(e.get("what"), str)}
        for n, v in (listed.items() if isinstance(listed, Mapping) else ())
        if isinstance(v, list)
    }
    entries = {n: e for n in sorted(tree.mods) if (e := debt.excused(n)) is not None}
    found = storage.scan(tree.mods, tree.dirs, read, texts, entries.keys())
    out: list[Problem] = []
    excused = 0
    for n, entry in entries.items():
        said, used = storage.judge(n, found.get(n, []), entry[4], granted.get(n, set()))
        out += [Problem(n, p) for p in said]
        excused += used
    out += [
        Problem("site", f"grants.storage.{n}: there is no module {n}")
        for n in sorted(set(granted) - known)
    ]
    return out, excused


# ----------------------------------------------------------------------------- the check


def check(
    tree: Tree,
    *,
    slots: Mapping[str, Doc],
    roles: Mapping[str, Doc],
    in_tree_roots: tuple[Path, ...],
    core: CoreNames | None = None,
    site: Doc | None = None,
    lock: Any = None,
    policy: Any = None,
    inventory: Doc | None = None,
    budget: Budget | None = None,
    empty_selection: bool = False,
    guests: gh.Guests | None = None,
    lab_registry: Any = None,
    today: dt.date | None = None,
    reports: list[Any] | None = None,
) -> Report:
    """Every rule of "What the loader checks" over ``tree``; with ``site`` the site rules and
    the supply chain, with ``inventory`` the runtime half of the two-way check.

    ``empty_selection`` (no ``site``): the site selects no module at all (a lab that has taken
    up none, ``hnx modules check --deploy``).  The site rules and the supply chain have nothing
    to judge, but the runtime check still runs: every running name bound to a module is one the
    site does not select.

    ``guests`` (:func:`homelabnext.modules.guest_hosts.read`): the guest records a site host may
    reference (``hosts.<name>.guest``).  Each reference is resolved to the guest's kind, capacity
    and addresses before any site rule reads it, and every placed role is judged against its
    guest; a reference with no guests read is a problem.

    ``lab_registry`` (the lab's own registry document, ``lab/services.yml``): every service row
    a selected module contributes, as the site binds it (renamed to the instance, placed on the
    guest), appears in it identically (:func:`homelabnext.modules.registry_rows.row_problems`);
    without it the rows are not compared, and the report says so.

    ``today`` (a ``datetime.date``: the date ``hnx modules check --deploy`` is judged on): a
    planned slot whose ``review_by`` is before it is a problem.  Without it no date is read; each
    planned slot is a warning either way (:func:`~homelabnext.modules.rules.planned_warnings`).

    ``reports`` (conformance reports, ``--reports``): a claimed contract version a selected module
    requires and no report proves is a warning.  An overlay provider that declares no claim, or
    whose target's features differ from its entry's, is a warning too; in this repository's
    modules differing features are a problem (:mod:`homelabnext.modules.claims`)."""
    problems: list[Problem] = []
    claim_warnings: list[str] = []
    notes: list[str] = []
    core = core or CoreNames()
    load = module_reader(tree, budget)
    module_schema = _schema("platform", "module.schema.json")
    valid: dict[str, Doc] = {}
    exempted = []
    listed = unhooked = unnamed = 0
    mounted = mount_roles = unmounted = mount_debt = 0
    state_debt = _StateDebt(tree)
    role_texts: dict[Path, str] = {}
    unproven: dict[str, str] | None = None
    problems += [
        Problem(
            "modules",
            f"{root}: the public tree has no {MODULE_STATE_ALLOW}, so the state rules of its "
            "modules were not judged",
        )
        for root in state_debt.missing
    ]
    for n in sorted(tree.mods):
        m, d = tree.mods[n], tree.dirs[n]
        errs = _errors(module_schema, m)
        if errs:
            problems += [Problem(n, f"schema: {e}") for e in errs]
            continue
        files, exempt = _file_problems(m, d, tree.origin[n] == "fixture")
        if exempt:
            exempted.append(n)
        if files:  # nothing reads a file that is not contained
            problems += [Problem(n, p) for p in files]
            continue
        patched = pt.patch_problems(m, d)
        if patched:  # a patch with another digest, or one no entry lists (ADR-0051 decision 12)
            problems += [Problem(n, p) for p in patched]
            continue
        try:
            recs = _record_problems(m, d, load)
            if recs:
                problems += [Problem(n, p) for p in recs]
                continue
            problems += [
                Problem(n, p) for p in mr.module_problems(m, d, dict(slots), load, in_tree_roots)
            ]
            if _in_public_tree(d):
                unproven = _staging_proof_allowed() if unproven is None else unproven
                problems += [Problem(n, p) for p in mr.staging_proof_problems(m, unproven)]
            said, unsure = _timer_unit_problems(n, m, d)
            problems += [Problem(n, p) for p in said]
            notes += unsure
            excused = state_debt.excused(n)
            if excused is not None:
                problems += [Problem(n, p) for p in mr.state_problems(m, d, load, *excused[:3])]
                found, unread, scanned = mounts.scan(n, d, role_texts)
                said, used = mounts.judge(m, found, unread, excused[3])
                problems += [Problem(n, p) for p in said]
                mounted += len(found)
                mount_roles += scanned
                unmounted += 1 if scanned and not found else 0
                mount_debt += used
                listed += len(excused[0])
                unhooked += 1 if excused[1] else 0
                unnamed += 1 if excused[2] else 0
        except Unreadable as exc:
            problems.append(Problem(n, str(exc)))
            continue
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            problems.append(
                Problem(n, f"a contributed record the rules cannot read ({exc.__class__.__name__})")
            )
            continue
        differ = claims.feature_problems(m, d, load)
        refused, deprecated = claims.lifecycle(m)
        problems += [Problem(n, p) for p in refused]
        claim_warnings += [f"{n}: {p}" for p in deprecated]
        if tree.origin[n] == "overlay":
            claim_warnings += [f"{n}: {p}" for p in differ] + claims.assumed_warnings(m)
            claim_warnings += claims.claim_warnings(m)
        else:
            problems += [Problem(n, p) for p in differ]
        valid[n] = m
    if len(valid) < len(tree.mods):
        notes.append(
            f"{len(tree.mods) - len(valid)} module(s) with problems above were left out of the "
            "rules across manifests and of the site"
        )
    if exempted:
        notes.append(
            "the fixture root's modules may omit roles/ and playbooks/ (the examples ship no "
            f"Ansible): {', '.join(exempted)}"
        )
    if mount_roles:
        notes.append(
            f"{mounted} persistent mount(s) read in {mount_roles} role(s), {unmounted} module(s) "
            f"with roles show none, {mount_debt} listed in {MODULE_STATE_ALLOW}"
        )
    if listed or unhooked or unnamed:
        notes.append(
            f"{listed} dataset(s) with no recovery entry, {unhooked} module(s) with no lifecycle "
            f"backup or restore and {unnamed} module(s) with undeclared data are listed in "
            f"{MODULE_STATE_ALLOW}"
        )
    unvalidated = _unvalidated_kinds(valid)
    if unvalidated:
        notes.append(
            "contributed files checked for containment only (no record type is validated): "
            + ", ".join(unvalidated)
        )
    vtree = Tree(valid, {n: tree.dirs[n] for n in valid}, {n: tree.origin[n] for n in valid})
    ins = inputs(vtree, load)
    problems += [Problem("modules", p) for p in mr.tree_problems(valid, vtree.dirs, load)]
    problems += _core_problems(vtree, ins, core, load)
    said, excused_crossings = _storage_problems(
        vtree, state_debt, site, set(tree.mods), load.text, role_texts
    )
    problems += said
    if excused_crossings:
        notes.append(
            f"{excused_crossings} crossing(s) into another module's storage are excused "
            f"(grants.storage, {MODULE_STATE_ALLOW})"
        )
    if not tree.mods:
        notes.append("no module manifests were found under the given roots")
    if site is None and empty_selection:
        notes.append("an empty selection: the site selects no module")
        if inventory is not None:
            _runtime(vtree, ins, {"slots": {}}, {}, inventory, load, problems, notes, core)
        else:
            notes.append(
                "no inventory of what runs: the runtime half of the two-way check did not run"
            )
        return Report(sorted(set(problems)), notes, warnings=claim_warnings)
    if site is None:
        notes.append(
            "no site selection: the site rules, the supply chain and the runtime check did not run"
        )
        return Report(sorted(set(problems)), notes, warnings=claim_warnings)
    errs = _errors(_schema("platform", "module_selection.schema.json"), site)
    if errs:
        problems += [Problem("site", f"schema: {e}") for e in errs]
        return Report(sorted(set(problems)), notes, warnings=claim_warnings)
    site, unresolved = gh.resolve(site, guests)
    problems += [Problem("site", p) for p in unresolved]
    problems += [Problem("site", p) for p in gh.address_problems(site)]
    problems += [Problem("site", p) for p in gh.isolation_problems(site, guests)]
    problems += [
        Problem("site", p)
        for p in mr.site_problems(
            site, valid, dict(slots), rows=ins.rows, units=ins.units,
            privileged_units=ins.privileged_units, roles=dict(roles), known=dict(tree.mods),
            registry=dict(core.rows) if core.rows_known else None, non_primary=core.non_primary,
            today=today, own={n for n in valid if tree.origin[n] == "overlay"},
        )
    ]  # fmt: skip
    warnings = claim_warnings + mr.planned_warnings(site, slots)
    problems += _instance_problems(site, core)
    try:
        sel = mr.selected(site, valid)
    except KeyError:
        return Report(sorted(set(problems)), notes, warnings=warnings)  # site_problems said
    problems += [Problem("site", p) for p in gh.placement_problems(site, sel, guests)]
    own = {n for n in valid if tree.origin[n] == "overlay"}
    warnings += claims.selection(site, sel, own=own)[1]
    if reports is not None:
        warnings += claims.unevidenced(site, sel, reports)
    from homelabnext.modules.limits import headroom_problems

    problems += [Problem("site", p) for p in headroom_problems(site, sel, vtree.dirs)]
    from homelabnext.modules.egress import unenforced

    warnings += unenforced(site, sel, vtree.dirs, load)
    unchecked = gh.unchecked(site, sel)
    if unchecked:
        notes.append(
            "guest requirements not checked (the host is a stand-in, not a guest reference): "
            + "; ".join(unchecked)
        )
    waiting = planned_reach(site, sel)
    if waiting:
        notes.append(
            "modules that require or prefer a planned slot (not served yet): "
            + "; ".join(f"{m} needs {', '.join(caps)}" for m, caps in sorted(waiting.items()))
        )
    reached = incumbent_reach(site, sel)
    if reached:
        notes.append(
            "the egress policy opens no path to an incumbent (hnx modules render cannot place "
            "one): "
            + "; ".join(f"{m} reaches {', '.join(caps)}" for m, caps in sorted(reached.items()))
        )
    problems += pair_problems(sel)
    if lab_registry is not None:
        try:
            found = rr.row_problems(site, sel, ins.rows, lab_registry)
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            found = [f"the lab registry's rows could not be compared ({exc.__class__.__name__})"]
        problems += [Problem("registry", p) for p in found]
    elif any(True for _ in rr.expected_rows(site, sel, ins.rows)):
        notes.append(
            "the selected modules' service rows were not compared with the lab registry (none "
            "was read: give the overlay's lab/services.yml or --services; the repository's "
            "example registry describes another lab)"
        )
    if "tlp_readers" not in site and mr.lake_readers(sel):
        notes.append(
            "the lake's readers have no TLP ceilings (tlp_readers): render writes no "
            "lake-access.json, and the query engine filters no row by its label"
        )
    fetched = [n for n, m in sel.items() if m.get("origin", {}).get("kind") != "in-tree"]
    if lock is not None or fetched:
        the_lock = lock
        if lock is None:
            the_lock = {"schema_version": supply.LOCK_VERSION, "modules": {}}
            notes.append("no lock file: every fetched module is refused")
        problems += [
            Problem("lock", p)
            for p in supply.lock_problems(sel, tree.dirs, the_lock, policy, in_tree_roots)
        ]
    if inventory is None:
        notes.append("no inventory of what runs: the runtime half of the two-way check did not run")
    else:
        _runtime(vtree, ins, site, sel, inventory, load, problems, notes, core)
    return Report(sorted(set(problems)), notes, site, warnings)


def _runtime(
    vtree: Tree,
    ins: Inputs,
    site: Doc,
    sel: Mapping[str, Doc],
    inventory: Doc,
    load,
    problems: list[Problem],
    notes: list[str],
    core: CoreNames | None = None,
) -> None:
    """The runtime half of the two-way check, appended to ``problems`` and ``notes``."""
    errs = _errors(_schema("platform", "module_inventory.schema.json"), inventory)
    if errs:
        problems += [Problem("running", f"schema: {e}") for e in errs]
        return
    problems += running_problems(vtree, ins, site, sel, inventory, load, core)
    if "units" not in inventory.get("not_gathered", []) and not (core and core.units_known):
        notes.append(
            "the core's own units were not read: a running unit bound to no module was not judged"
        )
    if "tables" not in inventory.get("not_gathered", []) and not (core and core.table_namespace):
        notes.append(
            "the core's OCSF tables were not read: a table bound to no module was not judged"
        )
    if "tables" not in inventory.get("not_gathered", []) and lab_table_namespaces(site) is None:
        notes.append(
            "the lab's own table namespaces are not declared (lab_table_namespaces): a table in a "
            "namespace that is no module's or the core's was not judged"
        )
    skipped = [k for k in INVENTORY_KINDS if k in inventory.get("not_gathered", [])]
    if "volumes" in inventory.get("not_gathered", []) or "volumes" not in inventory:
        skipped.append("volumes")
    skipped += unread_labelled(inventory)
    for kind, part in sorted(inventory.get("partly_read", {}).items()):
        read = part["hosts"] - len(part["not_read"])
        notes.append(
            f"{kind}: compared on {read} of {part['hosts']} hosts (the others' were not read)"
        )
    notes += volume_problems(vtree, site, sel, inventory)[1]
    if skipped:
        notes.append(
            "the inventory does not report " + ", ".join(skipped) + ": not compared (not_gathered)"
        )
    if isinstance(inventory.get("listening"), list):
        p, n = listening_problems(ins, site, sel, inventory["listening"])
        problems += p
        notes += n
    if "notify_pairs" not in inventory:
        notes.append("the inventory names no notify_pairs: the recovery pairs were not compared")
    elif not (core and core.pairs):
        notes.append(
            "the core's own notify pairs were not read: a running pair bound to no module was "
            "not judged"
        )


def units_fn(ins: Inputs) -> Callable[[str], set[str]]:
    return lambda mid: ins.units.get(mid, set())


def rows_fn(ins: Inputs) -> Callable[[str], dict[str, Doc]]:
    return lambda mid: ins.rows.get(mid, {})
