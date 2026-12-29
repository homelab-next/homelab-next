# SPDX-License-Identifier: Apache-2.0
"""The ``projects`` contract on OpenProject (pinned: 17.9, API v3), stdlib HTTP.

``make(config=FILE)`` returns the library's own :class:`homelabnext.projects.ProjectStore` over
:class:`homelabnext.projects.openproject.OpenProjectBackend` -- the store ``hnx projects`` would
use against that instance -- configured by an ``openproject.yml`` (``docs/projects.md``; the API
token is read by its secret name, ``HNX_SECRET_OPENPROJECT_API_TOKEN``).  Every rule is the
store's, so the suite proves the mapping: work packages of type ``Project``/``Step``/``Task``,
the uid in the ``External key`` custom field, the version in ``hnx state``, relations as links.

``make(recorded_fake=True)`` runs the same adapter against the loopback stand-in for the API
recorded from OpenProject 17.9 (``conformance/fakes/openproject_api.py``, a source checkout only):
a fresh instance per subject, seeded with three Strategy work packages to link to, stopped when
the harness closes the subject.  ``conformance/targets/projects-openproject.yml`` binds it.

**Export and import** (ADR-0040 decision 6; feature ``portable``, off unless the target sets
``portable``) is the ``object-tree`` format of the fake: ``items/<uid>.json`` for every item and
``meta.json``.  Ids, links, ``version`` and times come back as they were (``hnx state`` keeps what
OpenProject cannot be told).  Not moved: comments, attachments, time entries, watchers, members,
wiki pages, the journal, fields this contract does not show, the Strategy records (the repository's:
``hnx projects sync-strategy``), and work packages that are not items (no External key, or another
type); ``meta.json`` counts the last two.

**An import removes every item of the work project that the export does not hold**, and OpenProject
drops that work package's comments, attachments and time entries with it.  On a store that is not
``disposable`` it is refused before the first change unless ``allow_removal`` is set.  It also needs
every Strategy record the export links to, and refuses, before changing anything, what OpenProject
cannot hold: two links between one pair of work packages (in either direction), a link between an
item and its parent or a parent's parent, and removing an item above a work package that is not an
item.  It is not atomic: one that stops is finished by running it again.

OpenProject specifics (limits of the product, not of this adapter):

* A relation change moves ``updatedAt`` of neither end, or of one only; the adapter's own link
  changes show through the ``hnx state`` custom field, one made by hand in the UI at the next change.
* One relation joins two work packages at most: a second link between the same two items is
  refused.
* Times have second precision, so the change-feed cursor carries the versions already seen at
  its second.
* Each operation reads the work project's packages and relations once: right for a lab, not for
  a large instance.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext.identity import is_uid
from homelabnext.modules.importcheck import ImportRefused, Limits, build_manifest
from homelabnext.projects import LINK_RELATIONS, RELATIONS, ProjectsError, ProjectStore, rules
from homelabnext.projects.openproject import load_config, openproject_store
from homelabnext.projects.openproject.backend import API, edge, wp_id
from homelabnext.projects.store import doc_of, item_of

from ._portable import (
    canonical_json,
    empty_dest,
    guards,
    parsed,
    read_export,
    refuse_empty,
    refuse_removal,
)

__all__ = ["PortableProjects", "make"]

_SCHEMA = "homelabnext.projects/1"
_EXPORT_LIMITS = Limits(max_files=100_001, max_bytes=1 << 28, max_file_bytes=1 << 22)
_NOT_MOVED = (
    "comments, attachments, time entries, watchers, members, wiki, journal, "
    "fields the contract does not show, Strategy records"
)
#: scratch work projects a live subject holds, as (base URL, identifier)
_IN_USE: set[tuple[str, str]] = set()

#: the fake's Strategy records the suite links to (fictional UUIDv7s)
RECORDED_RECORDS = (
    "01941f29-7c00-7a3e-8b2c-000000000001",
    "01941f29-7c00-7a3e-8b2c-000000000002",
    "01941f29-7c00-7a3e-8b2c-000000000003",
)


def _check_item(item: Any, doc: Mapping[str, Any]) -> None:
    """A document OpenProject can hold and give back unchanged, or ValueError."""
    ok = (
        is_uid(item.uid)
        and doc_of(item) == doc
        and item.kind in ("project", "step", "task")
        and rules.check_status(item.kind, item.status)
        and rules.check_title(item.title) == item.title
        and rules.check_due(item.due) == item.due
        and type(item.version) is int
        and item.version >= 1
        and all(isinstance(x, str) for x in (item.description, item.created, item.updated))
        and all(lk.relation in RELATIONS for lk in item.links)
    )
    if not ok:
        raise ValueError("not an item of this contract")


def _above(uid: str, docs: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The items above ``uid``, nearest first; ImportRefused on a missing one or a cycle."""
    above: list[str] = []
    at = docs[uid]
    while up := at.get("parent") or at.get("project"):
        if up not in docs or up == uid or up in above or at.get("project") not in (None, *docs):
            raise ImportRefused([f"{uid}: its parent or project is missing, or they form a cycle"])
        above.append(up)
        at = docs[up]
    return above


class PortableProjects(ProjectStore):
    """The store with export and import (ADR-0040 decision 6; see the module docstring)."""

    features = frozenset({"portable"})
    slot = "projects"
    export_formats: tuple[str, ...] = ("object-tree",)

    def _items(self) -> dict[str, dict[str, Any]]:
        """Every item in the export's shape."""
        backend = self.backend
        docs = {u: doc_of(item_of(d)) for u, d in backend.load().items()}
        if backend.doubled:
            raise ProjectsError(
                f"two work packages have the External key {sorted(backend.doubled)[0]!r}"
            )
        return docs

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        dest = empty_dest(self, dest, fmt)
        with self.backend.lock():
            docs = self._items()
            left = {
                "other_work_packages": len(self.backend.packages) - len(docs),
                "other_relations": len(self.backend.relations)
                - sum(len(d["links"]) for d in docs.values()),
            }
        refuse_empty(self, bool(docs), "item in the work project", ProjectsError)
        for uid, doc in sorted(docs.items()):
            try:
                _check_item(item_of(doc), doc)
            except (ValueError, TypeError):
                raise ProjectsError(
                    f"export: {uid!r} is not an item an import could restore (its External key, "
                    "status, title or due date)"
                ) from None
        (dest / "items").mkdir()
        for uid, doc in sorted(docs.items()):
            (dest / "items" / f"{uid}.json").write_bytes(canonical_json(doc))
        meta = {"schema": _SCHEMA, "uid_count": len(docs), "not_moved": _NOT_MOVED, **left}
        (dest / "meta.json").write_bytes(canonical_json(meta))
        return build_manifest(dest, self.slot, fmt, _EXPORT_LIMITS)

    @staticmethod
    def _parse(staged: Mapping[str, bytes]) -> dict[str, dict[str, Any]]:
        meta = json.loads(staged["meta.json"].decode("utf-8"))
        docs: dict[str, dict[str, Any]] = {}
        for path, body in staged.items():
            if path == "meta.json":
                continue
            doc = json.loads(body.decode("utf-8"))
            item = item_of(doc)
            _check_item(item, doc)
            if path != f"items/{item.uid}.json":
                raise ValueError("a file is not named after its item")
            docs[item.uid] = doc
        if meta["schema"] != _SCHEMA or meta["uid_count"] != len(docs):
            raise ValueError("another schema, or the index counts other items")
        return docs

    def _refuse_what_would_not_fit(self, wanted: Mapping[str, dict[str, Any]]) -> None:
        """Links and parents OpenProject would refuse halfway through the writes."""
        records = set(self.records())
        above = {uid: _above(uid, wanted) for uid in wanted}
        for uid, doc in wanted.items():
            project, parent = doc["project"], doc["parent"]
            if (
                (doc["kind"] == "project" and (project or parent))
                or (project and wanted[project]["kind"] != "project")
                or (parent and wanted[parent]["kind"] == "project")
                or (parent and wanted[parent]["project"] != project)
            ):
                raise ImportRefused(
                    [f"{uid}: the product cannot hold its parent and project as they are"]
                )
        pairs: set[frozenset[str]] = set()
        for uid, doc in wanted.items():
            for link in doc["links"]:
                target = link["target"]
                if link["relation"] in LINK_RELATIONS:
                    if target not in records:
                        raise ImportRefused(
                            [
                                f"{uid} links to the record {target}, which the Strategy project "
                                "does not hold (run `hnx projects sync-strategy` first)"
                            ]
                        )
                elif target not in wanted or target == uid:
                    raise ImportRefused([f"{uid} links to an item the export does not hold"])
                elif target in above[uid] or uid in above[target]:
                    raise ImportRefused(
                        [f"{uid}: the product takes no link between an item and its parent"]
                    )
                pair = frozenset((uid, target))
                if pair in pairs:
                    raise ImportRefused(
                        [f"{uid} and {target}: the product takes one link between two"]
                    )
                pairs.add(pair)

    def _edges(self, docs: Mapping[str, Mapping[str, Any]]) -> set[tuple[Any, str, Any]]:
        """The links of ``docs`` between work packages; None for one that does not exist yet."""
        backend = self.backend
        return {
            (backend.wp_of(u), link["relation"], backend.target_of(link))
            for u, d in docs.items()
            for link in d["links"]
        }

    def _surplus(
        self, wanted: Mapping[str, dict[str, Any]], held: Mapping[str, dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """The relations that are links of the store and not of the export; ImportRefused when a
        relation the contract does not show is where a link has to go."""
        keep, shown = self._edges(wanted), self._edges(held)
        pairs = {frozenset((src, dst)) for src, _, dst in keep if src and dst}
        surplus = []
        for rel in self.backend.relations:
            src, dst, rtype = edge(rel)
            as_link = (src, str(rel.get("description")) if rtype == "relates" else rtype, dst)
            if as_link in keep:
                continue
            if as_link in shown:
                surplus.append(rel)
            elif frozenset((src, dst)) in pairs:
                raise ImportRefused(
                    [
                        "a relation this contract does not show joins two work packages the "
                        "export links; remove it in the product"
                    ]
                )
        return surplus

    def _refuse_cascade(self, doomed: set[int], held: set[int]) -> None:
        """Deleting a work package deletes its descendants: none may be a thing not shown."""
        for wid, wp in self.backend.packages.items():
            if wid in held:
                continue
            seen: set[int] = set()
            up = wp_id(wp["_links"].get("parent", {}).get("href"))
            while up and up not in seen:
                if up in doomed:
                    raise ImportRefused(
                        [
                            f"removing an item would delete work package {wid}, which is not an "
                            "item; move it in the product first"
                        ]
                    )
                seen.add(up)
                parent = self.backend.packages.get(up, {}).get("_links", {}).get("parent", {})
                up = wp_id(parent.get("href"))

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        staged = read_export(self, src, manifest, _EXPORT_LIMITS.tighten(limits))
        if "meta.json" not in staged:
            raise ImportRefused(["a projects export is meta.json and items/"])
        wanted = parsed("work items", lambda: self._parse(staged))
        with self.backend.lock():
            self._replace(wanted)
        return len(manifest["files"])

    def _replace(self, wanted: dict[str, dict[str, Any]]) -> None:
        backend = self.backend
        held = self._items()
        # every refusal comes before the first write
        self._refuse_what_would_not_fit(wanted)
        refuse_removal(self, sorted(set(held) - set(wanted)))
        doomed = {backend.wp_of(u) for u in set(held) - set(wanted)}
        self._refuse_cascade(doomed, {backend.wp_of(u) for u in held})
        surplus = self._surplus(wanted, held)

        for rel in surplus:  # first: one pair of work packages takes one relation
            backend.delete(f"{API}/relations/{rel['id']}")
        items = {backend.wp_of(u) for u in held}
        for uid in held:  # before a delete, which takes the children with it
            wp = backend.packages[backend.wp_of(uid)]
            now = wp_id(wp["_links"].get("parent", {}).get("href"))
            up = uid in wanted and (wanted[uid]["parent"] or wanted[uid]["project"])
            if now in items and now != (backend.wp_of(up) if up else None):
                backend.detach(wp)
        backend.delete_packages(doomed)

        order = sorted(wanted, key=lambda u: (len(_above(u, wanted)), u))
        held = self._items()
        for uid in order:  # parents first, to be there for their children
            if held.get(uid) != {**wanted[uid], "links": held.get(uid, {}).get("links")}:
                backend.restore(wanted[uid])
        self._add_relations(wanted)
        if self._items() == wanted:
            return
        raise ProjectsError(
            "import: the store does not read as the export yet; run it again, and if it stays "
            "so, the product holds something of the export differently"
        )

    def _add_relations(self, wanted: Mapping[str, dict[str, Any]]) -> None:
        held = self._items()
        for uid, doc in wanted.items():
            for link in doc["links"]:
                if link not in held[uid]["links"]:
                    self.backend.relate(
                        self.backend.wp_of(uid), self.backend.target_of(link), link["relation"]
                    )


def make(
    *,
    config: str | None = None,
    recorded_fake: bool = False,
    portable: bool = False,
    disposable: bool = False,
    allow_removal: bool = False,
    allow_empty_export: bool = False,
    export_ceiling: str | None = None,
    scratch_projects: list[str] | None = None,
    **_: Any,
) -> ProjectStore:
    """A ``projects`` subject on OpenProject: the instance ``config`` names, or (with
    ``recorded_fake``) a fresh loopback instance of the recorded API.

    ``portable`` adds export and import; ``disposable`` says an import may wipe the work project.
    ``scratch_projects`` (throwaway instances only, needs ``disposable``) are work projects each
    subject takes one of and **empties: every work package in it is deleted**."""
    if scratch_projects and disposable is not True:
        raise ValueError("scratch_projects are emptied: the target must say disposable: true")
    held = None
    if recorded_fake:
        store = _on_recorded_fake()
    elif not config:
        raise ValueError(
            "projects on OpenProject needs config: <openproject.yml> (or recorded_fake)"
        )
    else:
        cfg = load_config(config)
        if scratch_projects:
            held = _free(cfg.base_url, scratch_projects)
            cfg = dataclasses.replace(cfg, work_project=held[1])
        store = openproject_store(cfg)
        if held:
            _take(store, held)
    if portable is True:
        store = PortableProjects(store.backend, records=store.backend.strategy_uids)
        guards(store, disposable, allow_removal, allow_empty_export, export_ceiling)
    return store


def _free(base_url: str, projects: list[str]) -> tuple[str, str]:
    """The first of ``projects`` no live subject holds."""
    for name in projects:
        if (base_url, name) not in _IN_USE:
            return base_url, name
    raise ValueError("every scratch project is in use: name one more")


def _take(store: ProjectStore, held: tuple[str, str]) -> None:
    """Empty the scratch project and hold it until the store is closed."""
    backend = store.backend
    backend.load()
    backend.delete_packages(backend.packages)
    _IN_USE.add(held)
    backend.close = lambda: _IN_USE.discard(held)  # type: ignore[attr-defined]


def _on_recorded_fake() -> ProjectStore:
    try:
        from conformance.fakes.openproject_api import EXT_CF, TOKEN, FakeOpenProject
    except ImportError as exc:  # pragma: no cover - a wheel carries no conformance/
        raise ValueError("recorded_fake needs a source checkout (conformance/fakes)") from exc
    from homelabnext.projects.openproject import OpenProjectConfig, discover

    fake = FakeOpenProject().start()
    try:
        cfg = OpenProjectConfig(base_url=fake.url)
        client = cfg.client(env={"HNX_SECRET_OPENPROJECT_API_TOKEN": TOKEN})
        st = discover(client, cfg)
        for uid in RECORDED_RECORDS:
            links = {
                "type": {"href": f"/api/v3/types/{st.types['SO']}"},
                "status": {"href": f"/api/v3/statuses/{st.statuses['Active']}"},
            }
            body = {"subject": "record", EXT_CF: uid, "_links": links}
            client.post(f"/api/v3/projects/{st.strategy_project}/work_packages", body)
        store = openproject_store(cfg, client=client)
    except BaseException:
        fake.stop()
        raise
    store.backend.close = fake.stop  # type: ignore[attr-defined]  # the harness's teardown
    return store
