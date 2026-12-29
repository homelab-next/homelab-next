# SPDX-License-Identifier: Apache-2.0
"""The ``projects`` contract on OpenProject: a backend for :class:`~homelabnext.projects.ProjectStore`.

Mapping (one OpenProject project, ``work_project``, holds the work; ``docs/projects.md``):

==================== ===============================================================================
contract             OpenProject
==================== ===============================================================================
item                 a work package of type ``Project``, ``Step`` or ``Task``
``uid``              custom field **External key** (Text, filterable)
``version``          kept in **hnx state** (below).  Every write re-reads the work package, compares
                     that version and sends the ``PATCH`` with the ``lockVersion`` just read, so a
                     concurrent edit is :class:`~..model.Conflict`
project / parent     the work package parent: a step's (and a task's) is its project's work package,
                     or the parent item's when it has one
``status``           the status of that name (``To do``, ``In progress``, ...; config)
title, description,  ``subject``, ``description`` (markdown), ``dueDate``
due
``external_key``,    custom field **hnx state** (Long text): a small JSON document, which also carries
assignee, result,    a digest of the links so that a link change bumps ``lockVersion`` and
closed on, order     ``updatedAt`` (OpenProject does not bump them for a relation)
``blocks``,          relations of those types, from the item (OpenProject stores ``precedes`` as
``precedes``         ``follows`` from the other end, and is read back as ``precedes``)
``supports``, ...    a ``relates`` relation to the record's work package in the Strategy project,
                     the label in the relation's ``description`` (there are no custom relation
                     types)
change feed          ``updatedAt`` poll, cursor ``<time>|<wp:id:vN,...>`` (the versions already
                     reported at that second: OpenProject's times have second precision)
==================== ===============================================================================

Every operation reads the work project's work packages and their relations once (homelab sized:
tens to hundreds of items).

What the product does by itself (seen on 15.5.1), and why the contract's values are kept here:

* ``lockVersion`` starts at 1 and also moves with no change of the item (a child gives its parent
  dates; a ``follows`` relation touches its successor), so it is not the version.  **hnx state**
  holds ``version``, ``lock`` (the ``lockVersion`` the write started from) and ``seen``, a digest of
  what was written; a work package that no longer matches it was edited by hand and reads as one
  version more for each step ``lockVersion`` has moved since.  An item without them (made by an
  earlier release, or adopted) reads as ``lockVersion + 1`` until it is written.
* A work package with children takes its dates from them.  Its own due date is read from
  **hnx state** then.
* A date on a non-working day is moved unless ``ignoreNonWorkingDays`` is sent.
* An import cannot set the product's times: ``created`` and ``updated`` are kept in **hnx state**
  too, ``updated`` until the next write.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import threading
from collections.abc import Iterable, Mapping
from typing import Any

from ..model import (
    DEPENDENCY_RELATIONS,
    LINK_RELATIONS,
    Change,
    Conflict,
    InvalidField,
    NotFound,
)
from .client import OpenProjectClient, all_work_packages, filters
from .setup import OpenProjectConfig, Setup

__all__ = ["OpenProjectBackend", "edge", "wp_href", "wp_id"]

API = "/api/v3"


def wp_href(wp: int) -> str:
    return f"{API}/work_packages/{wp}"


def wp_id(href: Any) -> int | None:
    s = str(href or "")
    tail = s.rstrip("/").rsplit("/", 1)[-1]
    return int(tail) if s.startswith(f"{API}/work_packages/") and tail.isdigit() else None


def _link_id(wp: Mapping[str, Any], name: str) -> int | None:
    href = ((wp.get("_links") or {}).get(name) or {}).get("href")
    tail = str(href or "").rstrip("/").rsplit("/", 1)[-1]
    return int(tail) if tail.isdigit() else None


def edge(rel: Mapping[str, Any]) -> tuple[int | None, int | None, str]:
    """``(from, to, type)`` of a relation as the contract says it: OpenProject stores ``precedes``
    as ``follows``, from the successor to the predecessor."""
    ln = rel.get("_links") or {}
    src = wp_id((ln.get("from") or {}).get("href"))
    dst = wp_id((ln.get("to") or {}).get("href"))
    if rel.get("type") == "follows":
        return dst, src, "precedes"
    return src, dst, str(rel.get("type"))


def _state_of(raw: str) -> dict[str, Any]:
    """The **hnx state** document.  A person can edit the field in the UI, so the keys this
    adapter computes with count only in the right type; anything else is dropped, as broken JSON
    is."""
    try:
        state = json.loads(raw or "{}")
    except ValueError:
        return {}
    if not isinstance(state, dict):
        return {}
    types = {
        "version": int,
        "lock": int,
        "seen": str,
        "created": str,
        "updated": str,
        "due": (str, type(None)),
    }
    return {
        k: v
        for k, v in state.items()
        if k not in types or (isinstance(v, types[k]) and not isinstance(v, bool))
    }


def _digest(wp: Mapping[str, Any], state: Mapping[str, Any], due: Any, custom: str) -> str:
    """Of everything the contract reads from a work package (``wp`` as read or as sent)."""
    kept = {k: v for k, v in state.items() if k not in ("version", "lock", "seen", "updated")}
    seen = [
        wp.get("subject"),
        _raw(wp.get("description")),
        due,
        wp.get(custom),
        _link_id(wp, "type"),
        _link_id(wp, "status"),
        _link_id(wp, "parent"),
        kept,
    ]
    return hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()[:16]


def _raw(value: Any) -> str:
    return str(value.get("raw") or "") if isinstance(value, Mapping) else str(value or "")


class OpenProjectBackend:
    def __init__(self, client: OpenProjectClient, cfg: OpenProjectConfig, setup: Setup) -> None:
        self.client, self.cfg, self.setup = client, cfg, setup
        self._lock = threading.RLock()
        self._ext = setup.fields["external_key"]
        self._state = setup.fields["state"]
        self._kinds = {setup.types[n]: k for k, n in cfg.work_types.items()}
        self._wp: dict[str, int] = {}  # uid -> work package id (work items)
        self._strategy: dict[str, int] = {}  # uid -> work package id (Strategy records)
        self.unadopted: list[int] = []
        #: uid -> the ``created`` an import keeps in hnx state, for every rewrite
        self._created: dict[str, str] = {}
        #: of the last :meth:`load`: every work package of the work project, the relations of the
        #: items, and the uids two work packages claim
        self.packages: dict[int, dict[str, Any]] = {}
        self.relations: list[dict[str, Any]] = []
        self.doubled: list[str] = []

    def lock(self):
        return self._lock

    # ------------------------------------------------------------------ reading
    def _work_packages(
        self, project: int, where: Mapping[str, tuple[str, Any]] | None = None, **params: Any
    ) -> list[dict[str, Any]]:
        """Every work package of ``project`` matching ``where``, closed ones included.

        OpenProject applies a default ``status: open`` filter to a collection requested without
        ``filters``, so the status filter "all" is always sent explicitly.
        """
        return list(all_work_packages(self.client, project, where, **params))

    def strategy_uids(self) -> tuple[str, ...]:
        """The External keys of the Strategy project (what links may name)."""
        self._strategy = {}
        for wp in self._work_packages(self.setup.strategy_project):
            key = wp.get(self._ext)
            if key:
                self._strategy[str(key)] = int(wp["id"])
        return tuple(self._strategy)

    def _relations(self, ids: Iterable[int]) -> list[dict[str, Any]]:
        ids = sorted(set(ids))
        if not ids:
            return []
        return list(self.client.collect(f"{API}/relations", filters=filters(involved=("=", ids))))

    def load(self) -> dict[str, dict[str, Any]]:
        wps = self._work_packages(self.setup.work_project)
        self.strategy_uids()
        by_id: dict[int, dict[str, Any]] = {}
        self._wp, self.unadopted, self._created, self.doubled = {}, [], {}, []
        self.packages = {int(wp["id"]): wp for wp in wps}
        for wp in wps:
            kind = self._kinds.get(_link_id(wp, "type") or -1)
            key = wp.get(self._ext)
            if kind is None:
                continue
            if not key:
                self.unadopted.append(int(wp["id"]))
                continue
            by_id[int(wp["id"])] = wp
            if str(key) in self._wp:
                self.doubled.append(str(key))
            state = _state_of(_raw(wp.get(self._state)))
            if "created" in state:
                self._created[str(key)] = state["created"]
            self._wp[str(key)] = int(wp["id"])
        uid_of = {i: str(wp[self._ext]) for i, wp in by_id.items()}
        strat_uid = {i: u for u, i in self._strategy.items()}
        links: dict[int, list[dict[str, str]]] = {i: [] for i in by_id}
        self.relations = self._relations(by_id)
        for rel in self.relations:
            src, dst, rtype = edge(rel)
            if src not in by_id:
                continue
            label = str(rel.get("description") or "")
            if rtype in DEPENDENCY_RELATIONS and dst in uid_of:
                links[src].append({"relation": rtype, "target": uid_of[dst]})
            elif rtype == "relates" and label in LINK_RELATIONS and dst in strat_uid:
                links[src].append({"relation": label, "target": strat_uid[dst]})
        return {uid_of[i]: self._doc(wp, by_id, uid_of, links[i]) for i, wp in by_id.items()}

    def _doc(self, wp, by_id, uid_of, links) -> dict[str, Any]:
        state, due, version, same = self._read(wp)
        kind = self._kinds[_link_id(wp, "type") or -1]
        status_name = self.setup.status_name(_link_id(wp, "status") or -1)
        status = next((k for k, n in self.cfg.work_statuses.items() if n == status_name), "")
        if kind == "project":  # the two status sets share no name but Open/Closed
            status = {"Open": "open", "Closed": "closed"}.get(str(status_name), status)
        parent_wp = _link_id(wp, "parent")
        project = parent = None
        if kind != "project" and parent_wp in by_id:
            if self._kinds[_link_id(by_id[parent_wp], "type") or -1] == "project":
                project = uid_of[parent_wp]
            else:
                parent = uid_of[parent_wp]
                project = self._project_of(parent_wp, by_id, uid_of)
        return {
            "uid": str(wp[self._ext]),
            "kind": kind,
            "title": str(wp.get("subject") or ""),
            "status": status,
            "version": version,
            "project": project,
            "parent": parent,
            "order": state.get("order"),
            "external_key": state.get("source_key"),
            "assignee": state.get("assignee"),
            "due": due,
            "description": _raw(wp.get("description")),
            "result": state.get("result"),
            "closed_on": state.get("closed_on"),
            "links": links,
            "created": str(state.get("created") or wp.get("createdAt") or ""),
            "updated": str((same and state.get("updated")) or wp.get("updatedAt") or ""),
            "ref": f"wp:{wp['id']}",
        }

    def _read(self, wp: Mapping[str, Any]) -> tuple[dict[str, Any], Any, int, bool]:
        """``(state, due, version, as written)`` of a work package."""
        state = _state_of(_raw(wp.get(self._state)))
        derived = wp.get("scheduleManually") is False and "due" in state
        due = state["due"] if derived else wp.get("dueDate")
        if "version" not in state or "seen" not in state:
            return state, due, int(wp.get("lockVersion", 0)) + 1, False
        if state["seen"] == _digest(wp, state, due, self._ext):
            return state, due, state["version"], True
        # edited by hand: one more for each time lockVersion moved since our write, so that a
        # second edit is seen (a move of the product's own counts too: a Conflict at worst)
        lock = state.get("lock")
        moved = 1 if lock is None else int(wp.get("lockVersion", 0)) - lock - 1
        return state, due, state["version"] + max(1, moved), False

    def _project_of(self, wp: int, by_id, uid_of) -> str | None:
        seen = set()
        while wp in by_id and wp not in seen:
            seen.add(wp)
            if self._kinds[_link_id(by_id[wp], "type") or -1] == "project":
                return uid_of[wp]
            wp = _link_id(by_id[wp], "parent") or -1
        return None

    # ------------------------------------------------------------------ writing
    def _payload(
        self,
        doc: Mapping[str, Any],
        current: Mapping[str, Any] | None = None,
        updated: str | None = None,
    ) -> dict[str, Any]:
        """The body that makes ``current`` (None: a new work package) read as ``doc``."""
        kind = doc["kind"]
        status = self.cfg.work_statuses[doc["status"]]
        up = doc.get("parent") or doc.get("project")
        due = doc.get("due")
        state = {
            "source_key": doc.get("external_key"),
            "assignee": doc.get("assignee"),
            "result": doc.get("result"),
            "closed_on": doc.get("closed_on"),
            "order": doc.get("order"),
            "due": due,
            "links": hashlib.sha256(
                json.dumps(sorted((x["relation"], x["target"]) for x in doc.get("links") or ())).encode()
            ).hexdigest()[:16],
        }  # fmt: skip
        if created := self._created.get(doc["uid"]):
            state["created"] = created
        body = {
            "subject": doc["title"],
            "description": {"format": "markdown", "raw": doc.get("description") or ""},
            "dueDate": due,
            "scheduleManually": True,
            "ignoreNonWorkingDays": True,
            self._ext: doc["uid"],
            "_links": {
                "type": {"href": f"{API}/types/{self.setup.types[self.cfg.work_types[kind]]}"},
                "status": {"href": f"{API}/statuses/{self.setup.statuses[status]}"},
                "parent": {"href": wp_href(self._wp[up]) if up else None},
            },
        }
        if current is not None:
            start = current.get("startDate")
            # dates taken from children, or a start set by hand that the due date precedes
            if start and (current.get("scheduleManually") is False or (due and start > due)):
                body["startDate"] = None
        state["seen"] = _digest(body, state, due, self._ext)
        state["version"] = doc["version"]
        # what this write starts from: the product makes it one more
        state["lock"] = 0 if current is None else int(current.get("lockVersion", 0))
        if updated is not None:
            state["updated"] = updated
        body[self._state] = {"format": "markdown", "raw": json.dumps(state, sort_keys=True)}
        return body

    def write(self, docs, changes):
        stored: dict[str, dict[str, Any]] = {}
        for doc, expected in docs:
            if expected is None:
                wp = self.client.post(
                    f"{API}/projects/{self.setup.work_project}/work_packages", self._payload(doc)
                )
                self._wp[doc["uid"]] = int(wp["id"])
                self._sync_relations(int(wp["id"]), [], doc.get("links") or [])
            else:
                wid = self._wp.get(doc["uid"])
                if wid is None:
                    raise NotFound(f"no work package for {doc['uid']}")
                # read here: an earlier write (a child) moves a parent's lockVersion
                current = self._unchanged(wid, doc["uid"], expected)
                # first, so that a relation the product refuses leaves the item as it was
                if self._sync_relations(wid, self._current_links(wid), doc.get("links") or []):
                    # a relation may move lockVersion; without one, the first read's is sent, so
                    # an edit made since is the product's 409
                    current = self._unchanged(wid, doc["uid"], expected)
                body = self._payload(doc, current)
                body["lockVersion"] = current["lockVersion"]
                wp = self.client.patch(wp_href(wid), body)
            stored[doc["uid"]] = {**doc, "updated": str(wp.get("updatedAt") or doc.get("updated"))}
        return stored

    def _unchanged(self, wid: int, uid: str, expected: int) -> dict[str, Any]:
        """The work package, read now, while it still has the version the caller read."""
        current = self.client.get(wp_href(wid))
        if self._read(current)[2] != expected:
            raise Conflict(f"{uid}: changed by another writer")
        return current

    def _current_links(self, wid: int) -> list[dict[str, Any]]:
        return [rel for rel in self._relations([wid]) if edge(rel)[0] == wid]

    def _target_wp(self, link: Mapping[str, str]) -> int:
        table = self._strategy if link["relation"] in LINK_RELATIONS else self._wp
        wid = table.get(link["target"])
        if wid is None:
            raise NotFound(f"no work package for {link['target']}")
        return wid

    def _sync_relations(self, wid: int, current, wanted) -> bool:
        """Make the item's relations ``wanted``; whether anything was written."""

        def key_of_rel(rel) -> tuple[str, int | None]:
            _src, to, rtype = edge(rel)
            label = rtype if rtype != "relates" else rel.get("description")
            return str(label), to

        have = {key_of_rel(r): r for r in current}
        want = {(x["relation"], self._target_wp(x)): x for x in wanted}
        wrote = False
        for k, rel in have.items():
            if k not in want and (k[0] in DEPENDENCY_RELATIONS or k[0] in LINK_RELATIONS):
                self.client.delete(f"{API}/relations/{rel['id']}")
                wrote = True
        for label, to in want:
            if (label, to) not in have:
                self.relate(wid, to, label)
                wrote = True
        return wrote

    def relate(self, wid: int, to: int, label: str) -> None:
        """The relation the contract's link ``wid -label-> to`` is."""
        body = {
            "type": label if label in DEPENDENCY_RELATIONS else "relates",
            "description": "" if label in DEPENDENCY_RELATIONS else label,
            "_links": {"to": {"href": wp_href(to)}},
        }
        self.client.post(f"{wp_href(wid)}/relations", body)

    # ------------------------------------------------------------------ for an import
    def wp_of(self, uid: str) -> int | None:
        """The work package of an item, as of the last :meth:`load`."""
        return self._wp.get(uid)

    def target_of(self, link: Mapping[str, str]) -> int | None:
        """The work package a link's target is, when there is one."""
        table = self._strategy if link["relation"] in LINK_RELATIONS else self._wp
        return table.get(link["target"])

    def delete(self, path: str) -> None:
        """``DELETE``; what is gone already is done."""
        with contextlib.suppress(NotFound):
            self.client.delete(path)

    def delete_packages(self, ids: Iterable[int]) -> None:
        """Delete work packages of the last :meth:`load`, the deepest first: asked to delete a
        parent with its descendants, the product can answer 409 and go on answering it."""
        above = {i: _link_id(wp, "parent") for i, wp in self.packages.items()}

        def depth(wid: int) -> int:
            seen: set[int] = set()
            while (up := above.get(wid)) and up not in seen:
                seen.add(up)
                wid = up
            return len(seen)

        for wid in sorted(ids, key=lambda i: (-depth(i), i)):
            self.delete(wp_href(wid))

    def detach(self, wp: Mapping[str, Any]) -> None:
        lock = self.client.get(wp_href(int(wp["id"])))["lockVersion"]
        body = {"lockVersion": lock, "_links": {"parent": {"href": None}}}
        self.client.patch(wp_href(int(wp["id"])), body)

    def restore(self, doc: Mapping[str, Any]) -> None:
        """Make one item read as ``doc`` in one write, ``version`` and times included (its links'
        relations are not written here)."""
        wid = self._wp.get(doc["uid"])
        self._created[doc["uid"]] = doc["created"]
        current = None if wid is None else self.client.get(wp_href(wid))
        body = self._payload(doc, current, updated=doc["updated"])
        if current is None:
            wp = self.client.post(f"{API}/projects/{self.setup.work_project}/work_packages", body)
            self._wp[doc["uid"]] = int(wp["id"])
        else:
            body["lockVersion"] = current["lockVersion"]
            wp = self.client.patch(wp_href(wid), body)
        self.packages[int(wp["id"])] = wp

    # ------------------------------------------------------------------ change feed
    def changes(self, cursor: str | None, *, limit: int | None = None) -> tuple[list[Change], str]:
        if cursor is None:
            wps = [w for w in self._work_packages(self.setup.work_project) if w.get(self._ext)]
            return [], _cursor(wps, "", set())
        since, bar, seen_txt = cursor.partition("|")
        if not bar:
            raise InvalidField(f"not a cursor of this store: {cursor!r}")
        seen = set(filter(None, seen_txt.split(",")))
        params = {"sortBy": json.dumps([["updatedAt", "asc"]])}
        # an empty time: the store was empty, read from the beginning
        where = {"updatedAt": ("<>d", [since, ""])} if since else {}
        wps = self._work_packages(self.setup.work_project, where, **params)
        docs = self.load() if wps else {}
        out, taken = [], []
        for wp in sorted(wps, key=lambda w: str(w.get("updatedAt") or "")):
            # a page ends between two times: packages updated at one time go together, and one
            # without a time ends none, since no cursor could be after it
            full = limit is not None and len(out) >= limit
            last = taken[-1].get("updatedAt") if taken else None
            if full and last and wp.get("updatedAt") != last:
                break
            taken.append(wp)
            if not wp.get(self._ext) or self._kinds.get(_link_id(wp, "type") or -1) is None:
                continue
            if f"wp:{wp['id']}:v{wp.get('lockVersion', 0)}" in seen:
                continue
            out.append(self.change_of(wp, docs.get(str(wp[self._ext]))))
        return out, _cursor(taken, since, seen)

    def change_of(self, wp: Mapping[str, Any], doc: Mapping[str, Any] | None = None) -> Change:
        """The contract change a work package's current state is (``op`` from what it shows);
        ``doc``: the item as :meth:`load` read it (for its project)."""
        kind = self._kinds[_link_id(wp, "type") or -1]
        status_id = _link_id(wp, "status") or -1
        name = self.setup.status_name(status_id)
        if kind == "project":
            status = {"Open": "open", "Closed": "closed"}.get(str(name), "")
        else:
            status = next((k for k, n in self.cfg.work_statuses.items() if n == name), "")
        version = self._read(wp)[2]
        op = (
            "created" if version == 1 else "closed" if status_id in self.setup.closed else "updated"
        )
        return Change(
            uid=str(wp[self._ext]), kind=kind, version=version, op=op, status=status,
            title=str(wp.get("subject") or ""), project=(doc or {}).get("project"),
            at=str(wp.get("updatedAt") or ""), by="svc:openproject", ref=f"wp:{wp['id']}",
        )  # fmt: skip


def _cursor(wps: list[Mapping[str, Any]], since: str, seen: set[str]) -> str:
    """``<latest updatedAt>|<wp:id:vN of every package at exactly that time>``."""
    latest = max([since, *(str(w.get("updatedAt") or "") for w in wps)])
    at = {f"wp:{w['id']}:v{w.get('lockVersion', 0)}" for w in wps if w.get("updatedAt") == latest}
    if latest == since:
        at |= seen
    return f"{latest}|{','.join(sorted(at))}"
