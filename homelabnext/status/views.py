# SPDX-License-Identifier: Apache-2.0
"""``views.yml`` (the shell and its menu) and the ``status.json`` document built from it.

``status.json`` is **the contract** of the status hub (``docs/status.md`` documents it): the
static page, ``hnx status serve`` and any later UI all read this one shape, so the visual design
can change without touching collectors or consumers.  Top-level keys (``schema``
``homelabnext.status/1``; evolve additively)::

    schema, generated_at, title, main, act_via
    summary       {"total", "ok", "warn", "fail", "unknown", "stale"}   item counts by state
    menu          [{"id", "title", "kind": "panel"|"external"|"page", "panel"?, "href"?, "group"?,
                    "available"}]
    views         {<view id>: <panel payload>}                          one per panel view
    modules       [{"module", "state", "counts", "service", "capability", "links", "items"}]
    sources       [the menu of sources with "state", "last_attempt", "last_ok", "error"]
    observations  [every latest observation, "state" effective, "reported_state" as recorded]
    agents        null, or {"counts", "sessions"}: agent sessions, summary tier only (stage 1b)

Panel payloads:

* ``exceptions`` (checklist O-05) -- ``{"panel", "ok", "total", "live", "attention"}``: the green
  count, live work (items with ``work`` and a non-zero ``value``) and attention items (every item
  not ``ok``, plus every source not ``ok`` that has no items to show it).  Nothing else: with
  everything healthy the page is one green number and the live work.
* ``grid`` (O-02) -- ``{"panel", "modules": [...]}``: one tile per module, its worst state.
* ``sources`` -- ``{"panel", "sources": [...]}``: the source table.

Page panels (:data:`PAGE_PANELS`) are pages of their own, served live by ``hnx status serve``:
the agent pages (with ``--agents``), the strategy pages (with ``--strategy``; Strategy,
Requirements, Objectives, RFIs: :mod:`homelabnext.strategy.pages`) and the Baselines page (with
``--guests``: :mod:`homelabnext.compute.pages`), the Approvals page (when ``agents.yml``
configures ``approvals:``: :mod:`homelabnext.status.approvals`) and the generated maps
(:data:`MAP_PANELS`: topology with ``--guests``, dataflow, architecture and roadmap with ``--maps``;
:mod:`homelabnext.status.maps`, ADR-0018), the directory pages (:data:`DIRECTORY_PANELS`: Links,
Schedule, Agent roster and MCP servers with ``--maps``), the Projects page (with ``--projects``:
:mod:`homelabnext.projects.pages`) and the Orchestration page (with ``--orchestration``:
:mod:`homelabnext.orchestration.pages`).  Their menu entries are
``available`` only when that part is configured.  The private pages (:data:`PRIVATE_PANELS`, the
``private`` menu group) are never in the public ``status.json`` and render only for a request
through the trusted front door.  So do the withheld pages (:data:`WITHHELD_PANELS`): every page
that renders inputs of its own rather than a released document has no release transform yet
(ADR-0033 decision 8), so it may sit only in the private group, at ``red``.

A view's ``select`` (``sources``/``modules``) narrows its panel.  An external entry links to a
registry service by name; ``optional`` entries whose service is not registered are listed as
unavailable, so an optional tool (an agent dashboard) never makes the hub depend on it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from homelabnext import paths, tlp
from homelabnext._yaml import UniqueKeyLoader
from homelabnext.registry.model import Registry

from . import messages, release, webapp
from .model import SEVERITY, STATES, SourceSpec, worst

STATUS_SCHEMA = "homelabnext.status/1"
#: panels that are pages of their own (stage 1b, agent activity), served live by ``hnx status
#: serve``: panel -> path.  The private ones render only for an authorized request.
PAGE_PANELS = {
    "agents": "/agents",
    "activity": "/activity",
    "agent-analytics": "/agent-analytics",
    "agent-detail": "/private/sessions",
    "agent-access-log": "/private/access-log",
    # the strategy pages (homelabnext.strategy.pages), served with ``--strategy DIR``
    "strategy": "/strategy",
    "requirements": "/requirements",
    "objectives": "/objectives",
    "rfis": "/rfis",
    # the guest baseline coverage page (homelabnext.compute.pages), served with ``--guests DIR``
    "baselines": "/baselines",
    # the broker Approvals page (homelabnext.status.approvals), with approvals: in agents.yml
    "approvals": "/approvals",
    # the generated maps (homelabnext.status.maps, ADR-0018): --guests for the topology,
    # --maps ROOT for the other three; also written as <panel>.html by render --private-out
    "topology": "/topology",
    "dataflow": "/dataflow",
    "architecture": "/architecture",
    "roadmap": "/roadmap",
    # the directory pages (homelabnext.status.maps): --maps ROOT; written as <panel>.html too
    "links": "/links",
    "schedule": "/schedule",
    "roster": "/roster",
    "mcp-servers": "/mcp-servers",
    # the Projects page (homelabnext.projects.pages), served with ``--projects DIR``
    "projects": "/projects",
    # the Orchestration page (homelabnext.orchestration.pages), with ``--orchestration DB``
    "orchestration": "/orchestration",
    # the register pages (homelabnext.status.registers), served with ``--registers DIR``
    "kanban": "/kanban",
    "lessons": "/lessons",
    "runbooks": "/runbooks",
    "invariants": "/invariants",
    # the daily brief and its archive (homelabnext.status.brief), served with ``--briefs DIR``
    "brief": "/brief",
    # the deployments of the last 24 hours (homelabnext.status.changes), served with ``--applies DIR``
    "changes": "/changes",
    # the approved items that wait (homelabnext.status.approved), served with ``--approved DIR``
    "approved": "/approved",
    # who works on what (homelabnext.status.work_page), served with ``--fleet-record DIR``, and the
    # malware sandbox's submissions (.file_results_page), with ``--file-results DIR``
    "work": "/work",
    "file-results": "/file-results",
    # the site's own harmless attack tests (.attack_tests_page), with ``--attack-tests DIR``
    "attack-tests": "/attack-tests",
    # every machine around a circle with one light (homelabnext.status.lab_map), ``--lab-map FILE``
    "lab-map": "/lab-map",
    # the agent runs and one run step by step (homelabnext.status.agent_runs), ``--agent-runs FILE``
    "agent-runs": "/agent-runs",
    # the agent board (homelabnext.status.agents.board), with an activity store
    "board": "/board",
}
STRATEGY_PANELS = frozenset({"strategy", "requirements", "objectives", "rfis"})
MAP_PANELS = frozenset({"topology", "dataflow", "architecture", "roadmap"})
DIRECTORY_PANELS = frozenset({"links", "schedule", "roster", "mcp-servers"})
#: the pages :class:`homelabnext.status.maps.MapSite` serves and ``hnx status render`` writes
GENERATED_PANELS = MAP_PANELS | DIRECTORY_PANELS
REGISTER_PANELS = frozenset({"kanban", "lessons", "runbooks", "invariants"})
BRIEF_PANELS = frozenset({"brief"})
CHANGES_PANELS = frozenset({"changes"})
APPROVED_PANELS = frozenset({"approved"})
DELIVERED_PANELS = frozenset({"work", "file-results", "attack-tests"})
BOARD_PANELS = frozenset({"board"})
LAB_MAP_PANELS = frozenset({"lab-map"})
AGENT_RUNS_PANELS = frozenset({"agent-runs"})
PRIVATE_PANELS = frozenset({"agent-detail", "agent-access-log", "approvals"})
PRIVATE_GROUP = "private"
#: the TLP ceiling of each tier (ADR-0033 decision 8): anonymous readers of the public view and
#: its exports are granted ``clear``, the private tier behind the trusted front door ``red``.  A
#: view declares exactly its tier's ceiling: a public one above ``clear`` would show what no
#: grant allows, a private one below ``red`` would promise a filter the private pages do not run
PUBLIC_CEILING = tlp.Label.CLEAR
PRIVATE_CEILING = tlp.Label.RED
#: page panels withheld from the public view: they render inputs of their own (repository
#: files, a guest directory, the orchestration store, the full status document's observations
#: and sessions) and no release transform shapes them yet (ADR-0033 decision 8: a public field
#: with no transform is withdrawn).  Each may sit only in the private group, at ``red``, and is
#: served only through the trusted front door; a public panel outside
#: :data:`homelabnext.status.release.VIEWS` is refused (docs/status.md, "TLP ceilings and
#: release transforms").
WITHHELD_PANELS = (
    frozenset(
        {"strategy", "requirements", "objectives", "rfis", "baselines", "projects", "orchestration"}
    )
    | GENERATED_PANELS
    | REGISTER_PANELS
    | BRIEF_PANELS
    | CHANGES_PANELS
    | APPROVED_PANELS
    | DELIVERED_PANELS
    | BOARD_PANELS
    | LAB_MAP_PANELS
    | AGENT_RUNS_PANELS
)
#: the eight sections of the HUD's top row, in display order (``hud.sections`` keys)
HUD_SECTIONS = (
    "alarms", "decisions", "cases", "findings", "agents", "data", "hardware", "safety"
)  # fmt: skip
#: the HUD's own pages (the worded lists behind the home page): withheld, ``red``.  The home page
#: itself is ``/``, served by the viewer's grant (:mod:`homelabnext.status.hud`)
HUD_ROUTES = ("/hud",)
#: the signed-in pages as data for the phone app (:mod:`homelabnext.status.app`)
APP_ROUTES = ("/app",)
#: the agent board and its data (:mod:`homelabnext.status.agents.board`, ADR-0067)
BOARD_ROUTES = ("/board",)
#: the routes of the withheld pages, the maps' shared script and the web app's files: a route
#: that is one of them or below one (``/orchestration/job``) is served only through the trusted
#: front door
WITHHELD_ROUTES = (
    *sorted(PAGE_PANELS[p] for p in WITHHELD_PANELS),
    *HUD_ROUTES,
    *APP_ROUTES,
    *BOARD_ROUTES,
    "/static/maps.js",
    # the web app's manifest and icons (homelabnext.status.webapp)
    *webapp.ROUTES,
    # the maps an agent reads as data (homelabnext.status.maps.pages.JSON_ROUTES)
    "/topology.json",
    "/dataflow.json",
    "/schedule.json",
)


def _under(route: str, roots: tuple[str, ...]) -> bool:
    return any(route == r or route.startswith(r + "/") for r in roots)


def withheld_route(route: str) -> bool:
    """Whether ``route`` belongs to a withheld page (:data:`WITHHELD_ROUTES`)."""
    return _under(route, WITHHELD_ROUTES)


#: the agent summary pages and exports (:class:`homelabnext.status.agents.pages.SummaryPages`):
#: released routes, every row through its release transform
AGENT_ROUTES = ("/agents", "/agents/session", "/activity", "/activity.csv", "/activity.jsonl",
                "/agent-analytics")  # fmt: skip
#: the public view's routes: the status document through its release transform, and the agent
#: pages.  Their ceiling is :data:`PUBLIC_CEILING`, for every viewer
RELEASED_ROUTES = ("/", "/index.html", "/status.json", *AGENT_ROUTES)
#: the private tier (the detail pages and the access log) and the broker Approvals page with its
#: one ``POST``, the message settings with theirs, and the memory page (approver group, no
#: ``POST``): served only through the trusted front door; this route or below it
PRIVATE_ROUTES = ("/private", "/approvals", "/settings", "/memory")


def route_ceiling(route: str) -> tlp.Label | None:
    """The TLP ceiling of the reader that ``route`` is (ADR-0033 decision 6): the hub's readers
    are its routes, and their ceilings are fixed per tier here, in code.  A released route is
    :data:`PUBLIC_CEILING`; a private or withheld one (:data:`PRIVATE_ROUTES`,
    :data:`WITHHELD_ROUTES`) is :data:`PRIVATE_CEILING`.  None: a route with no declared ceiling,
    which ``hnx status serve`` refuses (``404``) whatever site offers it.  A menu entry's ``tlp``
    is a declaration checked against its tier by :func:`ceiling_problems`."""
    if route in RELEASED_ROUTES:
        return PUBLIC_CEILING
    if withheld_route(route) or _under(route, PRIVATE_ROUTES):
        return PRIVATE_CEILING
    return None


#: at most this many sessions go into status.json (worst state first)
MAX_SESSIONS = 200
_ATTENTION_ORDER = {s: -SEVERITY[s] for s in STATES}
_SILENT = {"unknown": "nothing read yet", "stale": "no reading within its staleness window"}


class ViewsError(ValueError):
    def __init__(self, message: str, problems: list[str] | None = None):
        self.problems = list(problems or [])
        super().__init__(message + "".join(f"\n  - {p}" for p in self.problems))


class ViewsUnreadable(ViewsError):
    """The views file cannot be read or parsed: bad input, not invalid views."""


@cache
def _validator():
    import jsonschema

    schema = json.loads(paths.schema_file("status", "views.schema.json").read_text("utf-8"))
    return jsonschema.Draft202012Validator(schema)


def views_problems(
    doc: Any,
    registry: Registry | None = None,
    specs: Sequence[SourceSpec] | None = None,
    releases: release.Releases | None = None,
) -> list[str]:
    """Schema problems, then the cross-references: unique ids, a main panel view, selections that
    name registered sources, external entries that name registered services (unless optional),
    and the TLP ceilings (:func:`ceiling_problems`) against ``releases`` (default: the hub's
    registry, :func:`homelabnext.status.release.registry`)."""
    errs = sorted(_validator().iter_errors(doc), key=lambda e: [str(p) for p in e.absolute_path])
    out = [f"schema: {'/'.join(map(str, e.absolute_path)) or '$'}: {e.message[:200]}" for e in errs]
    if out:
        return out
    ids = [v["id"] for v in doc["menu"]]
    out += [f"menu: duplicate view id {i!r}" for i in sorted({i for i in ids if ids.count(i) > 1})]
    filers = [(f["action"], f["actor"]) for f in doc.get("request_formats", ())]
    out += [
        f"request_formats: {action} of {actor} is named twice"
        for action, actor in sorted({p for p in filers if filers.count(p) > 1})
    ]
    by_id = {v["id"]: v for v in doc["menu"]}
    main = by_id.get(doc["shell"]["main"])
    if main is None or "panel" not in main or main["panel"] in PAGE_PANELS:
        out.append(f"shell.main {doc['shell']['main']!r} is not a panel view in the menu")
    for v in doc["menu"]:
        if v.get("panel") in PAGE_PANELS and v.get("select"):
            out.append(f"view {v['id']}: the {v['panel']} page takes no select")
        in_group = v.get("group") == PRIVATE_GROUP
        if v.get("panel") in PRIVATE_PANELS and not in_group:
            out.append(
                f"view {v['id']}: the {v['panel']} page is private: it sits in the "
                f"{PRIVATE_GROUP!r} group"
            )
        elif in_group and v.get("panel") not in PRIVATE_PANELS | WITHHELD_PANELS:
            out.append(
                f"view {v['id']}: the {PRIVATE_GROUP!r} group holds only the private and the "
                f"withheld pages ({', '.join(sorted(PRIVATE_PANELS | WITHHELD_PANELS))})"
            )
    known_sources = {s.id for s in specs} if specs is not None else None
    known_modules = {s.module for s in specs} if specs is not None else None
    for v in doc["menu"]:
        sel = v.get("select", {})
        if known_sources is not None:
            for s in sel.get("sources", []):
                if s not in known_sources:
                    out.append(f"view {v['id']}: unknown status source {s!r}")
            for m in sel.get("modules", []):
                if m not in (known_modules or set()):
                    out.append(f"view {v['id']}: no source reports module {m!r}")
        if v.get("external"):
            out += _unregistered(f"view {v['id']}: external", v["external"], registry)
    if doc["shell"].get("act_via"):
        out += _unregistered("shell.act_via", doc["shell"]["act_via"], registry)
    out += hud_problems(doc, specs)
    out += words_problems(doc, specs, registry)
    out += messages.problems(doc, specs)
    problems = ceiling_problems(doc, releases)
    if specs is not None:
        problems += source_label_problems(doc, specs, releases)
    return out + problems


def hud_problems(doc: Mapping[str, Any], specs: Sequence[SourceSpec] | None) -> list[str]:
    """The cross-checks of the optional ``hud`` block: ``opens``, ``page`` and ``cards`` name menu
    entries of the right kind, every source and module a ``select`` or ``units`` names is
    registered, and line ids are unique."""
    hud = doc.get("hud")
    if not hud:
        return []
    out: list[str] = []
    by_id = {v["id"]: v for v in doc["menu"]}
    sources = {s.id for s in specs} if specs is not None else None
    modules = {s.module for s in specs} if specs is not None else None

    def select(where: str, sel: Mapping[str, Any] | None) -> None:
        if sources is None or not sel:
            return
        out.extend(
            f"hud {where}: unknown status source {s!r}"
            for s in sel.get("sources", ())
            if s not in sources
        )
        out.extend(
            f"hud {where}: no source reports module {m!r}"
            for m in sel.get("modules", ())
            if m not in (modules or set())
        )

    def group(where: str, g: Mapping[str, Any]) -> None:
        select(where, g.get("select"))
        view, page = g.get("opens"), g.get("page")
        if view is not None and not (
            view in by_id and by_id[view].get("panel") in ("exceptions", "grid", "sources")
        ):
            out.append(f"hud {where}: opens {view!r} is not a panel view in the menu")
        if page is not None and not (page in by_id and by_id[page].get("panel") in PAGE_PANELS):
            out.append(f"hud {where}: page {page!r} is not a page entry in the menu")

    for key, g in (hud.get("sections") or {}).items():
        if key not in HUD_SECTIONS:  # the schema already refuses it; kept for a direct caller
            out.append(f"hud sections: {key!r} is not one of {', '.join(HUD_SECTIONS)}")
        group(f"section {key}", g)
    for cid, c in (hud.get("cards") or {}).items():
        if not (cid in by_id and by_id[cid].get("panel") in PAGE_PANELS):
            out.append(f"hud cards: {cid!r} is not a page entry in the menu")
        select(f"card {cid}", c.get("select"))
    for n, pin in enumerate(hud.get("pins") or []):
        if sources is not None and pin["source"] not in sources:
            out.append(f"hud pins: pin {n + 1} names unknown status source {pin['source']!r}")
    seen = [(p["source"], p["item"]) for p in hud.get("pins") or []]
    out += [
        f"hud pins: {s}/{i} is pinned twice"
        for s, i in sorted({x for x in seen if seen.count(x) > 1})
    ]
    for source in hud.get("units") or {}:
        if sources is not None and source not in sources:
            out.append(f"hud units: unknown status source {source!r}")
    ids = [ln["id"] for ln in hud.get("lines") or []]
    out += [
        f"hud lines: duplicate line id {i!r}" for i in sorted({i for i in ids if ids.count(i) > 1})
    ]
    for ln in hud.get("lines") or []:
        for n, st in enumerate(ln["stations"]):
            group(f"line {ln['id']} station {n}", st)
    return out


def words_problems(
    doc: Mapping[str, Any], specs: Sequence[SourceSpec] | None, registry: Registry | None = None
) -> list[str]:
    """The cross-checks of the optional ``words`` block: a module or source it names is
    registered, so that a renamed one does not quietly lose its words, a source's seat is one
    of the block's seats, and a text for a sent agent is for one that a source names.  A module or source without words is no problem: it is named from its
    id."""
    words = doc.get("words") or {}
    seats = [
        f"words sources {name}: seat {said['seat']!r} has no words in words.seats"
        for name, said in sorted((words.get("sources") or {}).items())
        if "seat" in said and said["seat"] not in (words.get("seats") or {})
    ]
    agents = {said.get("agent") for said in (words.get("sources") or {}).values()}
    seats += [
        f"words sent_agents: no source names the agent {agent!r}"
        for agent in sorted((words.get("sent_agents") or {}).get("agents") or {})
        if agent not in agents
    ]
    if specs is None:
        return seats
    known = {"modules": {s.module for s in specs}, "sources": {s.id for s in specs}}
    noun = {"modules": "no source reports module", "sources": "unknown status source"}
    return (
        [
            f"words {kind}: {noun[kind]} {name!r}"
            for kind in ("modules", "sources")
            for name in sorted(words.get(kind) or {})
            if name not in known[kind]
        ]
        + seats
        + [
            p
            for name, said in sorted((words.get("sources") or {}).items())
            if said.get("open")
            for p in _no_web_page(f"words sources {name} open", said["open"], registry)
        ]
    )


def source_label_problems(
    doc: Mapping[str, Any],
    specs: Sequence[SourceSpec],
    releases: release.Releases | None = None,
) -> list[str]:
    """ADR-0033 decisions 3 and 7 for the sources: a release transform names the label of the
    data it takes in (``input``), so a released view or export that can show a source labelled
    above that input is refused (a source's ``tlp`` is its registry declaration, ``red`` when
    absent).  A view reaches the sources it selects (all of them with no ``select``); the exports
    reach them all."""
    if releases is None:
        try:
            releases = release.registry()
        except release.ReleaseError as exc:
            return [str(exc)]
    out: list[str] = []

    def check(where: str, name: str, reached: Sequence[SourceSpec]) -> None:
        for t in releases.serving(name):
            out.extend(
                f"{where}: release transform {t.id} takes input {t.input}, below source "
                f"{s.id}'s TLP label {tlp.parse(s.tlp)}"
                for s in reached
                if not tlp.allows(t.input, tlp.parse(s.tlp))
            )

    for v in doc["menu"]:
        panel = v.get("panel")
        if v.get("group") == PRIVATE_GROUP or panel not in release.VIEWS:
            continue
        sel = v.get("select") or {}
        names, mods = set(sel.get("sources", ())), set(sel.get("modules", ()))
        reached = [s for s in specs if (s.id in names or s.module in mods)] if sel else list(specs)
        check(f"view {v['id']}", panel, reached)
    for name in release.EXPORTS:
        if name in (doc.get("exports") or {}):
            check(f"exports.{name}", name, list(specs))
    return out


def ceiling_problems(doc: Mapping[str, Any], releases: release.Releases | None = None) -> list[str]:
    """ADR-0033 decision 6 for the hub: every menu entry and every export declares a TLP ceiling
    (``tlp``, a canonical label; the schema refuses any other spelling), a public one ``clear``
    and a private one ``red``, and every public export and every public view whose data the hub
    releases is served by a release transform whose output its ceiling allows; and the shell's
    and every menu entry's title passes the release's ``title`` value check, so a title is never
    published as ``withheld`` unannounced.  Where the hub is
    reachable from never enters into it: a reachable name, address or front door raises no
    ceiling; only the private tier's grant does, and only for the private group."""
    if releases is None:
        try:
            releases = release.registry()
        except release.ReleaseError as exc:
            return [str(exc)]
    out: list[str] = []

    def served(where: str, name: str, ceiling: tlp.Label) -> None:
        ts = releases.serving(name)
        if not ts:
            out.append(f"{where}: no release transform serves {name!r}, so it is withdrawn")
        out.extend(
            f"{where}: release transform {t.id} outputs {t.output}, above the ceiling {ceiling}"
            for t in ts
            if not tlp.allows(ceiling, t.output)
        )

    def title_ok(where: str, title: Any) -> None:  # the release's value check, run up front
        if not release.check_value("title", title):
            out.append(
                f"{where}: title {title!r} would be released as {release.PLACEHOLDER!r}: a "
                "released title is a letter or digit, then letters, digits, spaces and , ' ( ) "
                "+ - only, at most 80 characters"
            )

    title_ok("shell", doc["shell"].get("title"))
    for v in doc["menu"]:
        title_ok(f"view {v['id']}", v.get("title"))
        private = v.get("group") == PRIVATE_GROUP
        want = PRIVATE_CEILING if private else PUBLIC_CEILING
        if "tlp" not in v:
            out.append(f"view {v['id']}: declares no TLP ceiling (tlp: {want})")
            continue
        ceiling = tlp.parse(v["tlp"])
        if ceiling != want:
            tier = "a private view" if private else "a public view"
            out.append(f"view {v['id']}: {tier}'s TLP ceiling is {want}, not {ceiling}")
            continue
        panel = v.get("panel")
        if private or panel is None:
            continue  # an external entry is a menu link: its fields are the status document's
        if panel in release.VIEWS:
            served(f"view {v['id']}", panel, ceiling)
        else:  # a withheld page shown publicly would carry lab data with no transform
            out.append(
                f"view {v['id']}: the {panel} panel has no release transform, so it is "
                f"withdrawn from the public view: put it in the {PRIVATE_GROUP!r} group (tlp: red)"
            )
    exports = doc.get("exports") or {}
    for name in release.EXPORTS:
        if name not in exports:
            out.append(f"exports.{name}: declares no TLP ceiling (tlp: {PUBLIC_CEILING})")
            continue
        ceiling = tlp.parse(exports[name]["tlp"])
        if ceiling != PUBLIC_CEILING:
            out.append(f"exports.{name}: a public export's TLP ceiling is clear, not {ceiling}")
            continue
        served(f"exports.{name}", name, ceiling)
    return out


def _unregistered(where: str, ref: Mapping[str, Any], registry: Registry | None) -> list[str]:
    if registry is None or ref["service"] in registry.services or ref.get("optional"):
        return []
    return [f"{where} service {ref['service']!r} is not registered"]


def _no_web_page(where: str, ref: Mapping[str, Any], registry: Registry | None) -> list[str]:
    """Why ``ref`` cannot be a link a browser opens: not registered, or not a web service."""
    if out := _unregistered(where, ref, registry):
        return out
    svc = registry.services.get(ref["service"]) if registry is not None else None
    if svc is None or svc.public_hostname or svc.scheme in ("http", "https"):
        return []
    return [f"{where} service {ref['service']!r} speaks {svc.scheme}, not http or https"]


def load_views(
    path: str | Path,
    registry: Registry | None = None,
    specs: Sequence[SourceSpec] | None = None,
    releases: release.Releases | None = None,
) -> dict[str, Any]:
    try:
        doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise ViewsUnreadable(f"cannot read views {path}: {exc}") from None
    problems = views_problems(doc, registry, specs, releases)
    if problems:
        raise ViewsError(f"invalid views {path}", problems)
    return doc


def service_href(registry: Registry, ref: Mapping[str, Any]) -> str | None:
    """The link for a registry service: its public hostname, else its capability alias.  Built
    from the registry, so the views never hold an address."""
    svc = registry.services.get(ref["service"])
    if svc is None:
        return None
    path = ref.get("path", "/")
    if svc.public_hostname:
        return f"https://{svc.public_hostname}{path}"
    return f"{svc.scheme}://{registry.alias(svc.capability)}:{svc.port}{path}"


def _counts(rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    out = dict.fromkeys(STATES, 0)
    for r in rows:
        out[r["state"]] += 1
    return {"total": len(rows), **out}


def _attention_key(r: Mapping[str, Any]) -> tuple:
    return (
        _ATTENTION_ORDER[r["state"]],
        r.get("module", ""),
        r.get("source", ""),
        r.get("item", ""),
    )


def _modules(
    specs: Sequence[SourceSpec],
    obs: Sequence[Mapping[str, Any]],
    sources: Sequence[Mapping[str, Any]],
    capability_pages: set[str],
) -> list[dict[str, Any]]:
    src_state = {s["id"]: s["state"] for s in sources}
    owner: dict[str, SourceSpec] = {}
    for s in specs:
        owner.setdefault(s.module, s)
    names = sorted({s.module for s in specs} | {o["module"] for o in obs})
    out = []
    for m in names:
        items = sorted((o for o in obs if o["module"] == m), key=lambda o: (o["source"], o["item"]))
        mine = [s.id for s in specs if s.module == m]
        silent = [src_state[i] for i in mine if not any(o["source"] == i for o in items)]
        state = worst([o["state"] for o in items] + silent)
        spec = owner.get(m)
        links: dict[str, str] = {}
        if spec is not None:
            links = {
                "service": f"svc:{spec.service}",
                "capability": f"cap:{spec.capability}",
                "page": f"docs/systems/{spec.service}.md",
                "sources": "docs/status/sources.md",
            }
            if spec.capability in capability_pages:
                links["contract"] = f"docs/capabilities/{spec.capability}.md"
        out.append(
            {
                "module": m,
                "state": state,
                "counts": _counts(items),
                "service": spec.service if spec else None,
                "capability": spec.capability if spec else None,
                "sources": mine,
                "links": links,
                "items": items,
            }
        )
    return out


def _selected(view: Mapping[str, Any], row: Mapping[str, Any], *, source_key: str) -> bool:
    sel = view.get("select") or {}
    if "sources" in sel and row.get(source_key) not in sel["sources"]:
        return False
    return not ("modules" in sel and row.get("module") not in sel["modules"])


def _panel(
    view: Mapping[str, Any],
    obs: Sequence[Mapping[str, Any]],
    sources: Sequence[Mapping[str, Any]],
    modules: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    o = [r for r in obs if _selected(view, r, source_key="source")]
    s = [r for r in sources if _selected(view, r, source_key="id")]
    panel = view["panel"]
    if panel == "exceptions":
        reporting = {r["source"] for r in o}
        attention = [r for r in o if r["state"] != "ok"]
        attention += [
            {"source": r["id"], "module": r["module"], "item": "_source", "state": r["state"],
             "summary": r["error"] or _SILENT.get(r["state"], f"source {r['state']}"),
             "link": f"status:{r['id']}"}
            for r in s
            if r["state"] != "ok" and r["id"] not in reporting
        ]  # fmt: skip
        live = [r for r in o if r.get("work") and r.get("value")]
        return {
            "panel": panel,
            "ok": sum(1 for r in o if r["state"] == "ok"),
            "total": len(o),
            "live": sorted(live, key=lambda r: (r["module"], r["item"])),
            "attention": sorted(attention, key=_attention_key),
        }
    if panel == "grid":
        sel = view.get("select") or {}
        mods = []
        for m in modules:
            if "modules" in sel and m["module"] not in sel["modules"]:
                continue
            if "sources" in sel and not set(m["sources"]) & set(sel["sources"]):
                continue
            items = [i for i in m["items"] if _selected(view, i, source_key="source")]
            mods.append({**m, "items": items})
        return {"panel": panel, "modules": mods}
    return {"panel": panel, "sources": s}


def _page_available(
    panel: str,
    *,
    agents: Any,
    strategy: bool,
    baselines: bool,
    approvals: bool,
    maps: frozenset[str] = frozenset(),
    projects: bool = False,
    orchestration: bool = False,
    registers: bool = False,
    brief: bool = False,
    changes: bool = False,
    approved: bool = False,
    delivered: frozenset[str] = frozenset(),
    lab_map: bool = False,
    agent_runs: bool = False,
) -> bool:
    if panel in AGENT_RUNS_PANELS:
        return agent_runs
    if panel in LAB_MAP_PANELS:
        return lab_map
    if panel in DELIVERED_PANELS:
        return panel in delivered
    if panel in APPROVED_PANELS:
        return approved
    if panel in CHANGES_PANELS:
        return changes
    if panel in BRIEF_PANELS:
        return brief
    if panel in REGISTER_PANELS:
        return registers
    if panel in GENERATED_PANELS:
        return panel in maps
    if panel in STRATEGY_PANELS:
        return strategy
    if panel == "baselines":
        return baselines
    if panel == "approvals":
        return approvals
    if panel == "projects":
        return projects
    if panel == "orchestration":
        return orchestration
    return agents is not None


def build_status(
    snapshot: Mapping[str, Any],
    views: Mapping[str, Any],
    registry: Registry,
    specs: Sequence[SourceSpec],
    *,
    capability_pages: set[str] | None = None,
    agents: Mapping[str, Any] | None = None,
    strategy: bool = False,
    baselines: bool = False,
    approvals: bool = False,
    maps: Iterable[str] = (),
    projects: bool = False,
    orchestration: bool = False,
    registers: bool = False,
    brief: bool = False,
    changes: bool = False,
    approved: bool = False,
    delivered: Iterable[str] = (),
    lab_map: bool = False,
    agent_runs: bool = False,
) -> dict[str, Any]:
    """The ``status.json`` document (see the module docstring).  ``agents``: the summary tier's
    sessions (``{"sessions", "counts"}``) when an activity store is configured, else None.
    ``strategy``: the strategy pages are served (a strategy directory is configured);
    ``baselines``: the Baselines page is served (a guest directory is configured);
    ``approvals``: the Approvals page is served (``agents.yml`` configures it);
    ``maps``: the map and directory panels whose inputs are configured (:mod:`homelabnext.status.maps`);
    ``projects``: the Projects page is served (a projects directory is configured);
    ``orchestration``: the Orchestration page is served (a telemetry store is configured);
    ``registers``: the register pages (Kanban, Lessons, Runbooks, Invariants) are served (a
    register directory is configured);
    ``delivered``: the pages of :data:`DELIVERED_PANELS` whose file's folder is configured;
    ``lab_map``: the Lab map page is served (a layout file is configured);
    ``agent_runs``: the Agent runs pages are served (a run file is configured)."""
    if capability_pages is None:
        from homelabnext.conform.registry import CAPABILITIES

        capability_pages = set(CAPABILITIES)
    obs = [dict(o) for o in snapshot["observations"]]
    sources = [dict(s) for s in snapshot["sources"]]
    modules = _modules(specs, obs, sources, capability_pages)
    menu, panels = [], {}
    served_maps = frozenset(maps)
    with_file = frozenset(delivered)
    for v in views["menu"]:
        if v.get("panel") in PAGE_PANELS:
            entry = {
                "id": v["id"],
                "title": v["title"],
                "kind": "page",
                "panel": v["panel"],
                "href": PAGE_PANELS[v["panel"]],
                "available": _page_available(
                    v["panel"],
                    agents=agents,
                    strategy=strategy,
                    baselines=baselines,
                    approvals=approvals,
                    maps=served_maps,
                    projects=projects,
                    orchestration=orchestration,
                    registers=registers,
                    brief=brief,
                    changes=changes,
                    approved=approved,
                    delivered=with_file,
                    lab_map=lab_map,
                    agent_runs=agent_runs,
                ),
            }
            if v.get("group"):
                entry["group"] = v["group"]
            menu.append(entry)
        elif "panel" in v:
            menu.append(
                {
                    "id": v["id"],
                    "title": v["title"],
                    "kind": "panel",
                    "panel": v["panel"],
                    "available": True,
                }
            )
            panels[v["id"]] = _panel(v, obs, sources, modules)
        else:
            href = service_href(registry, v["external"])
            menu.append(
                {
                    "id": v["id"],
                    "title": v["title"],
                    "kind": "external",
                    "service": v["external"]["service"],
                    "href": href,
                    "available": href is not None,
                }
            )
    act = views["shell"].get("act_via")
    return {
        "schema": STATUS_SCHEMA,
        "generated_at": snapshot["now"],
        "title": views["shell"]["title"],
        "main": views["shell"]["main"],
        "act_via": service_href(registry, act) if act else None,
        "summary": _counts(obs),
        "menu": menu,
        "views": panels,
        "modules": modules,
        "sources": sources,
        "observations": obs,
        "agents": None
        if agents is None
        else {
            "counts": dict(agents["counts"]),
            "sessions": [dict(r) for r in agents["sessions"][:MAX_SESSIONS]],
        },
    }


def _tile_key(tile: Mapping[str, Any]) -> tuple:
    """A released tile's order: worst state first, then most failing, stale, unknown, warning,
    ok and total items, then the full released content, so equal keys mean identical tiles.  It
    reads released fields only (a withheld state sorts first)."""
    counts = tile.get("counts") if isinstance(tile.get("counts"), Mapping) else {}

    def n(k: str) -> float:
        v = counts.get(k)
        return float(v) if isinstance(v, int | float) and not isinstance(v, bool) else 0.0

    return (
        -SEVERITY.get(tile.get("state"), len(SEVERITY)),
        *(-n(k) for k in ("fail", "stale", "unknown", "warn", "ok", "total")),
        json.dumps(tile, sort_keys=True),
    )


def public_status(
    doc: Mapping[str, Any], releases: release.Releases | None = None, *, contract: bool = False
) -> dict[str, Any]:
    """The public view of a status document: the document through its release transform
    (ADR-0033 decision 7), so only the fields the transform keeps leave.  ``contract``: the
    ``status.json`` export, which also never lists the private menu group (the page lists it
    only for a request through the trusted front door).  ``ReleaseError`` when the transform is
    missing or its output carries an unlisted field (fail closed).

    The released module tiles (``modules`` and each ``views.*.modules``) are re-sorted by their
    released content alone (:func:`_tile_key`): the internal document sorts them by module name,
    and module names are public, so name order would map an anonymous tile back to its module.
    The sort reads nothing the release dropped, and ties keep no name order worth anything:
    tiles that tie are identical, byte for byte."""
    releases = release.registry() if releases is None else releases
    out = releases.release(release.STATUS_PUBLIC, "status.json", doc)
    if isinstance(out.get("modules"), list):
        out["modules"] = sorted(out["modules"], key=_tile_key)
    for view in (out.get("views") or {}).values():
        if isinstance(view, dict) and isinstance(view.get("modules"), list):
            view["modules"] = sorted(view["modules"], key=_tile_key)
    if contract:
        out["menu"] = [m for m in out.get("menu", []) if m.get("group") != PRIVATE_GROUP]
    return out


def dumps(doc: Mapping[str, Any]) -> str:
    """The canonical text of a status document (sorted keys: deterministic)."""
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
