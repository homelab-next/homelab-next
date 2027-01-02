# SPDX-License-Identifier: Apache-2.0
"""``hnx status``: the status hub's command line (read-only; ADR-0013, ``docs/status.md``).

    hnx status sources [--registry FILE] [--json]          the menu: every registered source
    hnx status catalog generate|check [--registry FILE] [--out FILE]   docs/status/sources.md
    hnx status views check [VIEWS] [--registry FILE]        views.yml against schema + registry
    hnx status collect [--registry FILE] [--root DIR] [--state FILE] [--all | --source ID ...]
                       [--notify-topic T --notify-ceiling LABEL [--notify-pairs-dir DIR]]
                       [--secrets-dir DIR]
                       [--site SITE [--site-guests DIR]]
                       [--item-store --person-store FILE --views FILE
                        [--sender-ledger FILE --broker-socket PATH --agent-reports FILE]]
    hnx status render --out DIR [--state FILE] [--views FILE] [--registry FILE] [--now TIME]
                      [--private-out DIR [--guests DIR --guests-site SITE [--guests-registry FILE]]
                      [--maps ROOT] [--invariants-results FILE] [--roster FILE] [--mcp-catalog DIR]]
    hnx status serve [--state FILE] [--views FILE] [--registry FILE] [--bind HOST] [--port N]
                     [--allow-remote --allowed-host NAME ...] [--agents FILE] [--secrets-dir DIR]
                     [--tls-cert FILE --tls-key FILE --client-ca FILE [--client-name NAME ...]
                      | --plain-http]
                     [--strategy DIR] [--projects DIR]
                     [--orchestration-source FILE]
                     [--registers DIR] [--briefs DIR] [--applies DIR] [--lab-map FILE]
                     [--agent-runs FILE]
                     [--approved DIR] [--approvals-form FILE]
                     [--closer-socket PATH [--close-ledger FILE]]
                     [--fleet-record DIR] [--file-results DIR] [--attack-tests DIR]
                     [--guests DIR --guests-site SITE [--guests-registry FILE]]
                     [--maps ROOT] [--invariants-results FILE] [--roster FILE]
                     [--mcp-catalog DIR]
    hnx status sender --socket PATH --hub-user NAME --broker-socket PATH --ledger FILE
                      [--state FILE] [--views FILE] [--registry FILE] [--max-per-hour N]
                      [--hold-s S] [--action NAME]
    hnx status memory-reader --config FILE --socket PATH --hub-user NAME
    hnx status probe-tls --address ADDR [--port N] --host-header NAME --server-cert FILE
                         --server-name NAME [--client-cert FILE --client-key FILE]
    hnx status ingest --agents FILE [--registry FILE] [--bind HOST] [--port N] [--publish-to URL]
                      [--allow-remote --allowed-host NAME ...] [--secrets-dir DIR]
    hnx status rfi-feed --snapshot DIR --out FILE [--prom FILE] [--stale-after SECONDS]

``--agents`` (``examples/status/agents.yml``) turns on agent activity (stage 1b): ``collect``
drains the agent-activity sources into the activity store, ``render``/``serve`` add the agent
sessions to ``status.json`` and ``serve`` the agent pages (the private tier only behind the
trusted front door); ``ingest`` is the separate push listener (``POST /ingest/agent-activity``).
An ``approvals:`` block there has ``serve`` add the broker Approvals page (``/approvals``, behind
the same front door; the hub's one ``POST``: ``homelabnext.status.approvals``).
``serve --tls-cert/--tls-key/--client-ca`` listens over TLS and requires a client certificate
signed by that CA (``--client-name`` pins the edge's name; ``homelabnext.status.tls``); off
loopback, plain HTTP needs ``--plain-http`` (tests, lab-in-a-box).
``--strategy`` (``examples/strategy``) has ``serve`` add the strategy pages (Strategy,
Requirements, Objectives, RFIs; ``docs/strategy.md``); ``--projects`` (``examples/projects``)
adds the Projects page (open projects and their steps, blocked work, work by strategy record;
``docs/projects.md``); ``--orchestration-source FILE`` (the status source ``hnx orchestration status-source``
writes; ``--orchestration DB`` is a deprecated alias) adds the Orchestration page (agent jobs per profile and backend, and one job's gateway turns;
``docs/orchestration-telemetry.md``); ``--registers DIR`` (kanban.yml, lessons.yml,
runbooks.yml, invariants.yml, optional invariants.results.json and meta.json) adds the Kanban,
Lessons, Runbooks and Invariants register pages (``docs/status.md``, "Register pages");
``--guests`` (``examples/minimal/guests``
with ``--guests-site examples/minimal/site.yml``) adds the Baselines page, the guest x
defense-layer coverage matrix (``docs/compute-model.md``).
The generated maps (ADR-0018, ``homelabnext.status.maps``): ``--guests``/``--guests-site`` also
give the Topology page; ``--maps ROOT`` (a checkout, e.g. ``.``) the Dataflow, Architecture and
Roadmap pages, the roadmap reading ``--invariants-results`` (``build/invariants/results.json``
from ``make invariants``) for each criterion's state.  ``--maps`` also gives the directory pages:
Links (the registry's services), Schedule (every timer, CI schedule, workflow pack and collector
with its cadence and last/next run), Agent roster (``--roster FILE``, default
``ROOT/examples/status/roster.yml``) and MCP servers (``--mcp-catalog DIR``, default
``ROOT/examples/mcp``).  ``render`` writes each available page as ``<panel>.html`` into
``--private-out DIR``, with the private ``index.html`` their menus link back to, never beside the
public ``index.html`` of ``--out`` (they are withheld from the public view: ADR-0033).

``--site`` (every subcommand but ``catalog``) adds one ``poll-nut`` source per UPS the site
monitors by nut, from the registry's upsd template (``homelabnext.status.power``), with what
each UPS feeds from ``--site-guests``; ``render`` and ``serve`` default them to ``--guests-site``
and ``--guests``.  Give ``collect`` and ``render``/``serve`` the same site, or the generated
sources' readings are not shown.

``collect`` runs one pass over the due sources (``--all``: every polled source) and writes the
state file; ``render`` and ``serve`` only read it, so they never wait on a source.  Exit codes:
0 ok, 1 a check failed (stale catalog, invalid views), 2 usage or input error.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import functools
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from homelabnext._mcp_serve import sigterm_ends_at_once
from homelabnext.notify.ceiling import ceiling_arg
from homelabnext.registry.model import RegistryError, load

from ..registry.model import STANDINGS
from . import catalog, messages
from .clocktime import LocalClock
from .model import parse_iso, sources_from_registry
from .views import ViewsError, ViewsUnreadable, build_status, load_views

DEFAULT_REGISTRY = "examples/services.yml"
DEFAULT_VIEWS = "examples/status/views.yml"
DEFAULT_STATE = "build/status/state.json"
#: the tiers ``views check --preview`` can show (ADR-0033 decision 8)
PREVIEW_TIERS = ("public", "private")


#: warnings about a part the command does not use: its unit is not given that part's secrets
_NOT_ITS_PART = {
    "collect": ("private tier disabled", "approvals", "ingest sender"),
    "ingest": ("private tier disabled", "approvals"),
}


def _agents(args, reg, clock):
    """The agents config and its store, or (None, None) without ``--agents``."""
    if not getattr(args, "agents", None):
        return None, None
    from .agents.config import load_config, secret_lookup

    cfg = load_config(args.agents, reg, secret_lookup(secrets_dir=args.secrets_dir))
    for w in cfg.warnings:
        if not w.startswith(_NOT_ITS_PART.get(args.cmd, ())):
            print(f"hnx status: {w}", file=sys.stderr)
    return cfg, cfg.open_store(clock)


def _hub(args, reg, specs, clock):
    from homelabnext.state import StateStore

    from .hub import StatusHub

    return StatusHub(specs, StateStore(args.state, clock=clock), clock=clock)


def _document(args, reg, specs, views, clock, site=None, *, approvals=False, maps=None):
    hub = _hub(args, reg, specs, clock)
    now = clock()
    agents = site.summary(now) if site is not None else None
    strategy = bool(getattr(args, "strategy", None))
    projects = bool(getattr(args, "projects", None))
    orchestration = bool(
        getattr(args, "orchestration_source", None) or getattr(args, "orchestration", None)
    )
    registers = bool(getattr(args, "registers", None))
    baselines = getattr(args, "cmd", "serve") == "serve" and bool(getattr(args, "guests", None))
    return build_status(
        hub.snapshot(now),
        views,
        reg,
        specs,
        agents=agents,
        strategy=strategy,
        baselines=baselines,
        approvals=approvals,
        maps=maps.available() if maps is not None else (),
        projects=projects,
        orchestration=orchestration,
        registers=registers,
        brief=bool(getattr(args, "briefs", None)),
        changes=bool(getattr(args, "applies", None)),
        approved=bool(getattr(args, "approved", None)),
        delivered=_delivered_panels(args),
        lab_map=bool(getattr(args, "lab_map", None)),
        agent_runs=bool(getattr(args, "agent_runs", None)),
    )


def _delivered_panels(args) -> frozenset[str]:
    """The pages over a delivered file whose folder is given."""
    given = {
        "work": "fleet_record",
        "file-results": "file_results",
        "attack-tests": "attack_tests",
    }
    return frozenset(panel for panel, flag in given.items() if getattr(args, flag, None))


def main(argv: list[str] | None = None, *, clock: Callable[[], float] = time.time) -> int:
    """Entry point; ``clock`` is the process edge's real clock (injectable for tests)."""
    ap = argparse.ArgumentParser(prog="hnx status", description="the read-only status hub")
    sub = ap.add_subparsers(
        dest="cmd",
        required=True,
        metavar="{sources,catalog,views,collect,render,serve,ingest,sender,memory-reader,probe-tls,rfi-feed}",
    )

    def agents_opt(p, *, required=False):
        p.add_argument(
            "--agents", required=required, help="agents.yml: turn on agent activity (stage 1b)"
        )
        p.add_argument("--secrets-dir", help="files named after secret references (else env)")

    def remote_opts(p, port):
        p.add_argument("--bind", default=None, help="address to bind (default: loopback)")
        p.add_argument("--port", type=int, default=port)
        p.add_argument("--allow-remote", action="store_true", help="permit a non-loopback --bind")
        p.add_argument(
            "--allowed-host",
            action="append",
            default=[],
            help="hostname clients use besides loopback (repeatable; required with --allow-remote)",
        )

    def map_opts(p):
        p.add_argument("--guests", help="a guest directory: the Baselines and Topology pages")
        p.add_argument("--guests-site", help="the site model the guest directory's zones come from")
        p.add_argument(
            "--guests-registry",
            metavar="FILE",
            help="the registry that places services on those guests (Topology, Dataflow; "
            "default: --registry)",
        )
        p.add_argument(
            "--maps",
            metavar="ROOT",
            help="a checkout: the Dataflow, Architecture, Roadmap maps and the Links, Schedule, Roster pages",
        )
        p.add_argument(
            "--invariants-results", metavar="FILE", help="invariants results for the Roadmap"
        )
        p.add_argument(
            "--roster",
            metavar="FILE",
            help="roster.yml for the Agent roster (default: ROOT/examples/status/roster.yml)",
        )
        p.add_argument(
            "--mcp-catalog",
            metavar="DIR",
            help="the MCP catalog for the MCP servers page (default: ROOT/examples/mcp)",
        )

    def common(p, *, views=False, state=False, site=True):
        p.add_argument(
            "--registry", default=DEFAULT_REGISTRY, help="service registry (services.yml)"
        )
        if site:
            p.add_argument(
                "--site",
                help="site model: one poll-nut source per UPS it monitors by nut "
                "(render/serve default: --guests-site)",
            )
            p.add_argument(
                "--site-guests",
                metavar="DIR",
                help="guest directory: what each UPS feeds (render/serve default: --guests)",
            )
        if views:
            p.add_argument("--views", default=DEFAULT_VIEWS, help="views.yml (shell and menu)")
        if state:
            p.add_argument("--state", default=DEFAULT_STATE, help="the hub's state file")

    p = sub.add_parser("sources", help="list every registered status source (the menu)")
    common(p)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("catalog", help="generate or check docs/status/sources.md")
    p.add_argument("action", choices=["generate", "check"])
    p.add_argument("--out", default=str(catalog.PAGE))
    p.add_argument(
        "--power-lab",
        default=catalog.POWER_LAB,
        metavar="DIR",
        help="a lab (services.yml, site.yml, guests/) whose generated UPS sources the page "
        "also lists ('' for none)",
    )
    common(p, site=False)
    p = sub.add_parser("views", help="check a views.yml against its schema and the registry")
    p.add_argument("action", choices=["check"])
    p.add_argument("file", nargs="?", default=DEFAULT_VIEWS)
    p.add_argument(
        "--preview",
        choices=PREVIEW_TIERS,
        help="also print the document a tier is shown, built from --state (no server): public "
        "is status.json through its release transform, private the whole document",
    )
    p.add_argument(
        "--require-messages",
        action="store_true",
        help="fail when the views name no message categories (a hub that sends by category)",
    )
    p.add_argument(
        "--require-security",
        action="store_true",
        help="fail when a source of alerts does not say security: true or false (a hub with "
        "--item-store)",
    )
    common(p, state=True)
    p = sub.add_parser("collect", help="one collection pass over the due sources")
    common(p, state=True)
    p.add_argument(
        "--hud-history",
        metavar="FILE",
        help="keep the value history the HUD's trend lines and normal ranges read (SQLite; "
        "written here, read by serve --hud-history)",
    )
    p.add_argument("--root", default=".", help="what poll-file targets are relative to")
    p.add_argument("--all", action="store_true", help="every polled source, due or not")
    p.add_argument(
        "--source", action="append", help="only this source (repeatable; implies due or not)"
    )
    p.add_argument(
        "--allow-plaintext-source",
        action="append",
        default=[],
        metavar="ID",
        help="let this source send its credential over plain http to a non-loopback host "
        "(repeatable): the site's opt-in for a row it cannot edit, until the poll goes through "
        "an https endpoint (HNX_ENDPOINT_<CAPABILITY>)",
    )
    p.add_argument("--notify-topic", help="page transitions through the registry's notify service")
    p.add_argument(
        "--notify-ceiling",
        type=ceiling_arg,
        metavar="LABEL",
        help="the channel's TLP ceiling (ADR-0033), required with a notify topic unless the "
        "registry's notify row declares tlp_ceiling, and refused when it disagrees with the row: "
        "a message labelled above it (one claiming no label is red) is replaced by a "
        "content-free withheld notice; red for a channel only the operators read",
    )
    p.add_argument(
        "--notify-pairs-dir",
        default=os.environ.get("HNX_NOTIFY_PAIRS_DIR"),
        metavar="DIR",
        help="with --notify-topic, write the notify pairs held to DIR/status.json for the module "
        "census (an existing directory; the census reads /var/lib/homelabnext/notify-pairs)",
    )
    p.add_argument("--views", help="views.yml: with --messages, the categories of the messages")
    p.add_argument(
        "--messages",
        choices=messages.MODES,
        default="off",
        help="messages by category (needs --views): shadow writes what would be sent to "
        "--messages-shadow and sends nothing; on sends through the registry's notify service",
    )
    p.add_argument(
        "--messages-shadow", metavar="FILE", help="the file --messages shadow appends to"
    )
    p.add_argument(
        "--answers",
        metavar="FILE",
        help="with serve's --answers: make FILE (answers.json) anew when what it says changed, so "
        "that it says when a question changed after its answer (needs --person-store, --registers)",
    )
    p.add_argument("--answers-wait-minutes", type=int, default=10, help="as serve's")
    p.add_argument(
        "--person-store", metavar="FILE", help="the settings persons saved on serve's /settings"
    )
    p.add_argument(
        "--item-store",
        action="store_true",
        help="keep each item's episodes and the dismissals in the --person-store file (needs "
        "--views): an ended dismissal is returned here, and a dismissed item sends nothing",
    )
    p.add_argument(
        "--dismissal-retention-days",
        type=int,
        default=30,
        metavar="DAYS",
        help="with --item-store: how long a dismissal that has returned is kept (default 30); "
        "open ones and the log of who did what are not removed",
    )
    p.add_argument(
        "--sender-ledger",
        metavar="FILE",
        help="with --item-store: what 'hnx status sender' sent (read only), so that a dismissal "
        "ends when the agent sent to its item needs the person (needs --broker-socket and "
        "--agent-reports; give what serve is given)",
    )
    p.add_argument(
        "--close-ledger",
        metavar="FILE",
        help="with --messages on: what 'hnx status closer' closed (read only), so that each "
        "close sends one message",
    )
    p.add_argument(
        "--agent-reports",
        metavar="FILE",
        help="with --sender-ledger: the agents config serve reads (its --agents). Only the reports "
        "in its store are read, when an item needs them; no source of reports is collected for it",
    )
    p.add_argument(
        "--broker-socket",
        metavar="PATH",
        help="with --sender-ledger: the broker's socket, asked which requests wait and nothing else",
    )
    p.add_argument(
        "--orchestration-source",
        metavar="FILE",
        help="with --sender-ledger: the orchestration telemetry status source, when serve reads one",
    )
    p.add_argument(
        "--registers",
        help="with --messages or --item-store: the register files serve reads, so that the cards "
        "and their words are the page's own",
    )
    p.add_argument(
        "--guests", help="with --messages or --item-store: the guest directory serve reads, ditto"
    )
    agents_opt(p)
    p = sub.add_parser("render", help="write the static page and status.json")
    common(p, views=True, state=True)
    p.add_argument("--out", required=True)
    p.add_argument("--now", help="RFC 3339 time to render at (default: now)")
    p.add_argument("--docs-base", default="docs")
    p.add_argument(
        "--private-out",
        metavar="DIR",
        help="where to write the generated maps and directory pages: they are withheld from the "
        "public view (no release transform, ADR-0033), so they never go into --out; serve DIR "
        "only behind the trusted front door",
    )
    map_opts(p)
    agents_opt(p)
    p = sub.add_parser("serve", help="serve the page and status.json live (GET only)")
    p.add_argument(
        "--person-store",
        metavar="FILE",
        help="keep each person's message settings here (SQLite) and serve /settings (needs "
        "approvals: in --agents and messages: in --views)",
    )
    p.add_argument(
        "--messages",
        choices=messages.MODES,
        default="off",
        help="what collect does with the messages, so /settings says it",
    )
    p.add_argument(
        "--sender-socket",
        help="the socket of 'hnx status sender': draw the 'Send an agent' button and serve "
        "POST /item/dispatch (needs approvals: in --agents, --views and --sender-ledger)",
    )
    p.add_argument("--sender-ledger", help="the sender's ledger, read to say what was sent")
    p.add_argument(
        "--approvals-form",
        metavar="FILE",
        help="the proposal form's labels (a JSON file): each Approvals card shows what the agent "
        "that filed it said; read once at start, and a file that is missing or not of that shape "
        "is said and the page is served without the form",
    )
    p.add_argument(
        "--closer-socket",
        help="the socket of 'hnx status closer': serve the page 'Close this alert' and POST "
        "/alert/close (needs approvals: in --agents)",
    )
    p.add_argument(
        "--close-ledger",
        metavar="FILE",
        help="the closer's ledger (read only), so an alert closed just now is shown as closed",
    )
    p.add_argument(
        "--answers",
        metavar="FILE",
        help="take answers to the written questions (POST /question/answer), keep them in the "
        "--person-store file and write FILE (answers.json) for the lab (needs --person-store, "
        "--registers and approvals: in --agents)",
    )
    p.add_argument(
        "--answers-wait-minutes",
        type=int,
        default=10,
        help="how long a hard-to-undo answer is not to be picked up (default 10)",
    )
    p.add_argument(
        "--answers-per-question",
        type=_positive_int,
        default=20,
        help="answers one question takes (default 20)",
    )
    p.add_argument(
        "--answers-per-day",
        type=_positive_int,
        default=200,
        help="answers one person may give in 24 hours (default 200)",
    )
    p.add_argument(
        "--answers-late-hours",
        type=_positive_int,
        default=4,
        help="after this an answer nobody picked up says so (default 4)",
    )
    p.add_argument(
        "--answers-hard-without-messages",
        action="store_true",
        help="let a site with its messages off take an option that is hard to undo: the ten "
        "minutes then count from the answer, not from a message",
    )
    p.add_argument(
        "--notify-ceiling",
        type=ceiling_arg,
        metavar="LABEL",
        help="with --answers: the channel's TLP ceiling, as collect takes it; where it would "
        "withhold the message, options that are hard to undo are not taken",
    )
    p.add_argument(
        "--memory-reader-socket",
        help="the socket of the memory reader: serve the read-only page /memory to the approver "
        "group (needs approvals: in --agents)",
    )
    p.add_argument(
        "--memory-pick",
        action="store_true",
        help="tick boxes and buttons on /memory and POST /memory/pick: a press asks the memory "
        "reader for one proposal (needs --memory-reader-socket)",
    )
    p.add_argument(
        "--sender-max-per-hour",
        type=int,
        default=6,
        help="the sender's limit, said before a send (default 6)",
    )
    p.add_argument(
        "--agent-answers",
        help="the folder the record of what a sent agent found (agent-answers.json) is delivered "
        "into: show its answer under the send (docs/status.md, 'Send an agent')",
    )
    p.add_argument(
        "--item-store",
        action="store_true",
        help="Dismiss and Undo, kept in the --person-store file (needs approvals: in --agents "
        "and a hud: block in --views)",
    )
    common(p, views=True, state=True)
    remote_opts(p, 8099)
    p.add_argument(
        "--hud-history",
        metavar="FILE",
        help="the value history the collector keeps (collect --hud-history): the HUD's trend "
        "lines and normal ranges; read only, absent means no history",
    )
    p.add_argument("--tls-cert", metavar="FILE", help="serve TLS: the server certificate (PEM)")
    p.add_argument("--tls-key", metavar="FILE", help="the server certificate's key (PEM)")
    p.add_argument(
        "--client-ca",
        metavar="FILE",
        help="the CA bundle a client certificate must chain to (required with TLS: a peer "
        "without one is refused in the handshake)",
    )
    p.add_argument(
        "--client-name",
        action="append",
        default=[],
        metavar="NAME[@ADDRESS,...]",
        help="pin the client certificate's name (DNS subjectAltName, else CN; repeatable): the "
        "edge's; default: any certificate the CA signed.  NAME@ADDRESS[,ADDRESS...] accepts the "
        "name only from those source addresses (the hooks' own certificate: the hub's address)",
    )
    p.add_argument(
        "--plain-http",
        action="store_true",
        help="serve plain HTTP off loopback (tests, lab-in-a-box): trust is the source address alone",
    )
    p.add_argument(
        "--max-per-client",
        type=_positive_int,
        default=None,
        help="connections one client address may hold at once (default: no cap; set it when "
        "clients connect directly, not through the edge, where every request has the edge's address)",
    )
    p.add_argument("--docs-base", default="docs")
    p.add_argument("--strategy", help="a strategy directory: serve its pages (docs/strategy.md)")
    p.add_argument(
        "--projects", help="a projects directory: serve the Projects page (docs/projects.md)"
    )
    p.add_argument(
        "--orchestration-source",
        help="the orchestration telemetry status source (the file 'hnx orchestration "
        "status-source' writes): serve the Orchestration page (docs/orchestration-telemetry.md)",
    )
    p.add_argument(
        "--orchestration",
        help="DEPRECATED, goes after one release: the telemetry store itself; use "
        "--orchestration-source",
    )
    p.add_argument(
        "--registers",
        help="a directory of register files (kanban.yml, lessons.yml, runbooks.yml, "
        "invariants.yml, invariants.results.json, meta.json): serve the Kanban, Lessons, "
        "Runbooks and Invariants pages (docs/status.md, section 'Register pages')",
    )
    p.add_argument(
        "--briefs",
        help="the folder `hnx brief write` keeps its dated documents in: serve the daily brief "
        "page and its archive (docs/status.md, section 'Daily brief page')",
    )
    p.add_argument(
        "--applies",
        help="the folder the deploy machine's applies.jsonl and applies.unchanged.jsonl are "
        "delivered into: serve the What changed page (docs/status.md, section 'What changed page')",
    )
    p.add_argument(
        "--approved",
        help="the folder the builder's approved-items.json is delivered into: serve the page of "
        "approved items that wait (docs/status.md, section 'Approved, not done yet page')",
    )
    p.add_argument(
        "--fleet-record",
        help="the folder fleet-record.json is delivered into: serve the page of who works on what "
        "(docs/status.md, section 'Who works on what page')",
    )
    p.add_argument(
        "--agent-runs",
        help="the run file the agent-ops collector writes: serve the signed-in Agent runs pages "
        "(docs/status.md, section 'Agent runs page')",
    )
    p.add_argument(
        "--lab-map",
        help="the site's layout of its machines (schemas/status/lab_map): serve the signed-in Lab "
        "map page (docs/status.md, section 'Lab map page')",
    )
    p.add_argument(
        "--lab-map-start",
        action="store_true",
        help="with --lab-map: the signed-in viewer's / shows problem cards, the working agents and "
        "the map; the home page it replaces is at /hud/home",
    )
    p.add_argument(
        "--time-zone",
        type=_clock,
        default="UTC",
        metavar="NAME",
        help="the IANA zone of the times a person reads on the start page and the Lab map page "
        "(records and logs stay UTC)",
    )
    p.add_argument(
        "--file-results",
        help="the folder file-results.json is delivered into: serve the page of files handed to "
        "the malware sandbox (docs/status.md, section 'Files handed in page')",
    )
    p.add_argument(
        "--attack-tests",
        help="the folder attack-tests.json is delivered into: serve the page of the results of the "
        "site's own harmless attack tests (docs/status.md, section 'Attack tests page')",
    )
    map_opts(p)
    agents_opt(p)
    p.add_argument(
        "--memory-passes",
        help="with --agents: the directory `hnx agent run report --passes-dir` writes; the agent "
        "page shows each profile's last memory pass to a signed-in person",
    )
    sub.add_parser(
        "rfi-feed",
        help="export a vault snapshot's open tasks and approved items as the RFI feed file the "
        "Kanban page reads (`hnx status rfi-feed --help`)",
        add_help=False,
    )
    sub.add_parser(
        "close-check",
        help="every change the case store shows under the closing account has its alert.close in "
        "the broker's audit (`hnx status close-check --help`)",
        add_help=False,
    )
    p = sub.add_parser(
        "probe-tls",
        help="check the hub's TLS listener: refused without a client certificate (the role's "
        "health and readiness hooks), 200 with one",
    )
    p.add_argument("--address", required=True, help="the hub's bind address")
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--host-header", required=True, help="the Host the hub allows")
    p.add_argument(
        "--server-cert",
        required=True,
        metavar="FILE",
        help="the hub's own certificate: the probe's one trust anchor (it reaches that hub only)",
    )
    p.add_argument(
        "--server-name", required=True, help="a name the hub's certificate must hold (the edge's)"
    )
    p.add_argument("--client-cert", metavar="FILE", help="the probe's own client certificate")
    p.add_argument("--client-key", metavar="FILE", help="its key")
    p = sub.add_parser("ingest", help="the agent-activity push listener (POST only)")
    common(p)
    remote_opts(p, 8098)
    agents_opt(p, required=True)
    p.add_argument(
        "--plain-http",
        action="store_true",
        help="serve plain HTTP off loopback: sender tokens and the unscreened detail tier cross "
        "the network in clear (refused otherwise; prefer --tls-cert/--tls-key/--client-ca, or "
        "loopback behind a TLS proxy)",
    )
    p.add_argument("--tls-cert", metavar="FILE", help="serve TLS: the server certificate (PEM)")
    p.add_argument("--tls-key", metavar="FILE", help="the server certificate's key (PEM)")
    p.add_argument(
        "--client-ca",
        metavar="FILE",
        help="the CA bundle a sender's client certificate must chain to (required with TLS)",
    )
    p.add_argument(
        "--client-name",
        action="append",
        default=[],
        metavar="NAME",
        help="pin a sender certificate's name (repeatable; NAME@ADDRESS[,ADDRESS...] binds it to "
        "source addresses)",
    )
    p.add_argument(
        "--server-tls-only",
        action="store_true",
        help="serve TLS with --tls-cert and --tls-key and ask for no client certificate (every "
        "sender has its own bearer token); not with --client-ca, --client-name or --plain-http",
    )
    p.add_argument(
        "--publish-to",
        metavar="URL",
        help="events forwarder URL: also publish each stored summary as homelabnext.agent.activity",
    )
    p.add_argument(
        "--publish-state", help="the publisher's state file (default: STORE.publish.json)"
    )
    p.add_argument("--publish-source", default="svc:status-hub", help="the events' source")
    from homelabnext.events.publisher import retain_hours

    p.add_argument(
        "--max-per-client",
        type=_positive_int,
        default=None,
        help="connections one client address may hold at once (default 4; behind a proxy, "
        "raise it: every request comes from the proxy)",
    )
    p.add_argument(
        "--publish-retain-hours",
        type=retain_hours,
        default=24.0,
        help="keep sent ids this long for de-duplication (at least the bus's duplicate window)",
    )
    p = sub.add_parser(
        "sender",
        help="send an agent to an item for the hub (a Unix socket only the hub's user is "
        "answered on; docs/status.md, 'Send an agent')",
    )
    common(p, views=True, state=True, site=False)
    p.add_argument("--socket", required=True, help="the socket to listen on")
    p.add_argument("--hub-user", required=True, help="the one user answered (a name or a uid)")
    p.add_argument("--broker-socket", required=True, help="the broker's socket")
    p.add_argument(
        "--ledger", required=True, help="what was sent (a state file, this service's own)"
    )
    p.add_argument(
        "--max-per-hour",
        type=_positive_int,
        default=None,
        help="jobs the hub may send in an hour (default 6)",
    )
    p.add_argument(
        "--hold-s",
        type=_positive_int,
        default=None,
        help="sender: seconds in which a sent item gets no second agent (default 3600)",
    )
    p.add_argument(
        "--action", default=None, help="sender: the broker action (default agent.job.submit)"
    )
    p.add_argument(
        "--answers-shown",
        action="store_true",
        help="sender: tell the agent that the item's page shows what it writes down (set it with "
        "serve's --agent-answers)",
    )
    p = sub.add_parser(
        "closer",
        help="close one security alert with a reason for the hub (a Unix socket only the hub's "
        "user is answered on; docs/status.md, 'Close one alert')",
    )
    common(p, state=True, site=False)
    p.add_argument("--socket", required=True, help="the socket to listen on")
    p.add_argument("--hub-user", required=True, help="the one user answered (a name or a uid)")
    p.add_argument("--broker-socket", required=True, help="the broker's socket")
    p.add_argument(
        "--ledger", required=True, help="what was closed (a state file, this service's own)"
    )
    p.add_argument(
        "--max-per-hour",
        type=_positive_int,
        default=None,
        help="alerts the hub may ask to close in an hour (default 30)",
    )
    p = sub.add_parser(
        "memory-reader",
        help="ask one other machine for a page of memory entries for the hub (a Unix socket only "
        "the hub's user is answered on; docs/status.md, 'The memory reader')",
    )
    p.add_argument("--config", required=True, help="the other machine and the key: a JSON file")
    p.add_argument("--socket", required=True, help="the socket to listen on")
    p.add_argument("--hub-user", required=True, help="the one user answered (a name or a uid)")
    argv = sys.argv[1:] if argv is None else list(argv)
    if (
        argv and argv[0] == "rfi-feed"
    ):  # its own options, no registry: see homelabnext.status.rfi_feed
        from . import rfi_feed

        try:
            return rfi_feed.main(argv[1:], clock=clock)
        except SystemExit as exc:
            return 2 if exc.code else 0
    if argv and argv[0] == "close-check":  # no registry either: see homelabnext.status.close_check
        from . import close_check

        return close_check.main(argv[1:], clock=clock)
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.cmd == "probe-tls":
        return _probe_tls(args)
    if args.cmd == "memory-reader":
        return _memory_reader(args)
    try:
        reg = load(args.registry)
    except RegistryError as exc:
        print(f"hnx status: {exc}", file=sys.stderr)
        return 2
    specs = _drill_specs(reg, sources_from_registry(reg))
    try:
        specs = _power_specs(args, specs)
    except ValueError as exc:
        print(f"hnx status: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "sources":
        rows = [s.describe() for s in specs]
        if args.json:
            print(json.dumps({"sources": rows}, indent=1, sort_keys=True))
        else:
            for r in rows:
                flag = " (reserved)" if r["reserved"] else ""
                print(
                    f"{r['id']:<22} {r['kind']:<15} {r['module']:<14} every {r['interval_s']:g}s, "
                    f"stale after {r['stale_after_s']:g}s{flag}  {r['what']}"
                )
            print(f"{len(rows)} status source(s)")
        return 0
    if args.cmd == "catalog":
        try:
            ups = catalog.power_lab(args.power_lab) if args.power_lab else []
        except (ValueError, RegistryError) as exc:
            print(f"hnx status catalog: --power-lab {args.power_lab}: {exc}", file=sys.stderr)
            return 2
        if args.action == "generate":
            print(f"wrote {catalog.generate(args.out, specs, ups)}")
            return 0
        problems = catalog.check(args.out, specs, ups)
        for line in problems:
            print(line)
        print(f"status catalog: {'FAIL' if problems else 'ok'} ({args.out})")
        return 1 if problems else 0
    if args.cmd == "views":
        try:
            doc = load_views(args.file, reg, specs)
        except ViewsError as exc:
            print(f"hnx status views: {exc}", file=sys.stderr)
            return 2 if isinstance(exc, ViewsUnreadable) else 1
        if args.require_messages and not doc.get("messages"):
            print(f"hnx status views: {args.file} has no messages block", file=sys.stderr)
            return 1
        if args.require_security and (missing := messages.security_problems(doc, specs)):
            for line in missing:
                print(f"hnx status views: {line}", file=sys.stderr)
            return 1
        ok = f"views: ok ({args.file}: {len(doc['menu'])} menu entries)"
        if args.preview is None:
            print(ok)
            return 0
        print(ok, file=sys.stderr)  # stdout is the preview alone
        return _preview(args, reg, specs, doc, clock)
    if args.cmd == "sender":
        return _sender(args, specs, clock)
    if args.cmd == "closer":
        return _closer(args, specs, clock)
    from .agents.config import AgentsConfigError

    try:
        agents_cfg, store = _agents(args, reg, clock)
    except AgentsConfigError as exc:
        print(f"hnx status: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "collect":
        if args.item_store and not (args.person_store and args.views):
            print("hnx status collect: --item-store needs --person-store, --views", file=sys.stderr)
            return 2
        if not 1 <= args.dismissal_retention_days <= 36500:  # further back there is no such date
            print("hnx status collect: --dismissal-retention-days: 1 to 36500", file=sys.stderr)
            return 2
        if args.sender_ledger and not (
            args.item_store and args.broker_socket and args.agent_reports
        ):
            print(
                "hnx status collect: --sender-ledger needs --item-store, --broker-socket, "
                "--agent-reports",
                file=sys.stderr,
            )
            return 2
        if args.messages != "off":
            missing = [
                flag
                for flag, value in (
                    ("--views", args.views),
                    ("--messages-shadow", args.messages_shadow or args.messages == "on"),
                )
                if not value
            ]
            if missing:
                print(
                    f"hnx status collect: --messages {args.messages} needs {', '.join(missing)}",
                    file=sys.stderr,
                )
                return 2
        if args.notify_topic or args.messages != "off":
            from homelabnext.notify.ceiling import channel_ceiling

            try:  # ADR-0033 decision 6: the channel's ceiling, from its row or the flag
                args.notify_ceiling = channel_ceiling(args.notify_ceiling, reg)
            except ValueError as exc:
                print(f"hnx status collect: notifying needs a ceiling: {exc}", file=sys.stderr)
                return 2
        return _collect(args, reg, specs, clock, store)
    if args.cmd == "ingest":
        return _ingest(args, agents_cfg, store, clock)
    site = None
    if store is not None:
        from .agents.pages import AgentSite

        site = AgentSite(
            store,
            front_door=agents_cfg.front_door,
            clock=clock,
            memory_passes=getattr(args, "memory_passes", None),
        )
    try:
        views = load_views(args.views, reg, specs)
    except ViewsError as exc:
        print(f"hnx status: {exc}", file=sys.stderr)
        return 2
    try:
        maps = _map_site(args, reg)
    except ValueError as exc:
        print(f"hnx status {args.cmd}: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "render":
        from .render import write

        at = clock
        if args.now:
            fixed = parse_iso(args.now)
            at = lambda: fixed  # noqa: E731
        doc = _document(args, reg, specs, views, at, site, maps=maps)
        if maps is not None and not args.private_out:
            print(
                "hnx status render: the maps and directory pages are withheld from the public "
                "view (ADR-0033): write them with --private-out DIR, never beside --out",
                file=sys.stderr,
            )
            return 2
        public = Path(args.out).resolve()
        private = Path(args.private_out).resolve() if args.private_out else None
        if private and (private.is_relative_to(public) or public.is_relative_to(private)):
            print(
                "hnx status render: --private-out and --out must each be outside the other",
                file=sys.stderr,
            )
            return 2
        paths = write(args.out, doc, docs_base=args.docs_base)
        if maps is not None:
            paths += maps.write(args.private_out, doc)
        print("wrote " + ", ".join(str(p) for p in paths))
        return 0
    from .serve import LOOPBACK, DocumentMemo, make_server
    from .tls import TLSConfigError, TLSSettings
    from .webapp import AppNames

    try:
        tls = TLSSettings.from_args(args.tls_cert, args.tls_key, args.client_ca, args.client_name)
    except TLSConfigError as exc:
        print(f"hnx status serve: {exc}", file=sys.stderr)
        return 2
    if tls is not None and not tls.client_names:
        print(
            "hnx status serve: no --client-name: any certificate the client CA signed is "
            "admitted (pin the edge's name unless the CA signs nothing else)",
            file=sys.stderr,
        )
    approvals = _approvals_site(agents_cfg, clock, views, getattr(args, "approvals_form", None))
    registers = _registers_site(args, clock)
    names = _names(reg, getattr(args, "guests", None), registers)
    served = approvals is not None
    brief = _brief_site(args, clock)
    hud = _hud_site(
        views,
        specs,
        agents_cfg,
        clock,
        getattr(args, "hud_history", None),
        names,
        details=_hub(args, reg, specs, clock).details,
        opens=_opens(views, reg),
        waiting=approvals.waiting if approvals is not None else None,
        apart=approvals.waiting_apart if approvals is not None else None,
    )
    settings = _settings_site(args, views, approvals, clock)
    if hud is not None:
        hud.messages = settings
    if getattr(args, "item_store", False):
        if hud is None or approvals is None or not args.person_store:
            print(
                "hnx status serve: --item-store: no Dismiss without --person-store, approvals: in "
                "--agents and hud: in --views",
                file=sys.stderr,
            )
        else:
            from .dismiss import DismissSite
            from .hud_store import HudStore

            items = HudStore(args.person_store, clock=clock)
            hud.dismissals = DismissSite(approvals, items, hud, views)
    document = DocumentMemo(
        lambda: _document(args, reg, specs, views, clock, site, approvals=served, maps=maps),
        lambda: _document_inputs(args, store),
        clock,
    )
    try:
        orchestration = _orchestration_site(args, clock)
        sender = _send_site(
            args, specs, views, approvals, orchestration, site, hud and hud.dismissals
        )
        closer = _close_site(args, specs, approvals)
        if hud is not None:
            hud.sender = sender
            hud.closer = closer
        srv = make_server(
            document,
            host=args.bind or LOOPBACK,
            port=args.port,
            allow_remote=args.allow_remote,
            allowed_hosts=args.allowed_host,
            docs_base=args.docs_base,
            agents=site,
            strategy=_strategy_site(args, clock),
            projects=_projects_site(args, clock),
            orchestration=orchestration,
            registers=registers,
            brief=brief,
            changes=_changes_site(args, clock),
            approved=_approved_site(args, clock),
            work=_work_site(args, registers, clock),
            file_results=_file_results_site(args, clock),
            attack_tests=_attack_tests_site(args, clock),
            baselines=_baseline_site(args),
            approvals=approvals,
            settings=settings,
            sender=sender,
            memory=_memory_site(args, approvals),
            answers=_answer_site(args, registers, approvals, clock, views, reg),
            closer=closer,
            maps=maps,
            hud=hud,
            lab_map=_lab_map_site(args, hud, reg, site),
            agent_runs=_agent_runs_site(args, clock),
            app=_app_site(hud, approvals, brief, views, registers),
            app_names=AppNames.of(views),
            tls=tls,
            plain_http=args.plain_http,
            max_per_client=args.max_per_client,
        )
    except (ValueError, OSError) as exc:  # TLSConfigError is a ValueError
        print(f"hnx status serve: {exc}", file=sys.stderr)
        return 2
    host, port = srv.server_address[:2]
    scheme = "https" if tls is not None else "http"
    mtls = " (client certificate required)" if tls is not None else ""
    print(f"status hub (read-only) on {scheme}://{host}:{port}/{mtls}  (Ctrl-C stops)")
    _serve(srv, store)
    return 0


def _probe_tls(args) -> int:
    """``probe-tls``: 0 when the listener behaves (see :func:`homelabnext.status.tls.probe`), 1
    when it does not, 2 for a usage error."""
    from .tls import probe

    if bool(args.client_cert) != bool(args.client_key):
        print("hnx status probe-tls: --client-cert and --client-key go together", file=sys.stderr)
        return 2
    try:
        result = probe(
            args.address,
            args.port,
            host_header=args.host_header,
            server_cert=args.server_cert,
            server_name=args.server_name,
            client_cert=args.client_cert,
            client_key=args.client_key,
        )
    except (OSError, ValueError) as exc:  # an unreadable client certificate or key
        print(f"hnx status probe-tls: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"hnx status probe-tls: {result.outcome}: {result.detail}")
    return 0 if result.ok else 1


def _preview(args, reg, specs, views, clock) -> int:
    """Print what ``args.preview``'s tier is shown of the document built from ``--state``: the
    public tier gets ``status.json`` through its release transform (as ``hnx status serve``
    answers it), the private tier the whole document.  A release that fails exits 1."""
    from .release import ReleaseError
    from .views import dumps, public_status

    doc = _document(args, reg, specs, views, clock)
    if args.preview == "public":
        try:
            doc = public_status(doc, contract=True)
        except ReleaseError as exc:
            print(f"hnx status views: the public release fails: {exc}", file=sys.stderr)
            return 1
    sys.stdout.write(dumps(doc))
    return 0


def _document_inputs(args, store) -> list[str]:
    """The files a served document is built from: the hub's state file and, with ``--agents``,
    the activity store and its write-ahead log (a write or a retention purge changes one)."""
    paths = [str(args.state)]
    if store is not None:
        paths += [str(store.path), f"{store.path}-wal"]
    return paths


def _serve(srv, store) -> None:
    """Serve until interrupted, purging ``store`` past retention on a timer meanwhile (a
    long-running listener must not keep agent activity past ``retention_days`` on disk)."""
    stop = threading.Event()
    if store is not None:
        store.retention_timer(stop)
    try:
        with sigterm_ends_at_once():
            srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        srv.server_close()


def _drill_specs(reg, specs):
    """``specs`` with each ``drill-records`` source told the registry's stateful rows, so that one
    never drilled is shown (:func:`homelabnext.status.mapping.drill_records`)."""
    rows = sorted(r.name for r in reg.rows(*STANDINGS) if r.recovery)
    return [
        dataclasses.replace(s, mapping={**s.mapping, "rows": rows})
        if rows and s.mapping.get("builtin") == "drill-records"
        else s
        for s in specs
    ]


def _power_specs(args, specs):
    """The registry's sources plus one per site UPS monitored by nut (``--site``, else on
    render/serve ``--guests-site``), with what each feeds from ``--site-guests`` (``--guests``)."""
    site = getattr(args, "site", None) or getattr(args, "guests_site", None)
    if site and not any(s.kind == "poll-nut" for s in specs):
        return specs  # no upsd registered: nothing to generate
    if not site:
        if getattr(args, "site_guests", None):
            raise ValueError("--site-guests needs --site")
        return specs
    guests = getattr(args, "site_guests", None)
    if guests is None and not getattr(args, "site", None):
        guests = getattr(args, "guests", None)
    from .power import load as load_power

    return load_power(specs, site, guests)


def _baseline_site(args):
    """The Baselines page for ``--guests DIR --guests-site SITE``, or None."""
    if not getattr(args, "guests", None):
        return None
    if not args.guests_site:
        raise ValueError("--guests needs --guests-site (the site model that defines the zones)")
    from homelabnext.compute.pages import BaselineSite

    return BaselineSite(args.guests, args.guests_site)


def _map_site(args, reg):
    """The generated maps for ``--guests``/``--guests-site``, ``--maps`` and
    ``--invariants-results``, or None when none of them is given."""
    guests, root = getattr(args, "guests", None), getattr(args, "maps", None)
    results = getattr(args, "invariants_results", None)
    if guests and not args.guests_site:
        raise ValueError("--guests needs --guests-site (the site model that defines the zones)")
    if root and not Path(root).is_dir():
        raise ValueError(f"--maps {root}: not a directory")
    if results and not root:
        raise ValueError("--invariants-results needs --maps (the checkout the roadmap reads)")
    roster = getattr(args, "roster", None)
    if roster and not root:
        raise ValueError("--roster needs --maps (the checkout the directory pages read)")
    if roster and not Path(roster).is_file():
        raise ValueError(f"--roster {roster}: not a file")
    mcp_catalog = getattr(args, "mcp_catalog", None)
    if mcp_catalog and not root:
        raise ValueError("--mcp-catalog needs --maps (the checkout the directory pages read)")
    if mcp_catalog and not Path(mcp_catalog).is_dir():
        raise ValueError(f"--mcp-catalog {mcp_catalog}: not a directory")
    lab_file = getattr(args, "guests_registry", None)
    if lab_file and not guests:
        raise ValueError("--guests-registry needs --guests (the guests its services run on)")
    if not guests and not root:
        return None
    from .maps import MapSite

    try:
        lab = load(lab_file) if lab_file else None
    except RegistryError as exc:
        raise ValueError(f"--guests-registry {lab_file}: {exc}") from None
    return MapSite(
        root=root,
        registry=reg,
        guests=guests,
        guests_site=args.guests_site,
        results=results,
        lab_registry=lab,
        roster=roster,
        mcp_catalog=mcp_catalog,
    )


def _strategy_site(args, clock: Callable[[], float]):
    """The strategy pages for ``--strategy DIR``, or None."""
    if not getattr(args, "strategy", None):
        return None
    from homelabnext.strategy.pages import StrategySite

    return StrategySite(args.strategy, clock=clock)


def _orchestration_site(args, clock: Callable[[], float]):
    """The Orchestration page for ``--orchestration-source FILE`` (a status source the telemetry
    store's owner writes), or for the deprecated ``--orchestration DB``, or None.  The hub opens
    no database itself: both are read through :mod:`homelabnext.orchestration.source`.  A path
    that is not an existing source or store is an error at start (``OSError``/``ValueError``,
    exit 2), never a new empty file."""
    from homelabnext.orchestration.source import open_site

    return open_site(
        source=getattr(args, "orchestration_source", None),
        legacy_db=getattr(args, "orchestration", None),
        clock=clock,
        note=lambda text: print(text, file=sys.stderr),
    )


def _brief_site(args, clock: Callable[[], float]):
    """The daily brief pages for ``--briefs DIR``, or None."""
    if not getattr(args, "briefs", None):
        return None
    from .brief import BriefSite

    return BriefSite(args.briefs, clock=clock)


def _changes_site(args, clock: Callable[[], float]):
    """The What changed page for ``--applies DIR``, or None."""
    if not getattr(args, "applies", None):
        return None
    from .changes import ChangesSite

    return ChangesSite(args.applies, clock=clock)


def _approved_site(args, clock: Callable[[], float]):
    """The page of approved items that wait for ``--approved DIR``, or None."""
    if not getattr(args, "approved", None):
        return None
    from .approved import ApprovedSite

    return ApprovedSite(args.approved, clock=clock)


def _work_site(args, registers, clock: Callable[[], float]):
    """The page of who works on what for ``--fleet-record DIR``, or None; the board register,
    when it is served, names its steps."""
    if not getattr(args, "fleet_record", None):
        return None
    from .work_page import WorkSite

    names = registers.step_names if registers is not None else None
    return WorkSite(args.fleet_record, clock=clock, names=names)


def _file_results_site(args, clock: Callable[[], float]):
    """The page of files handed in for ``--file-results DIR``, or None."""
    if not getattr(args, "file_results", None):
        return None
    from .file_results_page import FileResultsSite

    return FileResultsSite(args.file_results, clock=clock)


def _attack_tests_site(args, clock: Callable[[], float]):
    """The page of the attack tests for ``--attack-tests DIR``, or None."""
    if not getattr(args, "attack_tests", None):
        return None
    from .attack_tests_page import AttackTestsSite

    return AttackTestsSite(args.attack_tests, clock=clock, local=args.time_zone)


def _registers_site(args, clock: Callable[[], float]):
    """The register pages for ``--registers DIR``, or None."""
    if not getattr(args, "registers", None):
        return None
    from .registers import RegistersSite

    return RegistersSite(args.registers, clock=clock)


def _projects_site(args, clock: Callable[[], float]):
    """The Projects page for ``--projects DIR`` (linking to ``--strategy DIR``), or None."""
    if not getattr(args, "projects", None):
        return None
    from homelabnext.projects.pages import ProjectsSite

    return ProjectsSite(args.projects, strategy=getattr(args, "strategy", None), clock=clock)


def _record_history(path, hub, clock: Callable[[], float]) -> None:
    """Keep the pass's values for the HUD's trend lines; a store error is a warning, never a
    failed run."""
    from .hud_history import HudHistory

    try:
        HudHistory(path, clock=clock).record(hub.snapshot(clock())["observations"])
    except Exception as exc:
        print(
            f"hnx status collect: --hud-history {path}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )


def _approval_form(path: str | None):
    """The proposal form's labels from ``--approvals-form FILE``, or ``None``.  A file that is
    missing or of another shape is said on one line and the page is served without the form."""
    if not path:
        return None
    from . import approval_form as aform

    try:
        return aform.load(path)
    except (OSError, ValueError) as exc:
        print(f"hnx status serve: --approvals-form {path}: {exc}", file=sys.stderr)
        return None


def _approvals_site(cfg, clock: Callable[[], float], views, form_path: str | None = None):
    """The Approvals page when ``agents.yml`` configures it (and its front door is on), with the
    proposal form's labels when ``--approvals-form`` is given."""
    if cfg is None or cfg.approvals is None or cfg.front_door is None:
        return None
    from .approvals import ApprovalsSite
    from .request_formats import Formats

    return ApprovalsSite.from_settings(
        cfg.approvals, cfg.front_door, clock=clock, formats=Formats.of(views),
        form=_approval_form(form_path),
    )  # fmt: skip


def _settings_site(args, views, approvals, clock: Callable[[], float]):
    """The message settings page, with ``--person-store``; without the Approvals page's door or
    the categories there is none, and that is said."""
    if not args.person_store:
        return None
    if approvals is None or not views.get("messages"):
        print(
            "hnx status serve: --person-store: no /settings without approvals: in --agents and "
            "messages: in --views",
            file=sys.stderr,
        )
        return None
    from .person_store import PersonStore
    from .settings_page import SettingsSite

    store = PersonStore(args.person_store, clock=clock)
    return SettingsSite(approvals, store, views, mode=args.messages)


def _answer_site(args, registers, approvals, clock: Callable[[], float], views=None, reg=None):
    """Answers to the written questions, with ``--answers``; without the Approvals page's door, the
    person store or the registers there are none, and that is said."""
    if not args.answers:
        return None
    if approvals is None or registers is None or not args.person_store:
        print(
            "hnx status serve: --answers: nothing can be answered without --person-store, "
            "--registers and approvals: in --agents",
            file=sys.stderr,
        )
        return None
    # such an option is taken where its message reaches somebody, or on the site's say-so
    told = args.messages == "on" and bool(views and views.get("messages"))
    told = told and _ceiling_admits(args.notify_ceiling, reg)
    hard_ok = told or args.answers_hard_without_messages
    if not hard_ok:
        print(
            "hnx status serve: --answers without messages on and a channel ceiling that admits "
            "them: options that are hard to undo are not taken here",
            file=sys.stderr,
        )
    from .answers import AnswerSite, AnswerStore, Limits

    limits = Limits(
        per_question=args.answers_per_question,
        per_day=args.answers_per_day,
        wait_s=max(0, args.answers_wait_minutes) * 60,
        late_s=args.answers_late_hours * 3600,
    )
    store = AnswerStore(args.person_store, clock=clock)
    site = AnswerSite(
        approvals, registers, store, args.answers, limits=limits, hard_ok=hard_ok, tells=told
    )
    site.start()
    return site


def _ceiling_admits(declared, reg) -> bool:
    """Whether the channel's ceiling lets the message about an answer go as written (it claims no
    label, as the hub's messages do not): else only the withheld notice would arrive."""
    from homelabnext.notify import CeilingSender, Message
    from homelabnext.notify.ceiling import channel_ceiling

    try:
        ceiling = channel_ceiling(declared, reg)
    except ValueError as exc:
        print(f"hnx status serve: --answers: {exc}", file=sys.stderr)
        return False
    return CeilingSender(None, ceiling).admits(Message(key="answer", title="answer", body=""))


def _send_site(args, specs, views, approvals, orchestration, agents, dismissals=None):
    """ "Send an agent", with ``--sender-socket``; without the Approvals page's door or the
    sender's ledger there is none, and that is said."""
    if not args.sender_socket:
        return None
    if approvals is None or not args.sender_ledger:
        print(
            "hnx status serve: --sender-socket: no button without approvals: in --agents and "
            "--sender-ledger",
            file=sys.stderr,
        )
        return None
    from .found import Answers
    from .send_site import SendSite

    return SendSite(
        approvals,
        specs,
        socket=args.sender_socket,
        state=args.state,
        ledger=args.sender_ledger,
        words=(views.get("words") or {}).get("sources") or {},
        views=getattr(args, "views", None),
        max_per_hour=args.sender_max_per_hour,
        jobs=orchestration.store.jobs if orchestration is not None else None,
        sessions=agents.store.sessions if agents is not None else None,
        # with the item store, its episodes name the occurrence a send is for
        episodes=(lambda: dismissals.store.read()[0]) if dismissals is not None else None,
        answers=Answers(args.agent_answers) if args.agent_answers else None,
    )


def _close_site(args, specs, approvals):
    """ "Close this alert", with ``--closer-socket``; without the Approvals page's door there is
    none, and that is said."""
    if not args.closer_socket:
        return None
    if approvals is None:
        print(
            "hnx status serve: --closer-socket: no button without approvals: in --agents",
            file=sys.stderr,
        )
        return None
    from .close_site import CloseSite

    return CloseSite(
        approvals,
        specs,
        socket=args.closer_socket,
        state=args.state,
        ledger=getattr(args, "close_ledger", None),
    )


def _closer(args, specs, clock: Callable[[], float]) -> int:
    from homelabnext.broker.client import BrokerClient

    from .closer import BROKER_TIMEOUT_S, DEFAULT_MAX_PER_HOUR, Closer

    def made():
        return Closer(
            specs,
            state=args.state,
            ledger=args.ledger,
            broker=BrokerClient(args.broker_socket, timeout_s=BROKER_TIMEOUT_S),
            max_per_hour=args.max_per_hour or DEFAULT_MAX_PER_HOUR,
            clock=clock,
        )

    return _service(args, "closer", made)


def _announce_closes(args, views, sender, clock: Callable[[], float]) -> int:
    if not getattr(args, "close_ledger", None):
        return 0
    from .closer import announce

    told = Path(args.state).with_name("alerts-told.json")
    return announce(args.close_ledger, told, views, sender, clock())


def _memory_site(args, approvals):
    """The memory page, with ``--memory-reader-socket``; without the Approvals page's door there is
    none, and that is said."""
    if not args.memory_reader_socket:
        if getattr(args, "memory_pick", False):
            print(
                "hnx status serve: --memory-pick: no picking without --memory-reader-socket",
                file=sys.stderr,
            )
        return None
    if approvals is None:
        print(
            "hnx status serve: --memory-reader-socket: no /memory without approvals: in --agents",
            file=sys.stderr,
        )
        return None
    from .memory_page import MemorySite

    return MemorySite(
        approvals, args.memory_reader_socket, pick=getattr(args, "memory_pick", False)
    )


def _names(reg, guests, registers):
    """The plain names of the signed-in pages: hosts from the registry, guests from ``--guests``,
    criteria from the ``--registers`` page (read per page: the register changes under us)."""
    from .names import Names, guest_names

    return Names(
        guests=guest_names(guests),
        hosts={h.address: h.name for h in reg.hosts.values()},
        criteria=registers.criterion_titles if registers is not None else None,
        broken=registers.criterion_broken if registers is not None else None,
        seats=registers.criterion_seats if registers is not None else None,
    )


def _opens(views, reg) -> dict[str, tuple[str, str]]:
    """Source id to the link that opens its event in the product (``words.sources.*.open``)."""
    from .views import service_href

    out = {}
    for sid, said in ((views.get("words") or {}).get("sources") or {}).items():
        there = said.get("open")
        href = service_href(reg, there) if there else None
        if href:
            out[sid] = (href, there["title"])
    return out


def _hud_site(
    views,
    specs,
    agents_cfg,
    clock: Callable[[], float],
    history_path=None,
    names=None,
    *,
    details=None,
    opens=None,
    waiting=None,
    apart=None,
):
    """The HUD home page when the views file has a ``hud:`` block and a front door is configured
    (the tier at ``/`` is decided by the front door; without one, ``/`` is the public page)."""
    if not views.get("hud") or agents_cfg is None or agents_cfg.front_door is None:
        return None
    from .hud import HudSite

    history = None
    if history_path:
        from .hud_history import HudHistory

        history = HudHistory(history_path, clock=clock)
    return HudSite(
        views,
        specs,
        clock=clock,
        history=history,
        names=names,
        details=details,
        opens=opens,
        waiting=waiting,
        apart=apart,
    )


def _agent_runs_site(args, clock: Callable[[], float]):
    """The Agent runs pages for ``--agent-runs FILE``, or None.  The file is another service's: one
    that is not there or not a run file is said on the page and never keeps the hub from starting."""
    if not getattr(args, "agent_runs", None):
        return None
    from .agent_runs import AgentRunsSite

    return AgentRunsSite(args.agent_runs, clock=clock)


def _clock(name: str) -> LocalClock:
    """``--time-zone``: an unknown name stops the start, it never becomes UTC in silence."""
    try:
        return LocalClock(name)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _lab_map_site(args, hud, reg, agents=None):
    """The lab map page for ``--lab-map FILE``, or None.  It reads what the signed-in home page
    reads, so there is none without that page; a layout that cannot be used is said on the page
    and never stops the hub."""
    if not getattr(args, "lab_map", None):
        return None
    if hud is None:
        print(
            "hnx status serve: --lab-map: no lab map without approvals in --agents' front door "
            "and hud: in --views",
            file=sys.stderr,
        )
        return None
    from .lab_map import LabMapSite
    from .names import guest_names

    guests = guest_names(getattr(args, "guests", None))
    runs = _agent_runs_site(args, hud.clock)
    site = LabMapSite(
        args.lab_map,
        hud,
        reg,
        guests=guests,
        agents=agents,
        runs=runs,
        clock=getattr(args, "time_zone", None),
    )
    if getattr(args, "lab_map_start", False):
        from .start_page import StartPage

        hud.start = StartPage(site)
    return site


def _app_site(hud, approvals, brief, views, registers=None):
    """The phone app's data, for a hub that has the signed-in home page."""
    if hud is None:
        return None
    from .app import AppSite
    from .webapp import AppNames

    return AppSite(
        hud, approvals=approvals, brief=brief, registers=registers, names=AppNames.of(views)
    )


def _positive_int(text: str) -> int:
    """An argparse type: a whole number of at least 1 (0 would silently mean the default)."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"{value} is not at least 1")
    return value


def _service(args, name: str, made: Callable[[], Any]) -> int:
    """Run one of the hub's small services (``made()``) on its socket until it is stopped."""
    import logging
    import pwd

    from homelabnext.broker.server import supported
    from homelabnext.state import StateError

    from .sender import serve

    if not supported():
        print(f"hnx status {name}: needs SO_PEERCRED (Linux)", file=sys.stderr)
        return 2
    try:
        user = args.hub_user
        hub_uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
    except KeyError:
        print(f"hnx status {name}: no such user {args.hub_user!r}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format=f"hnx status {name}: %(message)s")
    service = made()
    try:
        with sigterm_ends_at_once():
            serve(service, args.socket, hub_uid)
    except KeyboardInterrupt:
        pass
    except (OSError, StateError) as exc:
        print(f"hnx status {name}: {exc}", file=sys.stderr)
        return 2
    return 0


def _sender(args, specs, clock: Callable[[], float]) -> int:
    from homelabnext.broker.client import BrokerClient

    from .sender import (
        BROKER_TIMEOUT_S,
        DEFAULT_ACTION,
        DEFAULT_HOLD_S,
        DEFAULT_MAX_PER_HOUR,
        Sender,
    )

    def made():
        return Sender(
            specs,
            state=args.state,
            views=args.views,
            ledger=args.ledger,
            broker=BrokerClient(args.broker_socket, timeout_s=BROKER_TIMEOUT_S),
            max_per_hour=args.max_per_hour or DEFAULT_MAX_PER_HOUR,
            hold_s=args.hold_s or DEFAULT_HOLD_S,
            action=args.action or DEFAULT_ACTION,
            answers_shown=args.answers_shown,
            clock=clock,
        )

    return _service(args, "sender", made)


def _memory_reader(args) -> int:
    import logging
    import pwd

    from homelabnext.broker.server import supported

    from .memory_reader import MemoryReader, load_config, serve

    if not supported():
        print("hnx status memory-reader: needs SO_PEERCRED (Linux)", file=sys.stderr)
        return 2
    try:
        user = args.hub_user
        hub_uid = int(user) if user.isdigit() else pwd.getpwnam(user).pw_uid
    except KeyError:
        print(f"hnx status memory-reader: no such user {args.hub_user!r}", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="hnx status memory-reader: %(message)s")
    try:
        reader = MemoryReader(load_config(args.config))
        with sigterm_ends_at_once():
            serve(reader, args.socket, hub_uid)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        print(f"hnx status memory-reader: {exc}", file=sys.stderr)
        return 2
    return 0


def _ingest(args, cfg, store, clock: Callable[[], float]) -> int:
    from .agents.ingest import make_ingest_server
    from .serve import LOOPBACK

    if cfg.ingest is None or not cfg.ingest.senders:
        print("hnx status ingest: no sender with a resolvable token in --agents", file=sys.stderr)
        return 2
    from .tls import ServerTLSSettings, TLSConfigError, TLSSettings

    try:
        if args.server_tls_only:
            if args.client_ca or args.client_name or args.plain_http:
                raise TLSConfigError(
                    "--server-tls-only takes no --client-ca, --client-name or --plain-http"
                )
            if not (args.tls_cert and args.tls_key):
                raise TLSConfigError("--server-tls-only needs --tls-cert and --tls-key")
            tls = ServerTLSSettings(Path(args.tls_cert), Path(args.tls_key))
        else:
            tls = TLSSettings.from_args(
                args.tls_cert, args.tls_key, args.client_ca, args.client_name
            )
    except TLSConfigError as exc:
        print(f"hnx status ingest: {exc}", file=sys.stderr)
        return 2
    try:
        srv = make_ingest_server(
            store,
            cfg.ingest,
            host=args.bind or LOOPBACK,
            port=args.port,
            allow_remote=args.allow_remote,
            allowed_hosts=args.allowed_host,
            plain_http=args.plain_http,
            tls=tls,
            clock=clock,
            publish=_publisher(args, cfg),
            **({"max_per_client": args.max_per_client} if args.max_per_client is not None else {}),
        )
    except (ValueError, OSError) as exc:
        print(f"hnx status ingest: {exc}", file=sys.stderr)
        return 2
    host, port = srv.server_address[:2]
    scheme = "https" if tls is not None else "http"
    print(
        f"agent-activity ingest on {scheme}://{host}:{port}/ingest/agent-activity  (Ctrl-C stops)"
    )
    _serve(srv, store)
    return 0


def _publisher(args, cfg):
    """The ingest's bus hook for ``--publish-to``, or None.  One send attempt per event inside
    the request (the sender is not kept waiting on retries); what did not go stays pending in
    the state file and is flushed when the listener next starts."""
    if not getattr(args, "publish_to", None):
        return None
    from homelabnext.events.forwarder import HttpForwarder
    from homelabnext.events.publisher import Publisher, RetryPolicy
    from homelabnext.state import StateStore

    from .agents.ingest import bus_publisher

    state = args.publish_state or f"{cfg.store}.publish.json"
    pub = Publisher(
        HttpForwarder(args.publish_to),
        StateStore(state),
        policy=RetryPolicy(max_attempts=1),
        retain_s=getattr(args, "publish_retain_hours", 24.0) * 3600,
    )
    with contextlib.suppress(Exception):  # an unreachable bus never stops the ingest
        pub.flush()
    return bus_publisher(pub, args.publish_source)


def _topic_sender(reg, topic: str):
    """The sender of the hub's own messages, to ``topic`` unless a message names another."""
    from homelabnext.notify import NtfySender
    from homelabnext.registry.resolver import Resolver

    return NtfySender(default_topic=topic, resolver=Resolver(reg))


def _pass_names(args, reg, clock: Callable[[], float]):
    """The plain names of the signed-in pages, made once per pass when first asked for (the guest
    files are parsed for them), so that a message says what its card says."""
    return functools.cache(
        lambda: _names(reg, getattr(args, "guests", None), _registers_site(args, clock))
    )


def _pass_reading(args, reg, specs, hub, names) -> Callable[[], messages.Reading]:
    """The hub read once, when first asked for, and kept for whoever asks after."""
    return functools.cache(
        lambda: messages.Reading(hub, load_views(args.views, reg, specs), None, names())
    )


def _item_facts(args, reg, specs, hub, clock: Callable[[], float], read=None, sends=False):
    """``(store, facts)`` for ``--item-store``: the hub's state read as the pages read it.  With
    ``sends`` also what became of the agents that were sent (:func:`_collect_sent`)."""
    from .dismiss import Facts
    from .hud_store import HudStore

    reading = (read or _pass_reading(args, reg, specs, hub, _pass_names(args, reg, clock)))()
    store = HudStore(args.person_store, clock=clock)
    sent = None
    if sends and args.sender_ledger:
        sent = _collect_sent(args, reg, specs, reading.views, store, clock)
    return store, Facts(reading.views, reading.ctx, sent)


def _collect_sent(args, reg, specs, views, items, clock: Callable[[], float]):
    """What became of the agents that were sent, as the pages judge it (``--sender-ledger``).  Each
    file is opened when an item needs it.  What cannot be read is said once in a pass, and then no
    dismissal ends because of an agent; the rest of the pass goes on."""
    from homelabnext.broker.client import BrokerClient

    from .agents.config import load_config, secret_lookup
    from .approvals import COUNT_TIMEOUT_S
    from .send_site import SendReader

    def sessions(now: float):
        cfg = load_config(args.agent_reports, reg, secret_lookup(secrets_dir=args.secrets_dir))
        return cfg.open_store(clock).sessions(now)

    source = args.orchestration_source
    return SendReader(
        specs,
        state=args.state,
        ledger=args.sender_ledger,
        words=(views.get("words") or {}).get("sources") or {},
        views=getattr(args, "views", None),
        pending=BrokerClient(args.broker_socket, timeout_s=COUNT_TIMEOUT_S).pending,
        jobs=(lambda: _orchestration_site(args, clock).store.jobs()) if source else None,
        sessions=sessions,
        episodes=lambda: items.read()[0],
        log="hnx status collect",
    ).look(clock())


def _sweep_items(args, reg, specs, hub, clock: Callable[[], float], read=None, sends=False) -> int:
    """The item store's part of a collection (:func:`.dismiss.sweep`).  A failure is said and
    makes the run fail; the collection itself goes on."""
    from .dismiss import sweep

    try:
        store, facts = _item_facts(args, reg, specs, hub, clock, read, sends)
        returned = sweep(store, facts, keep_days=args.dismissal_retention_days)
    except Exception as exc:
        print(f"hnx status collect: item store: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if returned:
        print(f"dismissals returned: {returned}")
    return 0


def _messages(
    args,
    reg,
    specs,
    hub,
    clock: Callable[[], float],
    *,
    mute: bool = True,
    read: Callable[[], messages.Reading] | None = None,
) -> int:
    """The messages by category (:mod:`.messages`).  The collection is done and saved already: a
    failure here is said and makes the run fail, and what was not sent is tried again."""
    from homelabnext.notify import CeilingSender, Notifier
    from homelabnext.notify.ceiling import ceiling_from_flag
    from homelabnext.notify.record import record_in

    from .person_store import PersonStore, StoreError

    try:
        views = load_views(args.views, reg, specs)
    except ViewsError as exc:
        print(f"hnx status collect: messages: {exc}", file=sys.stderr)
        return 1
    if not views.get("messages"):
        print(f"hnx status collect: messages: {args.views} has no messages block", file=sys.stderr)
        return 1
    code, people, store = 0, [], None
    if args.person_store:
        store = PersonStore(args.person_store, clock=clock)
        try:
            people = store.people()
        except StoreError as exc:  # what anybody chose is unknown: every kind goes out loud
            print(f"hnx status collect: message settings: {exc}", file=sys.stderr)
            code, store, people = 1, None, [messages.all_loud(views)]
    live = args.messages == "on"
    inner = (
        _topic_sender(reg, messages.topic_of(views, views["messages"]["change_category"]))
        if live
        else messages.ShadowSender(args.messages_shadow, clock)
    )
    sender = CeilingSender(inner, ceiling_from_flag(args.notify_ceiling))
    record = None
    if live and not args.notify_topic:  # else the notifier above records the same pair
        record = record_in(args.notify_pairs_dir, "status")
    notifier = Notifier(
        sender,
        hub.store,
        clock=clock,
        record=record,
        namespace="messages" if live else "messages-shadow",
    )
    word = "sent" if live else "written, not sent"
    read = read or _pass_reading(args, reg, specs, hub, _pass_names(args, reg, clock))
    count = 0
    quiet: set[str] = set()
    # after a failed sweep the episodes are not recorded: what is dismissed is unknown too
    if mute and getattr(args, "item_store", False):
        from .dismiss import muted

        try:
            quiet = muted(*_item_facts(args, reg, specs, hub, clock, read))
        except Exception as exc:  # what is dismissed is unknown: everything is sent
            print(f"hnx status collect: item store: {type(exc).__name__}: {exc}", file=sys.stderr)
            code = 1
    from .answers import AnswerStore, announce

    said = AnswerStore(args.person_store, clock=clock) if args.person_store else None
    # each on its own: a change that cannot be told or marked told never holds back an alert
    for part in (
        # only where it reaches somebody: a shadow line must not mark an answer as told
        lambda: announce(said, views, sender) if said is not None and live else 0,
        # the same: the close is told by the first pass that reaches somebody
        lambda: _announce_closes(args, views, sender, clock) if live else 0,
        lambda: messages.announce(store, views, sender) if store is not None else 0,
        lambda: len(messages.send(hub, views, notifier, people, muted=quiet, read=read())),
    ):
        try:
            count += part()
        except Exception as exc:
            print(f"hnx status collect: messages: {type(exc).__name__}: {exc}", file=sys.stderr)
            code = 1
    print(f"messages by category {word}: {count}")
    return code


def _collect(args, reg, specs, clock: Callable[[], float], store=None) -> int:
    from .agents.config import secret_lookup
    from .collectors import CollectContext, UrllibClient, registry_endpoint
    from .scheduler import Scheduler, due

    hub = _hub(args, reg, specs, clock)
    plain = sorted(set(args.allow_plaintext_source) - {s.id for s in specs})
    if plain:
        print(
            f"hnx status collect: --allow-plaintext-source: unknown source(s) {plain}",
            file=sys.stderr,
        )
        return 2
    ctx = CollectContext(
        clock=clock,
        http=UrllibClient(),
        endpoint=registry_endpoint(reg),
        root=Path(args.root),
        activity=store,
        secret=secret_lookup(secrets_dir=args.secrets_dir),  # a source's auth, by name
        plaintext_sources=frozenset(args.allow_plaintext_source),
    )
    if args.source:
        unknown = sorted(set(args.source) - {s.id for s in specs})
        if unknown:
            print(f"hnx status collect: unknown source(s) {unknown}", file=sys.stderr)
            return 2
        todo = [s for s in specs if s.id in args.source and s.polled]
    elif args.all:
        todo = [s for s in specs if s.polled]
    else:
        todo = due(specs, hub.last_attempts(), clock())
    swept = 0
    names = _pass_names(args, reg, clock)
    if getattr(
        args, "item_store", False
    ):  # before the reads: what aged out while nobody collected is seen too
        swept = _sweep_items(
            args, reg, specs, hub, clock, _pass_reading(args, reg, specs, hub, names)
        )
    results = Scheduler().run(todo, ctx)
    for r in results:
        hub.record(r)
        print(
            f"{r.source:<22} {'ok' if r.ok else 'error'}  {len(r.drafts)} item(s)  {r.error or ''}"
        )
    if getattr(args, "hud_history", None):
        _record_history(args.hud_history, hub, clock)
    if args.notify_topic:
        from homelabnext.notify import CeilingSender, Notifier
        from homelabnext.notify.ceiling import ceiling_from_flag

        sender = CeilingSender(
            _topic_sender(reg, args.notify_topic),
            ceiling_from_flag(getattr(args, "notify_ceiling", None)),
        )
        from homelabnext.notify.record import record_in

        record = record_in(args.notify_pairs_dir, "status")
        notifier = Notifier(sender, hub.store, clock=clock, record=record)
        sent = hub.notify(notifier)
        print(f"notifications sent: {len(sent)}")
    code = 0
    read = _pass_reading(args, reg, specs, hub, names)  # of what was just collected
    if getattr(args, "item_store", False):  # before the messages: they ask what is dismissed now
        # what the agents need is judged against what was just read, so only here
        swept |= _sweep_items(args, reg, specs, hub, clock, read, True)
    running = {"on": "messages", "shadow": "messages-shadow"}.get(args.messages)
    messages.forget_others(hub.store, running)
    if args.messages != "off":
        code = _messages(args, reg, specs, hub, clock, mute=not swept, read=read)
    code |= swept
    if args.answers and args.person_store:
        from .answers import AnswerStore, refresh

        store_ = AnswerStore(args.person_store, clock=clock)
        wait_s = max(0, args.answers_wait_minutes) * 60
        if not refresh(_registers_site(args, clock), store_, args.answers, wait_s=wait_s):
            code |= 1
    print(f"collected {len(results)} source(s) into {args.state}")
    return code
