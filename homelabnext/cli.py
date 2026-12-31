# SPDX-License-Identifier: Apache-2.0
"""``hnx``: the single console entry point.

This module only dispatches.  Each subcommand lives in the package that owns it and keeps its
own ``main(argv) -> int``; they are imported lazily so ``hnx --help`` works with the core
install and a missing optional dependency only affects the subcommand that needs it.

New subcommands register themselves by adding one row to ``COMMANDS``.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from collections.abc import Callable, Sequence

Main = Callable[[list[str]], int]


def _registry(argv: list[str]) -> int:
    from homelabnext.registry.cli import main

    return main(argv)


def _new(argv: list[str]) -> int:
    from homelabnext.scaffold import main

    return main(["new", *argv])


def _detections(argv: list[str]) -> int:
    from homelabnext.detections.cli import main

    return main(argv)


def _registers(argv: list[str]) -> int:
    from homelabnext.registers.__main__ import main

    return main(argv)


def _invariants(argv: list[str]) -> int:
    try:
        from homelabnext.invariants.__main__ import main
    except Exception as exc:  # never 1: a unit reads that as "ran, a criterion is red"
        print(f"hnx invariants: could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 100

    return main(argv)


def _lab(argv: list[str]) -> int:
    from homelabnext.lab.gate import main

    return main(argv, via_group=True)


def _ids(argv: list[str]) -> int:
    from homelabnext.registers.idcli import main

    return main(argv)


def _site(argv: list[str]) -> int:
    from homelabnext.network.cli import main

    return main(argv)


def _guests(argv: list[str]) -> int:
    from homelabnext.compute.cli import main

    return main(argv)


def _schema_check(argv: list[str]) -> int:
    from homelabnext import paths

    try:
        path = paths.checkout_tool("schema_check.py", feature="hnx schema-check")
    except paths.NotACheckout as exc:
        print(exc, file=sys.stderr)
        return 2
    spec = importlib.util.spec_from_file_location("hnx_schema_check", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod.main(argv)


GEN_USAGE = """usage: hnx gen {registry,check,fleet-units,gateway,agent-units,list} ...

  registry REGISTRY OUT_DIR [--only NAME]   render every generator from a service registry
  check REGISTRY OUT_DIR [--only NAME]      fail on drift between the registry and OUT_DIR
  fleet-units SPEC OUT_DIR                  render systemd units from a fleet_units spec
  gateway render SPEC OUT_DIR [--check]     LLM gateway config from the model-role table
  gateway homes --roles ROLES HOME...       no HERMES_HOME names an IP or an engine model id
  agent-units --config CFG --out DIR [--check]
                                            the unit launcher's templates, grants files and
                                            polkit rule, rendered by the controller
  list                                      list generator names
"""


def _gen(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(GEN_USAGE, end="")
        return 0 if argv else 2
    sub, rest = argv[0], argv[1:]
    if sub == "registry":
        return _registry(["generate", *rest])
    if sub == "check":
        return _registry(["check", *rest])
    if sub == "list":
        return _registry(["list-generators"])
    if sub == "fleet-units":
        from homelabnext.generators.fleet_units import main

        return main(rest)
    if sub == "gateway":
        from homelabnext.generators.llm_gateway import main as gateway_main

        return gateway_main(rest)
    if sub == "agent-units":
        from homelabnext.generators.agent_units import main as agent_units_main

        return agent_units_main(rest)
    print(f"hnx gen: unknown generator command {sub!r}\n{GEN_USAGE}", file=sys.stderr, end="")
    return 2


# name -> (one-line help, handler).  Order is the order shown in --help.
COMMANDS: dict[str, tuple[str, Main]] = {
    "registry": (
        "the service registry: validate|resolve|bindings|consumers|standing|generate|check|list-generators",
        _registry,
    ),
    "new": ("scaffold a component: hnx new role|capability|detection|schema NAME", _new),
    "gen": ("run generators: registry|check|fleet-units|gateway|agent-units|list", _gen),
    "detections": (
        "detections-as-code: lint|run|map|coverage|lint-ids|compile|validate-techniques|fixtures",
        _detections,
    ),
    "registers": (
        "lessons/runbooks/invariants: build pages, split|join record files, links blocks, review, "
        "summaries lint, events (migrate|add), decide transitions, adr (design decisions as data)",
        _registers,
    ),
    "invariants": (
        "run the standing invariants (invariants run), assemble the module criteria register (assemble), render the criterion units (units), run the fixture controls (controls)",
        _invariants,
    ),
    "lab": (
        "the lab's on-demand checks: gate (the post-deploy health gate: the register plus runtime "
        "freshness; exits non-zero on any red or unmeasured check)",
        _lab,
    ),
    "strategy": (
        "strategy to task: check|links|measure|rollup|rfis|decide|index (docs/strategy.md)",
        lambda a: importlib.import_module("homelabnext.strategy.cli").main(a),
    ),
    "projects": (
        "projects, steps and tasks: new|list|show|move|close|link|check|feed|doctor|sync-strategy "
        "(docs/projects.md)",
        lambda a: importlib.import_module("homelabnext.projects.cli").main(a),
    ),
    "records": (
        "record identity (uids, computed numbers): assign-uids (the migration)|numbers|uid; "
        "decide approve|deny|complete (the records movers)",
        lambda a: importlib.import_module("homelabnext.records.cli").main(a),
    ),
    "parley": (
        "PARLEY, a read-only voice agent's typed-question page (ADR-0059): --config FILE [--registry FILE] [--check]",
        lambda a: importlib.import_module("homelabnext.parley.cli").main(a),
    ),
    "orchestration": (
        "orchestration telemetry: consume|ingest|turns|report|export|import|verdict (page on an agent's verdict)|status-source (the status hub's feed) "
        "(docs/orchestration-telemetry.md); fleet-record jobs|fold (who works on what and what is blocked, as one bounded file); "
        "agent-answers runs|record (what an agent found in the runs the status hub sent it on); "
        "mcp (the read-only orchestrator-status MCP server, "
        "docs/mcp-orchestration.md)",
        lambda a: importlib.import_module("homelabnext.orchestration.cli").main(a),
    ),
    "reviews": (
        "the shared review model (records, system pages): digest",
        lambda a: importlib.import_module("homelabnext.reviews").main(a),
    ),
    "ids": (
        "register keys: check-lost|check-dupes|check-uids (records are identified by uids)",
        _ids,
    ),
    "decide": (
        "decision specs and cascade: eval|scan|lint|safety|questions|ask|audit",
        lambda a: importlib.import_module("homelabnext.decide.cli").main(a),
    ),
    "models": (
        "the model store and serving plan: store validate|check|list, serving render|check "
        "(docs/model-serving.md)",
        lambda a: importlib.import_module("homelabnext.models.cli").main(a),
    ),
    "golden": (
        "golden tasks and model pins: run|pins check|pins report|agents run|agents check|"
        "codemode (Code Mode against classic MCP mode, both against the fakes; CM-6)|"
        "canary (the egress canary)",
        lambda a: importlib.import_module("homelabnext.golden.cli").main(a),
    ),
    "evals": (
        "task evals for agents: run|check (ADR-0047 decision 9)",
        lambda a: importlib.import_module("homelabnext.golden.evals_cli").main(a),
    ),
    "site": (
        "the site/network model: validate|plan|render|ir|adapters|review-tier|query (the "
        "first-match verdict for one flow)",
        _site,
    ),
    "guests": (
        "validate/render/plan the guest (compute) model; baselines coverage; backup-members "
        "(the sorted vmid list for one backup policy on one node, for the reconciler)",
        _guests,
    ),
    "schema-check": ("check schemas, examples, negatives and frozen baselines", _schema_check),
    "secrets": (
        "the credentials a lab names: plan (list them) | seed (create the missing ones) | rotate | audit | drill",
        lambda a: importlib.import_module("homelabnext.secretseed.cli").main(a),
    ),
    "swap": (
        "run the swap procedure (plan|start|status|advance|rollback|record)",
        lambda a: importlib.import_module("homelabnext.swap.cli").main(a),
    ),
    "conform": (
        "capability conformance suites: list|run|mutants|report|matrix (provider by contract version)|versions (the lock of each suite's contract versions, who still asks for one, ADR-0041)",
        lambda a: importlib.import_module("homelabnext.conform.cli").main(a),
    ),
    "fleet": (
        "stop every agent run at once, start again, status (ADR-0047 decision 11; the controller only so far)",
        lambda a: importlib.import_module("homelabnext.fleet_stop").main(a),
    ),
    "honeytokens": (
        "decoys planted where agents read: new|digests|key-check|check|collect|lake|drill (ADR-0047 decision 10, docs/honeytokens.md)",
        lambda a: importlib.import_module("homelabnext.honeytokens.cli").main(a),
    ),
    "decommission": (
        "per-guest teardown audit: check|plan NAME, snapshot (live state export) (read-only, all planes)",
        lambda a: importlib.import_module("homelabnext.decommission.cli").main(a),
    ),
    "cutover": (
        "the cutover ledger (ADR-0043): check|render|gate LEDGER_DIR, revocations check, roster check",
        lambda a: importlib.import_module("homelabnext.cutover.cli").main(a),
    ),
    "docs": (
        "generate/check docs: systems (one SOP page per service), capabilities (contract reference), index (docs/README.md descriptions from page summaries), facts (counts, tool classes, schema versions in the pages)",
        lambda a: importlib.import_module("homelabnext.sop.cli").main(a),
    ),
    "agent": (
        "agent profiles, packs, prompts: compile|verify|lint|pack|run|terms|keyring|prompts|injection"
        "|memory (the operator's retraction tools; memory consolidate|index render|block|check)",
        # `agent memory` is the operator's MemoryAdmin, which homelabnext.agent never imports
        # (ADR-0037 decision 12), so it is routed here rather than by the agent CLI (the agent
        # CLI first: the graph reads this command's package from the first import here)
        lambda a: (
            importlib.import_module("homelabnext.agent.cli").main(a)
            if a[:1] != ["memory"]
            else importlib.import_module("homelabnext.agent.memory_index").main(a[2:])
            if a[1:2] == ["index"]
            else importlib.import_module("homelabnext.agent.consolidate").main(a[2:])
            if a[1:2] == ["consolidate"]
            else importlib.import_module("homelabnext.memory_admin.cli").main(a[1:])
        ),
    ),
    "workflows": (
        (
            "workflow packs as code: validate (offline, every pack in git)|run|digest"
            "|st2 (render the pinned packs as a StackStorm pack; run its event bridge)"
        ),
        lambda a: importlib.import_module("homelabnext.workflows.cli").main(a),
    ),
    "pins": (
        "a site's own compose specs: check --root DIR refuses :latest and a missing digest "
        "(docs/private-overlay.md)",
        lambda a: importlib.import_module("homelabnext.pins").main(a),
    ),
    "recovery": (
        (
            "restore drills and the start order: drills check|order "
            "(docs/adr/0042, checklist F-10, F-14, X-07)"
        ),
        lambda a: importlib.import_module("homelabnext.recovery.cli").main(a),
    ),
    "scripts": (
        "script catalog: catalog [--check]|reality|runner-lint|list|run",
        lambda a: importlib.import_module("homelabnext.scripts.cli").main(a),
    ),
    "events": (
        "event seam: deploy-changed (what-changed event, F-15)|flush|requeue|enrich-coverage (T-04)|intake (controller job events to the bus)|health (bus health measurements)",
        lambda a: importlib.import_module("homelabnext.events.cli").main(a),
    ),
    "status": (
        "the status hub: sources (the menu)|catalog|views|collect|render|serve|ingest|probe-tls|rfi-feed|"
        "sender (sends an agent to an item)|memory-reader (asks a machine for memory entries)",
        lambda a: importlib.import_module("homelabnext.status.cli").main(a),
    ),
    "publishing": (
        "the publishing gate (modules/publishing): --config FILE [--mode stage|dry-run|live]; gates the "
        "publishable items, then stages, plans or pushes them",
        lambda a: importlib.import_module("homelabnext.publishing.run").main(a),
    ),
    "graph": (
        "the repository knowledge graph: build|check|related (docs/graph/)",
        lambda a: importlib.import_module("homelabnext.graph.cli").main(a),
    ),
    "mcp": (
        "read-only MCP server over this repository: serve (stdio)|tools|call (docs/mcp.md); the MCP catalog: catalog check|list|classes|render|import (docs/mcp-catalog.md)",
        lambda a: importlib.import_module("homelabnext.mcp.cli").main(a),
    ),
    "broker": (
        "the broker: validate|serve|relay|handler-exec|mcp|actions|call|submit|status|run|cancel|"
        "approve|deny|pending|audit|agents|gate eval|import-proposals|import-vault",
        lambda a: importlib.import_module("homelabnext.broker.cli").main(a),
    ),
    "codemode": (
        "Code Mode (ADR-0031): gen (the per-profile stubs and search index; --check for drift)|"
        "mcp (the codemode_search and codemode_describe tools)|serve (the runner as a service)|execute-client (call a running runner)",
        lambda a: importlib.import_module("homelabnext.codemode.cli").main(a),
    ),
    "modules": (
        "the module loader (ADR-0027): check (every manifest, site, lock and runtime rule)|gather "
        "(the inventory of what runs, from the hosts' census)|catalog-tables (the lake tables a "
        "loopback catalog lists, for the census)|render "
        "(footprint limits, egress policy and the TLP source and lake access files for a site)|"
        "review-tier (each changed manifest's "
        "review tier, and a code owner for every human-approve one)|swap-check (a swap record with "
        "its model evidence read from the base commit)|swap-gate (a role-table change must be "
        "covered by a swap record in the change)|tlp-backfill (the statements that label a lake "
        "table's rows stored before its tlp column)|providers (each selected slot instance's "
        "provider module, version and licence)|patch-build (a provider's listed patches applied "
        "to its hash-verified artifact, each result held to its digest)|remove (take a module out: "
        "the plan, or with --run its export and playbook; it deletes nothing itself)|replace (a "
        "provider replacement, steps 1 to 5: plan, shadow, conformance, migration, comparison)",
        lambda a: importlib.import_module("homelabnext.modules.cli").main(a),
    ),
    "custom": (
        "list|check|plan|register lab/vendor customizations",
        lambda a: importlib.import_module("homelabnext.customization.cli").main(a),
    ),
    "ssh-ca": (
        "SSH user certificates from the secrets store: check (the spec) | render (its configuration "
        "writes: policies, SSH roles, OIDC login roles)",
        lambda a: importlib.import_module("homelabnext.sshca").main(a),
    ),
    "lake": (
        "commands over the lake: source-census (every source against its own cadence, and all "
        "classes dark; pages a newly flagged set only; the source-census module's criteria) | mcp "
        "(the read-only lake MCP server, signed in as its own reader: stdio, or --http for streamable HTTP) | defence-graph "
        "(rebuild the blue exposure, telemetry, rule-coverage and gap tables; the freshness check) | "
        "blue-planner (one case per new threat lead: coverage, a 30-day hunt, a proposal note) | relay-watch "
        "(a device not on the site's list using an overlay network's relays: one finding per source and day)",
        lambda a: importlib.import_module("homelabnext.lake.cli").main(a),
    ),
    "brief": (
        "the daily brief (docs/brief.md): write (read the lake, write the day's dated document) | check (the "
        "settings) | show (one stored brief as text); plain code, no model, sends nothing",
        lambda a: importlib.import_module("homelabnext.brief.cli").main(a),
    ),
    "agent-ops": (
        "agent-run spans in the lake (module agent-ops): collect (one pass) | check (the two "
        "criteria: whole traces, budgets) | validate | ensure-tables",
        lambda a: importlib.import_module("homelabnext.agent_ops.cli").main(a),
    ),
    "agent-watch": (
        "the broker's refused requests as findings (docs/agent-watch.md): run (judge the days not judged yet) | "
        "check (the settings) | show (one day as text); plain code, tells and does nothing else",
        lambda a: importlib.import_module("homelabnext.agent_watch.cli").main(a),
    ),
    "risk": (
        "the risk scorer (docs/risk.md): run (read the lake, prove which hosts can be seen, score, remember) | "
        "backfill (history, a snapshot for every hour with a full window) | top (blind hosts first, then hosts by "
        "score) | explain (the tree behind one score) | coverage (exit 1 when a host is blind) | check (the settings "
        "and the expected list) | export (a consistent copy of the ledger) | restore (into an empty ledger); top, "
        "explain and coverage read the ledger only; pairs (the baseline of which program starts which, per host)",
        lambda a: importlib.import_module("homelabnext.risk.cli").main(a),
    ),
    "metrics": (
        "mcp (the read-only metrics MCP server over streamable HTTP: query, query_range, "
        "list_metrics; the store's address is the settings', never a tool argument; --check asks "
        "the store for vector(1))",
        lambda a: importlib.import_module("homelabnext.metrics_mcp").main(a),
    ),
    "clients": (
        "mcp (the read-only network client-table MCP server over streamable HTTP: list_clients, "
        "check_expected; the controller's address, the API paths and the key file are the "
        "settings'; --check reads the site list and the table)",
        lambda a: importlib.import_module("homelabnext.clients_mcp").main(a),
    ),
    "dns": (
        "mcp (the read-only DNS-resolver statistics MCP server over streamable HTTP: "
        "the resolver's query statistics and its node list; the nodes' addresses and token files are the "
        "settings'; --check reads one LastHour window per node)",
        lambda a: importlib.import_module("homelabnext.dns_mcp").main(a),
    ),
    "vault": (
        "mcp (the scoped notes-vault MCP server over streamable HTTP: read_vault_file, "
        "list_vault_files, write_finding, write_proposal; the caller is the OS user that owns the "
        "connecting socket, read from the kernel's table, and its scope is the settings'; "
        "--check verifies the snapshot and outbox trees) | auto-decide (act: approve what an enforce policy lets through | eval: judge one proposal "
        "and its verdict by a policy | backtest: score that judgement against the operator's "
        "past decisions in a vault, read only | shadow: the trial run, record what would be "
        "decided | report: compare that with what the person decided)",
        lambda a: (
            importlib.import_module("homelabnext.autodecide.cli").main(a[1:])
            if a[:1] == ["auto-decide"]
            else importlib.import_module("homelabnext.notevault_mcp").main(a)
        ),
    ),
    "tasking": (
        "mcp (the tasking-queue op-outbox MCP server over streamable HTTP: queue_list_active and "
        "queue_validate read a snapshot, queue_propose_update and queue_propose_sweep only append "
        "op records to the caller's outbox; the caller is the OS user that owns the connecting "
        "socket; --check verifies the snapshot and outbox trees)",
        lambda a: importlib.import_module("homelabnext.tasking_mcp").main(a),
    ),
    "cases": (
        "mcp (the read-only case-management MCP server over streamable HTTP: alerts, cases, "
        "IOCs, assets, timeline and notes; no write tool; the origin and token file are the "
        "settings'; --check reads one alert); alerts-record (the open alerts as one file for the "
        "status hub, same settings and reads)",
        lambda a: importlib.import_module("homelabnext.cases_mcp").main(a),
    ),
    "backups": (
        "mcp (the read-only backup-recoverability MCP server over streamable HTTP: per-guest "
        "protected/stale/never/unprotected verdicts, failed job runs, backup-server failures; "
        "an unreachable host is no data, never healthy; the hosts' addresses and token files are "
        "the settings'; --check reads every configured host)",
        lambda a: importlib.import_module("homelabnext.backups_mcp").main(a),
    ),
    "repo": (
        "mcp (the read-only git-repository MCP server over streamable HTTP: list_repo_files, "
        "read_repo_file, md_section, md_find, commit_exists, show_file_at_commit on a local "
        "mirror at one ref; the caller is the OS user that owns the connecting socket and its "
        "file grants are the settings'; --check resolves the ref)",
        lambda a: importlib.import_module("homelabnext.repo_mcp").main(a),
    ),
    "library": (
        "mcp (one family library's own stdio MCP server, from a pinned copy, served read-only "
        "over streamable HTTP: only the tools the settings list, their text answers, no variable "
        "of the server's environment; the caller is the OS user that owns the connecting socket; "
        "--check starts the library and lists its tools)",
        lambda a: importlib.import_module("homelabnext.library_mcp").main(a),
    ),
    "facts": (
        "mcp (the read-only agent-fleet facts MCP server over streamable HTTP: schedule_facts, "
        "proposal_scorecard, proposal_duplicates, stale_tasking, board_summary, fleet_record from a vault snapshot, a "
        "repository mirror and the job controller's read API; the caller is the OS user that owns "
        "the connecting socket; --check runs each granted tool once)",
        lambda a: importlib.import_module("homelabnext.facts_mcp").main(a),
    ),
    "ghidra": (
        "mcp (the read-only static-analysis MCP server over streamable HTTP: list_analyses, "
        "get_summary, list_functions, get_decompiled, list_imports, list_strings over the results "
        "the ghidra module's headless post-script wrote; it never runs Ghidra and never returns "
        "file bytes; everything it returns is untrusted content; the caller is the OS user that "
        "owns the connecting socket; --check reads the results directory)",
        lambda a: importlib.import_module("homelabnext.ghidra_mcp").main(a),
    ),
    "logbursts": (
        "cluster a log's error lines in time into bursts, collapse them to distinct message shapes "
        "and say ONGOING (exit 1) or RECOVERED (exit 0); --benign takes a reviewed list",
        lambda a: importlib.import_module("homelabnext.logbursts").main(a),
    ),
    "novelty": (
        "behavioural novelty baselines (ADR-0036, docs/novelty.md): run (score a spec's profiles "
        "for --as-of, write advisory findings)|corroborate (entities flagged by >= 2 sources)",
        lambda a: importlib.import_module("homelabnext.novelty.cli").main(a),
    ),
    "grounding": (
        "grounding check of an AI answer against its evidence: check (every indicator the answer "
        "cites is in the evidence; exit 0 grounded, 10 review, 11 no-claims, 12 error; "
        "docs/decide.md)",
        lambda a: importlib.import_module("homelabnext.grounding").main(a),
    ),
    "prompt-check": (
        "scan: check a prompt on stdin before it leaves for a cloud model; JSON record out; "
        "exit 0 allowed, 3 refused (secrets, deny-list terms, private addresses, raw logs); "
        "exec -- <client> <args>: the guard in front of a cloud client (checks stdin, then "
        "starts the client with the same bytes); observe: record-only door for a caller that "
        "starts its own client (always exit 0, never refuses); refused: list what a record file "
        "says was refused and not released (exit 0 none, 1 some, 2 not measured); held, show, "
        "release, withdraw: the "
        "prompts a caller holds, one released once by a person",
        lambda a: importlib.import_module("homelabnext.prompt_egress_cli").main(a),
    ),
    "hunt": (
        "threat leads to hunts (docs/hunt.md): propose (hypothesis cards from a leads file; reads no lake, stores "
        "nothing); run (hunt one card read-only and print its result; files nothing)",
        lambda a: importlib.import_module("homelabnext.hunt.cli").main(a),
    ),
    "retro": (
        "re-check old events for indicators that arrived later (docs/interfaces.md): sweep (read the "
        "lake read-only for a list of domains, addresses, SHA-256 hashes and URLs; prints, stores nothing); "
        "run (the job: self-test first, then new indicators swept against the history, written to its own namespace); "
        "self-test; check (the settings); status (the last run and the queue); baseline (derived feeds: inbound pairs, "
        "rare domains; off by default)",
        lambda a: importlib.import_module("homelabnext.retro.cli").main(a),
    ),
    "github-usage": (
        "the soft layer behind the $0 GitHub budgets (docs/github-usage.md): check (net charge, "
        "private-repository use against the included amount, budget changes in the audit log; "
        "exit 0 clean or warning, 1 high finding, 2 could not measure)",
        lambda a: importlib.import_module("homelabnext.github_usage").main(a),
    ),
    "drift": (
        "role drift (ADR-0004 decision 5): check (run service playbooks in check mode, write per-role "
        "unchanged/changed/failed; exit 0, 1 changed, 100 not checked)|verdict (the same exits over the "
        "last results, for a lab criterion)",
        lambda a: importlib.import_module("homelabnext.drift.cli").main(a),
    ),
    "range": (
        "range composer (modules/range-composer): plan (check a range manifest and print one row "
        "per member; changes nothing)",
        lambda a: importlib.import_module("homelabnext.range.cli").main(a),
    ),
    "exercise": (
        "the attack-the-lab loop: check-targets (who would pass the target guard), run (one "
        "reviewed chain on range guests), check (one harmless technique on a listed test guest), "
        "report, score (each step of a run, from the lake), rule (a person's verdict), propose "
        "(a telemetry fix or a draft rule for each miss)",
        lambda a: importlib.import_module("homelabnext.exercise.cli").main(a),
    ),
    "governance": (
        "GitHub's settings against git (read-only): check --rulesets (live rulesets against "
        ".github/rulesets/; exit 1 on a difference or a bypass actor, 2 if unmeasurable)",
        lambda a: importlib.import_module("homelabnext.governance.cli").main(a),
    ),
}


def _usage() -> str:
    width = max(len(n) for n in COMMANDS)
    rows = "\n".join(f"  {n:<{width}}  {h}" for n, (h, _) in COMMANDS.items())
    return (
        "usage: hnx [-h] [--version] COMMAND [ARGS...]\n\n"
        "HomelabNext command line. Run `hnx COMMAND --help` for a command's options.\n\n"
        f"commands:\n{rows}\n"
    )


#: top-level packages this project ships: a ModuleNotFoundError naming one is a bug to show
#: with its traceback, not an optional dependency to install
FIRST_PARTY = frozenset({"homelabnext", "conformance"})


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(_usage(), end="")
        return 0 if args else 2
    if args[0] == "--version":
        from homelabnext import __version__

        print(f"hnx {__version__}")
        return 0
    cmd, rest = args[0], args[1:]
    entry = COMMANDS.get(cmd)
    if entry is None:
        print(f"hnx: unknown command {cmd!r}\n\n{_usage()}", file=sys.stderr, end="")
        return 2
    saved_argv0 = sys.argv[0]
    sys.argv[0] = f"hnx {cmd}"  # argparse derives `prog` from argv[0] for modules that set none
    try:
        code = entry[1](rest)
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] in FIRST_PARTY or not exc.name:
            raise  # a module of this project is missing: a packaging bug, never an extra
        print(
            f"hnx {cmd}: missing optional dependency {exc.name!r}; "
            "install the matching extra (see pyproject.toml)",
            file=sys.stderr,
        )
        return 2
    except SystemExit as exc:  # argparse --help / usage errors inside a subcommand
        if isinstance(exc.code, int) or exc.code is None:
            return exc.code or 0
        print(exc.code, file=sys.stderr)
        return 1
    finally:
        sys.argv[0] = saved_argv0
    return int(code or 0)


if __name__ == "__main__":
    sys.exit(main())
