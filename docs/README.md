---
summary: 'Documentation home: the map of the docs, grouped by choosing a tool, running the systems, and decisions, status and scripts, plus use as an Obsidian vault.'
summary_of: outline:sha256:702487320cdddfa8
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Documentation home

The map of the documentation: start here on GitHub, or open this `docs/` folder as an
[Obsidian](https://obsidian.md) vault and use this page as its home. Every generated page links
both ways, with a relative Markdown link (for GitHub) and a path-qualified `[[folder/page|label]]`
wiki-link (for Obsidian), so the graph view shows how capabilities, systems, decisions and scripts
relate.

The sections, order and grouping below are authored; the description after each link is
generated from that page's front-matter `summary:` (`hnx docs index generate`, checked by
`hnx docs index check` in `make gates` and CI), so the index cannot drift from the pages. To change
a description, change the page's summary. The [ADR log](adr/README.md)'s one-line column is
generated and checked the same way.

## Choosing and integrating a tool

- [Capabilities](capabilities/README.md) ([[capabilities/README|Capabilities]]): <!-- hnx:gen:summary:capabilities/README.md -->Every capability contract: what it is for, how many operations and checks it has, and which adapters and services provide it.<!-- /hnx:gen -->
- [Conformance harness](conformance.md) ([[conformance]]): <!-- hnx:gen:summary:conformance.md -->The conformance harness: one suite per capability run against any target, how mutants prove a suite can fail, adding a suite, and the X-10 exporter.<!-- /hnx:gen -->
- [Swap procedure](swap.md) ([[swap]]): <!-- hnx:gen:summary:swap.md -->The swap kit for replacing a product behind a capability: nine steps, swap record, parity, dual-write, registry flip and promotion, decommission, rehearsal.<!-- /hnx:gen -->
- [Interface index](interfaces.md) ([[interfaces]]): <!-- hnx:gen:summary:interfaces.md -->The interface index: ownership map, package layout and signatures, command line, library surfaces, registry naming, logical ids, schemas and version policy.<!-- /hnx:gen -->

## Running the systems

- [Per-system SOP pages](systems.md) ([[systems]]): <!-- hnx:gen:summary:systems.md -->Per-system SOP pages: one operator page per registry service, how a page is built and generated, the check that keeps them current, and reviews.<!-- /hnx:gen -->
- [Architecture](architecture.md) ([[architecture]]): <!-- hnx:gen:summary:architecture.md -->Thirteen capability layers, the v0 slice, the spine, the swap procedure, the reference environment, Ansible host trust, and what is built versus needs a server.<!-- /hnx:gen -->
- [Build order](build-order.md) ([[build-order]]): <!-- hnx:gen:summary:build-order.md -->The build order: public phases P0-P9 provable in CI with fakes, server phases S1-S10, the v0 slice, experimental and frozen components, reading status.<!-- /hnx:gen -->
- [Network model](network-model.md) ([[network-model]]): <!-- hnx:gen:summary:network-model.md -->The vendor-neutral site model (site.yml): zones, router, switches, firewall intent and DNS policy, validation, rule order and adapters, with the UniFi dry run.<!-- /hnx:gen -->
- [Compute model](compute-model.md) ([[compute-model]]): <!-- hnx:gen:summary:compute-model.md -->The compute model: one vendor-neutral file per guest, its validation, generators for IaC, cloud-init, inventory, firewall and baselines, and applying them.<!-- /hnx:gen -->
- [Role interface](role-interface.md) ([[role-interface]]): <!-- hnx:gen:summary:role-interface.md -->Role interface version 1: argument specs, entry-point hooks, defaults, registry service names, inventory groups, compose_app, linter rules, timers, scaffolds.<!-- /hnx:gen -->
- [Log pipeline](log-pipeline.md) ([[log-pipeline]]): <!-- hnx:gen:summary:log-pipeline.md -->The log-pipeline contract: hnx_runtime from the guest model by the address the collector saw, hnx_tlp from the route's declaration; never the event.<!-- /hnx:gen -->
- [Events](events.md) ([[events]]): <!-- hnx:gen:summary:events.md -->The event seam: what goes on the bus, the envelope, validation, the idempotent publisher, the forwarder contract and intake, consumers, contract tests.<!-- /hnx:gen -->
- [Detection checks](detection-checks.md) ([[detection-checks]]): <!-- hnx:gen:summary:detection-checks.md -->Detection checks and chains: harmless steps on listed or tagged test guests; caught or missed, and what a chain run refuses.<!-- /hnx:gen -->
- [Detections](detections.md) ([[detections]]): <!-- hnx:gen:summary:detections.md -->Detections as Sigma: layout, the Sigma lane on the engine (bindings, awaiting-source, engine fixtures), ATT&CK coverage, known-id snapshots, native rules.<!-- /hnx:gen -->
- [Behavioural novelty](novelty.md) ([[novelty]]): <!-- hnx:gen:summary:novelty.md -->The behavioural novelty analyzer: profiles in a spec, the scoring arithmetic, cold start, TLP labels, the novelty_finding table and corroboration.<!-- /hnx:gen -->
- [Risk scorer](risk.md) ([[risk]]): <!-- hnx:gen:summary:risk.md -->How to read the risk scorer: what a score means, how a host it cannot see is shown, how top, explain and coverage read, and unscored rollout changes.<!-- /hnx:gen -->
- [Daily brief](brief.md) ([[brief]]): <!-- hnx:gen:summary:brief.md -->The daily brief a job writes from the lake, what each section reads, how a rule is read as new or chronic, and how an empty or stale source is named.<!-- /hnx:gen -->
- [relay-watch](relay-watch.md) ([[relay-watch]]): <!-- hnx:gen:summary:relay-watch.md -->The relay-watch job: a device not on the site's list using an overlay network's relays, what a finding does and what it cannot see.<!-- /hnx:gen -->
- [Intel to hunts](hunt.md) ([[hunt]]): <!-- hnx:gen:summary:hunt.md -->Intel to hunts: the hypothesis card of a threat lead (`hnx hunt propose`), the read-only hunt of one card (`hnx hunt run`) and its verdicts.<!-- /hnx:gen -->
- [The retro job](retro.md) ([[retro]]): <!-- hnx:gen:summary:retro.md -->The retro job: sightings, tables, bounds, self-test, commands, the derived feeds (inbound pairs, rare domains) and the retro-hunt module.<!-- /hnx:gen -->
- [GitHub usage check](github-usage.md) ([[github-usage]]): <!-- hnx:gen:summary:github-usage.md -->The GitHub usage check: the soft layer behind the $0 budgets, its three read-only endpoints, its rules, exit codes and what it cannot see.<!-- /hnx:gen -->
- [GitHub audit log](github-audit.md) ([[github-audit]]): <!-- hnx:gen:summary:github-audit.md -->The GitHub audit log into the lake: the endpoint and permission GitHub asks for, the token, the closed list of stored fields, gaps, metrics and roll-out.<!-- /hnx:gen -->
- [Workflows](workflows.md) ([[workflows]]): <!-- hnx:gen:summary:workflows.md -->Workflows as code: the YAML workflow pack, what hnx workflows validate checks, and deploying only pinned digests from passing commits.<!-- /hnx:gen -->
- [StackStorm](stackstorm.md) ([[stackstorm]]): <!-- hnx:gen:summary:stackstorm.md -->StackStorm decides when workflow packs run: ownership, pack mapping, lookup tables, automations, approved requests, CTI schedules and watches, shadow, secrets.<!-- /hnx:gen -->
- [Decisions and models](decide.md) ([[decide]]): <!-- hnx:gen:summary:decide.md -->The decision cascade (floor to a human), its model roles, the ai_answer record of who answered, the grounding check of an answer and the grounded tier.<!-- /hnx:gen -->
- [LLM gateway](llm-gateway.md) ([[llm-gateway]]): <!-- hnx:gen:summary:llm-gateway.md -->The LLM gateway, where a role becomes a backend and model id: generated config, locality, TLP and prompt checks on requests, lab-in-a-box, conformance.<!-- /hnx:gen -->
- [Honeytokens](honeytokens.md) ([[honeytokens]]): <!-- hnx:gen:summary:honeytokens.md -->Honeytokens: decoys planted where agents read and caught on their way out of the lab; how to plant one, what a trip does, how to retire it.<!-- /hnx:gen -->
- [The lab's own gateway](gateway.md) ([[gateway]]): <!-- hnx:gen:summary:gateway.md -->The lab's own LLM gateway, orchestrator/cmd/gateway (ADR-0038, ADR-0026): routes, flags, behaviour, limits, usage records, conformance in CI and cutover.<!-- /hnx:gen -->
- [Model serving](model-serving.md) ([[model-serving]]): <!-- hnx:gen:summary:model-serving.md -->Model serving behind the gateway: one model store, the serving spec, the model_store, vllm_server and open_webui roles, adding a model and GPU notes.<!-- /hnx:gen -->
- [Speech-to-text service](stt-service.md) ([[stt-service]]): <!-- hnx:gen:summary:stt-service.md -->The speech-to-text service PARLEY can use instead of its in-process engine: how to run it, its environment variables, endpoints and limits.<!-- /hnx:gen -->
- [LLM orchestrator](orchestration-controller.md) ([[orchestration-controller]]): <!-- hnx:gen:summary:orchestration-controller.md -->The orchestration controller: adapter, holds, history, gateway calls, optional features, its core in orchestrator/ and the controller binary.<!-- /hnx:gen -->
- [Orchestration telemetry](orchestration-telemetry.md) ([[orchestration-telemetry]]): <!-- hnx:gen:summary:orchestration-telemetry.md -->Orchestration telemetry: job finished event, trace and budget formats, privacy, data flow, turn sources, hub page, export, fleet record, paging, advice.<!-- /hnx:gen -->
- [Code Mode build plan](codemode.md) ([[codemode]]): <!-- hnx:gen:summary:codemode.md -->The Code Mode build plan for ADR-0031: the read-only steps, the runner service, the bubblewrap executor, hardening, later phases and what is built.<!-- /hnx:gen --> Proposed (ADR-0031).
- [Code Mode: the sandbox trial](codemode-sandbox.md) ([[codemode-sandbox]]): <!-- hnx:gen:summary:codemode-sandbox.md -->The sandbox trial of Code Mode (CM-7), with bubblewrap and gVisor measured, what each holds of ADR-0031 decision 5, and why bubblewrap comes first.<!-- /hnx:gen -->
- [Agent profiles](agent.md) ([[agent]]): <!-- hnx:gen:summary:agent.md -->Agent profiles under a policy ceiling, schemas, context packs, session access, keyring, memory, broker contracts and the tool-result envelope.<!-- /hnx:gen -->
- [Broker service](broker.md) ([[broker]]): <!-- hnx:gen:summary:broker.md -->The broker service: allow, deny or needs-approval decisions, lanes, handlers, approvals, Code Mode tokens, the risk gate, running it, MCP tools.<!-- /hnx:gen -->
- [Agent watch](agent-watch.md) ([[agent-watch]]): <!-- hnx:gen:summary:agent-watch.md -->The daily job that turns the broker's refused requests into findings, one a caller, action and day; what it never writes, and refusals made on purpose.<!-- /hnx:gen -->
- [Scope guard](scope.md) ([[scope]]): <!-- hnx:gen:summary:scope.md -->The scope guard writer tools call before writing about a target, so throwaway or scratch targets are skipped: policy as data, resolution then decision.<!-- /hnx:gen -->
- [Customization](customization.md) ([[customization]]): <!-- hnx:gen:summary:customization.md -->Customizations: first-class records of lab or vendor deviations with an owner, reason and review date, their file, links, conflicts, lifecycle and upstreaming.<!-- /hnx:gen -->
- [Decommission audit](decommission.md) ([[decommission]]): <!-- hnx:gen:summary:decommission.md -->The read-only decommission audit: hnx decommission check, its statuses, the planes, adapters and fakes, the snapshot exporter, and a positive control.<!-- /hnx:gen -->
- [Rulesets as code](governance-rulesets.md) ([[governance-rulesets]]): <!-- hnx:gen:summary:governance-rulesets.md -->Rulesets kept in git and hnx governance check --rulesets: the files, what the check compares, its exit codes.<!-- /hnx:gen -->
- [CI capacity](ci-capacity.md) ([[ci-capacity]]): <!-- hnx:gen:summary:ci-capacity.md -->The measured hosted CI ceiling, queue times and job-minutes, and the HNX_TEST_SHARDS budget that follows from them.<!-- /hnx:gen -->

## Decisions, status and scripts

- [Status hub](status.md) ([[status]]): <!-- hnx:gen:summary:status.md -->The status hub, read-only but for a few writes: sources, views, collector, mTLS edge, Approvals, messages, registers, phone app, sending an agent and Dismiss.<!-- /hnx:gen -->
- [Status source catalog](status/sources.md) ([[status/sources|status sources]]): <!-- hnx:gen:summary:status/sources.md -->The status hub menu: every status source a service offers, with its module, kind, interval, stale-after window and what it reports.<!-- /hnx:gen -->
- [Architecture decision log](adr/README.md) ([[adr/README|ADRs]]): <!-- hnx:gen:summary:adr/README.md -->Index of the architecture decision log: how ADRs are numbered and checked, with a one-line entry per decision.<!-- /hnx:gen -->
- [Code we maintain ourselves](in-house.md) ([[in-house]]): <!-- hnx:gen:summary:in-house.md -->The security-relevant code this repository maintains itself, one row each: owner, why, the alternative, its tests and when to decide again.<!-- /hnx:gen -->
- [Threat models](threat-models/README.md) ([[threat-models/README|threat models]]): <!-- hnx:gen:summary:threat-models/README.md -->Threat models, one per component: a 15-minute template (assets, entry points, STRIDE, controls, gaps) and the first two, the command broker and the LLM gateway.<!-- /hnx:gen -->
- [Getting started](getting-started.md) ([[getting-started]]): <!-- hnx:gen:summary:getting-started.md -->Getting started in detail: installing from a checkout or a release wheel, the lab-in-a-box compose environment, and a map of the repository tree.<!-- /hnx:gen -->
- [Setting up with an AI coding agent](ai-assisted-setup.md) ([[ai-assisted-setup]]): <!-- hnx:gen:summary:ai-assisted-setup.md -->Setting the lab up with an AI coding agent: what the agent adapts to your hardware and network, what you still decide, and why every example here is synthetic.<!-- /hnx:gen -->
- [A four-box lab, end to end](four-box-lab.md) ([[four-box-lab]]): <!-- hnx:gen:summary:four-box-lab.md -->A worked four-machine lab (hypervisor, physical sensor, detonation box, secondary DNS) that validates and renders end to end, and how to make it yours.<!-- /hnx:gen -->
- [Public repository and private overlay](private-overlay.md) ([[private-overlay]]): <!-- hnx:gen:summary:private-overlay.md -->The public repo and the private overlay: where data lives, how hnx finds it, encryption, bootstrap, reviews, the pinned commit, deploys and SSH certificates.<!-- /hnx:gen -->
- [Who can get into a machine](who-can-get-in.md) ([[who-can-get-in]]): <!-- hnx:gen:summary:who-can-get-in.md -->Who can sign in to a machine and who is root there, how to switch it on without locking anyone out, and what to do when nothing works any more.<!-- /hnx:gen -->
- [Checklist](checklist.md) ([[checklist]]): <!-- hnx:gen:summary:checklist.md -->The completeness checklist: continuously true properties with runnable observables, in sixteen groups (F to X), each row PUBLIC-NOW or SERVER.<!-- /hnx:gen -->
- [ci-local](ci-local.md) ([[ci-local]]): <!-- hnx:gen:summary:ci-local.md -->tools/ci-local: run the CI jobs your diff selects (tests with time budgets, coverage, key-order, conformance) before a push; one-line verdict.<!-- /hnx:gen -->
- [Dated examples](example-dates.md) ([[example-dates]]): <!-- hnx:gen:summary:example-dates.md -->Every dated example and the day it falls due: CI judges some against the real date, so move the date or work the record in a reviewed change first.<!-- /hnx:gen -->
- [Strategy to task](strategy.md) ([[strategy]]): <!-- hnx:gen:summary:strategy.md -->Strategy to task: the record model, enforced link rules, registers machinery, doctrine policy, measures, RFIs from gaps, graph and hub, real strategy location.<!-- /hnx:gen -->
- [Strategy example index](strategy/README.md) ([[strategy/README|strategy index]]): <!-- hnx:gen:summary:strategy/README.md -->Generated index of the example strategy records: priorities of work, the objective cascade, requirements and RFIs, each shown by its computed number.<!-- /hnx:gen -->
- [Projects](projects.md) ([[projects]]): <!-- hnx:gen:summary:projects.md -->Projects as the sixteenth capability: the model and board rules, the Markdown reference, hub page, events, links to strategy records, the OpenProject adapter.<!-- /hnx:gen -->
- [Registers](registers.md) ([[registers]]): <!-- hnx:gen:summary:registers.md -->The registers of lessons, runbooks and invariants: uids, one file per record, the record format, links, events, status changes and lessons as backlog.<!-- /hnx:gen -->
- [Script catalog](scripts/catalog.md) ([[scripts/catalog|Script catalog]]): <!-- hnx:gen:summary:scripts/catalog.md -->Every script in the tree, read from its hnx-script header: id, path, kind, owner, purpose, triggers, invariant and exit codes.<!-- /hnx:gen -->
- [How the script catalog is kept true](scripts.md) ([[scripts]]): <!-- hnx:gen:summary:scripts.md -->Scripts: what counts as one, the hnx-script header, trigger discovery, the catalog checks, running a check by id and positive controls.<!-- /hnx:gen -->
- [Knowledge graph](graph.md) ([[graph]]): <!-- hnx:gen:summary:graph.md -->The knowledge graph of everything in the repo that names something else: commands, querying, node kinds, edge types and what is not in the graph yet.<!-- /hnx:gen -->
- [MCP server](mcp.md) ([[mcp]]): <!-- hnx:gen:summary:mcp.md -->The read-only stdio MCP server (hnx mcp serve) over this checkout: its tools, documents served in levels, its security model and the broker's tool server.<!-- /hnx:gen -->
- [MCP catalog](mcp-catalog.md) ([[mcp-catalog]]): <!-- hnx:gen:summary:mcp-catalog.md -->The MCP catalog, one record per MCP server: the record, fatal rules, adding a server, instances, rendering client configs, importing a lab and reviews.<!-- /hnx:gen -->
- [MCP vault server: lines, sections, state files](mcp-vault.md) ([[mcp-vault]]): <!-- hnx:gen:summary:mcp-vault.md -->The scoped vault server: line, section and search reads, newest-first lists, verdicts, waiting proposals, loopback, findings, state writes, a record file.<!-- /hnx:gen -->
- [Auto-deciding vault proposals](vault-auto-decide.md) ([[vault-auto-decide]]): <!-- hnx:gen:summary:vault-auto-decide.md -->The auto-decide evaluator: a policy judges one proposal and its verdict; the hard never list, the notes, the backtest, and a trial run that decides nothing.<!-- /hnx:gen -->
- [MCP lake server: per-caller tables](mcp-lake.md) ([[mcp-lake]]): <!-- hnx:gen:summary:mcp-lake.md -->The lake MCP server over HTTP: per-caller table allowlists, what each tool allows, how query is checked, explain, cut-off answers, and the log line per call.<!-- /hnx:gen -->
- [Git-repository MCP server](mcp-repo.md) ([[mcp-repo]]): <!-- hnx:gen:summary:mcp-repo.md -->The read-only git-repository MCP server (hnx repo mcp): per-caller file grants, the six file tools and scope_check, settings, the limits and the checks.<!-- /hnx:gen -->
- [Family-library MCP server](mcp-library.md) ([[mcp-library]]): <!-- hnx:gen:summary:mcp-library.md -->The read-only family-library MCP server (hnx library mcp): one library from a pinned copy, a tool allowlist, settings, what goes through, unit and limits.<!-- /hnx:gen -->
- [Tasking-queue MCP server](mcp-tasking.md) ([[mcp-tasking]]): <!-- hnx:gen:summary:mcp-tasking.md -->The tasking-queue op-outbox MCP server (hnx tasking mcp): snapshot reads, propose tools that only append op records, and the applier contract.<!-- /hnx:gen -->
- [Backup-recoverability MCP server](mcp-backups.md) ([[mcp-backups]]): <!-- hnx:gen:summary:mcp-backups.md -->The read-only backup-recoverability MCP server (hnx backups mcp): verdicts per guest, where recovery points come from, settings and checks.<!-- /hnx:gen -->
- [Recovery and break-glass procedures](recovery.md) ([[recovery]]): <!-- hnx:gen:summary:recovery.md -->Break-glass procedures, encrypted copies, the start order, the UPS shutdown plan, checks of dumps and drills.<!-- /hnx:gen -->
- [Static-analysis results MCP server](mcp-ghidra.md) ([[mcp-ghidra]]): <!-- hnx:gen:summary:mcp-ghidra.md -->The read-only static-analysis results MCP server (hnx ghidra mcp): the six tools, the results files it reads, settings, bounds and checks.<!-- /hnx:gen -->
- [Orchestrator-status MCP server](mcp-orchestration.md) ([[mcp-orchestration]]): <!-- hnx:gen:summary:mcp-orchestration.md -->The read-only orchestrator-status MCP server (hnx orchestration mcp): queue now, running jobs, recent failures; settings and checks.<!-- /hnx:gen -->
- [Feature and provider modules](modules.md) ([[modules]]): <!-- hnx:gen:summary:modules.md -->Draft module manifest for provider, feature and core modules (ADR-0027, accepted): why, words, layout, the manifest, the three kinds and its reference pages.<!-- /hnx:gen --> Draft schemas (ADR-0027, accepted).
  - [Module loader checks](modules/loader.md) ([[modules/loader|module loader checks]]): <!-- hnx:gen:summary:modules/loader.md -->Module manifest reference: every rule the module loader checks over the manifests, the slot registry and a site's selection.<!-- /hnx:gen -->
  - [Loader at deploy time](modules/loader-deploy.md) ([[modules/loader-deploy|loader at deploy time]]): <!-- hnx:gen:summary:modules/loader-deploy.md -->Module manifest reference: the module loader at deploy time, the census of what runs and the notify pairs a notifier records.<!-- /hnx:gen -->
  - [Module apply path](modules/apply.md) ([[modules/apply|module apply path]]): <!-- hnx:gen:summary:modules/apply.md -->Module manifest reference: the apply path, from a checked selection to the per-module inventory groups and the install and check playbooks.<!-- /hnx:gen -->
  - [Module selection](modules/selection.md) ([[modules/selection|module selection]]): <!-- hnx:gen:summary:modules/selection.md -->Module manifest reference: a site's module selection (draft platform/module_selection 1.0): hosts, slots, incumbents, planned slots, bindings and grants.<!-- /hnx:gen -->
  - [Planned core slots](modules/planned.md) ([[modules/planned|planned core slots]]): <!-- hnx:gen:summary:modules/planned.md -->Module manifest reference: planned core slots, the required core slots a staged lab does not serve yet, each a warning with a review date.<!-- /hnx:gen -->
  - [Module registry rows](modules/registry-rows.md) ([[modules/registry-rows|module registry rows]]): <!-- hnx:gen:summary:modules/registry-rows.md -->Module manifest reference: registry equality, each selected module's service rows checked against the lab registry as the site binds them.<!-- /hnx:gen -->
  - [Slot registry](modules/slots.md) ([[modules/slots|slot registry]]): <!-- hnx:gen:summary:modules/slots.md -->Module manifest reference: the slot registry, requires and prefers, footprints, one-owner interfaces and the interchange formats of the SOC bundle.<!-- /hnx:gen -->
  - [Module contributions](modules/contributes.md) ([[modules/contributes|module contributions]]): <!-- hnx:gen:summary:modules/contributes.md -->Module manifest reference: what a module contributes and who approves it, the trust tiers selection grants, names bound to the module, agents.<!-- /hnx:gen -->
  - [Module data and lifecycle](modules/data.md) ([[modules/data|module data and lifecycle]]): <!-- hnx:gen:summary:modules/data.md -->Module manifest reference: the data block and lifecycle safety (export, import, retention), and how config, credentials and identifiers are declared.<!-- /hnx:gen -->
  - [Module egress](modules/egress.md) ([[modules/egress|module egress]]): <!-- hnx:gen:summary:modules/egress.md -->Module egress reference: declared egress as network policy, the publishing gate, ADR-0033 egress points and the prompt check before a cloud call.<!-- /hnx:gen -->
  - [Module TLP labels](modules/tlp.md) ([[modules/tlp|module TLP labels]]): <!-- hnx:gen:summary:modules/tlp.md -->Module manifest reference: TLP labels on data, ceilings of model roles, requests, agent profiles and MCP servers, and where an export may be kept.<!-- /hnx:gen -->
  - [Network scope](modules/network-scope.md) ([[modules/network-scope|network scope]]): <!-- hnx:gen:summary:modules/network-scope.md -->Module manifest reference: the site's network scope, its parts, the strict reader and how module egress and references are judged against it.<!-- /hnx:gen -->
  - [Module supply chain](modules/supply-chain.md) ([[modules/supply-chain|module supply chain]]): <!-- hnx:gen:summary:modules/supply-chain.md -->Module manifest reference: placement and isolation of module code, the supply chain of fetched modules (lock, digest, review), and a provider's listed patches.<!-- /hnx:gen -->
  - [Module swap flow](modules/swap-flow.md) ([[modules/swap-flow|module swap flow]]): <!-- hnx:gen:summary:modules/swap-flow.md -->Module manifest reference: how a module swap works end to end, the draft swap record 1.2, its evidence and the overlay's gate.<!-- /hnx:gen -->
  - [Module removal](modules/remove.md) ([[modules/remove|module removal]]): <!-- hnx:gen:summary:modules/remove.md -->Module manifest reference: hnx modules remove, its steps, its record file, approvals and when a removal counts as finished.<!-- /hnx:gen -->
  - [Module replacement](modules/replace.md) ([[modules/replace|module replacement]]): <!-- hnx:gen:summary:modules/replace.md -->Module manifest reference: hnx modules replace, all nine steps, the files it keeps, the evidence it reads and where it stops.<!-- /hnx:gen -->
  - [Product-name lint](modules/name-lint.md) ([[modules/name-lint|product-name lint]]): <!-- hnx:gen:summary:modules/name-lint.md -->Module manifest reference: the product-name lint (rule 1), its vocabulary, allowlist and shrinking baseline.<!-- /hnx:gen -->
  - [Module census](modules/census.md) ([[modules/census|module census]]): <!-- hnx:gen:summary:modules/census.md -->Module manifest reference: what the census gathers from hosts (agents, MCP servers, lake tables, service rows, volumes) and why other kinds are not gathered.<!-- /hnx:gen -->
  - [Module census, labelled objects](modules/census-labelled.md): <!-- hnx:gen:summary:modules/census-labelled.md -->Module census, labelled objects: which readers list SSO clients, DNS records, firewall rules and secret names, what turns each on and which identity it uses.<!-- /hnx:gen -->
  - [Module follow-ups](modules/follow-ups.md) ([[modules/follow-ups|module follow-ups]]): <!-- hnx:gen:summary:modules/follow-ups.md -->Module manifest reference: prerequisite record changes, the migration path, per-slot contract follow-ups, each follow-up's status, follow-up ADRs, open items.<!-- /hnx:gen -->
- [Glossary](glossary.md) ([[glossary]]): <!-- hnx:gen:summary:glossary.md -->Glossary of the project's terms, such as capability, seam, contract, fake and conformance, each defined in a short entry.<!-- /hnx:gen -->
- [Terms and scope](terms.md) ([[terms]]): <!-- hnx:gen:summary:terms.md -->What the project's words mean and its scope: our activity and how we use threat vocabulary, shared by every agent and reader.<!-- /hnx:gen -->

## Opening `docs/` as an Obsidian vault

1. In Obsidian choose **Open folder as vault** and pick this `docs/` directory (not the repository
   root: the links are written relative to `docs/`).
2. Open this page and pin it, or set it as the vault's home note.
3. Open **Graph view**. Capability pages link to the systems that provide them, systems link to
   their capability, their upstreams and their dependants.

Obsidian keeps its settings in `docs/.obsidian/`; that folder is ignored by git and never
committed. Links to source files (`../conformance/...`) leave the vault and only resolve on GitHub.

The generated pages, and the generated facts inside authored pages (`fact:NAME` spans, the same
comment markers as the systems pages: the capability names and counts, the tool classes, every
schema's version; `hnx docs facts generate` rewrites them), are checked in `make check` and CI:

```
hnx docs capabilities check                                # docs/capabilities/ is current
hnx docs systems check examples/services.yml docs/systems  # docs/systems/ matches the registry
hnx docs index check docs/README.md docs/adr/README.md    # index and ADR log descriptions match page summaries
hnx docs facts check                                       # capability names, tool classes, schema versions in pages
hnx scripts catalog --check                                # docs/scripts/catalog.* is current
hnx graph check                                            # no dangling edge or duplicate id
```
