---
summary: Local-model agents audit the lab's own exposure and coverage against each new threat lead or alert and propose detections and fixes through the gate.
summary_of: outline:sha256:5cfbaa9ad1b97c39
build: partly
---
# ADR-0056: Defensive agents adapt the lab's defences by self-audit and self-validation

- **Status:** accepted (2026-12-07, by the operator)
- **Date:** 2026-12-07
- **Amended:** 2026-12-23 by the operator (no failover to Claude; see the amendment under
  decision 12)
- **Related:** ADR-0006 (detections as code), ADR-0022 (the gateway's locality rule), ADR-0030
  (agents act only through the broker), ADR-0033 (TLP; model-role ceilings, decisions 10 and 11),
  ADR-0036 (novelty findings are advisory), ADR-0038 (the lab's own gateway), ADR-0044 (the
  broker carries the vault's lifecycle), ADR-0045 (per-principal credentials), ADR-0047 (traced,
  budgeted runs), ADR-0051 (the runner contract), ADR-0054 (the risk-scored action gate),
  ADR-0055 (Clef decision questions), [LLM gateway](../llm-gateway.md),
  [detections](../detections.md), [broker](../broker.md)

**In plain words.** When a new threat shows up (a fresh CVE in something we run, a poisoned package,
a new lure, a trick aimed at AI agents) or an alert fires, a small team of agents asks three
questions about our own lab: *are we exposed, would we see it, has it already happened?* They answer
from a map of the lab kept in the lake (what is reachable, what is logged, which rules watch it),
search the last 30 days of logs, and draft the fix: a new detection rule with its tests, or a
configuration change. Nothing they draft runs by itself: it becomes a proposal, and risky changes
wait for you through the vault and the action gate. Reading and searching are free. Every model call
goes to our own local models; when every local model is down, the agents wait (amended
2026-12-23). RAPTOR comes back as a code-checking worker on its own VM in the contained research zone.
Self-validation against our own lab targets waits until drills resume.

## Context

**Operator decisions of 2026-12-07** (the PRJ-069 card), fixed requirements for this design:

1. **Threat model.** Commodity and criminal actors: large-scale abuse of newly published CVEs, supply chain
   (malicious packages, poisoned images), infostealers and loaders, ClickFix-style lures,
   ransomware affiliates, and threats to our AI agents (prompt injection through content the agents
   read, malicious MCP servers and models, theft of LLM keys). Not nation states. The realistic
   failures are a firewall mistake or a malware click.
2. **Local first, Claude as failover.** "RAPTOR and all agents should point at local" and "claude is
   the failover". Every agent calls the lab gateway. Claude is a gateway-level fallback only:
   automatic, logged, alerting when sustained. TLP:RED requests never fail over. The Max plan has no
   API key, so the fallback adapter drives the `claude` CLI.
3. **RAPTOR returns as a worker** with defensive commands only (`/sca`, `/oss-forensics`,
   `/understand`, `/validate`, `/patch`), analysis through the local gateway, on its own isolated
   VM. It was dropped from the migration on 2026-11-11 and its old host is not in the new lab.
4. **Agents propose.** Risky changes go through the vault approval flow and the ADR-0054 gate.
   Reads and hunts are free.
5. **No drills or range testing until the full lab is up.** The validation stage is designed here
   and deferred.
6. **Design for agent consumption**: lake tables, ntfy digests, kanban and vault, not dashboards.
7. **Addition, same day:** RAPTOR later also acts as a **self-validation worker**: it checks whether
   our detections and fixes hold against our own lab targets. Lab-owned targets only, after drills
   resume, through the action gate (phase 8, deferred).

**The pattern.** The ARTEX framework (Unit 42's 2026 write-up on AI-driven assessment tooling)
is a planner with workers, a global asset graph plus one exploration graph per task,
approve/deny interception on tool calls, and a recording proxy. We take the *structure* and point it
inward: the asset graph becomes a **defence graph**, the exploration graph a **case graph**, the
interception rules the **ADR-0054 gate**, the recording proxy the **gateway turn records plus the
broker audit**. The write-up's defensive guidance shapes what the agents look for: shrink the
exposed footprint continuously, keep long-lived keys out of reach, detect behaviour rather than
indicators, treat early probing as a precursor, and self-assess our own estate continuously.

**What exists.** The CTI pipeline (nightly actor rotation through Local Deep Research (LDR) on the
local model, a TLP-split LDR library with a public and a private collection, CVE collection), the
detections tree (Sigma with `must_fire`/`must_not_fire` fixtures, ATT&CK coverage generated from
passing fixtures), the service registry in the private overlay, the source census, Velociraptor and
the SIEM as modules, the broker, and the lab's own gateway with two roles: `main-reasoner` (four
local Qwen4 backends in one priority tier) and `fast-classifier` (Clef), both `fallbacks: []`,
`tlp_ceiling: red`, `leaves_lab: false`. A concurrent change adds a **threat-research LDR job**
writing `cti.threat_lead` rows with `matches_our_stack`; this ADR consumes that table and does not
specify its producer (no PR for it was open on 2026-12-07; field names below are the card's and are
reconciled when it lands).

**Two rules this design must respect, not bend.**

- ADR-0033 decision 10: a role that leaves the lab has ceiling `clear`, raisable to `green` only
  with the provider's terms recorded and human approval; **`amber` and above are never granted** to
  it. So the Claude failover can never carry posture, telemetry or case data, which the lab labels
  `amber` or `red`. In practice it covers the public research lane; local-only work queues.
- ADR-0022's locality rule: an agent or local-only role's fallback chain may not change locality,
  and `leaves_lab`/ceiling are computed over the whole chain. A plain `fallbacks: [claude]` would
  make `main-reasoner` itself a `clear` role and refuse every `red` request. Decision 11 below adds
  a distinct, per-request **failover** that the chain computation excludes.

**Lessons that shaped it** (the lab's lessons register): LL-110 and LL-112 (RAPTOR re-derived "is this
endpoint local" at three call sites and tried a cloud provider), LL-641 (a model passed speed tests
and failed the egress canary: speed tests are not safety tests), LL-542 (a logged-out Claude
fallback and a dead backend went unnoticed for two days because timers were green), LL-655 (LDR
reports "completed" when every model call failed), LL-673 (LDR engine scoping is per-user state and
was lost), LL-540 (collection completeness was never measured against ground truth), LL-054 (the
loudest hit in a hunt is usually our own infrastructure), LL-656 and LL-654 (strict failover sent
everything to one card; dead backends unpaged), LL-617 (an overlay merge re-rendered the live
gateway on an unrelated apply), LL-183 (a prompt starting with a dash is parsed as a CLI option),
LL-452, LL-460 and LL-494 (RAPTOR's lake writer reported wrong or duplicated rows).

## Decision

### Goals and non-goals

1. **Goals.** For each new threat lead or alert, within one day (lead) or one hour (alert): decide
   whether the lab is exposed, whether it would be seen, and whether it already happened in the last
   30 days; then propose the missing detection or exposure fix, with evidence. Keep a queryable,
   current defence graph. Run on local models.
2. **Non-goals.** No autonomous change to any live system. No nation-state hunting. No UI. No
   testing against anything but lab-owned targets, and none before drills resume. No new model
   training. Not a replacement for the SIEM's own correlation or for StackStorm's responses: blue
   cases may *propose* a StackStorm response, never run one.

### Components

3. **Defence graph** (the global graph): four lake tables in a `blue` namespace, rebuilt daily by
   deterministic jobs (no model), each row with `snapshot_date`, `source`, `tlp` (default `amber`).

   | table | one row per | key fields |
   |---|---|---|
   | `blue.exposure` | service on an asset | `asset_id`, `service`, `product`, `version`, `cpe`, `port`, `reach` (`internet`, `wan_forwarded`, `cross_vlan`, `vlan_local`, `host_local`), `auth` (`idp`, `own`, `none`), `agent_input` (true when an agent reads content this service serves), `package_ecosystems` |
   | `blue.telemetry_source` | log or sensor source | `source_id`, `asset_id`, `kind` (`siem_agent`, `network_sensor`, `endpoint`, `app_log`, `lake_table`), `decoder`, `last_seen`, `normal_cadence_s`, `status` |
   | `blue.rule_coverage` | detection | `rule_id` (`det:<slug>` or native id), `engine`, `techniques[]`, `needs_source_kind`, `needs_decoder`, `fixtures_pass`, `fires_30d`, `last_fired` |
   | `blue.coverage_gap` (view) | asset x technique | `asset_id`, `technique`, `state` (`covered`, `rule_no_source`, `source_no_rule`, `blind`) |

   Sources: the overlay service registry, firewall/NAT config and the router's port forwards
   (`reach`), package manifests and image digests (`package_ecosystems`, `cpe`), the source census
   (`telemetry_source`), `detections/attack_coverage.json` and the SIEM rule set (`rule_coverage`).
   A row nobody can source is written with `source: unknown`, never omitted: an unknown is a finding.
4. **Case graph** (one per lead or alert): `blue.case` (`case_id`, `trigger_kind` `lead|alert`,
   `trigger_ref`, `state` `open|waiting|closed`, `verdict`, `tlp`, `opened_at`, `closed_at`),
   `blue.case_node` (`case_id`, `node_id`, `kind`: `lead`, `cve`, `package`, `technique`, `asset`,
   `source`, `rule`, `hunt`, `finding`, `proposal`, `test_outcome`; `attrs` JSON; `task_id`) and
   `blue.case_edge` (`src`, `dst`, `rel`: `affects`, `runs_on`, `observed_by`, `covered_by`,
   `hunted_by`, `found`, `proposes`, `tested_by`). Nodes are appended, never edited; a correction is
   a new node with a `supersedes` edge. Verdicts: `not_applicable`, `covered`, `gap_known`
   (a gap with nothing for a person to decide: recorded, no note), `gap_proposed`,
   `suspected_compromise` (pages the operator), `inconclusive` (goes to the digest).
5. **Planner**: a deterministic state machine that owns the case graph, with model calls only at
   named steps. It does not chat with workers and never receives raw untrusted text, only
   schema-validated worker results. One playbook per trigger kind (decisions 14 and 15). Each case
   carries an ADR-0047 trace id and budget: at most 12 worker tasks, 60 model calls and 4 hours of
   wall time per lead case (alert case: 6, 20, 30 minutes). Past the budget the case closes
   `inconclusive`.
6. **Worker contract.** One task in, one result out, JSON, schemas under `schemas/blue/`:

   ```json
   {"schema": "blue.task/1", "task_id": "...", "case_id": "...", "trace_id": "...",
    "worker": "hunt", "verb": "lake_query", "inputs": {"...": "..."},
    "untrusted_refs": ["lake://...", "sha256:..."], "tlp": "amber",
    "allowed_tools": ["lake.query"], "model_roles": ["main-reasoner"],
    "budget": {"model_calls": 6, "tokens": 60000, "wall_s": 900}, "deadline": "..."}
   ```

   ```json
   {"schema": "blue.result/1", "task_id": "...", "status": "ok|no_finding|failed|refused|over_budget",
    "findings": [{"kind": "...", "claim": "...", "confidence": "low|medium|high",
                  "evidence": [{"ref": "lake://...|git://...|velo://...", "excerpt_sha256": "..."}]}],
    "graph_delta": {"nodes": [], "edges": []},
    "proposals": [{"kind": "detection|exposure_fix|hunt_followup|response",
                   "artifact_ref": "...", "risk_hint": {"reversibility": 0, "blast": 0, "sensitivity": 0, "reach": 0}}],
    "model_use": {"calls": 0, "served_by": ["local"], "failed_over": false},
    "tlp_out": "amber", "errors": []}
   ```

   The planner drops any finding without evidence refs and any `status: ok` with zero successful
   model calls where the verb needed one (LL-655). `untrusted_refs` are passed by reference; the
   worker fetches them itself into a delimited data block (decision 17).
7. **Workers.**
   - **research** (LDR + Qwen): background on a lead (affected versions, techniques, published
     detections, vendor fixes). Public-primary runs see only the public collection; a run that needs
     our posture is private-primary (local engines only). Our product list never enters a web query.
   - **code-reach** (RAPTOR, decision 13): does a vulnerable function or a malicious package actually
     reach our code, images or agents' tool chains.
   - **hunt**: read-only lake SQL over 30 days, plus Velociraptor collections from an allowlist of
     read-only artifacts (light collections run freely; heavy ones run and notify, decision D7).
     Results are filtered against the lab's own infrastructure list before
     scoring (LL-054).
   - **detection drafting**: a Sigma rule with `must_fire`, `must_not_fire` and `evasion` fixtures,
     validated by the detections lint and fixture runner before it is proposed; native SIEM rules
     only where Sigma cannot express it.
   - **exposure fix**: an Ansible/overlay diff (firewall rule, port-forward removal, version pin,
     auth requirement), checked by `--check --diff` in a disposable runner, never applied.
8. **Gate.** Reads, hunts from the allowlist and drafting are free. Every `proposal` becomes a
   vault proposal (the broker's lifecycle once ADR-0044 is met, the file vault until then) carrying
   the case id and evidence. Applying one is a broker action scored by ADR-0054; the blue verbs get
   manifest scores in phase 7. Agents cannot merge policy or detection changes, and cannot call any
   Velociraptor artifact that changes a host. Tool calls are interception points: a worker's
   `allowed_tools` are the only broker verbs its credential may call (ADR-0030).
9. **Recording.** Every model call carries the trace id and task id in the gateway's request tag and
   lands in the gateway turn records; every tool call in the broker audit; agent sessions in
   agentmetry; tasks, results and graph deltas in `blue.task` and `blue.result`. Untrusted inputs are
   recorded by hash and lake reference. A case can be replayed from these tables alone.
10. **Outputs for the operator** (decision 6): one ntfy digest a day (cases opened, verdicts, open
    proposals, failovers, gaps by state); an immediate page only for `suspected_compromise` and for
    sustained failover; one kanban card per `gap_proposed` case that needs a decision; nothing else.

### Model routing and failover

11. **Every blue worker, RAPTOR and the planner call the lab gateway** with their own per-principal,
    short-lived keys (ADR-0045) scoped to `main-reasoner` and `fast-classifier`. Classification
    steps (lead relevance, alert triage) are registered Clef questions (ADR-0055); reasoning and
    drafting use `main-reasoner`.
12. **A `claude-failover` role and a per-request failover**, built in phase 4 as an amendment of
    ADR-0022 and ADR-0038 (proposed with that PR, not here):
    - `claude-failover`: kind `chat`, one deployment on a new `claude-cli` adapter protocol,
      `leaves_lab: true`, `tlp_ceiling: clear` (decision D1; raising to `green` later needs the
      provider's terms recorded and operator approval, ADR-0033 decision 10). The CLI runs on a
      small dedicated VM with its own login (decision D2), not on the gateway host.
    - A role gains `failover: {role: claude-failover}`, distinct from `fallbacks`: it is excluded
      from the chain-inclusive `leaves_lab`/ceiling computation, and is tried **per request** only
      when every deployment of the role failed in a failover-eligible way *and* the request's label
      (the higher of the request's own and the key's ceiling) is at or below the failover's ceiling
      *and* the key carries `failover: allowed`. Otherwise the request waits (bounded queue, 15
      minutes) and then fails with a distinct status. `red` and unlabelled requests never fail over.
    - The adapter runs the CLI with no tools, JSON output, the prompt on stdin (LL-183), its own
      login, concurrency 1, an hourly cap, and a daily `clear` canary that fails loudly when the
      login has expired (LL-542).
    - Every failover is a gateway turn record with `failed_over: true`; more than 5 in 3 hours sends
      ntfy, more than 60 minutes of continuous failover pages, and a lab check fails while it lasts
      (decision D3). While failover is sustained, non-urgent research jobs pause.

    *Amendment (2026-12-23, by the operator):* the failover is dropped and is not built. When every
    local model is down, the agents wait. This also ends requirement 2's failover half, phase 4 and
    decisions D1 to D3. Decision D5 falls with it: the CTI pipeline keeps its in-app fallback
    to a hosted model, behind the prompt check of ADR-0061. The text above stays as the design to
    take up again if that is ever wanted.
13. **RAPTOR's model config is proved, not assumed.** Its VM has no route to any cloud model API;
    an attempt fails closed and is logged. Phase 5 tests every RAPTOR model call site (primary, fast
    tier, fallback list: LL-110, LL-112) against the gateway records. Any new local model passes the
    egress canary before a worker uses it (LL-641).

### Data flows

14. **Lead-triggered case.** `cti.threat_lead` row (`matches_our_stack` true, or Clef says
    "plausibly relevant") -> planner opens a case -> deterministic join of the lead's products, CPEs
    and package names against `blue.exposure` (no model) -> `not_applicable` if no asset matches ->
    else coverage check against `blue.coverage_gap` for the lead's techniques -> hunt over 30 days ->
    code-reach if a package or library is named -> draft detection and/or exposure fix -> vault
    proposal -> verdict and digest line.
15. **Alert-triggered case.** SIEM or network-sensor alert -> Clef triage question (benign known
    pattern, own infrastructure, worth a case) -> coalesce by rule and asset (one case per pair per
    24 hours) -> planner opens a case -> enrich from the defence graph (asset exposure, other sources
    on that asset) -> hunt around the alert (same asset +-24 h, same indicator lab-wide 30 d) ->
    verdict; `suspected_compromise` pages and proposes a StackStorm response through the gate;
    a false positive proposes a tuning change with a `must_not_fire` fixture built from the alert.
16. **Order of questions** in both playbooks is fixed: *exposed?* before *seen?* before *happened?*
    A case stops at the first answer that settles it.

### Safety

17. **Untrusted content** is everything a feed, advisory, package, web page, alert payload, LDR
    result or MCP server returns. It reaches a model only inside a delimited data block with an
    instruction that it is data; it never reaches the planner; and the worker that reads it has no
    write verbs. Its output is schema-validated fields, and every proposal it leads to is checked by
    code (the rule compiles and passes fixtures, the diff touches only allowlisted overlay paths).
    URLs found in content are not fetched except through LDR's egress policy. A canary string in
    each worker's context is alerted on if it appears in any outbound request.
18. **Worker isolation.** Each worker runs under its own user and unit (ADR-0051), RAPTOR in its
    own VM; credentials are per worker and short-lived; MCP servers only from the catalog, pinned;
    models only from the model store, pinned by digest.
19. **Egress.** Research: public-primary LDR runs use the public (`clear`) collection and the scoped
    engine list, stored as code and checked, not as per-user LDR state (LL-673); private-primary runs
    use no web engines. RAPTOR's VM: outbound only through a proxy allowlist (package registries,
    vulnerability databases, the source host for `/oss-forensics`), plus the gateway, the lake
    ingest and a read-only code mirror. Hunts: lab-internal only.
20. **Our own posture is `amber`.** Which CVEs and products we run never leaves the lab, never
    enters a web query, and, because it is `amber`, never reaches the Claude failover.

### Capacity

21. **Budget.** Four local backends; LDR costs about 9 s per model call; a lead case is about 10-60
    calls (a research run is most of them), an alert case under 20. Blue work runs at a lower
    request priority than interactive and CTI work. During the CTI window (11:40-14:22 UTC) it may
    hold at most one backend's worth of concurrent calls and starts no new research runs; outside it,
    at most three, always leaving one for alerts and interactive use. Expected load (20 leads a day,
    about a third relevant; alerts capped at 30 cases a day after coalescing, decision D8) is under
    1,500 calls a day, roughly 4 backend-hours. A day over the caps goes to the digest as
    `deferred`, never dropped.

### Phased plan (the PRJ-069 steps)

| phase | what | acceptance test |
|---|---|---|
| 1 | Threat-research LDR job (concurrent change) writes `cti.threat_lead` with `matches_our_stack` | nightly rows for 7 days; `matches_our_stack` computed locally (no product name in any web query, checked in LDR logs); a research with zero successful model calls is recorded failed (LL-655); recall check against KEV and CVSS >= 9 NVD entries for our products (LL-540) |
| 2 | Defence graph v1 | every registry service has an exposure row, every census source a telemetry row, every `det:` rule a coverage row; the gap view answers "internet-reachable assets with no telemetry" in one query; a lab check fails when a table is older than 26 h |
| 3 | Planner v1, lead-triggered, local models only, shadow (proposals land in the vault marked shadow) | replay of three recorded leads (a product we run, one we do not, one malicious package) gives the expected verdicts; every proposal has evidence; zero failovers in the gateway records; a budget overrun closes `inconclusive` |
| 4 | **Dropped 2026-12-23** (decision 12's amendment): `claude-failover` role and per-request failover | in the gateway conformance target (not live): all local deployments down -> a `clear` request is served by the failover and recorded; a `red`, an `amber` and an unlabelled request are queued then refused, never forwarded; the alert fires after the threshold; the canary fails on a logged-out CLI |
| 5 | RAPTOR as a defensive worker on its own VM | a non-allowlisted command is refused; every model call appears in the gateway records as local; a cloud API probe from the VM fails; `/sca` on a pinned fixture repository writes exactly the expected lake rows (LL-452, LL-460, LL-494) |
| 6 | Alert-triggered cases | replay of recorded alerts: coalescing holds, own-infrastructure noise is closed by triage, a seeded true positive opens `suspected_compromise` and pages |
| 7 | Per-action gate rules (ADR-0054) for the blue verbs | each blue verb has a manifest score; the canary shows a blue `exposure_fix` held for approval; live use leaves shadow only after the ADR-0054 shadow period |
| 8 | **Deferred:** self-validation (below) | after drills resume |

22. **Self-validation phase (deferred until drills resume).** RAPTOR also acts as a
    **self-validation worker**: for a case whose proposal was applied, it checks whether the new
    detection fires and the fix holds against **lab-owned targets in the range** only. Scope and
    controls, not procedures: targets come from a range allowlist in the overlay and nothing else;
    every validation task is a broker action scored by ADR-0054 and waits for the operator; it runs
    on the isolated range network with no path to production guests or the internet; each run is
    time-boxed and recorded like any task; results return as `test_outcome` nodes on the case graph
    (`detected`, `missed`, `fix_held`, `fix_failed`), and a `missed` reopens the case. Validation
    checks of the range itself belong here too.

### Decisions (2026-12-07, operator)

The operator accepted the recommended answer to each open question on 2026-12-07 ("Go").

- **D1. Failover ceiling: `clear` only, to start.** Local gateway models are primary for every
  agent. Claude is failover only, at gateway level, logged, with an alert when failover is
  sustained. `amber` and `red` requests never fail over (ADR-0033 decision 10). Raising the ceiling
  to `green` is a later, separate decision with the provider's terms recorded.
- **D2. Where the CLI runs:** the Claude failover runs through the `claude` CLI on a small
  dedicated VM with its own login, not on the gateway host.
- **D3. Thresholds:** as proposed: more than 5 failovers in 3 hours sends ntfy, more than 60
  minutes of continuous failover pages. During sustained failover, non-urgent research jobs pause.
- **D4. RAPTOR placement:** a new VM in the contained research zone planned for file analysis
  (ADR-0052 in PR #691), sharing its network controls.
- **D5. CTI fallback:** the CTI pipeline's in-app Claude fallback is retired once the gateway
  failover exists; the gateway handles failover for every caller. *Amended 2026-12-23:* it stays,
  as the gateway failover will not exist.
- **D6. Drafted detections that name our own products or hosts** go to the private overlay
  repository, never the public homelab-next tree. Generic rules may go to the public tree.
- **D7. Velociraptor collections:** light, read-only collections from the allowlist run without
  approval. Heavy collections (for example full filesystem scans) run and notify the operator
  ("run and tell" under ADR-0054).
- **D8. Alert-case budget:** 30 alert cases a day after coalescing, to start. Excess goes to the
  digest as `deferred`. *State 2026-12-26:* not built. The planner opens lead cases only (phase 3):
  there are no alert cases to count (phase 6) and no daily digest (decision 10). Its one limit on
  cases, `max_cases_per_run`, is per run and for leads. The cap is built with phase 6.

## Consequences

- The lab gets a standing, queryable answer to "are we exposed, would we see it, did it happen" for
  each new threat, and every detection or fix arrives with evidence and tests.
- New things to maintain: the `blue` lake namespace and its daily builders, `schemas/blue/`, the
  planner and five workers, a RAPTOR VM, the blue verbs in the broker manifest, and a digest.
- There is no failover (decision 12's amendment): case work stops when all local backends are
  down, and goes on when one is back. That is intended.
- Drafted Sigma rules can reveal what we run. Where a rule names our products or hosts it belongs in
  the private overlay, not the public tree (decision D6).

## Alternatives

- **A Claude fallback in each app** (the CTI pipeline's existing in-job CLI fallback): scatters the
  TLP check and the alerting across callers; rejected in favour of one gateway rule, and the CTI
  fallback is retired (decision D5).
- **`fallbacks: [claude]` on `main-reasoner`**: makes the whole role `clear` under the chain rule
  and refuses every `red` request; rejected.
- **An LLM planner that converses with workers**: harder to bound, replay and protect from
  injected content; rejected for a state machine with model calls at named steps.
- **A graph database for the defence and case graphs**: the lake already holds the inputs and is
  what agents query; a graph store can be added later as a view.
- **RAPTOR in a container on the agents host**: too thin a boundary for analysing untrusted code and
  packages; rejected for a VM.
