---
summary: Design draft for IRTEX, the analyst-side worker that turns a finished assessment run or an agent-attack alert into a timeline, a verdict and a proposal.
summary_of: outline:sha256:da071272936c579f
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# IRTEX: the analyst-side incident-analysis worker (design)

Status: draft for the operator's review, 2026-12-21. Nothing here is built. This file is a design
only: no module, role or test ships with it.

**Read this first.** The lab's records describe IRTEX in one line: an *offline incident-response
engine scoped to attacks on and by AI agents*, the analyst counterpart of the ARTEX-pattern
assessment tooling ([ADR-0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md)),
living on the analyst guest beside signal correlation and a draft Sigma generator. Two things are
**not** recorded anywhere this design could read, and it does not invent them:

- **what IRTEX is as software**: a third-party tool to package (the site's relay allow-list note
  expects "a git clone plus a pip install" and says the install source is still owed), or a
  component the lab writes itself;
- **the worklist entry** that queues it as one of the five gap components (it lives on the deploy
  seat and was not read for this draft).

So the scope below is a **proposal for the operator to refine**, built only from the analyst
guest's recorded role, ADR-0056 and ADR-0064. Every guess is marked `TODO` or listed under
[Open questions](#open-questions-for-the-operator).

This page names no guest, address, VM id or hypervisor: like every module page in this tree it is
placement-agnostic. "The analyst guest", "the assessment guest" and "the research guest" are the
three guests of the site's self-assessment set; their names, addresses and firewall rows are in the
site's private overlay (the guest records and the set's scope file).

## Purpose

IRTEX is a **lab-internal analyst component**. After an assessment run finishes on the assessment
guest, or after an alert that involves one of the lab's own AI agents, IRTEX rebuilds what happened
from the lab's own telemetry, says which steps the lab saw and which it missed, and drafts the
answer: a detection rule with its fixtures, or a hardening recommendation. It also closes the loop
on a rule that was deployed earlier by asking for one atomic action and checking that the rule
fired. It never runs an attack method itself, never changes a live system, and every draft is a
proposal that a person rules on. **Scope:** lab-internal analysis, detection testing and security
research on infrastructure the operator owns. Use outside the lab, or by a third party, requires
the operator's explicit permission.

## Scope

**What IRTEX owns**

1. **Run analysis.** Given the record of one finished assessment run (who ran what, where, when,
   and an artefact reference), build a timeline from lab telemetry and give each step one verdict.
2. **Agent-attack incident analysis.** The same reconstruction for an alert or case whose subject
   is an AI agent: injected instructions in content an agent read, a tool call outside an agent's
   grant, a malicious MCP server or model, theft or misuse of a gateway key (threat-model item 1 of
   ADR-0056). The evidence is the agent's own records (gateway turn records, broker audit, agent
   session telemetry) joined to host and network telemetry.
3. **Signal correlation.** Join the events of one run or incident across sources by asset, time
   window and identity, and record which source saw which step.
4. **Draft detections.** For a missed step with events in the lake: a Sigma rule with `must_fire`
   fixtures (the step's events) and `must_not_fire` fixtures (the asset's earlier events), run
   through the detections lint and fixture runner before it is proposed.
5. **Hardening recommendations.** For a step no rule could reasonably catch, or one that should not
   have been possible: a written recommendation (a grant to narrow, a key to shorten, an input to
   stop reading), as a proposal. Prose and evidence only; never a diff it applies.
6. **Atomic-action audit.** For a rule that is deployed, ask the assessment guest to fire one
   named atomic action on a range target, then record whether the rule fired.

**What it deliberately does not own**

| Neighbour | It does | IRTEX does not |
|---|---|---|
| `atomic-red-team` module (scheduled self-audit) | runs atomic actions on a schedule | run any action; it only *requests* one and reads the outcome |
| `caldera` module and `hnx exercise` ([ADR-0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md)) | a person starts a reviewed chain on tagged range guests; `score` gives each step a verdict | start, plan or schedule a chain, or bypass the target guard |
| the assessment tooling on the assessment guest | replicates methods under the scope file | replicate anything: the analyst guest has no target-class egress |
| charter `adversary-emulation`, `aoc-range-builder` | plan emulation, build range targets | either |
| charter `detection-engineering` | works the alert queue, owns the coverage map, authors rules from the survey | disposition alerts, or edit the coverage map |
| charter `threat-hunt-agent` | hypothesis-led hunts across the lake | open-ended hunting; IRTEX looks only at one run's or one incident's window |
| charters `honeypot-analyst`, `actor-analyst`, `malware-analyst` | outside actors, lures, samples | any of it; IRTEX's subject is the lab's own runs and its own agents |
| blue planner, defence graph | own the case graph and the coverage picture | write either (see [Non-goals](#non-goals)) |

The overlap that needs a ruling is with `hnx exercise score` and `propose`, which already give
per-step verdicts and draft a rule for a miss (open question 3).

## Where it runs

On **the analyst guest** of the self-assessment set: default-deny egress, outbound to fleet
services only, no target-class egress at all. The guest record gives it 4 cores and 16 GB of
memory; the record's disk size and the figure in this design's brief differ (open question 9), so
the slice below fits the smaller of the two.

| | Guest total | IRTEX slice | Left for |
|---|---|---|---|
| CPU | 4 cores | 2 cores (`CPUQuota=200%`) | SIEM agent, baseline scans, the Sigma tooling, headroom |
| Memory | 16 GB | 6 GB (`MemoryMax`) | the same; correlation of one run is bounded, not a standing index |
| Disk | 80 GB (smaller figure) | 30 GB: 20 GB artefact cache with a 14-day retention, 10 GB code, queue and logs | OS, agent, package cache |

The SIEM agent on the analyst guest is a given: guests of this set are enrolled on purpose, because
their job is to make telemetry the SIEM must catch. IRTEX reads what that agent and the others
produce, through the SIEM's API and the lake. This design neither adds nor removes an agent.

No GPU and no local model. If a model step is added later it calls the lab gateway like every
other worker (open question 5).

## Inputs

**Pushed to it** (the set's API spine: each guest serves a small HTTP API with mTLS and a
per-edge bearer token; the edges are named in the site's token file):

| Edge | Call | Carries |
|---|---|---|
| assessment guest to analyst guest | `POST /analyze` | metadata of one finished run and an artefact reference |
| assessment guest to analyst guest | `POST /audit/result` | the outcome of one requested atomic action |
| analyst guest to assessment guest | `GET /artifacts/{id}` | the raw bundle, pulled only when correlation needs the bytes |

**Read from the lake** (read-only, always filtered on time):

| Table | Used for | Status |
|---|---|---|
| `purple.exercise_run`, `purple.exercise_step` | the run record and per-step verdicts of ADR-0064 | named in ADR-0064 |
| `soc.detection_finding` | which rules fired in the window | named in this tree |
| `soc.raw_archive` | raw SIEM events for fixtures | named in this tree |
| `soc.agent_audit` | the agent-side record of an agent incident | named in this tree; `TODO: operator confirms` it is the right table for broker and gateway records |
| `blue.exposure`, `blue.telemetry_source`, `blue.rule_coverage`, `blue.coverage_gap` | the defence graph: what should have seen the step | named in ADR-0056 |
| `blue.case`, `blue.case_node`, `blue.case_edge` | the case an incident belongs to | named in ADR-0056, read only |
| gateway turn records, agent session telemetry | prompts and tool calls around an agent incident | `TODO: operator confirms table name` |

**Read from the SIEM directly.** A rule match at level 0 never reaches the lake's archive (lesson
LL-236), so the atomic-action audit reads alerts from the SIEM's API, or the audit requires the
rule under test to be level 1 or higher. Read-only credential.

**From the planner.** IRTEX accepts one `blue.task/1` (ADR-0056 decision 6) with `worker:
incident-analysis`, so the planner can ask for an analysis as one more worker task
(open question 4). It listens on no queue or subscription of its own: push over the API spine, or a
task from the planner, nothing else.

## Outputs

**To the lake** (shape proposals, not final schemas; every row `tlp: amber`, `kind: exercise` when
the trigger was a run, so exercise results never add to live detection counts):

| Table (proposed) | One row per | Key fields |
|---|---|---|
| `blue.ir_run` | analysed run or incident | `ir_id`, `trigger_kind` (`run`, `alert`, `task`), `trigger_ref`, `case_id` (nullable), `window_start`, `window_end`, `verdict`, `steps_total`, `steps_caught`, `steps_missed`, `steps_blind`, `could_not_measure` (list of sources), `engine_version` |
| `blue.ir_step` | step of that run | `ir_id`, `step_no`, `technique`, `asset_id`, `verdict` (`caught`, `seen_other`, `missed`, `blind`, `not_measured`), `evidence` (list of `{ref, excerpt_sha256}`), `sources_seen` |
| `blue.rule_audit` | atomic-action audit, and each scope refusal | `audit_id`, `rule_id`, `technique`, `requested_at`, `fired` (`true`, `false`, `not_measured`), `fired_ref`, `latency_s`, `event_type` (`audit`, `scope_violation`) |

`blue.rule_audit` is already named as the emit target of the set's scope guard, but no schema for
it exists in this tree: `TODO: operator confirms table name` and whether IRTEX or the guard owns
it. Results also leave as one `blue.result/1` per task, so the planner folds findings and
`test_outcome` nodes into the case graph itself. IRTEX appends to its own three tables only.

**To the vault** (`proposed/` only, through the vault bridge; file name
`<date>-irtex-<slug>.md`):

- `type: detection-rule`: the Sigma draft, its fixtures, the lint and fixture-runner result, the
  `ir_id` and the evidence refs. A rule that names the site's own hosts or products is an overlay
  proposal, never a change to this public tree (ADR-0056 decision D6).
- `type: hardening-recommendation`: the finding, the evidence, the proposed change in words.
- `type: telemetry-fix`: for a `blind` step, which source is missing.

Before proposing it lists `proposed/` and does not repeat a pending proposal for the same rule
family. Drafts are second-passed by the blue planner before they reach the operator's Approvals.

**Notifications** (the lab's notify service, the analysts' topic): one line per finished analysis
(`ir_id`, verdict, counts, proposal file names); one line when an audit says a deployed rule did
not fire; nothing that pages. A `suspected_compromise` verdict is the planner's to raise, not
IRTEX's.

## Egress and secrets

**Egress is relay-only.** The analyst guest reaches the outside only through the update relay (the
allow-listing forward proxy of `modules/update-relay`), and the per-client allow-list is site
configuration in the overlay.

| When | Needs | Through the relay |
|---|---|---|
| install and upgrade | the OS package mirror, the SIEM agent's package repository | already listed for the baseline |
| install and upgrade | the code host and the Python package index, for a pinned source checkout and pinned wheels | listed today as the expected pattern; replaced by the one pinned source once question 1 is answered |
| run time | nothing external | none |

At run time IRTEX talks only to fleet services the guest's firewall already allows: the assessment
and research guests' APIs, the vault bridge, the lake's ingest, the SIEM's API, the notify
service. Any widening past package and code sources is raised with the operator before it merges.
If the upstream turns out to fetch rule packs, models or threat data at run time, that is a
finding to bring back, not an allow-list row to add.

**Secrets** are references only, read at run time, never in a file of this tree:

| Reference | For |
|---|---|
| `secret:phase-b-api/assess-to-blue`, `secret:phase-b-api/assess-to-blue-audit` | the bearer tokens the API checks on inbound calls |
| `secret:phase-b-api/blue-to-assess-audit`, `secret:phase-b-api/blue-to-assess-artifact` | the tokens it presents to the assessment guest |
| `secret:irtex/lake-writer-key` (proposed) | appending to its three tables |
| `secret:irtex/lake-reader-key` (proposed) | read-only lake queries |
| `secret:irtex/siem-api-reader` (proposed) | reading alerts for the audit |
| `secret:irtex/vault-bridge-token` (proposed) | writing into `proposed/` |
| `secret:irtex/notify-token` (proposed) | the notify topic |

One credential per purpose, so the reader cannot write and a rotation touches one edge.

## Architecture sketch

**One long-running intake service plus one serial worker, and one small timer.** Three shapes
were possible. A *timer that polls* the lake for new runs adds a delay and a second source of
truth for "is this run finished", when the assessment guest already knows and the API spine
already exists to say so. A *charter invoked by the planner only* would make IRTEX unusable until
the planner's alert-triggered cases and validation phase are live, and those are still open steps.
A *long-running service* matches what the set already defines (two inbound edges on the analyst
guest's API), costs almost nothing idle, and lets the planner path be added as one more way in.

The service (`irtex-api`) only authenticates, checks scope, validates the body against a schema
and writes one job file to a local spool. A separate worker unit (`irtex-worker`) takes one job at
a time: analysis is bounded per job (a time limit and a row limit, past which the step is
`not_measured`), runs as its own user with no listening socket, and holds the credentials the API
unit does not. A timer (`irtex-audit-reap`) closes audits whose settle window has passed without a
result, so a lost callback becomes `fired: not_measured` instead of a row that never ends.
Untrusted content (alert payloads, artefact bytes, agent transcripts) is data: it is hashed,
referenced and quoted, never executed and never given to a model in this phase.

```
 assessment guest                    analyst guest                           fleet services
 ----------------                    -------------                           --------------
 run finished  -- POST /analyze -->  irtex-api  --> spool --> irtex-worker
                                      (mTLS, token,            |  read   --> lake (purple, soc, blue)
 blue planner  -- blue.task/1 ---->   scope, schema)           |  read   --> SIEM API (alerts)
                                                               |  append --> lake (blue.ir_run, ir_step)
 audit/atomic <-- POST ------------------------------------- --+  propose -> vault proposed/ --> planner
 audit result  -- POST /audit/result --> irtex-api --> spool --+             second pass --> Approvals
                                                               |  append --> lake (blue.rule_audit)
                                     irtex-audit-reap.timer ---+  notify --> analysts' topic
```

## Charter / profile mapping

No existing charter fits: `detection-engineering` surveys and authors, `threat-hunt-agent` hunts,
`adversary-emulation` plans runs. IRTEX's job is narrower than each and none of them has its
inputs. Proposed, in the overlay's `lab/orchestration/`:

| | Name | Notes |
|---|---|---|
| Charter | `charters/incident-analyst.md` (new) | persona and rules: read-only, propose-only, one run or incident per task, the untrusted-data block, no dispositioning |
| Profile | `profiles/incident-analyst.yaml` (new), id `incident-analyst-v1`, `agent_key: incident-analyst` | `local_only: true`, `max_attempts: 1`; toolsets `lake-read`, `vault` (proposal and finding writes), shadow lane `vault-shadow` |
| Systems sidecar | a row in `profile-systems.yml` | see the agent profiles below |
| Second profile | none | the rule audit is a deterministic job, not a model-driven agent: it gets an acceptance file and a unit, not a charter |

Phase 1 runs **shadow only**: proposals are marked shadow and reach no approval queue until the
operator moves the profile to the real lane. Until a model step exists (question 5) the charter is
the written contract the deterministic worker is held to, and the profile is what the planner
dispatches.

## Agent profile

IRTEX adds two things that do work: an analyst and a rule-audit job. Each gets the same eight
items. The overlay's `lab/agent-docs/facts/` folder exists (one folder per system, one file per
fact); item 4 names the existing folders to read and the new atoms to add. The acceptance tables follow the reachability-table shape (one row per check: `pass`, `fail`
or `not-measured`, with evidence and the failing layer, then one `VERDICT` line). The net-diagnose
plan that shape comes from was not found in either repository under that name, so it is mirrored
from its description (open question 10).

### Agent 1: `incident-analyst` (the analysis worker)

1. **Persona and charter.** A read-only, propose-only incident analyst for one lab's own runs and
   its own AI agents. Charter `incident-analyst` (new, above). One task is one run or one incident.
2. **`systems:` ids** (existing ids of the overlay's systems register): `lake`, `wazuh`, `sigma`,
   `detection-engineering`, `defence-graph`, `hermes-vault`, `vault-bridge`, `redteam-range`. New
   id to add: `irtex`.
3. **Key ring.**
   - MCP kinds: `lake-read`; `vault` (real lane) or `vault-shadow` (shadow lane).
   - Lake tables, read: `purple.exercise_run`, `purple.exercise_step`, `soc.detection_finding`,
     `soc.raw_archive`, `soc.agent_audit`, the four defence-graph tables, `blue.case*`. Append:
     `blue.ir_run`, `blue.ir_step`.
   - Vault paths: read `proposed/` and its own findings folder; write `proposed/` (real lane only)
     and `agents/findings/incident-analyst/` (shadow: `…-shadow/`).
   - Repo files: the detections tree's lint and fixture runner, the Sigma schema, read-only.
   - Must **not** reach: any range target or any address in the target class; the SIEM's write
     API or its rule files; `human/` zones of the vault; `blue.case*` for writing; the `cti`
     namespace's private collection; any model endpoint outside the lab gateway; the internet
     except the relay's install-time allow-list.
4. **Fact atoms** (overlay `lab/agent-docs/facts/`, one folder per system). Existing folders to read:
   `siem/` (alert tuning rules, the logtest and test-alert habits, the assessment-guest exception);
   `lake/` (`reachability-lake-tables.md` and the lake's recovery and backup facts); `endpoint-forensics/`
   (what the endpoint-evidence tool can reach); `redteam/` (scope and wording for lab-owned targets,
   the rule never to patch intentionally vulnerable ones, how findings are handled);
   `hermes-vault/` (proposal lane and naming); `networking/` (the net-diagnose rulings, whose
   verdict shape the acceptance tables mirror). New atoms to add there: `irtex` (what it is, where
   its units and spool live, its verdict vocabulary), `redteam-range` (how a run record names targets,
   the `kind: exercise` marking), `wazuh` (level-0 matches are absent from the lake archive, LL-236;
   the alert API's read scope) under `siem/`, `defence-graph` (rebuild times, what `blind` means),
   and `sigma` (fixture layout, the lint command).
5. **Runbooks with a checklist.** Existing: the rule author-validate-deploy runbook (RB-001), the
   vault propose-approve-complete lifecycle (RB-009), onboarding a session to the read-only lake
   (RB-078). New, to write with the module: `RB-NEW` "IRTEX: analyse one run by hand, read the
   result, replay a failed job".
6. **Checks and broker actions.** Existing `bin/checks`: `unit-state.py` (the three units),
   `http-health.py` (the API's health route), `host-health.py` (disk for the artefact cache),
   `register-grep.py` (lessons by symptom). Broker actions: `vault.propose` only. New to write:
   `irtex-run-check.py` (reads one `blue.ir_run` row and its steps, prints the table below);
   `lake-table-fresh.py` (newest row time of a named table, exit 3 when it cannot measure).
7. **Acceptance contract.** One run of the worker must produce one `blue.ir_run` row and its
   `blue.ir_step` rows, which `irtex-run-check.py` verifies field by field:

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | `blue.ir_run` has exactly one row for `ir_id` | pass / fail / not-measured | row count, `engine_version` | lake write |
   | `steps_total` equals the trigger's step count | pass / fail / not-measured | both numbers | intake |
   | every step has one verdict from the vocabulary | pass / fail / not-measured | count per verdict | worker |
   | every `caught`, `seen_other` and `missed` step has at least one evidence ref with a hash | pass / fail / not-measured | step numbers lacking one | worker |
   | every source in `could_not_measure` is named, and its steps are `not_measured`, not `missed` | pass / fail / not-measured | the list | source (lake, SIEM API) |
   | each `missed` step with lake events has a proposal file, or a recorded reason for none | pass / fail / not-measured | file names | vault bridge |
   | each proposed rule passed lint and its fixtures | pass / fail / not-measured | runner exit code and counts | detections tooling |
   | no query reached outside the task's time window and assets | pass / fail / not-measured | the widest window used | worker |

   Last line, exactly one of: `VERDICT: ANALYSED`, `VERDICT: ANALYSED WITH GAPS` (at least one
   `not-measured`), `VERDICT: COULD NOT MEASURE` (no source answered), `VERDICT: FAILED`.
8. **Next action.** On accept (`ANALYSED`): the planner second-passes each proposal; a deployed
   rule later becomes a task for agent 2. On `ANALYSED WITH GAPS`: a `telemetry-fix` proposal and a
   digest line; no retry. On reject (`FAILED` or `COULD NOT MEASURE`): the job stays in the spool's
   failed folder, one notify line names the failing layer, and the next step is the new runbook's
   replay checklist. Nothing pages.

### Job 2: `irtex-rule-audit` (the atomic-action audit)

1. **Persona and charter.** None: a deterministic job with no model. Its written contract is the
   "atomic-action audit" section of the `incident-analyst` charter and its own acceptance file.
2. **`systems:` ids.** `wazuh`, `detection-rules`, `redteam-range`, `lake`, `irtex` (new).
3. **Key ring.**
   - MCP kinds: none.
   - Lake tables: read `blue.rule_coverage`, `soc.detection_finding`; append `blue.rule_audit`.
   - SIEM: read-only alert query (`secret:irtex/siem-api-reader`).
   - API: `POST /audit/atomic` on the assessment guest, one named action per call.
   - Vault paths: none. A failed audit is reported to agent 1, which proposes.
   - Must **not** reach: any target directly (the assessment guest fires the action, behind its
     own guard); rule deployment or reload; a rule that is not already deployed; more than one
     action per request; any production guest as a target, whoever asks.
4. **Fact atoms.** `irtex` (the settle window, the `fired` vocabulary); `wazuh` (rule levels and
   LL-236; alert latency); `redteam-range` (which actions are on the allow-list and who owns it);
   `detection-rules` (how a rule id maps to a technique and an atomic action).
5. **Runbooks with a checklist.** Existing: RB-001; the alert-delivery proof (RB-091) for "an
   alert did not arrive". New: a checklist step in the `RB-NEW` runbook above, "audit one rule by
   hand".
6. **Checks and broker actions.** Existing: `unit-state.py`, `http-health.py`. On a branch, not
   yet merged: `wazuh-agent-state.py`, `port-probe.py`. Broker action, new and held for approval
   in phase 1: `range.audit_atomic` (ADR-0054 scores it; open question 6). New script:
   `irtex-audit-check.py` (prints the table below for one `audit_id`).
7. **Acceptance contract.** One audit must produce one `blue.rule_audit` row:

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | the rule is deployed and its level is 1 or higher, or the SIEM API was read directly | pass / fail / not-measured | rule id, level, read path | rule state |
   | the request was accepted by the assessment guest's guard | pass / fail / not-measured | response status, target tag | scope guard |
   | the action ran (`/audit/result` arrived inside the settle window) | pass / fail / not-measured | timestamps | assessment guest |
   | the target's telemetry arrived in the window | pass / fail / not-measured | newest event time for the asset | telemetry |
   | the rule fired on that asset in the window | pass / fail / not-measured | alert ref, `latency_s` | detection |
   | the row carries `event_type: audit` and `kind: exercise` | pass / fail / not-measured | the row | lake write |

   Last line, exactly one of: `VERDICT: FIRED`, `VERDICT: DID NOT FIRE`, `VERDICT: COULD NOT
   MEASURE`, `VERDICT: REFUSED` (the guard said no; that is a correct outcome, not a failure).
8. **Next action.** `FIRED`: a `test_outcome: detected` result for the planner; done. `DID NOT
   FIRE` with telemetry present: a task for agent 1 (tune or redraft), and one notify line. `DID
   NOT FIRE` with no telemetry: a `telemetry-fix` proposal. `COULD NOT MEASURE`: the reap timer
   closes the row; the runbook step says which layer to check. `REFUSED`: recorded, never retried
   with another target.

## Phase 1 draft module shape

A preview of the first follow-up pull request, once this design is accepted and question 1 is
answered. Not part of this change.

- `modules/irtex/module.yml`: kind feature, no slot, no public route; host role `analyst`, kind
  `vm`, footprint 2 vCPU, 6 GB, 30 GB; requires `cap:secrets`, `cap:lake-query`, `cap:notify`.
- `modules/irtex/README.md`: one screen, with the scope line and the egress table.
- `playbooks/install.yml`, `upgrade.yml`, `remove.yml`.
- Role `irtex` (role interface v1): `defaults/main.yml`, `meta/argument_specs.yml`, `meta/main.yml`,
  `handlers/main.yml`.
- `tasks/main.yml` and one file per stage: `validate.yml`, `dirs.yml`, `source.yml` (pinned
  checkout through the relay, commit checked), `config.yml`, `units.yml`, `health.yml`,
  `readiness.yml`, `backup.yml`, `restore.yml`, `export.yml`, `upgrade.yml`.
- `templates/irtex-api.service.j2`, `irtex-worker.service.j2`, `irtex-audit-reap.service.j2` and
  `.timer.j2`, each hardened (own user, no new privileges, `CPUQuota`, `MemoryMax`).
- `templates/irtex.json.j2`: the scope classes, the spool path, the windows and limits; secrets by
  reference only.
- `files/hnx_irtex_run.py`: the wrapper that runs one job and writes the last-run record.
- Schemas for the two inbound bodies and the three proposed tables.
- Under the module tests folder, a helper for the module (`MID`, `ROLE_DIR`, `var`, as its
  siblings have) and one test file: manifest, argument specs, every template rendered, the refusal
  cases (a target-class address in config, a missing secret reference, a level-0 rule with no
  SIEM read path).
- Golden fixtures: one recorded run (four caught, one blind, one missed) and its expected rows.
- A scope test that holds the worker to zero target-class connections.
- The shared-file rows a module needs (module index, script catalog, last-run list), in that pull
  request and not before, so they meet the open atomic-red-team change only once.
- `changelog.d/add-irtex-module.md`.
- Phase 1 leaves out: any model step, the planner task path, the real (non-shadow) vault lane.

## Open questions for the operator

1. **What is IRTEX as software?** A named third-party tool (then: its source, licence and the
   pinned release), or a component this lab writes?
2. **Is the scope above the one you meant?** In particular: is "attacks on and by AI agents" the
   whole subject, or does IRTEX also analyse ordinary (non-agent) assessment runs as drafted here?
3. **Who gives a step its verdict?** `hnx exercise score` (ADR-0064) already does; should IRTEX
   read those verdicts and add only correlation and agent-side evidence, or score on its own?
4. **Is IRTEX an ADR-0056 worker?** That is, does the planner dispatch it with `blue.task/1`, or
   does it stay a peer that only hands the planner proposals?
5. **Does it call a model?** The analyst guest has no route to the lab gateway today; phase 1 is
   deterministic. Add the route and a gateway key later, or keep IRTEX model-free for good?
6. **May it request an atomic action without a person?** Drafted as a broker action held for
   approval; "run and tell", or a daily cap, are the alternatives.
7. **Which tables hold the agent-side records** (gateway turn records, broker audit, agent session
   telemetry) that an agent-incident analysis reads?
8. **Who owns `blue.rule_audit`**, the scope guard or IRTEX, and is that its final name?
9. **Disk:** the guest record says 100 GB, this design's brief said 80 GB. Which is right?
10. **Where is the net-diagnose plan** whose acceptance table the agent profiles should mirror? It
    was not found under that name; the tables above follow its description.
11. **Systems vocabulary:** is `irtex` the new systems id, and is `incident-analyst` an acceptable
    charter and profile name?
12. **Does this page belong in the public tree at all**, or in the overlay beside the guest
    records it describes? It is written to be safe here; the site-specific half would be an
    overlay page either way.

## Non-goals

IRTEX plugs into the existing loop. It replaces none of it.

- **Not the defence graph.** It reads `blue.exposure`, `blue.telemetry_source`,
  `blue.rule_coverage` and `blue.coverage_gap`; it never writes them, and its audit results reach
  `fires_30d` only through the graph's own builders.
- **Not the planner.** The planner owns cases, budgets and verdicts such as
  `suspected_compromise`. IRTEX never opens, closes or edits a case; it returns a result.
- **Not Approvals.** A draft is a file in `proposed/`. IRTEX cannot approve, deny, complete or
  move anything, and it never loads a rule into the SIEM.
- **Not the action gate.** Each tool call stays inside the per-agent grant and the broker's
  risk-scored gate (PRJ-068 on the lab's board, ADR-0054 here). IRTEX adds no override and no
  second path around it; the scope check in its API is a second lock, not a replacement.
- **Not the SIEM's correlation** and not a response engine: it proposes, StackStorm and people act.
- **Not an emulation tool.** No method ever runs from the analyst guest.
- **Not a triage desk.** It dispositions no alert and works no queue.
- **Not a dashboard.** Lake rows, proposals and one notify line; nothing else.
- **Not for use outside the lab** without the operator's explicit permission.

## References

- [ADR-0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md):
  the defence graph, the case graph, the planner, the worker contract (`blue.task/1`,
  `blue.result/1`), the `blue` tables, decisions D6 and D7, the deferred self-validation phase.
- [ADR-0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md): the target
  guard, step verdicts, `purple.exercise_run` and `purple.exercise_step`, a miss becomes a proposal.
- [ADR-0054](../../adr/0054-the-broker-scores-each-actions-risk-and-holds-risky-ones.md): the
  risk-scored action gate. [ADR-0006](../../adr/0006-detections-as-code.md): detections as code.
- [Detections](../../detections.md), [network scope](../../modules/network-scope.md),
  [egress](../../modules/egress.md), [the module manifest](../../modules.md).
- Sibling modules: [`caldera`](../../../modules/caldera/README.md),
  [`alert-intake`](../../../modules/alert-intake/README.md),
  [`cti-pipeline`](../../../modules/cti-pipeline/README.md),
  [`update-relay`](../../../modules/update-relay/README.md); `atomic-red-team` (its pull request
  is open, so it is named here and not linked).
- In the site's private overlay (not linked from a public page): the analyst guest's record and
  the self-assessment set's scope and token files; charters `detection-engineering`,
  `threat-hunt-agent`, `adversary-emulation`, `honeypot-analyst`, `actor-analyst`; profiles
  `detection-engineering.yaml` and `threat-hunt-agent.yaml`; `profile-systems.yml`; the systems
  register; `bin/checks/README.md`; lessons LL-236 and LL-668.
- The earlier design in this folder: [the agent file](2026-11-29-agent-file-design.md).
