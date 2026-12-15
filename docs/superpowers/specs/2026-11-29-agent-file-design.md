---
summary: Design for one reviewed agent file per agent, replacing today's scattered profile, manifest, ceiling and persona files.
summary_of: outline:sha256:9a2f700806eee6fd
---
# Agent file: one reviewed definition per agent (design)

Status: draft for the operator's review, 2026-11-29.

## Why

Today one agent is spread over many files that agree only because people keep them in step. In the overlay,
the CTI rotation agent is a dispatch profile (`lab/orchestration/profiles/cti-rotation.yaml`), two group_vars maps
(`orchestration_job_units`, `cti_pipeline_jobs`), a schedule table (`lab/agents-guests/cti-interim/schedules.json`), a
model-role choice made only through a backend comment, module code that holds its instructions, and secret names in
`lab/secrets.yml`. Its identity is spelled four ways: profile id `cti-rotation-v1`, agent key `cti-rotation`, schedule
id `rotation`, and, for broker callers, an OS user such as `hnx-agent-triage`. The broker manifest grants
`profile:triage`, `profile:reader` and `profile:vault`, ids that nothing compiles or checks. The concierge personas are
prose inside `group_vars/mod_openwebui_server.yml`, outside any ceiling. Several of 2026-11-29's deploy failures were
this drift (the concierge's retrieval ceiling, the vault user in two lists).

homelab-next already has the strong half: an agent **spec** compiles (`hnx agent compile`, `homelabnext/agent/compiler.py`)
against a separately owned **ceiling policy** into a deterministic, digest-locked **profile** (persona, skills,
capabilities, MCP grants, model role, tier, budgets, memory scopes, TLP), enforcing readers-cannot-act (G-03) and
actors-only-through-the-broker (G-13). The overlay compiles none, and the spec says nothing about schedules, loops,
the agent's OS/broker identity, its secrets or what needs a person's approval.

The idea comes from ADF (`christianbalevski/adf`, spec §1.3 "One file, one agent"): an agent is one file that holds
its identity, configuration, loops and triggers, with owner-locked fields the agent cannot change. We take the concept,
not the format: ADF keeps state in the same SQLite file; we keep the declarations in a reviewed text file in git and
leave state in the services that already back it up and audit it.

## Goals

1. **One file per agent** in the overlay, the only place an agent's definition is written by hand.
2. **Everything else is generated or checked from it**: the orchestrator dispatch profile, the broker manifest's
   callers and grants, the broker client account list, the agent's schedules, the job-unit map entry, the model-role
   reference, MCP client config, persona/skill text, and the compiled profile itself.
3. **The file is the authorization**: an agent runs only if its file is merged (reviewed) and its compiled profile's
   digest is in the committed lock; a capability not in the file does not exist for it.
4. **Loops are first class**: an agent's file declares its loops (named runs, each with stages, per-stage role, tool
   allow-list, model role, optional human gate, output schema, pass/fail transitions) and what starts them (a schedule,
   a bus event, an inbox item, a person).
5. **homelab-next is the single source of truth for the format**; CASE uses the same format without depending on
   homelab-next at run time.

## Non-goals

- Running agents. The file declares; the orchestrator, the broker and (later) the agent-runtime module run.
- Storing state. Memory, transcripts, ledgers and audit stay in their services (notes/records, the lake, the hub,
  CASE's own ledger). The file may point at them; it never holds them.
- Tying CASE in now. CASE's profiles and loops become readers of this format in a later step (below).
- Replacing the ceiling policy. It stays a separate file (see Constraints).
- OpenViking. Checked 2026-11-29: it is the old lab's index of COPIES (old Hermes agent charters, dispatch units, J1
  skills, lessons, runbooks, scripts, skills), and ADR-0032 already rules out a context database in homelab-next. It is a
  source of content, not a dependency: see "Migrating old agents' text" below.

## Anti-goals (a failure even if it works)

- **A second source of truth.** If CASE, the overlay or a render target can drift from the file without a check
  failing, the design failed.
- **An agent that can widen its own powers.** Any path by which editing an agent file raises its ceiling, removes an
  approval requirement or grants a broker action not allowed by the policy is a defect.
- **Hand edits to generated output surviving.** Generated files carry a "generated, do not edit" header and a check
  that re-renders and compares, like the existing `--check` renders.
- **A file so big nobody reads it.** Long prose (persona, skill text) lives in part files the agent file names by id,
  not inline.

## Constraints

- **The ceiling stays separate and separately owned** (`examples/mcp/clients/policy/ceilings.yml` today; CODEOWNERS
  human tier). The agent file may only narrow it, exactly as a spec does now. Approval requirements and the broker
  action ceiling join the policy, so removing an approval needs the policy owner.
- **Format changes follow homelab-next's schema rules**: versioned schema, a frozen copy of each released version
  under `schemas/_frozen`, the schema-evolution tests, a changelog fragment.
- **No new runtime dependency** for homelab-next; CASE gains none either (it vendors, see below).
- **Wording**: audit and research.

## Approaches

Considered:

- **A. homelab-next owns the format; other repos vendor it.** Extend the existing spec into the agent file; the schema
  and its fixtures are released from homelab-next; the overlay writes agent files; CASE carries a vendored copy.
- **B. A neutral spec repo** holding only the schema, fixtures and a changelog, implemented by homelab-next and CASE.
  Rejected: an extra repo and release hop that duplicates homelab-next's schema machinery, for a separation the
  operator does not need.
- **C. Start from CASE's `kind: profile` + `kind: loop`.** Rejected: CASE is an early draft and carries no lab
  concerns (broker, ceilings, secrets); the lab would wait on it.
- **D. ADF's single SQLite file with state inside.** Rejected: our state belongs in backed-up, audited services.

**Chosen: A**, with CASE standalone (the operator may use CASE outside the lab, e.g. at work): CASE must run with
only its vendored copy; homelab-next remains the one place the format is written.

## The design (decided)

### The file

One YAML file per agent in the overlay, `lab/agents/<id>.yaml`, validated by `schemas/agent/agent.schema.json`
(new, version 1.0). Sections:

- **identity**: `id` (the one name; everything else is derived from it: the compiled profile id, the broker profile
  `profile:<id>`, the dispatch `agent_key`, the OS account `hnx-agent-<id>` when it calls the broker, schedule ids
  `<id>/<loop>`), `title`, `owner`, `description`.
- **model**: a model role by name (`mdl:<role>`, ADR-0007), never a model id; per-loop overrides allowed.
- **parts**: persona, skills and capabilities by logical id, resolved from a parts library (Markdown/YAML in the
  overlay's `lab/agents/parts/`), as the spec does now.
- **grants**: MCP servers, capabilities, tier, budgets, memory scopes, TLP ceiling, data tier, `reads_untrusted`
  (the spec's fields, unchanged).
- **broker**: whether the agent calls the broker, and which broker actions it requests (checked against the policy's
  allowed actions and `max_tier`), plus its lanes (memory, findings, proposals, records inbox) by name.
- **approvals**: actions or tools that need a person, beyond what the policy already forces. The policy may require
  more; the file can never require less.
- **secrets**: secret NAMES only (`secret:<area>/<name>`), each with what it is for. Never values.
- **loops**: a list of named loops. Each: `id`, `goal`, `entry` stage, `stages` (each `id`, `role`, `tools` allow-list,
  `model` role, `gate` none|plan|publish|<named>, `schema` for its output, `on_pass`, `on_fail`), and `triggers`
  (`schedule` with a systemd OnCalendar expression and priority/coalesce, `event` a bus subject, `inbox` a lane,
  `manual`). A loop's tools are always intersected with the agent's grants (a loop can never hold a tool the agent
  does not). The stage shape follows CASE's `kind: loop` so the later CASE tie-in is a mapping, not a rewrite.
- **runtime**: dispatch hints the orchestrator needs today (`local_only`, `max_attempts`, `backend_affinity`,
  `toolsets` real/shadow) until the agent-runtime module takes them over.

### What is generated from it

`hnx agent build lab/agents/ --policy <ceilings> --out lab/generated/agents/` (new) compiles every agent file into:

1. the compiled profile (existing `profile.schema.json`, digest recorded in the committed lock);
2. the orchestrator dispatch profile (existing `orchestrator_profile.schema.json`, already documented as derived);
3. the broker manifest's `callers` and `grants` for agents that use the broker, and the `broker_client_users` list;
4. the schedule table that replaces `schedules.json`, and the job-unit map entries;
5. MCP client config through the existing render specs (`hnx mcp catalog render`), now fed by the compiled profiles;
6. persona/skill text for consumers that want it (e.g. the concierge models), from the parts library.

A `--check` mode re-builds and fails on any difference, run by overlay CI and `make precheck`, so a hand edit to a
generated file, or a file that no longer compiles against the policy, fails before merge. Cross-file agreements that
are comments today ("MUST equal", "keep in step") become build errors.

### Authorization

- Merge of the agent file (reviewed) plus a policy entry (owned separately) plus the digest in the lock is the only
  way an agent exists. In v1 this is enforced by overlay CI before deploy (decision 5); run-time refusal by the
  orchestrator and the broker is a follow-up.
- The agent file cannot set or loosen: its ceiling, approval requirements the policy imposes, broker actions or tiers
  beyond the policy, `reads_untrusted: false` where the policy forces true.

### CASE (standalone, same format)

- CASE vendors `schemas/agent/agent.schema.json` and its fixtures from a homelab-next **tag** into
  `vendor/homelab-next-agent/` with a `SOURCE` file (tag, commit, sha256 of each file).
- `scripts/sync-agent-format` refreshes the copy from a given tag; CASE CI fails if any vendored file's hash differs
  from `SOURCE` (no hand edits) and runs the vendored fixtures against CASE's own reader.
- CASE has no runtime or network dependency on homelab-next; at work it runs on its vendored copy alone.
- The CASE tie-in (its profiles/loops read as agent files, its stage agents as agents) is a later project once the
  format is released; this design only reserves the loop/stage shape for it.

### Rollout

1. homelab-next: schema 1.0, the build/check command, fixtures, docs; the existing spec becomes a section of the
   agent file (a plain spec still compiles, so nothing breaks).
2. Overlay: one agent file per current agent (the 15 orchestrator jobs, the broker principals triage/reader/vault, the
   concierge personas), generated outputs replacing the hand-written ones, `--check` in overlay CI.
3. CASE: vendor the format and add the hash check; tie-in later.

## Decisions from the builder review (2026-11-29)

Calls marked **(lead's call)** were made by the lead to settle what a builder would otherwise guess; the operator may
override any of them.

1. **Job-unit agents** (the 14 CTI jobs: no model call, persona or MCP grants of their own) are `kind: job` agent
   files: identity, runtime, loops/triggers, secrets; compiled to a minimal profile (no persona/skills, empty MCP
   grants, the model role of the backend they size for) that is digest-locked like any other. A model-calling agent is
   `kind: agent`. **(lead's call)**
2. **Identity migration**: v1 keeps every existing id working through explicit `aliases:` (`profile_id`, `agent_key`,
   `job`, `schedule_ids`), so generated outputs match today's names byte for byte; renaming to the derived names is a
   later, separate cutover. **(lead's call)**
3. **group_vars**: the build writes a separate generated vars file (`lab/generated/agents/vars.yml`) that the hosts'
   group_vars include; it never rewrites hand-written group_vars. `orchestration_job_units` moves there. `cti_pipeline_jobs`
   (steps, timeouts, unit env) stays module configuration: it describes the job's work, not the agent. Lanes (real/shadow)
   and `overlap` go in the agent file's `runtime` section. **(lead's call)**
4. **Schedules**: the generated schedule table replaces `lab/agents-guests/cti-interim/schedules.json` with the same fields
   (`cron`, `oncalendar`, `priority`, `coalesce`) while the interim scheduler reads it; the interim scheduler's own test in the overlay
   is retargeted at the generated table, and homelab-next's `TIMERS` table becomes a fixture derived from the agent files,
   so there is one source. `coalesce: false` keeps today's meaning; `overlap: skip` is the orchestrator's and stays in
   `runtime`. **(lead's call)**
5. **Lock and enforcement (operator, 2026-11-29: CI only for now)**: v1 is enforced by overlay CI: `hnx agent build --check`
   plus the committed lock (overlay `locks/agents.lock.json`, `{id: digest}`) fail any agent file that does not compile
   against the policy, any hand edit to a generated file, and any agent missing from the lock. The orchestrator and the
   broker are unchanged in v1; run-time refusal of an unlocked agent id is a follow-up.
6. **Broker**: the build owns the manifest's `callers` and `grants` only; approvers, quotas, retention, lanes and relays
   stay hand-written. The overlay gains its own ceiling policy file (`lab/agents/policy.yml`, CODEOWNERS human tier); the
   policy schema gains `broker_actions`, `broker_max_tier` and `approvals` (a versioned schema change with a frozen copy).
   `profile:vault` is a workstation bridge, not an agent: it stays a hand-written principal. **(lead's call)**
7. **Rollout order**: the first overlay deliverable is `hnx agent build --diff`, which renders next to the hand-written
   files and must match them byte for byte before any hand-written file is deleted; homelab-next's build must be merged
   and pinned (locks/hnx-ref) first. Then one switch per output type, each behind its `--check`. **(lead's call)**
8. **Approvals at run time**: v1 enforces approvals for broker actions through the broker's existing `requires_approval`
   (rendered from the file and the policy). Stage `gate`s are declared and validated now and enforced later, by the
   agent-runtime module and by CASE. **(lead's call)**
9. **Model roles**: validated against the overlay's `lab/model_roles.json` (ADR-0007); the compiled profile already has
   `model_role`. (answered)
10. **CASE's loop shape**: `homelab-next/CASE` `sample/loops/*.yaml` (`kind: loop`: `stages[]` with `id`, `role`, `gate`,
    `tools`, `schema`, `model`, `on_pass`, `on_fail`, and a top-level `entry`). The agent file's loop fields use those
    names. (answered)

## Migrating old agents' text

When an old-lab agent returns as an agent file, its prose comes from the originals OpenViking indexed, not from
OpenViking: the charter Markdown in homelab-infra `ansible/roles/hermes_agents/files/agents/*.md` becomes the agent's
persona part, and skills (homelab-infra `scripts/openviking/j1_skills/*.md`, `.claude/skills/`) become skill parts, each
copied into the overlay's parts library (`lab/agents/parts/`) and reviewed there; from then on the overlay copy is the
source. Nothing reads OpenViking at build or run time.

## Left to the builder

- Exact field names inside each section, the compiler's module layout, and how the generator groups its outputs.
- Whether the concierge personas are agents with one loop or a lighter "persona-only" agent kind.
- Test layout, following the repo's conventions (static tests, fixtures, schema-evolution, catalog).
- The order of render targets within the rollout steps, as long as each step's `--check` passes.

## Open (the operator's)

- When to start the CASE tie-in.
