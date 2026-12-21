---
summary: Design for ARTEX-Ultra, the lab's planned multi-step emulation engine on the assessment guest; plans are approved by a person, runs are guarded and scored.
summary_of: outline:sha256:8aee938f68772b2c
---
# ARTEX-Ultra: multi-step, multi-target emulation engagements for the lab's own self-audit (design)

Status: draft for the operator's review, 2026-12-21. Nothing here is built. This is a design only: no
module, no role and no test ships with it. Host names, addresses and VM ids are the private overlay's
and are not repeated here; this page names roles ("the assessment guest") and the overlay paths that
hold the real values.

## Purpose

ARTEX-Ultra is a **lab-internal** adversary-emulation component for self-audit: it replays a short
campaign (several ATT&CK steps in order, on one or more lab-owned range targets), records what each
step did, and measures whether the lab's own sensors and rules saw it. It exists to feed the
defensive loop of [ADR-0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md)
(threat lead, coverage check, 30-day hunt, rule or exposure proposal) with test outcomes that a
single short test cannot produce. **External or third-party use, and any target the operator does
not own, requires explicit operator permission and is refused by default.**

## Scope

The assessment guest carries several tools. Each owns one thing, so nothing is done twice.

| Component | Owns | Does not own |
|---|---|---|
| **ARTEX-Ultra** (this design) | An *engagement*: one approved plan of up to 30 steps over one to four range targets, the order and hand-over between steps, artefact capture, the per-step verdict, the run's lake rows and its follow-up proposals | Executing a step itself where a sibling already can; starting a run without an approved plan |
| `modules/atomic-red-team` | Short, reviewed, single-technique tests on the guest it is installed on, from a weekly timer | Chains, other hosts, scoring against the SIEM |
| `modules/caldera` | The emulation server and its enrolled agents: the way a step reaches a *remote* range target; sessions a person drives by hand | Choosing targets or a schedule; scoring |
| `modules/stratus` | Cloud-control-plane techniques against the lab-owned validation account | Anything on a guest |
| ARTEX-CC (separate design) | A tool server so a coding session can *ask* for an engagement and read its results | Running anything itself: it submits to ARTEX-Ultra and inherits every guard |
| `hnx exercise` ([ADR-0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md)) | The target guard (code, no override), the chain file format, the step verdict function | Multi-target plans, artefacts, the threat-lead link |

ARTEX-Ultra is therefore an **orchestration and evidence layer over the executors that exist**, not a
new attack tool: a step is run by the Caldera server (remote target), the atomic runner (local
technique) or Stratus (cloud). It adds no exploit code of its own.

Adjacent charters in the overlay (`lab/orchestration/charters/`): `adversary-emulation` (the red
half of the purple loop, which this component serves), `detection-engineering` (receives every
miss), `threat-hunt-agent` (must be able to tell our run from a real actor: the deconfliction
ledger), `honeypot-analyst` and `actor-analyst` (sources of techniques worth replaying),
`exploit-research` (proves a single finding in a devcontainer: never part of an engagement).

Three limits come from decisions already made and are not reopened here:

1. **The target guard of ADR-0064 decides targets.** A target carries the tag `range-target`, no
   protected tag, is live, known and in scope. A mixed set is refused whole. ARTEX-Ultra calls the
   same guard (`hnx exercise check-targets`) and adds no flag around it.
2. **A person starts a run** (ADR-0064 decision 5; ADR-0056 context 5 and 7). ARTEX-Ultra may
   *prepare* a plan on a timer; it executes only a plan a person approved.
3. **A miss becomes a proposal, never a loaded rule** (ADR-0064 decision 9).

## Where it runs

On the **assessment guest** of the GPU hypervisor's self-audit set (the overlay's guest record under
`lab/guests/` and `lab/hosts/<hypervisor>/README.md` name it, its VM id and its address). That
guest's egress is default-deny, and its `host-assessment` baseline control is waived on purpose,
because the tools on it trip the host auditor's heuristics. The condition of that waiver is that
each engine writes an audit row per run to the lake (see Outputs): ARTEX-Ultra owns that row's shape.

Footprint, against the guest share this design was given (4 vCPU / 16 GB / 80 GB; see open question 2,
the overlay record declares more):

| Tenant | vCPU | Memory | Disk |
|---|---|---|---|
| `caldera` (its manifest) | 2 | 5 GB | 40 GB |
| `stratus` (its manifest) | 1 | 2 GB | 10 GB |
| `atomic-red-team` (its manifest) | 1 | 512 MB | 2 GB |
| **ARTEX-Ultra (proposed)** | **2** | **4 GB (limit), 1 GB idle** | **20 GB (16 GB artefacts, 4 GB state)** |
| Left for the OS and headroom | shared | about 4 GB | about 8 GB |

vCPUs are shared, not reserved: only one engagement runs at a time and it holds the guest-wide
assessment lock, so the weekly atomic run and a Stratus run never overlap an engagement. The
artefact store is capped (oldest run bundles are exported to the lake's object store, then pruned);
a full disk refuses the next run instead of truncating evidence. Range targets are separate guests
and are not part of this share.

## Inputs

**Lake tables read** (read-only, through the lake reader; never the engine's own writer):

| Table | Used for |
|---|---|
| `cti.threat_lead` (`matches_our_stack`) | The lead a plan answers: its techniques and affected stack items |
| `blue.lead_gap`, `blue.coverage_gap` | Which lead x asset x technique cells are `source_no_rule`, `rule_no_source` or `blind` |
| `blue.rule_coverage` | Rules that *claim* a technique (`fixtures_pass`, `fires_30d`): the claims an engagement tests |
| `blue.telemetry_source` | Whether a target's sources are live before a run (a dead source is `blind`, not `missed`) |
| `blue.exposure` | Which range targets stand in for which real service (`item`), so a plan picks a faithful stand-in |
| `blue.case`, `blue.case_node` | Cases closed `gap_proposed`: the planner's request for a `test_outcome` |
| `blue.build` | Freshness: a defence graph older than its bound makes the plan `COULD NOT MEASURE` |
| `soc.detection_finding`, `soc.raw_archive` | Scoring: did a finding or a raw event of the step arrive in the window |
| `purple.exercise_run`, `purple.exercise_step` | Earlier results, so a plan does not repeat a step scored in the last 14 days |

**Queues it listens on.** There is no message bus in this design; "listening" is a timer reading
three places, in this order:

1. the deconfliction ledger and the tasking queue in the vault (`agents/deconfliction/entries/`,
   `tasking/queue.md`): an overdue entry of its own is reconciled first (the charter's Tier 0);
2. a person's request: an approved engagement plan in the vault, or a request submitted through
   ARTEX-CC;
3. the **threat-lead queue**: `cti.threat_lead` rows newer than the planner's cursor with
   `matches_our_stack` true, joined to `blue.lead_gap`, plus `blue.case` rows waiting on a test.

**Defence-graph cells consulted.** A cell is one `(asset, technique)` pair of `blue.coverage_gap`
or one `(lead, asset, technique)` triple of `blue.lead_gap`. A plan names the cells it tests; the
state each cell had at plan time is copied into the plan, so the result can say "claimed `covered`,
observed `missed`". Cells with state `covered` and `fires_30d = 0` rank first: a rule that says it
covers a technique and has never fired is the cheapest useful test.

**Site inputs** (overlay, read from the repository mirror, never written): the scope file of the
hypervisor's self-audit set (`lab/hosts/<hypervisor>/scope.yml`: target, trusted and excluded
classes), the guest records and their tags, and the reviewed chain library.

## Outputs

**Lake rows.** The overlay already promises `blue.assessment_run` as the per-run audit row of every
engine on the assessment guest. This design proposes its shape and two child tables. All rows carry
`tlp: amber`, `kind: exercise` and the plan id, are append-only, and are counted apart from live
detection counts (ADR-0064 decision 7).

`blue.assessment_run`, one row per run of **any** engine on the guest (the common envelope):

| Field | Type | Notes |
|---|---|---|
| `run_id` | string | `<engine>-<UTC stamp>-<8 hex>`; the deconfliction entry carries the same id |
| `engine` | string | `artex-ultra`, `atomic-red-team`, `caldera`, `stratus` |
| `engine_version`, `content_pin` | string | the pinned release and the chain library commit |
| `plan_id`, `approval_ref` | string | the approved plan and the approval record; null only for the weekly atomic timer |
| `trigger_kind`, `trigger_ref` | string | `lead`, `case`, `retest`, `person`; the lead, case or rule id |
| `targets` | array of string | guest ids, each passed by the target guard; `guard_digest` is the guard's result hash |
| `started_at`, `ended_at` | timestamp (UTC) | from the engine's clock, not the lake's ingest time |
| `steps_planned`, `steps_run`, `steps_caught`, `steps_missed`, `steps_blind`, `steps_not_run` | integer | sums must equal `steps_planned` |
| `cleanup_state` | string | `clean`, `partial`, `failed`, `not_needed` |
| `scope_violations` | integer | refused out-of-class calls during the run (each also a `blue.rule_audit` row) |
| `verdict` | string | `ACCEPT`, `REJECT`, `COULD NOT MEASURE` (see the acceptance contract) |
| `bundle_sha256`, `bundle_uri` | string | the artefact bundle |

`blue.assessment_step`, one row per step: `run_id`, `step_n`, `technique`, `tactic`, `executor`
(`caldera`, `atomic`, `stratus`), `target`, `ability_ref`, `started_at`, `ended_at`, `exit_state`,
`cell_state_claimed`, `verdict` (the ADR-0064 vocabulary: `not_run`, `not_yet`, `blind`, `caught`,
`seen_other`, `missed`), `finding_ref`, `mttd_s` (null unless both timestamps are evidenced),
`truth_table` (which lake table answered), `cleanup_exit`.

`blue.assessment_artefact`, one row per captured item: `run_id`, `step_n`, `kind` (`command_log`,
`process_tree`, `file_listing`, `pcap_summary`, `api_call_log`, `finding_snapshot`), `sha256`,
`size_bytes`, `path_in_bundle`, `redacted` (true once the credential mask ran).

Whether these become successors of `purple.exercise_run` and `purple.exercise_step`, or views over
them, is open question 3. One engine must not write both.

**Vault proposals** (through the vault tool server's `write_proposal`; the server sets the name):

| Type | When | Addressed to |
|---|---|---|
| `engagement-plan` | The planner has a plan worth running | the operator (approval starts nothing by itself: see next action) |
| `detection-rule` (draft, with must-fire and must-not-fire fixtures) | A step is `missed` and its events are in the lake | `detection-engineering`, through the detections lane |
| `telemetry-fix` | A step is `blind` | the pipeline owner |
| `exposure-fix` | A step succeeded only because of a setting on the stand-in that the real service shares | the operator |
| `completion-request` | A run and its follow-ups are filed | the operator |

It also writes one finding per run under the charter's findings folder, and opens and closes its
own entry in the deconfliction ledger.

**Notifications** (through the broker's `notify.page`, never a direct post):

- run started and run ended, to the lab's checks topic, each naming the `run_id`, so anyone looking
  at an alert during the window sees the test;
- a page to the operator only for: a scope violation, a failed cleanup, a guard refusal after
  approval, or a run still open past its time limit;
- nothing for a clean run: its result is on the hub and in the weekly digest.

## Egress and secrets

The guest has **relay-only egress**: it reaches the internet only through the update relay
(`modules/update-relay`, an allow-listing forward proxy on another guest; its address and port are
the overlay's). A run opens **no** external connection. Names the relay's allow-list would need for
this client, for install and upgrade only (to be confirmed from the relay's denied log, as its
README asks):

| Purpose | Names |
|---|---|
| OS packages | `deb.debian.org`, `security.debian.org` |
| Engine source and pinned chain content | `github.com`, `codeload.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` |
| Python packages (hash-pinned) | `pypi.org`, `files.pythonhosted.org` |
| Container images, only if the engine ships as a container | `ghcr.io`, `pkg-containers.githubusercontent.com` |
| ATT&CK reference data (one pinned file) | `raw.githubusercontent.com` |

Not through the relay, and not opened by this design: cloud-provider APIs (those are Stratus's, to
the lab-owned account only, checked by the scope middleware's caller-identity test), and any model
provider (every model call goes to the lab's own gateway, local-only, as ADR-0056 requires).

In-lab connections a run needs (all present in the guest's firewall record, or named as a gap):
the lake's ingest endpoint, the SIEM's API (read), the notify service, the research and analyst
guests' APIs, the range slice, the gateway on the agents host (**gap**: no rule yet), and the
vault tool server on the agents host (**gap**: no rule yet).

Secrets, by reference only; values live in the secret store and are read at run time in `no_log`
tasks:

| Reference | Holds |
|---|---|
| `secret:artex-ultra/db-password` | the engine's local state database login |
| `secret:artex-ultra/gateway-key` | its per-principal gateway key (ADR-0045), `main-reasoner`, local-only |
| `secret:artex-ultra/lake-writer` | the writer login for the three `blue.assessment_*` tables only |
| `secret:artex-ultra/bundle-signing-key` | signs the artefact bundle manifest |
| `secret:caldera/red-password` | the emulation server's research account (existing) |
| `secret:phase-b-api/assess-to-analyst` and its siblings | one token per direction of the guest-to-guest API (existing scheme) |

It holds **no** hypervisor credential, no SIEM write credential, no vault write path other than the
tool server's two write tools, and no cloud key (Stratus holds its own).

## Architecture sketch

Three small programs and one store, split so the part that touches targets never reads untrusted
text and the part that reads untrusted text never touches targets. The **planner** is an agent job
on the lab's agent runner (a timer, not a daemon): it reads leads and graph cells and writes one
plan as a proposal. The **runner** is a oneshot systemd unit on the assessment guest, started only
with an approved plan id; it is deterministic (no model in the control path), walks the plan's
steps through executor adapters, and passes every outbound call through the policy gate (the scope
classes plus the target guard). The **scorer** is a second deterministic oneshot, started by the
runner's completion and again one hour later (late findings): it computes verdicts from the run
record and the lake, writes the rows, files the follow-up proposals and closes the ledger entry.
Nothing is long-running except the small local state database.

Artefact capture is a recording layer around the adapters, not a network tap: each adapter returns
the command or API call it issued, exit state, timestamps and bounded output; the runner hashes
each item, runs the shared credential mask, and writes a bundle (`manifest.json` plus items) whose
manifest is signed. The bundle is the only thing passed to the scorer and to the analyst guest.

```
 cti.threat_lead  blue.lead_gap / coverage_gap        vault: approved engagement-plan
        \            /                                          |
   [planner: agent job, timer] --write_proposal--> vault --> operator approves
                                                                 |
                              broker action assessment.run.start (person, gated)
                                                                 v
 +------------------------- assessment guest ----------------------------------+
 |  runner (oneshot)                                                           |
 |   1 lock   2 target guard   3 ledger entry   4 notify "started"             |
 |   5 per step: policy gate -> adapter -> record -> cleanup                   |
 |        adapters: caldera (remote target) | atomic (local) | stratus (cloud) |
 |   6 guard again on real agents   7 bundle + sign   8 notify "ended"         |
 |  scorer (oneshot, +1 h rerun)  ->  blue.assessment_run/_step/_artefact      |
 +-----------------------------------------------------------------------------+
        | steps                         | bundle                 | proposals
        v                               v                        v
   range targets (tagged)        analyst guest            vault -> detections lane
```

## Charter / profile mapping

| Piece | Charter (overlay `lab/orchestration/charters/`) | Profile (overlay `lab/orchestration/profiles/`) |
|---|---|---|
| Planner | `adversary-emulation` (tasking steps 0 and 1) | `artex-ultra-planner.yaml` (new) |
| Runner | `adversary-emulation` (step 2, boundaries) | none: not an agent job; a module unit. Its rules are the charter's Boundaries section, held by code |
| Scorer | `adversary-emulation` (steps 3 and 4) | none: deterministic. `artex-ultra-score.yaml` (new) only if it runs under the controller for tracing |

No new charter is proposed. The existing `adversary-emulation` charter needs one edit before the
planner profile lands: its emulation targets and detection-truth tables still describe the old lab
(open question 7). A new charter would be justified only if the planner's reach grew beyond
planning; it should not.

## Agent profile

### Agent 1: `artex-ultra-planner` (model-backed agent job)

1. **Persona and charter.** `adversary-emulation`, the planning half: reconcile first, then pick the
   highest-leverage untested cell and write one plan. Read-only and propose-only.
2. **`systems:` ids** (overlay `lab/registers/systems.yml`): `adversary-emulation`, `defence-graph`,
   `attack-coverage`, `lake`, `lake-mcp`, `vault`, `orchestration`, `llm-gateway`, `redteam-range`.
   To add: an id for ARTEX-Ultra and one for the assessment guest (neither exists today).
3. **Key ring.**
   - Tool-server kinds: `lake-read`, `repo-read`, `vault`.
   - Lake: `cti.threat_lead`, the `blue.*` tables listed under Inputs, `purple.exercise_*`. This
     needs a new caller grant: today's `lake-read` callers get `soc` and `cti` and are refused `blue`.
   - Vault: read `agents/deconfliction/`, `agents/findings/j36/`, `tasking/queue.md`, `proposed/`;
     write `write_finding` (its own folder) and `write_proposal` (`engagement-plan` only).
   - Repository files: the hypervisor scope file, the guest records' ids and tags, the chain
     library index, `lab/agent-docs/detection-maturity-doctrine.md`, `lab/agent-docs/ccir.md`.
   - **Must not reach:** any shell; the assessment guest, any range target or the emulation server;
     the `soc` raw archive (it plans from the graph, not from logs); `human/approved|denied|completed`;
     secrets; any model that leaves the lab.
4. **Fact atoms** (overlay `lab/agent-docs/facts/`, one folder per system). Existing folders to read:
   `redteam/` (offensive-research scope, audit-guest naming, self-audit wording for lab-owned
   targets, the never-patch rule, vulnerable-target finding handling, the disabled cloud lane);
   `cti/` (the CCIR cascade and actor-roster doctrine a plan is drawn from); `siem/` (the
   assessment-guest exception, so an engagement's noise is expected); `vuln/` (scanner and
   target-guest access limits); `networking/` (reachability rulings for the range). New atoms to add
   under `redteam/`: `range-targets` (which guests carry the tag and what each stands in for),
   `assessment-scope-classes` (target, trusted, excluded, in one screen), `engagement-plan-schema`,
   `step-verdict-vocabulary`, `deconfliction-ledger-entry`, `chain-library-index` (ability ids
   allowed, by technique).
5. **Runbooks with a checklist.** RB-009 (vault propose, approve, complete), RB-095 (moving an
   analysis agent onto the controller: preflight, proof, cutover), RB-078 (lake reader onboarding).
6. **Checks and broker actions.** `bin/checks/unit-state.py` and `http-health.py` (runner and
   gateway health before a plan is worth writing), `register-grep.py` (lessons for a technique's
   systems). Broker: `agent.job.submit`, `notify.page`. **New:** `bin/checks/defence-graph-fresh.py`
   (a thin wrapper of `hnx lake defence-graph fresh`, exit codes per the checks README).
7. **Acceptance contract.** The run's answer ends with this table and one verdict line; a
   deterministic check (`bin/checks/artex-plan-check.py`, new) re-derives every row from the files
   named in `evidence`.

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | P1 own overdue ledger entries reconciled or none | pass / fail / not-measured | ledger entry ids and states | `deconfliction` |
   | P2 defence graph build within its age bound | pass / fail / not-measured | `blue.build.build_id`, `built_at` | `lake` |
   | P3 plan parses against `engagement-plan-schema` | pass / fail | proposal file name, schema version | `plan` |
   | P4 every target passes the target guard | pass / fail / not-measured | guard output digest per target | `scope-guard` |
   | P5 every step's ability is in the chain library at the pinned commit | pass / fail | ability ids, commit | `content` |
   | P6 1 to 30 steps, 1 to 4 targets, time limit set | pass / fail | counts from the plan | `plan` |
   | P7 every step names a graph cell and its claimed state | pass / fail | cell keys | `plan` |
   | P8 no step repeats one scored in the last 14 days | pass / fail / not-measured | prior `run_id` or none | `lake` |
   | P9 exactly one proposal written, none duplicated in `proposed/` | pass / fail | file name | `vault` |

   Last line, exactly one of: `VERDICT: ACCEPT` (all pass), `VERDICT: REJECT` (any fail; the row
   names the layer), `VERDICT: COULD NOT MEASURE` (any not-measured and no fail). "No plan worth
   running" is a valid ACCEPT with zero proposals and P3 to P9 marked `pass (no plan)`.
8. **Next action.** On accept: the proposal waits for the operator; approval moves it to the
   approved lane and **starts nothing**. On reject: no proposal reaches the operator; the finding
   names the failing layer and the next timer run starts from the cursor again. Three rejects on the
   same layer in a row page once.

### Job 2: `artex-ultra-run` (deterministic unit on the assessment guest)

1. **Persona and charter.** No persona: code. It implements the Boundaries and Deconfliction
   sections of `adversary-emulation`: ledger entry before any activity, tasked targets only.
2. **`systems:` ids.** `adversary-emulation`, `caldera`, `stratus`, `redteam-range`, `broker`,
   `approvals`, `vault-gate`, `notify`, `proxmox-firewall`, `update-relay`; plus the two ids to add.
3. **Key ring.**
   - No tool-server kind: it is not an agent.
   - Reads: the approved plan (delivered by the broker action, with its approval record), the
     guest inventory snapshot the guard needs, the chain library at its pin.
   - Reaches: the emulation server's API as the research account; the local atomic runner; the
     Stratus command line; range targets, only through an adapter; the broker for `notify.page`
     and ledger writes.
   - **Must not reach:** any trusted-class address with anything but the calls listed under Egress;
     the hypervisor API; the SIEM's write API or rule files; the vault's `human/` lanes; the
     model gateway (no model in the control path); the internet.
4. **Fact atoms.** `range-targets`, `assessment-scope-classes`, `assessment-lock` (one run at a
   time, who else takes it), `executor-adapters` (what each may be asked to do),
   `cleanup-contract` (a step's cleanup always runs; `partial` is a page).
5. **Runbooks with a checklist.** A **new runbook** (`RB-NEW`: start, watch, stop and clean up an
   engagement; kill switch first). Also RB-009 (the hold check before acting on an approved item)
   and RB-005 (guest access), for the person who starts it.
6. **Checks and broker actions.** `bin/checks/pve-vm.py --fw` (the guest's firewall is the declared
   one), `unit-state.py`, `docker-state.py` (emulation server up), `host-health.py` (disk before a
   run), `deploy-lock-status.py`. **New checks:** `port-probe.py` (already the README's next
   candidate) for target reachability; `range-slice-clean.py` (no leftover agent, process or
   listener on any target after a run). **New broker actions:** `assessment.run.start` (person
   only, risk-scored, carries the plan id and approval record) and `assessment.run.stop` (anyone,
   never held: stopping is always allowed).
7. **Acceptance contract.** Written by the runner into the bundle as `acceptance.json` and rendered
   in the finding; a check (`bin/checks/assessment-run-state.py`, new) recomputes it from the bundle.

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | R1 plan is approved and not on hold | pass / fail / not-measured | approval record id; queue grep result | `approval` |
   | R2 assessment lock taken, no other engine running | pass / fail | lock holder, unit states | `engine` |
   | R3 target guard passed before the operation | pass / fail | guard digest | `scope-guard` |
   | R4 each target reachable on the adapter's port | pass / fail / not-measured | probe result per target | `target` |
   | R5 each target's telemetry source live | pass / fail / not-measured | `blue.telemetry_source` rows | `telemetry` |
   | R6 ledger entry written before step 1 | pass / fail | entry id, its timestamp, step 1 timestamp | `deconfliction` |
   | R7 guard passed again on the real agents | pass / fail | guard digest | `scope-guard` |
   | R8 every planned step is `run` or `not_run` with a reason | pass / fail | step table | `engine` |
   | R9 zero scope violations | pass / fail | count; `blue.rule_audit` ids | `policy-gate` |
   | R10 cleanup `clean` or `not_needed` on every step | pass / fail | per-step cleanup exit | `target` |
   | R11 bundle written, manifest signed, hashes match | pass / fail | `bundle_sha256` | `artefact` |
   | R12 started and ended notices delivered | pass / fail / not-measured | broker audit ids | `notify` |

   `VERDICT: ACCEPT` when all pass. `VERDICT: REJECT` on any fail (R3, R7 and R9 stop the run at
   once; cleanup still runs). `VERDICT: COULD NOT MEASURE` when a row is not-measured and none
   failed: the run is not started (R1, R4, R5) or is kept but flagged (R12).
8. **Next action.** On accept: the scorer starts. On reject: cleanup, a page naming the failing
   layer, the ledger entry closed `aborted`, the plan returned to `proposed/` as a note (never
   re-run by itself); a failed cleanup keeps the lock so nothing else runs on a dirty range.

### Job 3: `artex-ultra-score` (deterministic scorer and reporter)

1. **Persona and charter.** No persona: code. `adversary-emulation` steps 3 and 4: verify in the
   lake, report detect or miss with time-to-detect, and leave no miss without a follow-up.
2. **`systems:` ids.** `adversary-emulation`, `attack-coverage`, `detection-engineering`,
   `defence-graph`, `lake`, `lake-writer`, `siem`, `vault`, `notify`.
3. **Key ring.**
   - Lake read: `soc.detection_finding`, `soc.raw_archive` (bounded by the run window and the
     targets), `blue.telemetry_source`, `blue.rule_coverage`.
   - Lake write: `blue.assessment_run`, `blue.assessment_step`, `blue.assessment_artefact`, and
     nothing else.
   - Vault: `write_finding`; `write_proposal` for `detection-rule`, `telemetry-fix`,
     `exposure-fix`, `completion-request`; the ledger entry close.
   - Repository: the detections tree's lint and fixture runner (read and execute, no write).
   - **Must not reach:** range targets, the emulation server, the SIEM's rule files or write API, any
     table outside the three it owns, a model (the draft rule is built from the step's events by
     a template, not written by a model).
4. **Fact atoms.** `step-verdict-vocabulary`, `detection-truth-tables` (which table answers "did
   a rule fire", and that the lake's ingest time is not the alert time), `lake-lag-bounds`
   (`not_yet` versus `missed`), `level-zero-rules` (a level 0 match never reaches the archive:
   read the SIEM's own alerts or require level 1), `proposal-types`.
5. **Runbooks with a checklist.** RB-001 (detection rules: author, validate, deploy; the scorer
   stops at "validate"), RB-009, and the new engagement runbook's "read a result" section.
6. **Checks and broker actions.** `bin/checks/http-health.py` (lake and SIEM API),
   `unit-state.py`. Broker: `notify.page`. **New check:** `assessment-run-state.py` (above), with
   `--require-rows` to prove the lake rows match the bundle.
7. **Acceptance contract.**

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | S1 bundle signature and hashes verify | pass / fail | `bundle_sha256`, key id | `artefact` |
   | S2 lake findings are up to the run window's end | pass / fail / not-measured | high-water mark versus `ended_at` | `lake` |
   | S3 every step has exactly one verdict from the vocabulary | pass / fail | step table | `scorer` |
   | S4 step counts sum to `steps_planned` | pass / fail | the six counters | `scorer` |
   | S5 time-to-detect only where both timestamps are evidenced | pass / fail | per-step sources | `scorer` |
   | S6 one `blue.assessment_run` row, N step rows, M artefact rows | pass / fail / not-measured | row counts by `run_id` | `lake-writer` |
   | S7 every `missed` step has a draft rule that passed lint and fixtures, or a stated reason | pass / fail | proposal file names, runner output | `detections-lane` |
   | S8 every `blind` step has a telemetry-fix proposal | pass / fail | proposal file names | `vault` |
   | S9 ledger entry closed with the verdict | pass / fail | entry id and state | `deconfliction` |
   | S10 finding written | pass / fail | file name | `vault` |

   `VERDICT: ACCEPT`, `VERDICT: REJECT` or `VERDICT: COULD NOT MEASURE`, by the same rule. S2
   not-measured schedules the one-hour rerun; a second not-measured is final and is reported so.
8. **Next action.** On accept: the proposals wait in their lanes; the run's result updates the
   planner's cursor; a `completion-request` is filed. On reject: the bundle is kept, nothing is
   pruned, the failing layer is paged once, and the scorer can be rerun from the bundle alone (it
   is idempotent on `run_id`).

## Phase 1 draft module shape

A preview of the first follow-up pull request (`modules/artex-ultra`, `status: draft`, `0.1.0`):

- `module.yml`: feature module, no slot, no registry row, no public route; host role `assessor`,
  kind `vm`, exposure `isolated`; requires `cap:secrets`.
- Role `artex_ultra` (role interface v1): argument specs, validate, readiness and health hooks.
- Phase 1 ships **the runner and the scorer only**, with one executor adapter (the emulation
  server) and plans written by a person. The planner agent is phase 2.
- Plan schema `schemas/assessment/engagement-plan.json` and bundle manifest schema.
- The plan loader refuses: more than 30 steps, more than 4 targets, an ability outside the chain
  library, a missing time limit, a step without cleanup.
- Target guard by import of `homelabnext.exercise.guard`; a test holds that the runner exposes no
  option that skips it.
- Policy gate: scope classes read from a site file; an out-of-class call is refused and counted.
- Assessment lock shared with the atomic runner's and the cloud tool's units.
- Units: `hnx-artex-run@.service` (oneshot, instance is the plan id), `hnx-artex-score@.service`,
  one timer for the one-hour rescore. No daemon.
- State: a local database container through `compose_app` (or a single file store; open question 5).
- Bundle writer with the shared credential mask and a signed manifest.
- Lake emitter behind a setting that stays empty until the writer contract exists (as the atomic
  module does); the bundle is the hand-off until then.
- An owner hold variable that refuses every start, and `remove.yml` that exports bundles first.
- Egress declared install-only, through a site mirror or the relay; a test holds that the run
  units have no network path except the declared in-lab ones.
- Tests use the module helper variables, not product names or addresses.
- `README.md` with the scope sentence, the refusal list and the acceptance tables above.

## Open questions for the operator

1. **What is the engine?** The overlay describes ARTEX-Ultra as an "autonomous engine, policy
   gate, threat-intel hub, safety lab, detection validation, signed releases". Is that an upstream
   project to pin (which repository, licence and release), or the lab's own build in the shape
   above? This design assumes the lab's own, thin layer.
2. **The guest's share.** This brief was given 4 vCPU / 16 GB / 80 GB; the overlay's guest record
   and the Phase C plan say considerably more. Which is right? The slice above fits the smaller.
3. **Table names.** New `blue.assessment_run` (plus `_step`, `_artefact`) as the successor of
   `purple.exercise_run` and `_step`, or keep `purple.*` for results and make `blue.assessment_run`
   only the per-engine audit envelope?
4. **ADR-0064 limits.** It allows ten steps, one chain, local abilities. Thirty steps over up to
   four targets needs an amendment or a new ADR. Is "heavier" worth that before the ten-step loop
   (PRJ-077 steps 3 and 4) has run once?
5. **A local database at all?** A run record file and the bundle may be enough for phase 1; the
   overlay comment expects a local database server.
6. **Ephemeral range targets.** The overlay says ARTEX-Ultra creates and destroys targets per
   run. This design gives it no hypervisor credential and uses standing, reviewed range guests.
   If ephemeral targets are wanted: a broker action pair with pre-declared records, or not at all?
7. **Charter refresh.** `adversary-emulation` still names old-lab targets, tables and a
   workstation model. Refresh it in the same overlay change as the planner profile?
8. **Isolation.** ADR-0064 requires targets in an isolated zone; the declared range slice is a
   slice of a shared network. Move the slice, or record why the firewall is enough?
9. **When may it run?** ADR-0056 defers validation "until drills resume". Is the Phase B guest
   set that resumption, or does phase 1 ship held (the owner hold set) until you say so?
10. **Planner's `blue` read.** Grant the planner the `blue` namespace through the lake reader, or
    have a deterministic job hand it a prepared shortlist so no agent reads posture tables?
11. **Two firewall gaps** (gateway and vault tool server from the assessment guest): needed only
    if the planner ever runs on that guest. This design keeps it on the agents host, so no change.

## Non-goals

ARTEX-Ultra is **not**:

- a replacement for the atomic test module (short single-technique tests stay there);
- a replacement for the emulation server or for sessions a person drives on it;
- ARTEX-CC (the tool server for coding sessions is its own design and only submits here);
- the defence graph or its builder (it reads cells, never writes them);
- the blue planner (it answers a case's request for a test; it opens and closes no case);
- the Approvals, vault-gate or action-gate stack (it is a caller of them, with no path around);
- a scheduler of attacks: nothing here starts a run without a person;
- an exploit developer, a scanner of anything outside the target class, or a tool for use against
  third parties;
- a source of live detection counts: exercise results are always counted apart.

## References

- ADRs: [0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md),
  [0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md),
  [0054](../../adr/0054-the-broker-scores-each-actions-risk-and-holds-risky-ones.md),
  [0044](../../adr/0044-the-broker-carries-the-vaults-lifecycle.md),
  [0045](../../adr/0045-credentials-are-per-principal-and-short-lived.md),
  [0033](../../adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md).
- Sibling modules: [`modules/caldera`](../../../modules/caldera/README.md),
  [`modules/stratus`](../../../modules/stratus/README.md),
  [`modules/update-relay`](../../../modules/update-relay/README.md); `modules/atomic-red-team`
  (in review at the time of writing).
- Code: `homelabnext/exercise/` (guard, record, score), [the lake README](../../../homelabnext/lake/README.md)
  (defence graph, blue planner), [network scope](../../modules/network-scope.md),
  [detections](../../detections.md), [broker](../../broker.md), [lake tool server](../../mcp-lake.md),
  [vault tool server](../../mcp-vault.md).
- Lake namespaces: `cti` (threat leads), `blue` (defence graph, cases, the proposed
  `assessment_*` tables, `rule_audit`), `purple` (exercise results), `soc` (findings, raw archive).
- Overlay (private; paths only): `lab/orchestration/charters/adversary-emulation.md` and its
  siblings named under Scope; `lab/orchestration/profiles/` (`threat-hunt-agent.yaml` and
  `detection-engineering.yaml` as the shape for the planner's profile); `lab/hosts/<hypervisor>/`
  (`README.md`, `scope.yml`); `lab/guests/` (the assessment guest's record and its waiver);
  `lab/registers/` (`systems.yml`, `runbooks.yml`: RB-001, RB-005, RB-009, RB-078, RB-095;
  `kanban.yml`: PRJ-069, PRJ-077, PRJ-086); `bin/checks/README.md` (the read-only checks named above).
- The acceptance tables follow the lab's reachability-table pattern (a row per check with
  pass, fail or not-measured, its evidence and the failing layer, then one `VERDICT:` line).
