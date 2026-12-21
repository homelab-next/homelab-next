---
summary: Design draft for blue-correlator, the batch job that groups findings from several sources into correlation records for the blue planner and the analyst.
summary_of: outline:sha256:286cba30b2c19c8d
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# blue-correlator: cross-source correlation records for the planner and the analyst (design)

Status: draft for the operator's review, 2026-12-21. Nothing here is built. This file is a design
only: no module, role or test ships with it.

**Read this first.** The lab's records say very little about this component. The analyst guest's
record gives it one word in a list: the guest hosts the incident-analysis worker (IRTEX), *signal
correlation*, a draft rule generator and a hardening-recommendation writer. No charter, profile,
PIR, objective or kanban card names a correlator, and no stub exists in this tree. Three recorded
facts shape the proposal below, and the rest is marked `TODO` or listed under
[Open questions](#open-questions-for-the-operator):

- [ADR-0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md)
  plans **alert-triggered cases** (its phase 6) that must "coalesce by rule and asset", and says
  the planner is "not a replacement for the SIEM's own correlation". That phase is not built: the
  planner v1 takes threat leads only. Something has to hand it grouped alerts.
- The old lab ran a risk-based correlation engine whose alerts the `detection-engineering` charter
  still tells its agent to weigh above single-rule alerts. The new lab has no successor to it
  (`TODO: operator confirms` that this component is meant to be that successor).
- The lake already holds five kinds of finding that nothing joins: detections, novelty findings,
  late indicator sightings, agent audit records and exercise step results.

The worklist entry that queues this component lives on the deploy seat and was not read for this
draft.

This page names no guest, address, VM id or hypervisor. "The analyst guest", "the assessment
guest" and "the agents guest" are roles; their names, addresses and firewall rows are in the
site's private overlay.

## Purpose

blue-correlator is a **lab-internal batch job with no model**. Every few minutes it reads the
findings the lab already stores (rule hits, novelty findings, late indicator sightings, agent
audit records, exercise and assessment steps), groups the ones that belong together by asset,
identity, indicator, rule and time, and writes one **correlation record** per group. A record says
which sources saw what on which entity in which window, whether it was the lab's own exercise or
its own infrastructure, and what the defence graph says about that asset. The blue planner reads
records as case triggers, the analyst worker reads them as the starting join for a run or an
incident, and people read them in the digest. It decides nothing, changes nothing and pages
nobody. **Scope:** lab-internal audit and security research on infrastructure the operator owns.
Use outside the lab, or by a third party, requires the operator's explicit permission.

## Scope

**What blue-correlator owns**

1. **The correlation recipes**: a small, closed, versioned list of deterministic grouping rules
   (below). A recipe is data in a settings file, reviewed like a detection.
2. **The correlation records**: three append-only lake tables and one view (see
   [Outputs](#outputs)), and their freshness.
3. **The origin label** of each record: `live`, `exercise`, `own_infra`, `mixed` or `unknown`. An
   exercise the lab ran against itself must never look like an intrusion, and the loudest group is
   usually the lab's own scanner (lesson LL-054).
4. **Its own honesty about gaps**: a source it could not read is named on the record
   (`could_not_measure`), never treated as "nothing there".

Phase 1 recipes (each one a row in the settings file, with its window and thresholds):

| Recipe | Groups | Window |
|---|---|---|
| `multi-source-asset` | findings from two or more *source kinds* on one asset | 60 minutes |
| `tactic-chain` | findings covering three or more distinct ATT&CK tactics on one asset | 24 hours |
| `indicator-fanout` | one indicator (address, name, hash) seen on three or more assets | 24 hours |
| `late-and-live` | a late indicator sighting plus any other finding on the same asset | 7 days |
| `agent-and-host` | an agent audit record (a refused or held tool call) plus a host or network finding on the asset that agent runs on | 30 minutes |
| `exercise-match` | findings that fall on a recorded exercise step's asset, technique and time | the step's own window |

**What it deliberately does not own**

| Neighbour | It does | blue-correlator does not |
|---|---|---|
| Defence graph (`blue.exposure`, `blue.telemetry_source`, `blue.rule_coverage`, `blue.coverage_gap`, `blue.lead_gap`) | a twice-daily **snapshot** of what the lab runs, logs and covers; latest build only | rebuild, edit or replace any of it; it reads cells and copies their state onto a record at correlation time |
| Blue planner | opens, budgets and closes cases; decides; writes proposals | open a case, give a verdict, or write to the vault |
| IRTEX (analyst worker, design in the same folder, pull request open) | rebuilds **one** run or incident in depth, gives each step a verdict, drafts a rule | analyse or explain; it hands IRTEX the group, not the story |
| The SIEM and its native rules | real-time, in-engine correlation (frequency, same-field, parent chains) that raises alerts | raise an alert, write or tune a rule, or read inside the engine; it joins what **left** the engine with sources the engine never sees |
| `risk-score` module ([ADR-0060](../../adr/0060-a-risk-scorer-that-scores-only-what-it-can-see.md)) | one number per host, from findings | score anything; a record carries a `strength` class, not a number (open question 4) |
| `retro-hunt` module ([ADR-0063](../../adr/0063-search-the-lakes-history-when-a-new-indicator-arrives.md)) | finds late sightings | search history; it only joins the sightings that module stored |
| `alert-intake` module | one alert into the case store, one page | touch the case store or the pager |
| Engines on the assessment guest (atomic actions, chains, cloud scenarios, the scenario runner) | run methods on range targets | run anything; it reads their run records |
| Charters `detection-engineering`, `threat-hunt-agent` | triage alerts, hunt on a hypothesis | triage or hunt |

The overlap that needs a ruling is with IRTEX's own "signal correlation" item: this design moves
the standing, cross-source join here and leaves IRTEX the per-run reconstruction (open question 3).

## Where it runs

On **the analyst guest**, beside IRTEX. Three candidates were weighed:

| Candidate | For | Against |
|---|---|---|
| **The analyst guest** (chosen) | the guest's record already lists correlation as its job; default-deny egress and no target-class route, so a job that reads attacker-controlled strings sits where nothing can be reached; its first reader (IRTEX) is local; exercise records are that guest's daily material | the guest is planned, not built; it has a lake-ingest route but no recorded lake-query route (open question 1) |
| The agents guest | the defence graph and the planner already run there with a working lake login | it also runs every model-driven agent and the gateway; a 15-minute batch would compete inside the CTI window the planner is told to stay out of; and it would put a third writer on the planner's own service account |
| A new small guest | cleanest isolation | one more guest to patch, back up and enrol for a job that needs about one core |

If the analyst guest is not built when the module is ready, the same role installs on the agents
guest under its own user and login: the module is placement-agnostic, and only the two firewall
rows differ. That fallback is the operator's call, not a default.

Footprint, as a share of the analyst guest (4 cores and 16 GB in its record; the IRTEX design takes
2 cores, 6 GB and 30 GB of disk):

| | Guest total | blue-correlator slice | Notes |
|---|---|---|---|
| CPU | 4 cores | 1 core (`CPUQuota=100%`) | the engine does the joins; the job waits on queries |
| Memory | 16 GB | 2 GB (`MemoryMax`) | member rows of one look-back window, bounded by a row limit per recipe |
| Disk | 100 GB (the record's figure) | 5 GB | settings, a checkpoint file, logs; no copy of any event |

No GPU and no model. The SIEM agent on the guest is unchanged.

## Inputs

**Lake tables, read-only, every query bounded on time.** The job reads finding rows and counts;
it never copies raw event text into a record.

| Table | Used for | Status |
|---|---|---|
| `soc.detection_finding` | rule hits: asset, rule id, techniques, time. The main input | in this tree |
| `soc.novelty_finding` | advisory novelty findings ([ADR-0036](../../adr/0036-behavioural-novelty-baselines-are-deterministic-and-advisory.md)) | in this tree; `TODO: operator confirms` it is written at this site |
| `retro.sighting` | late indicator sightings ("found later, not caught at the time") | named in ADR-0063, which is still *proposed* |
| `soc.agent_audit` | agent tool calls with tactic and technique (the `audit-trail` module) | in this tree |
| `soc.vulnerability_finding` | context only: is the asset known-vulnerable to the technique's CVE | in this tree |
| `soc.dns_activity`, `soc.network_activity` | resolving an indicator to the assets that touched it, for `indicator-fanout` only | in this tree |
| `purple.exercise_run`, `purple.exercise_step` | the origin label and `exercise-match` | named in [ADR-0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md) |
| `blue.assessment_run`, `blue.assessment_step` | the same, for the scenario runner | proposed in the ARTEX-Ultra design, not built: `TODO: operator confirms` which pair is the record of an exercise |
| `blue.rule_audit` | atomic-action audits and scope refusals, as exercise evidence | named by the site's scope guard, no schema yet |
| `blue.planner_case` | which records already became a case (so the digest does not repeat them) | live at this site |
| `risk.score` | read for nothing in phase 1; listed so the boundary is explicit | see open question 4 |

**Defence-graph cells consulted** (read at correlation time, copied onto the record with the
build id they came from):

- `blue.telemetry_source` for the entity's asset: `status`, `last_seen`, `lake_high_water`,
  `lake_lag_s`. This is the job's **watermark**: a source whose high-water mark is behind a
  window's end has not finished arriving, so the record stays `open`.
- `blue.coverage_gap` for each `(asset, technique)` on the record: `state`, so a reader sees at
  once that the group sits on a `blind` or `rule_no_source` cell.
- `blue.exposure` for the asset: `reach` and `agent_input`.
- `blue.build`: the build id and its age. A graph older than its 26-hour bound is recorded as
  `could_not_measure: defence-graph`; the correlation still runs.

**SIEM streams.** In phase 1 the SIEM is read only through the lake (`soc.detection_finding` and,
for source liveness, `blue.telemetry_source`). Two limits follow and are stated on every run row:
a rule match at level 0 never reaches the lake's archive (lesson LL-236), and the findings table
files every stock rule under one id (a stated limit of the defence graph v1), so stock-rule hits
correlate by asset and time but not by rule. Reading the SIEM's alert API directly would lift the
first limit; the analyst guest already has that route for IRTEX. `TODO: operator confirms` whether
the correlator may use it (open question 6).

**Site lists** (settings, from the overlay): the own-infrastructure list (scanners, monitors,
backup sources) for the `own_infra` label; the asset alias map the defence graph already uses, so
both name an asset the same way.

It listens on no port and takes no push. Its only trigger is its timer.

## Outputs

**Lake tables** (shape proposals, not final schemas; every row `tlp: amber`; all append-only):

`blue.correlation`, one row per **revision** of a correlation record:

| Field | Type | Meaning |
|---|---|---|
| `corr_id` | string | `sha256(recipe, recipe_major, entity_kind, entity_id, window_start)`: the same inputs always give the same id |
| `revision`, `revised_at` | integer, timestamp | 1 for the first row; a later row with the same `corr_id` replaces it for readers |
| `content_sha256` | string | digest of the member set and labels; an unchanged record writes no new row |
| `recipe`, `recipe_version` | string | which rule grouped it, and the settings version |
| `entity_kind`, `entity_id` | string | `asset`, `identity`, `indicator` or `agent`, and its canonical name |
| `window_start`, `window_end` | timestamp | the fixed UTC bucket the recipe uses |
| `first_seen`, `last_seen` | timestamp | event times of the oldest and newest member |
| `continues` | string, nullable | the `corr_id` of the previous bucket when the same entity matched there too |
| `state` | string | `open` (sources still arriving), `settled`, `reopened` (a late-class source added a member after settling) |
| `origin` | string | `live`, `exercise`, `own_infra`, `mixed`, `unknown` |
| `exercise_ref` | string, nullable | the run id when `origin` is `exercise` or `mixed` |
| `strength` | string | `single_source`, `multi_source`, `chain` (three or more tactics), `fanout` |
| `source_kinds`, `rule_ids`, `techniques`, `tactics` | lists | what the members cover |
| `member_count`, `asset_count` | integer | sizes |
| `coverage_states` | list of `{asset_id, technique, state}` | copied from `blue.coverage_gap` |
| `graph_build_id` | string | the defence-graph build those cells came from |
| `could_not_measure` | list | sources the run could not read for this window |
| `run_id` | string | the run that wrote this revision |

`blue.correlation_member`, one row per member of a revision: `corr_id`, `revision`, `member_ref`
(`lake://<table>/<uid>`), `source_table`, `source_kind`, `event_time`, `asset_id`, `rule_id`,
`technique`, `excerpt_sha256`. References and hashes only: the member's text stays in its own
table under its own access rule.

`blue.correlation_run`, one row per run: `run_id`, `started_at`, `finished_at`, `window_from`,
`window_to`, `recipes_digest`, `records_new`, `records_revised`, `records_settled`,
`rows_read` per input, `could_not_measure`, `limits` (the level-0 and stock-rule limits above),
`exit_code`, `engine_version`. This is the row the freshness check and the acceptance check read.

`blue.correlation_current`, a view: the newest revision of each `corr_id`.

**What the planner sees.** One query, no new protocol:

```sql
SELECT corr_id, recipe, entity_id, strength, origin, techniques, coverage_states
FROM blue.correlation_current
WHERE state = 'settled' AND origin IN ('live', 'mixed', 'unknown') AND strength <> 'single_source';
```

Each row is a candidate trigger for an ADR-0056 alert case with `trigger_kind: alert` and
`trigger_ref: corr:<corr_id>`. The record already is the "one case per rule and asset per 24
hours" coalescing that the ADR asks for, done in data where it can be replayed. Whether to open a
case, and the daily cap of 30, stay the planner's. The planner change that reads this view is
**not** part of this component (open question 5); until it exists the records feed the digest and
IRTEX only.

**How IRTEX picks it up.** By query, not by push: for a run, `WHERE exercise_ref = :run_id`; for
an incident, `WHERE entity_id = :asset AND window_end >= :from AND window_start <= :to`. IRTEX
takes the member references as its starting join and reads the bytes itself. When the run row
says the correlator could not measure a source, IRTEX falls back to its own join for that source.

**For people.** Counts by recipe, origin and strength go into the planner's existing daily digest
(ADR-0056 decision 10: one digest, nothing else). The job itself sends nothing; a failed run
fails its unit and shows in the last-run record and the freshness check.

## Egress and secrets

**Egress is relay-only.** The analyst guest reaches the outside only through the update relay
(the allow-listing forward proxy of [`modules/update-relay`](../../../modules/update-relay/README.md));
its per-client allow-list is site configuration in the overlay.

| When | Needs | Through the relay |
|---|---|---|
| install and upgrade | the OS package mirror | already listed for the guest's baseline |
| install and upgrade | the pinned runtime release (the job is code in the release, like `hnx risk` and `hnx retro`) | fetched from wherever the site's pin points; no new external name if the wheel is served inside the lab |
| run time | nothing external | none |

At run time it talks to two fleet services: the lake's query endpoint (read) and the lake's ingest
(append). It never calls the SIEM in phase 1, the vault, the notify service, the gateway, the
assessment guest or any target. **No outbound dependency leaves the lab.** Any widening is raised
with the operator before it merges.

**Secrets** are references, read at run time, never in a file of this tree:

| Reference | For |
|---|---|
| `secret:blue-correlator/lake-reader` (proposed) | the read-only engine login: SELECT on the input tables above, nothing else |
| `secret:blue-correlator/lake-writer` (proposed) | INSERT on the three `blue.correlation*` tables only |
| `secret:blue-correlator/siem-api-reader` (proposed, only if open question 6 is yes) | reading alerts |

Two logins, so the reader cannot write and the writer cannot read `soc`. Neither is the defence
graph's login, which owns the whole `blue` schema (open question 2).

## Architecture sketch

**A scheduled batch, not a stream.** The lake's writers commit in batches a few minutes apart, so
a stream reader would see nothing sooner than a timer does; real-time correlation is the SIEM's
job and stays there. One oneshot unit on a timer (15 minutes proposed, open question 7) runs
`hnx correlate run`: read the watermarks, recompute every recipe over a **look-back window** (26
hours proposed, 7 days for `late-and-live`), compare each record with its stored revision, and
append only what changed. A run is bounded by a time limit and a row limit per recipe; past
either, the recipe is `could_not_measure` for that run, not half-written.

**Late data** is the normal case, not the exception: a relayed syslog source is stamped on
receipt, an exercise is scored after it ends, and a late sighting arrives days after the event.
Three rules handle it. (1) Windows are fixed UTC buckets, so an event that arrives late lands in
the bucket it belongs to and the record's id does not move. (2) A record is `open` until every
source it needs has a high-water mark past the window's end **and** a settle delay has passed (6
hours proposed); only `settled` records are offered to the planner. (3) After settling, only the
late-class inputs (`retro.sighting`, exercise and assessment tables, `blue.rule_audit`) may add a
member, which writes a `reopened` revision; an exercise record that arrives late can therefore
turn a `live` record into `exercise`, and the planner sees the change as a new revision.

**Idempotency and replay.** Ids are digests of the inputs, an unchanged record writes nothing, and
the write goes through the lake client's idempotent batch (commit first, checkpoint second, with
the batch id inside the commit), so a crash between the two replays into no new rows.
`hnx correlate run --from … --to …` recomputes any past range from the lake alone; a changed
recipe bumps `recipe_major`, which gives new ids and leaves the old records as history.

```
            inputs (lake, read-only)                       analyst guest
 soc.detection_finding  soc.novelty_finding            +---------------------------+
 retro.sighting         soc.agent_audit      --read--> | blue-correlator.timer     |
 purple.exercise_*      blue.assessment_*              |   hnx correlate run       |
 blue.telemetry_source (watermarks)                    |   1 watermarks            |
 blue.coverage_gap / exposure / build                  |   2 recipes over look-back|
                                                       |   3 label origin          |
            outputs (lake, append-only)                |   4 diff with stored      |
 blue.correlation  _member  _run           <--append-- |   5 append, checkpoint    |
 blue.correlation_current (view)                       +---------------------------+
        |               |                |
        v               v                v
  blue planner      IRTEX worker     daily digest
  (alert-case       (query by run    (counts only)
   trigger, later)   or asset)
```

## Charter / profile mapping

The batch job is deterministic and has no charter or profile of its own: nothing dispatches it and
no model reads a prompt. Its written contract is the acceptance table below plus a short section in
the consumers' charters. In the overlay's `lab/orchestration/`:

| | Name | Change |
|---|---|---|
| Charter | `charters/detection-engineering.md` (existing) | its "weigh correlated alerts above single-rule alerts" rule names the old engine; point it at `blue.correlation_current` once records exist |
| Charter | `charters/threat-hunt-agent.md` (existing) | no change in phase 1: that agent's lake grant excludes the `blue` schema on purpose (open question 2) |
| Charter | `charters/correlation-analyst.md` (new, phase 2 only) | persona and rules for the optional reader below: read-only, one record per task, the untrusted-data block, findings not proposals |
| Profile | `profiles/correlation-analyst.yaml` (new, phase 2 only), id `correlation-analyst-v1`, `agent_key: correlation-analyst` | `local_only: true`, `max_attempts: 1`; toolsets `lake-read`, `vault-shadow` to start |
| Systems sidecar | a row in `profile-systems.yml` | see agent 2 below |

Phase 1 ships the job only. The agent is described so the operator can rule on it now (open
question 8); it is not built until that ruling.

## Agent profile

blue-correlator adds one job, and proposes one optional agent. Each gets the same eight items. The
acceptance tables follow the net-diagnose shape: one row per check with `pass`, `fail` or
`not-measured`, the evidence, and the failing layer, then one `VERDICT` line. The net-diagnose
plan itself was not found in either repository; three fact atoms about its rulings were (under
`lab/agent-docs/facts/networking/` in the overlay), and the shape here follows those and the
description given for this draft (open question 10).

### Job 1: `blue-correlator` (the batch)

1. **Persona and charter.** None: a deterministic job with no model. Its contract is the table in
   item 7.
2. **`systems:` ids** (existing ids of the overlay's `lab/registers/systems.yml`): `lake`,
   `defence-graph`, `detection`, `detection_finding`, `ocsf`, `redteam-range`, `source-census`.
   New id to add: `blue-correlator`.
3. **Key ring.**
   - MCP kinds: none. It is not an MCP caller.
   - Lake tables, read: the input tables under [Inputs](#inputs). Append: `blue.correlation`,
     `blue.correlation_member`, `blue.correlation_run`.
   - Vault paths: none.
   - Repo files: its settings file (recipes, windows, limits) and the own-infrastructure list,
     both installed from the overlay; the defence graph's alias map, read-only.
   - Must **not** reach: any defence-graph or planner table for writing; `soc.authentication`
     (closed to the planner too, and no recipe needs it); the `cti` private collection; the vault
     in any zone; the gateway or any model; the case store; the SIEM's write API or rule files;
     the assessment guest's API; any range target or target-class address; the internet.
4. **Fact atoms** (for the overlay's `lab/agent-docs/facts/blue-correlator/`, one file each):
   `correlation-record-is-not-an-alert` (a record is a grouping, never a detection, and adds
   nothing to detection counts); `correlation-states` (`open`, `settled`, `reopened`, and that only
   `settled` is offered to the planner); `correlation-origin-labels` (what `exercise`, `own_infra`
   and `unknown` mean, and that `unknown` is never read as `live`); `correlation-limits` (level-0
   matches and stock-rule ids, LL-236); `correlation-replay` (the replay command and that a replay
   of unchanged inputs writes nothing). Under existing folders: `iceberg-lake` (the three tables
   join the maintenance set) and `trino` (the two logins and what each may touch).
5. **Runbooks with a checklist.** Existing: lake maintenance (RB-056) and adding a namespace to
   the maintenance allow-list (RB-083), because a 15-minute writer grows snapshots; onboarding a
   session to the read-only lake (RB-078). New, to write with the module: `RB-NEW` "blue-correlator:
   read a run, replay a range, add or retire a recipe".
6. **Checks and broker actions.** Existing `bin/checks`: `unit-state.py` (the timer and service),
   `host-health.py` (disk), `register-grep.py` (lessons by symptom). Existing lab probe:
   `lake-table-fresh` on `blue.correlation_run`, as a new lab check beside the defence graph's and
   the planner's. Broker actions: none. New script to write: `correlation-run-check.py` (reads one
   `blue.correlation_run` row and its records, prints the table below; exit 3 when it cannot
   measure).
7. **Acceptance contract.** One run must produce one `blue.correlation_run` row, and
   `correlation-run-check.py` verifies:

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | C1 exactly one run row for `run_id`, `exit_code` 0, `finished_at` set | pass / fail / not-measured | the row | lake write |
   | C2 every input table was read or is named in `could_not_measure` | pass / fail / not-measured | `rows_read` keys against the settings' input list | lake read |
   | C3 the defence-graph build used is within its age bound, or the graph is in `could_not_measure` | pass / fail / not-measured | `graph_build_id`, build age | defence graph |
   | C4 every new or revised record has at least `min_members` members and each member has a reference and a hash | pass / fail / not-measured | `corr_id`s lacking one | recipe |
   | C5 every `corr_id` recomputes from its own fields | pass / fail / not-measured | count of mismatches | id |
   | C6 no `settled` record has a needed source whose high-water mark is behind `window_end` | pass / fail / not-measured | the `corr_id`s and the lagging source | watermark |
   | C7 every record has one `origin` from the vocabulary, and `exercise` or `mixed` carries an `exercise_ref` that exists | pass / fail / not-measured | count per origin; dangling refs | origin label |
   | C8 a second run over the same range and inputs writes zero record rows | pass / fail / not-measured | `records_new` and `records_revised` of the rerun | idempotency |
   | C9 the planted fixture group in the self-test table is found (as `retro-hunt` proves its own search each run) | pass / fail / not-measured | the fixture's `corr_id` | recipe engine |
   | C10 no query ran without a time bound, and none over the row limit | pass / fail / not-measured | widest window, largest row count | query guard |

   Last line, exactly one of: `VERDICT: CORRELATED`, `VERDICT: CORRELATED WITH GAPS` (at least one
   `not-measured` or a non-empty `could_not_measure`), `VERDICT: COULD NOT MEASURE` (no input
   answered), `VERDICT: FAILED`.
8. **Next action.** On accept (`CORRELATED`): nothing; the next timer run proceeds and the planner
   may read settled records. On `CORRELATED WITH GAPS`: the gap is on the run row and in the
   digest; three runs in a row with the same gap make the freshness check fail. On reject
   (`FAILED`, `COULD NOT MEASURE`): the unit fails, the last-run record shows the failing layer,
   records of that range stay as they were, and the next step is the new runbook's replay
   checklist. A failed C5, C8 or C9 also stops the planner from reading new records until a
   person has looked (a setting the check flips, not a deletion). Nothing pages.

### Agent 2: `correlation-analyst` (optional, phase 2, not built by default)

1. **Persona and charter.** A read-only analyst that takes **one settled record** and writes a
   short finding: what the group most plausibly is, what would confirm or refute it, which
   existing charter should take it. Charter `correlation-analyst` (new). It runs on the agent
   runner where the other profiles run, not on the analyst guest, which has no gateway route.
2. **`systems:` ids.** `lake`, `detection-engineering`, `defence-graph`, `hermes-vault`,
   `blue-correlator` (new).
3. **Key ring.**
   - MCP kinds: `lake-read` (with a caller grant limited to the `blue.correlation*` tables and
     the member tables' rows it is handed); `vault-shadow` first, `vault` only after a ruling.
   - Lake tables, read: `blue.correlation_current`, `blue.correlation_member`,
     `blue.coverage_gap`; member rows by reference. Write: none.
   - Vault paths: write `agents/findings/correlation-analyst-shadow/` (shadow) or
     `agents/findings/correlation-analyst/` (real); read its own findings folder and
     `agents/deconfliction/`. No proposal writes: a finding that needs a change goes to the
     planner or to `detection-engineering`.
   - Repo files: none.
   - Must **not** reach: any write to the lake; `proposed/` and the `human/` zones; the rest of
     `blue` (exposure and planner tables); the `cti` private collection; any model outside the
     lab gateway; any system it could act on.
4. **Fact atoms.** The five `blue-correlator` atoms above, plus `detection-engineering` (who
   takes a correlated alert) and `hermes-vault` (finding naming, the shadow lane).
5. **Runbooks with a checklist.** Existing: the vault lifecycle (RB-009), lake onboarding
   (RB-078). New: one checklist step in the `RB-NEW` runbook above, "read one analyst finding
   against its record".
6. **Checks and broker actions.** Existing: `register-grep.py`. Broker actions: none (finding
   writes go through the vault server's tool). New script: `correlation-finding-check.py`.
7. **Acceptance contract.** One run must produce one finding file whose front matter a check can
   read:

   | Check | Result | Evidence | Failing layer |
   |---|---|---|---|
   | A1 one finding for the task's `corr_id` and `revision` | pass / fail / not-measured | file name, front matter | vault write |
   | A2 the record was `settled` at read time | pass / fail / not-measured | `state` in the front matter against the lake | task intake |
   | A3 every claim cites a member reference that is in the record | pass / fail / not-measured | cited refs not in the member set | model output |
   | A4 `assessment` is one of `benign_known`, `own_activity`, `needs_look`, `cannot_tell` | pass / fail / not-measured | the value | model output |
   | A5 at least one successful local model call, zero failovers | pass / fail / not-measured | gateway turn records for the trace id | gateway |
   | A6 the finding is under the length cap and quotes no raw event text | pass / fail / not-measured | size; quoted-string scan | untrusted-data rule |

   Last line, exactly one of: `VERDICT: ASSESSED`, `VERDICT: CANNOT TELL`, `VERDICT: FAILED`.
8. **Next action.** `ASSESSED` with `needs_look`: the planner may use the finding as case
   context; a person sees it in the digest. `benign_known` or `own_activity`: a candidate for the
   own-infrastructure list, as a proposal written by a person or by `detection-engineering`, never
   by this agent. `CANNOT TELL`: recorded, not retried for the same revision. `FAILED`: the task
   fails once (`max_attempts: 1`) and the record stays unassessed.

## Phase 1 draft module shape

A preview of the first follow-up pull request, once this design is accepted and questions 1 and 2
are answered. Not part of this change.

- `modules/blue-correlator/module.yml`: kind feature, names slots and no product, no public
  route; host role `analyst`, kind `vm`, footprint 1 vCPU, 2 GB, 5 GB; requires `cap:secrets`,
  `cap:lake-query`, the lake write capability.
- `modules/blue-correlator/README.md`: one screen, with the scope line and the egress table.
- `playbooks/install.yml`, `upgrade.yml`, `remove.yml`.
- Role `blue_correlator` (role interface v1): `defaults/main.yml`, `meta/argument_specs.yml`,
  `meta/main.yml`, `handlers/main.yml`.
- `tasks/main.yml` and one file per stage: `validate.yml`, `dirs.yml`, `config.yml`, `units.yml`,
  `health.yml`, `readiness.yml`, `export.yml`, `upgrade.yml`.
- `templates/blue-correlator.service.j2` and `.timer.j2`: oneshot, own user, no new privileges,
  `CPUQuota`, `MemoryMax`, no listening socket.
- `templates/correlate.json.j2`: recipes, windows, look-back, settle delay, row and time limits,
  the input list; secrets by reference only.
- The code in the runtime release: `homelabnext/correlate/` (recipes, watermark, origin label,
  diff, writer) and the `hnx correlate run | replay | fresh` commands.
- Lake schemas for the three tables and the view, with the tables in the maintenance set from day
  one.
- A self-test table with one planted group, checked at the start of every run.
- Under the module tests folder, the module helper its siblings have (`MID`, `ROLE_DIR`, `var`)
  and one test file: manifest, argument specs, every template rendered, the refusal cases (an
  unbounded query, a missing secret reference, a recipe with no window).
- Golden fixtures: a mixed day (a live multi-source group, an exercise, a scanner burst, a late
  sighting that reopens a record) and its expected rows; a replay test that expects zero new rows.
- The wrapper that writes the last-run record, and the shared-file rows a module needs (module
  index, script catalog, last-run list), in that pull request and not before.
- `changelog.d/add-blue-correlator-module.md`.
- Phase 1 leaves out: the planner's reader of the view, the `correlation-analyst` agent, the
  direct SIEM read, any score.

## Open questions for the operator

1. **Where it runs.** The analyst guest, as drafted? It needs a lake-query route that the guest's
   record does not list today (it lists lake ingest and the SIEM API). Or the agents guest until
   the analyst guest is built?
2. **Schema ownership.** The defence graph's login owns the whole `blue` schema. Should the
   correlation tables live in `blue` with a second, narrower writer (drafted), or in their own
   schema? This also decides who may read them: the hunt agent is kept out of `blue` on purpose,
   yet correlation records are exactly what a hunter or triager wants.
3. **Overlap with IRTEX.** IRTEX's draft lists "signal correlation" as its own item. Does the
   standing join move here, with IRTEX reading records, as drafted?
4. **Overlap with the risk scorer.** Both read findings per host. Is a `strength` class enough, or
   should a record feed (or read) `risk.score`?
5. **Overlap with the defence graph and the planner.** Is a correlation record the planner's
   alert-case trigger (ADR-0056 phase 6), replacing its own "coalesce by rule and asset" step, or
   an extra input beside it? And should the defence graph's `fires_30d` learn from records?
6. **Direct SIEM read.** May the correlator read the SIEM's alert API to see level-0 matches and
   real stock-rule ids, or does it stay lake-only?
7. **Cadence and windows.** 15 minutes, a 26-hour look-back and a 6-hour settle delay are guesses.
   ADR-0056 wants an alert case decided within an hour, and a 6-hour settle delay breaks that for
   slow sources: settle per source class instead?
8. **Does anything here call a model?** Phase 1 does not. Is the optional `correlation-analyst`
   wanted at all, and if so shadow-only on the agent runner as drafted?
9. **Is it the successor of the old risk-based correlation engine?** If so, which of that engine's
   thresholds and tactics weights should the recipes carry over, and who reviews a recipe change?
10. **The net-diagnose plan.** Only three fact atoms about its rulings were found. Where is the
    plan, and should a fourth result (`needs-claude`, as that plan uses for a hop an agent cannot
    take) exist here?
11. **Isolation.** Is sharing the analyst guest with IRTEX acceptable, given that IRTEX holds
    tokens for the assessment guest's API and this job must not?
12. **Recipes that name the site's own hosts** belong in the overlay (ADR-0056 decision D6). Is a
    generic recipe list in this tree plus site thresholds in the overlay the right split?
13. **Names.** `blue-correlator` as module and systems id, `blue.correlation*` as tables,
    `correlation-analyst` as charter and profile?

## Non-goals

blue-correlator plugs into the existing loop. It replaces none of it.

- **Not a decision-maker.** The planner decides and people rule. A record has no verdict.
- **Not an attack generator.** It runs no method, requests none, and has no route to a target.
- **Not a SIEM rule writer.** It drafts, tunes and deploys no rule, and proposes none. A group
  that deserves a rule reaches `detection-engineering` or IRTEX, which draft it.
- **Not a replacement for the defence graph.** The graph is the snapshot of what the lab runs,
  logs and covers; records are events grouped over time that *cite* graph cells.
- **Not the SIEM's correlation.** Real-time, in-engine chains stay native rules.
- **Not a detection.** A record adds nothing to detection counts, coverage or a host's score.
- **Not an alert or a pager.** It sends nothing.
- **Not a case store or a triage desk.** It dispositions nothing.
- **Not a copy of the events.** References and hashes only.
- **Not for use outside the lab** without the operator's explicit permission.

## References

- [ADR-0056](../../adr/0056-defensive-agents-adapt-the-labs-defences-by-self-audit-and-self-validation.md):
  the defence graph, the case graph, the planner, alert-triggered cases (decision 15, phase 6),
  the digest (decision 10), decisions D6 and D8.
- [ADR-0064](../../adr/0064-run-emulation-chains-only-on-tagged-range-guests.md): exercise runs
  and steps. [ADR-0060](../../adr/0060-a-risk-scorer-that-scores-only-what-it-can-see.md): the
  risk scorer. [ADR-0063](../../adr/0063-search-the-lakes-history-when-a-new-indicator-arrives.md):
  late sightings. [ADR-0036](../../adr/0036-behavioural-novelty-baselines-are-deterministic-and-advisory.md):
  novelty findings. [ADR-0049](../../adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md):
  native rules and why the engine keeps its own correlation.
  [ADR-0033](../../adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md): labels and ceilings.
- [The lake package](../../../homelabnext/lake/README.md) (idempotent batch writes),
  [detections](../../detections.md), [risk](../../risk.md), [retro](../../retro.md),
  [novelty](../../novelty.md), [egress](../../modules/egress.md),
  [the module manifest](../../modules.md).
- Sibling modules: [`risk-score`](../../../modules/risk-score/README.md),
  [`retro-hunt`](../../../modules/retro-hunt/README.md),
  [`audit-trail`](../../../modules/audit-trail/README.md),
  [`alert-intake`](../../../modules/alert-intake/README.md),
  [`source-census`](../../../modules/source-census/README.md),
  [`update-relay`](../../../modules/update-relay/README.md).
- Sibling designs of the same day, each in an open pull request and so named here, not linked:
  the IRTEX design and the ARTEX-Ultra design (`2026-12-21-irtex-design.md`,
  `2026-12-21-artex-ultra-design.md` in this folder once merged).
- In the site's private overlay (not linked from a public page): the analyst guest's record and
  the self-assessment set's scope file; `lab/docs/` pages on the defence graph and the blue
  planner; `lab/blue/defence-graph.yml`; the engine's access rules; charters
  `detection-engineering`, `threat-hunt-agent`, `honeypot-analyst`, `actor-analyst`,
  `adversary-emulation`; profiles `detection-engineering.yaml`, `threat-hunt-agent.yaml`;
  `profile-systems.yml`; `lab/registers/systems.yml`; `lab/agent-docs/facts/`;
  `bin/checks/README.md`; runbooks RB-009, RB-056, RB-078, RB-083; lessons LL-054 and LL-236; the
  defence graph's and the planner's freshness checks.
- The earlier design in this folder: [the agent file](2026-11-29-agent-file-design.md).
