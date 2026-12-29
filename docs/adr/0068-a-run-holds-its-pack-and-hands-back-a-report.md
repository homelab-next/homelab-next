---
summary: For a profile that opts in, a run's prompt is its recorded pack, and a checked report at its end writes memory; two short helpers per run, no new service.
summary_of: outline:sha256:8580e8ac9c133734
build: built
build_done: 8
build_total: 8
---
# ADR-0068: A run holds its pack and hands back a report

- **Status:** accepted
- **Date:** 2026-12-27
- **Related:** ADR-0026 (stage 3, the agent-runner contract), ADR-0033 (TLP), ADR-0041 (contract
  versions and features), ADR-0044 (the broker's tools), ADR-0045 (credentials per run, a user per
  profile), ADR-0047 (traces, run tokens, budgets, the fleet stop), [Agent profiles](../agent.md)
  ("Context-pack assembler", "Session start", "Agent memory (M-09)"), [orchestration
  controller](../orchestration-controller.md) ("A job's prompt", "The runner seam"),
  `homelabnext/agent/pack.py`, `homelabnext/agent/access.py`, `homelabnext/agent/report.py`,
  `homelabnext/agent/memory.py`,
  `orchestrator/internal/prompt`, `orchestrator/internal/queue`,
  `orchestrator/internal/runner/agent`, `schemas/runner/`
- **Depends-on:** ADR-0037, ADR-0050, ADR-0051
- **Amends:** ADR-0037, ADR-0050, ADR-0051

## Context

### In plain words

Today an agent's run gets a prompt the controller builds, and hands back plain text. The careful record of
what a run was shown (the "pack") and the checked hand-back (the "report") exist as code, but no real run
uses them. So agents cannot write memory, and the memory pass has nothing to read. This record joins them:
for a profile that is switched on, one helper builds and stores the pack and the agent sees exactly that
text; a second helper checks the report at the end and writes memory. A run with no report, or a bad one,
still counts as finished. No new service, port or password. Four choices, decided by the owner on
2026-12-28 as recommended:

1. If a pack cannot be built: run on today's prompt, without memory? **Yes** (the memory pass alone stops).
2. A report comes back as a marked block at the end of the answer, later also as a file; no broker tool? **Yes.**
3. Keep each run's pack and report 30 days, on the controller's host, readable by the platform only? **Yes.**
4. Two short helper programs per run, their cost measured in step 2, and no always-on service? **Yes.**

### The gap

Two halves exist and do not meet.

- **The pack and the report, in Python.** `assemble_pack` and `start_session` build a pack: fenced
  sections, the identifiers of what was rendered, labels, a memory block, and one text. A
  `report_result` (1.3) names its pack, and `MemoryStore.apply_report` applies its
  `memory_updates` only after checking every source against that pack (ADR-0037 decision 7).
  `assemble_pack` is called by `hnx agent pack`, the templates, the access block and the dry run
  of `hnx agent memory consolidate`. `apply_report` has no caller outside tests.
- **The run, in Go.** The controller builds a prompt (`prompt.Build`), puts it into a session
  (`runner.Session.Prompt`), and the agent runner hands it to the runner body as the credential
  `prompt` (ADR-0051 decision 8). The session spec has no pack. A run ends with its answer text
  (`ResponseBody`), never a report.

Three records already wait for the join. Where this record names ADR-0050's steps 4 to 6a (the
memory index file, `[memory-index]` in the prompt, the dry run of the pass and its transcript
reader), it means them as built on their branch, which had not merged when this was written.
Steps 2 to 5 below need them merged first.

- ADR-0037 says the runner applies a report with the session's own pack, which it holds, and
  never looks a pack up by the `pack_id` a model wrote.
- ADR-0050 decision 9 needs "a session that holds its pack, applies its report and dispatches
  with the grants the pack records". Its transcript reader (step 6, part a) reads
  `<runs>/<run_id>/pack.json` and `report.json`, which nothing writes, so a dry run on a live
  site leaves out every run. Its step 5 records the digest of the memory index a prompt carried,
  but not the entries: those wait for the pack's memory block.
- ADR-0051 shipped the runner contract, 1.0, with a prompt in and an answer out.

What shapes the answer:

- **The runtime in use takes a prompt and returns text.** Its body reads the prompt on standard
  input and writes `answer`. A design that needs more from a body excludes it.
- **The agents run on small local models.** They copy a 64-digit hash badly and write long JSON
  badly. A run that did its work and then failed to report is still work done.
- **Memory is `red`.** Every pack is `red` today (ADR-0037 decision 8), so packs and reports stay
  on the host and out of telemetry.
- **One host, one operator, a dozen agents.** Every new process, secret or port has to earn its
  place.
- **The controller's user is not a memory user.** It holds no agent key, has an empty capability
  set, and its facts commands and exec-runner sessions run under it. The memory state and the
  deny file belong to the platform's memory user (ADR-0050 decision 6), which is none of the
  profiles' users.

**A record of its own, not an amendment.** ADR-0051 is accepted and built, and its contract is
frozen at 1.0. ADR-0026 left the contract to "its own ADR". This design touches three code bases
(the controller, the agent library, the contract), adds schema minors, two deploy units and a
build table of its own. Written as an amendment it would hide a new design inside a finished
record. So it is ADR-0068, and it amends the three records only where a sentence of theirs
changes (decision 14).

## Decision

### Who it applies to

1. **Only a profile that opts in, and nothing changes for any other.**
   - **The setting.** A dispatch profile gains `prompt_context.run_pack: true`
     (`orchestrator_profile` is a draft and changes in place). The controller's configuration
     gains a `run_pack` block: the run records directory and the two time limits of decision 12.
   - **Byte-identical without it.** For a profile without the setting, and for a controller
     without the block, these are what they are today, byte for byte: the prompt, the session
     spec (1.0), the grants file, the usage stream, the job row's existing columns, every event.
     A golden test holds each.
   - **Where it may be set, at first.** Only on a profile the agent runner runs (ADR-0051
     decision 18), and only on a `local_only` profile: a pack is `red`, and a `red` text has no
     business on the cloud leg. `controller check` refuses the setting anywhere else. The cloud
     leg waits for packs with real labels (ADR-0037's follow-up 6).

### The pack

2. **One assembler: the agent library, run by a helper per run, as the platform's memory user.**
   - **The command.** `hnx agent run pack` reads one request and writes one pack. It calls
     `start_session` for an ordinary run and `consolidate.build_pass` for a memory pass. There is
     no second assembler: the Go code does not learn the pack's rules.
   - **The unit.** The deploy renders one template, `hnx-run-pack@.service`, with a fixed
     `ExecStart`, `User=` the platform's memory user, `Type=oneshot`, no network
     (`IPAddressDeny=any`), no credential, and the hardening lines of a run unit (ADR-0051
     decision 7). The instance name is the run id. The polkit rule names this template beside the
     run templates, for `start` and `stop` only.
   - **Fixed at deploy, not chosen per run.** The unit's arguments name the compiled profiles,
     the ceiling policy, the lock, the registry, the memory index directory, the deny file, the
     state file that holds the deny file's stamp, and the run records directory. The controller
     chooses none of them. A named input that is not there fails the pack; it is never read as
     "nothing to filter". It writes only the request,
     a `0600` file of its own that the unit loads with `LoadCredential=`, as a run's inputs are.
   - **What a pass reads.** The pass's helper is the same unit. Its job rows come in the request
     (`runs`), written by the controller from its own database: the helper's user has no group of
     the controller's and never opens that database. Which activity source is a profile's own is a
     file fixed at deploy (`--sources`), owned by root, one line per profile id. The request carries
     no path and no source name. The reader compares that name with the store's; it opens no spool
     directory, and it reads the activity store without making a file, so the unit is given no new
     writable path. A profile
     the file does not name gets no pass (`profile`). One it names with `null` has no source of its own
     here, as where records only arrive by push: the store is not opened, and every run is shown with
     its report and pack only.
   - **Why this user.** The assembler reads the deny file and, for a pass, the memory state and
     what ADR-0050's transcript reader reads. The controller's user must not hold the memory
     state: its facts commands and exec-runner sessions run under it.
   - **The development launcher** runs the same command as the controller's user. It isolates
     nothing, and ADR-0051 decision 9's three bars already keep it out of production.

3. **What goes into an ordinary run's pack.**
   - **The request** (a closed schema, `agent/run_pack_request` 1.0, a draft): `run_id`,
     `agent_key`, `lane`, `purpose` when the job has one, `trace_id`, the grants the controller
     is about to dispatch with (decision 11), and `dispatch`: the text `prompt.Build` made, with
     its sha256.
   - **The controller's text is one section.** `prompt.Build` runs as today, with two blocks left
     out: `[key-ring]` and `[memory-index]`. The pack says both itself (below). The rest (the
     task, the register context, the contracts, the facts, the state blocks, the appendix)
     becomes one required section, `dispatch`, of a new section source `dispatch`
     (`context_manifest` 1.5, additive). It is fenced and escaped like every session section. It
     is not screened: each block was bounded and marked as data where the controller built it,
     and the screen would replace every address in the facts. It declares no item, so nothing in
     it can be cited, and its label is `red`.
   - **The library adds its own sections:** `access` and `terms` (`start_session`, so every
     session pack says what the agent may reach, once), and `memory-index` with its rows in the
     pack's `memory` block (`assemble_pack(..., memory_index=)`, with the deny set). So a `mem:`
     source naming an index entry is valid for the first time, and the job's record holds the
     entries a run saw, not only a digest.
   - **The pack records its run.** `assemble_pack` gains `run=`: `{run_id, lane, purpose,
     grants, report_mark}`, recorded as the pack's `run` block. A pack assembled without it
     hashes as before. With it, a pack id belongs to exactly one dispatch of one run.
   - **A memory pass** has no `dispatch` section. Its pack is `build_pass`'s: the template task,
     the memory block and the transcripts.
   - **Splitting `dispatch`** into sections with citable items (a lesson by its uid, a state
     block by its digest) is a later step (decision 15). Until then a run can cite memory
     revisions and nothing else, and an update with no source is stored `unsourced`, as ADR-0037
     allows.

4. **The prompt is the pack's text, and the runner contract does not change for it.**
   - **One text.** The helper writes `pack.json`, then `prompt` (the bytes of the pack's `text`),
     then `result.json` (`run_id`, `trace_id`, `kind`, `pack_id`, `status`, `dispatch_sha256`,
     `prompt_sha256`, `prompt_bytes`, the grants, and what was left out, by class). `result.json`
     is written last; with `status: ready` it is the mark that the other two are whole. A pack that
     cannot be built leaves a `result.json` with `status: failed` and its class, and no other file.
     The helper removes an older `result.json` before anything else can fail.
   - **The controller hands over that file.** It reads `prompt` and `result.json` without
     following a link, bounded by `MaxPromptBytes`, checks that the result answers this request
     (`dispatch_sha256`) and the prompt's sha256, and puts the text into
     `Session.Prompt`. The job row's `prompt_sha256` is then the pack text's, and the row gains
     `pack_id`. The report helper refuses a run whose two digests differ (decision 7). So what
     the agent saw and what was recorded are one thing, checked at both ends.
   - **A runtime that only takes a prompt** gets the credential `prompt` as today, with the pack's
     text in it. Its body and its spec (1.0) do not change.
   - **A runtime that could take more** may read the whole pack (decision 13, feature
     `pack-input`): it may then send the stable sections where its model caches them. It must
     send every section's text unchanged.
   - **One pack per dispatch.** Every attempt of a run shares it, as every attempt shares the
     prompt today. A job that is requeued and admitted again gets a new pack, which replaces the
     old one; the job row's `pack_id` is the last.

5. **When the pack cannot be built, the run goes on without memory, and it shows.**
   - **Ordinary run.** The controller dispatches the prompt it built itself, with every block:
     exactly the prompt of a profile without the setting. The job row gains `pack_notice`, one of
     a closed list: `unit-failed`, `timeout`, `deferred`, `profile`, `deny-file`, `grants`,
     `over-bound`, `mismatch`. `run_pack_left_out_total{agent,reason}` counts it. A report from
     such a run is not applied (decision 8, `no-pack`).
   - **Memory pass.** No fallback: no pack, no pass. The job fails before any attempt with the
     reason `pack-<class>`, and ADR-0050's stuck-window page covers a pass that keeps failing.
   - **What a person sees.** The job's record says `pack_notice: timeout` (or another class) in
     the job API and in the controller's log line for the run. The agent's work is unaffected.
     Nothing pages for one run. A hub row for these numbers is designed with the owner, not here.
   - **Why open, not closed.** The memory index rule of ADR-0050 is the precedent: a memory
     setting never stops the controller. The deny check is not weakened by the fallback, because
     the index file the controller reads was rendered with the deny check.

### The report

6. **A report comes back in the run's own output: a file, or a marked block of the answer.**
   - **The mark.** The helper draws a random mark per dispatch (16 bytes, hex) and records it in
     the pack's `run` block. A short static section, `report-form`, tells the agent to end its
     answer with one block between `<<<report MARK>>>` and `<<<end report MARK>>>`, holding one
     JSON object. Content the agent read cannot know the mark, so a report quoted from a feed
     item is not a report.
   - **From the answer** (every runtime, contract 1.0). The report helper looks for the marked
     block in the answer. None is `none`. Two or more are refused (`ambiguous`).
   - **From a file** (decision 13, feature `report-file`). A body may write
     `$HNX_RUN_DIR/report.json`, renamed into place. When it is there, it is the report and the
     answer is not searched.
   - **The hand-in form is small.** The model writes `status`, `summary` and whichever of `cites`,
     `unknowns` and `memory_updates` it has. Before validation the helper adds `pack_id` and
     `profile` from the run's own pack, and an empty list for each of the three that is absent.
     A hand-in that names a `pack_id` or `profile` must name the right one. Nothing else is
     repaired: the result must be a valid `report_result`.
   - **A weak model fails softly.** No block, broken JSON, a wrong source: the run is finished,
     its answer is kept as today, the report's outcome says which (decision 8), and memory is
     untouched. A report is applied whole or not at all, as ADR-0037 says.
   - **Not a broker tool.** See Alternatives.

7. **The report helper validates and applies, as the platform's memory user.**
   - **The command and the unit.** `hnx agent run report`, in `hnx-run-report@.service`: the same
     user, hardening and polkit line as the pack unit, and write access to the memory state, the
     memory index directory (the index is rendered again after an applied report) and the run
     records only.
   - **What the controller gives it** (credentials, `0600`, its own files): the run's final state
     and finish time, the job row's `prompt_sha256`, and a copy of the answer or of the body's
     `report.json`, each read defensively and bounded (the report at 256 KiB) as the answer is
     today.
   - **The pack is the run's own.** The helper takes it from the run's folder, by the run id in
     the unit's instance name. It never looks a pack up by what a report says. It checks that
     `pack.json` has the digest `result.json` names, that its `run.run_id` is this run, and that
     the sha256 of its `text` is the job row's `prompt_sha256`.
   - **The profile is verified again** against the policy and the lock. A profile recompiled
     since the pack was built no longer has the pack's digest, and the report is refused.
   - **Then `MemoryStore.apply_report`**, with the pack, its hash and the index files, so every
     check of ADR-0037 and ADR-0050 runs, and the index is rendered again after an applied
     report. Sources are therefore checked against exactly the pack of that run: its rendered
     identifiers and its memory block.
   - **Only a run that ended `done` writes memory.** A failed, cancelled or budget-killed run's
     report is not applied.

8. **A run is finished before its report is looked at, and every report has one outcome.**
   - **The run counts first.** The controller writes the job's final state, releases capacity
     and publishes `agent.job.finished` as today. Only then does it start the report unit. No
     report, a refused one or a helper that fails changes nothing of that.
   - **The outcome** is one of a closed list, written by the helper as `outcome.json` and copied
     by the controller into the job row (`report_state`, `report_class`):

     | State | When |
     |---|---|
     | `applied` | the report validated and its updates were applied (or it had none) |
     | `none` | no report file and no marked block |
     | `refused` | it did not validate or the store refused it; `report_class` is the store's refusal class (the closed list of ADR-0050 decision 7) or one of `ambiguous`, `unreadable`, `secret`, `profile`, `mismatch`, `duplicate` |
     | `not-applied` | the run did not end `done`, or it ran without a pack (`run-state`, `no-pack`) |
     | `error` | the helper failed or timed out; nothing was written; it may be run again |

     `run_report_total{agent,state,class}` counts them. The outcome holds names and numbers only.
   - **Twice.** `outcome.json` is created exclusively, and a helper that finds one exits. Behind
     it the store refuses a second checked batch from a pack id whose `run` block it has already
     applied (`duplicate`). So a helper killed between the memory write and the outcome can be
     run again.
   - **Killed half way.** A pack unit that dies leaves no `result.json`, so no run starts on it.
     A controller that dies during a run ends the run as it does today (the orphan rules). At its
     next start, and on `hnx agent run report --pending`, every finished run with a `pack_id` and
     no `report_state` has its report unit started again.
   - **Late.** Nothing reads a run's output directory after the controller has removed it
     (ADR-0051 decision 8). A report that appears later is not taken.
   - **For another run.** Under the unit launcher a run sees only its own output directory, so
     it cannot write a sibling's report. A hand-in naming another pack is `mismatch`. The mark of
     another run is not this run's mark.
   - **Attempts.** The report is taken from the attempt whose result the job took.

### What is stored, and in which order

9. **The order is fixed, and a reader may rely on it.**
   1. The pack is stored: `pack.json`, `prompt`, then `result.json`.
   2. The job row gets `pack_id` and the pack text's `prompt_sha256`.
   3. The run starts. It never starts on a pack that is not stored.
   4. The run finishes: final state, capacity released, the finished event.
   5. The report is handled: memory written, then `report.json`, then `outcome.json`.

   What follows for each reader:
   - **Any reader.** A folder whose `result.json` says `status: ready` holds a whole pack. A `report.json` that is
     there validated against that folder's pack, names its hash and was applied. After
     `outcome.json` nothing in the folder changes until retention removes it.
   - **The consolidation pass.** A finished run with a pack and no outcome yet is not passed
     over: the window stops before it, for at most `report_wait` (one hour), then counts it
     (`no-outcome`) and goes on. This closes the gap step 6a names, where a report that appears
     late is never read. A run with an outcome and no `report.json` stays left out
     (`no-report`), as built; whether such a run should still be a transcript is decision 15.
   - **The status page** reads the job rows (`pack_id`, `pack_notice`, `report_state`,
     `report_class`) through the job API. It opens no pack and no report.
   - **A trace.** The job row joins `trace_id` and `pack_id`. `result.json` and `outcome.json`
     carry the trace id. No new span is written in the first steps.

10. **Where the records lie.**
    - **Place.** `<run records>/<run_id>/` on the controller's host, with `pack.json`, `prompt`,
      `result.json`, and after the run `report.json` and `outcome.json`. It is the directory
      `hnx agent memory consolidate --runs` already reads.
    - **Owner and mode.** The platform's memory user owns it. The directory is `0750` and the
      files `0640`, with the controller's group, since the controller must read `prompt`,
      `result.json` and `outcome.json`. That lets the controller's user read every pack, as it
      can read every prompt and every index file today. No agent user is in the group, and a run
      unit does not see the directory.
    - **Labels.** A folder is handled as `red`, whatever its pack's label says, until packs
      carry real labels. It is in no event, metric, log line or backup that leaves the host's
      own backup set.
    - **Retention.** 30 days by default (`run_pack.keep_days`). `controller check` refuses fewer
      days than the activity store keeps detail records, so a pass never finds records without their
      pack. Each helper call, and `hnx agent run retire`, which the controller starts once a day,
      removes at most 20 folders past retention, oldest first, each by its exact name, whatever
      became of the run: with an outcome, with a pack that failed, or with a pack whose run never
      got an outcome (these it counts and names). ADR-0050 already holds a transcript's identifiers
      in the store's exposure table, so retraction does not need the old folders.
    - **Purge.** An operator's purge of a value (ADR-0037) also removes the owner's run folders
      whose pack or report holds it, by the text and by the revisions the pack's memory block names.
      A folder it cannot look into is named and fails the command.
    - **Never stored.** No credential: the gateway key and the run tokens are never in a request,
      a pack or a report, and a report with a credential shape anywhere is refused whole and not
      kept (`secret`). No approval payload: the transcript reader drops it before a pass's pack is
      built. No refused report: only its class. No second copy of the answer: it stays in the
      job row, bounded, as today.

### Grants

11. **The pack records the grants, and the session is dispatched with exactly those.**
    - **What is recorded.** The controller sends the toolsets and the MCP servers (id and kind)
      it rendered for the job's lane. The helper checks each server's kind against the compiled
      profile's grants, the check `controller agent-units` makes at deploy, made again per run.
      A grant the profile does not hold fails the pack (`grants`). The pack's `run.grants` holds
      the result, and `result.json` repeats it.
    - **What dispatch does.** The controller sets the session's toolsets and servers from
      `result.json`, not from its own render. They can be equal or narrower, never wider: a
      grant in the result that its own render lacks ends the run `Internal` before any attempt.
      The launcher's grants file stays the last line (ADR-0051 decision 3): a server id it does
      not list starts nothing.
    - **A memory pass has none.** For `purpose: consolidate` the helper records empty toolsets
      and servers whatever the request says. The controller dispatches the explicit "no tools"
      session with an empty server set, and the agent runner refuses a session of a job with
      that purpose that carries a toolset or a server. No broker run token is issued for a
      pass. The pass has no tool to hand a report in with, which is one more reason a report is
      output and not a tool call.
    - **Who may set the purpose** is ADR-0050 decision 2's rule, unchanged: the job API takes it
      from the platform's timer and the operator only.

### The fleet

12. **Stops, holds, budgets, hosts and time.**
    - **A fleet stop.** A stopped controller admits nothing, so it builds no pack. It cancels
      running runs; a cancelled run's report is `not-applied`. A run that ended `done` just
      before the stop still has its report applied: the helper calls no model and no tool.
    - **A hold.** A job that is held is not admitted. The pack is built after admission, so a
      held job costs nothing and its pack is never stale when it starts.
    - **A full budget.** A run that ends on a spent budget is `failed`, and its report is not
      applied. Its wrap-up turn still files its finding through the broker (ADR-0047 decision
      7), which this record does not touch. A full memory scope refuses the report
      (`record-cap`, `byte-cap`) and pages as ADR-0037 says.
    - **Admission.** The two helpers are not sessions. They hold no backend, count against no
      concurrency limit and spend no model budget. The pack helper runs inside the job's
      deadline; the report helper runs after the job has ended.
    - **More than one host.** A profile's memory, its index file and its run records lie on the
      host of the one controller that runs it. Nothing of this crosses the network, and no port
      opens. A second controller host has its own records and its own profiles; a profile is
      run by one controller.
    - **Time.** Two short processes per run. The limits are `pack_timeout_s` (default 20) and
      `report_timeout_s` (default 30). The pack helper takes 0.6 s on the
      test machine, most of it the start of Python; step 4 measures the report helper. Report helpers for one profile
      queue on the memory state's lock, one after another.

### The contract

13. **The agent-runner contract gains two optional features, as 1.1.** ADR-0041 makes a new
    feature name, a new optional field and a new check that requires a feature an additive
    minor.
    - **`pack-input`.** Session spec 1.1 adds the optional `pack: {credential, id}`. The
      credential `pack` holds the recorded pack. A body that declares the feature may build its
      model calls from the sections. Check `pack-input-sends-the-recorded-text`: every section's
      text reaches the fake gateway unchanged in the first model call; its mutant drops one.
    - **`report-file`.** A body that declares it writes `$HNX_RUN_DIR/report.json`, renamed into
      place, before its `end` record, and `usage_record` 1.2 adds the optional `end.report`
      (`written` or `none`). Checks: `report-file-is-read-without-following` (a link, a FIFO or
      a file over the bound is `unreadable`, and the run is still finished) and
      `end-says-whether-a-report-was-written`.
    - **Launcher checks, for every target that claims 1.1** (they need no feature, since a suite
      body stands in): `prompt-is-the-recorded-pack-text`, `a-run-without-a-report-still-finishes`,
      `a-report-needs-the-runs-own-mark` (another mark, and two blocks, are not a report) and,
      under the unit launcher, `a-sibling-cannot-write-a-runs-report`.
    - **An adapter that supports neither says nothing.** Its target keeps `versions: ["1.0"]`.
      The checks of 1.1 are not among what it claims and are not run against it. It is given
      spec 1.0, as today, with the pack's text as its prompt, and its report is taken from its
      answer. An adapter that claims 1.1 lists the features it has; a check that requires a
      feature it does not list is skipped as not claimed, which does not fail a strict run. The
      controller writes spec 1.1 only for a provider whose manifest claims 1.1.
    - **The provider in this repository** stays at 1.0 until a need for either feature is shown.

### Amendments and scope

14. **Three records are amended** (each lists this one under **Amended-by**).
    - **ADR-0037.** A pack may record its run (`run`). The platform, not the model, writes a
      hand-in's `pack_id` and `profile`. The store refuses a second checked batch from one run's
      pack.
    - **ADR-0050.** The dependency of decision 9 is this record. A pass's pack is built by the
      pack helper, and its empty grants are the pack's `run.grants`. The transcript reader waits
      for a run's outcome (decision 9 here).
    - **ADR-0051.** Contract 1.1 with the two features, session spec 1.1, `usage_record` 1.2.
      The polkit rule names two more templates. Decision 8's outputs gain `report.json`.

15. **Not decided here, and what comes after.**
    - **Splitting `dispatch`** into sections with items, so that a report can cite a lesson or a
      state block and a retraction reaches the runs that read one. It needs the register
      records' uids resolved by a reader, and an answer for a profile that may be given no
      input section (G-04).
    - **Whether a run without a report is still a transcript.** With weak models many runs may
      end `none`. Their activity records are the evidence a pass wants. That is a change to
      ADR-0050's reader, to be decided there with numbers from step 4.
    - **One local service** instead of two helpers per run, if the measured cost says so.
    - **The cloud leg**, with real labels.
    - **A hub page** for packs and report outcomes, designed with the owner.
    - **Out of scope:** the broker's `memory.write` lane, interactive sessions, a profile the
      exec runner runs, and the content of the `report-form` text beyond its mark.

## Consequences

- **Easier:**
  - A run of an opted-in profile can write memory, with every check ADR-0037 and ADR-0050 built.
  - What a run was shown can be read afterwards, entry by entry for memory, and proved to be
    what the agent saw.
  - The memory pass has runs to read. ADR-0050's step 6 has no dependency left outside itself
    and ADR-0047's run tokens.
  - The runtime in use needs no change, and a new runtime needs none either.
- **Harder:**
  - Two unit starts per run, and a Python start in each. The cost is to be measured.
  - The prompt of an opted-in profile changes shape: fences, `access`, `terms`, `report-form`.
    A profile's behaviour has to be checked again when it is switched on (its task evals).
  - The controller's user can read stored packs. That is no more than the prompts and index
    files it reads today, but they now stay for 30 days.
  - A controller that is compromised can hand in a report for a run. The store's checks bound
    it: sources from that run's pack only, hypotheses only, nothing shown to a later run without
    a pass and a person (ADR-0050 decisions 4 and 5).
  - Until `dispatch` is split, a run can cite only memory. Most first updates will be
    `unsourced`.
- **Obliges us to maintain:**
  - the two commands and their two unit templates;
  - the request, result and outcome shapes;
  - the mark's rule and the hand-in form;
  - the byte-identity goldens for profiles without the setting;
  - the 1.1 features and their checks.

### Implementation plan

Each step is one pull request, in this order. Step 2 is of use alone. Steps 2 to 4 are the first
release. Steps 6 and 7 wait until something needs them.

1. **This record** (docs only), with the **Amended:** and **Amended-by** lines on ADR-0037,
   ADR-0050 and ADR-0051 and the index row. Its tests prove that `tools/tests/test_adr_log.py`
   passes, that the summary is stamped and that the docs index is current.
2. **The pack command** (a new module of the agent library, `hnx agent run pack|show`, `assemble_pack`'s
   `run=`, the `dispatch` source, the request and result schemas). No controller change: an
   operator can build and read a pack for a profile by hand. Its tests prove:
   - a pack built from a request holds `access`, `terms`, `dispatch`, `report-form` and, with an
     index file, `memory-index` with its rows in the memory block;
   - `dispatch` is fenced, escaped and unscreened, declares no item, and a line in it that
     looks like a fence cannot open a section;
   - a pack without `run=` has the hash it had (the existing goldens do not move);
   - two requests that differ only in run id give two pack ids;
   - `prompt` is the pack's `text` byte for byte, and `result.json` is written last (a kill
     before it leaves no result);
   - an index for another profile, over its cap or showing a retracted revision is left out and
     named in the result; an unreadable deny file fails the pack (`deny-file`);
   - a server kind the compiled profile is not granted fails the pack (`grants`);
   - for `purpose: consolidate` the grants recorded are empty whatever the request says;
   - the time of one call is recorded by the test, for decision 12.
3. **The controller holds the pack** (`prompt_context.run_pack`, the `run_pack` block, the pack
   unit in `controller agent-units`, the polkit line, `pack_id` and `pack_notice` on the job row
   and in the job API). Its tests prove:
   - without the setting, the prompt, the spec, the grants file and the job row's existing
     columns are byte-identical to the goldens taken before this step;
   - with it, the session's prompt is the helper's `prompt` file, and the job row's
     `prompt_sha256` is its digest;
   - the request leaves out `[key-ring]` and `[memory-index]` and nothing else;
   - each failure class of decision 5 falls back to the plain prompt with its notice and its
     count, and none of them fails an ordinary run;
   - a pass with no pack fails before any attempt;
   - `check` refuses the setting on a profile that is not `local_only` or that the exec runner
     runs, and a `keep_days` below the activity store's retention;
   - the session's toolsets and servers are the result's; a result that widens them ends
     `Internal`;
   - the polkit rule allows `start` and `stop` of the two new templates for a run id and nothing
     else of them (the existing mutants, repeated for the new names);
   - a requeued job gets a new pack and the row names the last.
4. **The report** (`hnx agent run report`, the report unit, the store's `duplicate` rule,
   `report_state` and `report_class`). Its tests prove:
   - a marked block is found; none is `none`; two are `ambiguous`; a block with another mark is
     not a report, the mark of another run included;
   - `pack_id`, `profile` and the three lists are added when absent, a wrong `pack_id` is
     `mismatch`, and nothing else is repaired;
   - a report citing an identifier the run's pack did not render is refused (`source`), and one
     citing an index entry's revision from the pack's memory block is applied;
   - a pack whose text does not have the job row's digest refuses the report (`mismatch`);
   - a profile recompiled since the pack was built refuses it (`profile`);
   - a report with a credential shape is refused and no file holds it;
   - the job is `done`, its capacity released and its finished event published before the
     report unit starts, with a helper that hangs, fails or refuses;
   - a second run of the helper changes nothing, with and without `outcome.json`
     (`test_a_report_killed_after_the_memory_write_is_not_applied_twice`);
   - a failed, cancelled or budget-killed run's report is `not-applied`;
   - `--pending` and a controller restart start the unit for every finished run with a pack and
     no outcome, and for no other;
   - the index file is rendered again after an applied report;
   - folders past retention are removed by exact name, at most 20 a run, and a link in the
     records directory is never followed;
   - `hnx agent memory consolidate --dry-run` on the fixture now shows runs, and its window
     stops before a run without an outcome for at most `report_wait`.
5. **Grants and the pass at dispatch** (with ADR-0050's step 6, part b). Its tests prove:
   - a job with `purpose: consolidate` is dispatched with no toolset, an empty server set and no
     broker token, and its pack records that;
   - the agent runner refuses such a session that carries a toolset or a server;
   - the pass's pack is `build_pass`'s, and its report moves the cursor through the same report
     helper.
6. **Contract 1.1** (`session` 1.1, `usage_record` 1.2, the features and checks of decision 13,
   the fake body's two features). Its tests prove:
   - every 1.0 target passes strict unchanged, and a 1.1 target without a feature has that
     feature's checks skipped as not claimed;
   - each new check passes on the fake and fails on its mutant (a body that drops a section; a
     report behind a link; a second block; a sibling's write);
   - the controller writes spec 1.0 for a provider that claims 1.0.
7. **`dispatch` in parts** (decision 15), after its own short design note.
8. **Docs** land with each step: docs/agent.md ("Session start", "Agent memory"),
   docs/orchestration-controller.md ("A job's prompt", "The run queue") and
   `schemas/runner/README.md`.

### Status of the build (2026-12-29)

| Step | State |
|---|---|
| 1. This record | Built |
| 2. The pack command | Built |
| 3. The controller holds the pack | Built |
| 4. The report | Built |
| 5. Grants and the pass at dispatch | Built. Only an operator's request starts a pass; the timer is ADR-0050's step 6, part c |
| 6. Contract 1.1 | Built. The provider in this repository stays at 1.0 |
| 7. `dispatch` in parts | Built. Off unless a profile sets `prompt_context.run_pack_parts` |
| 8. Docs | Built: docs/agent.md ("Session start", "The pack of a run", "The report of a run"), docs/orchestration-controller.md ("A job's prompt", "The run queue") and `schemas/runner/README.md`, each with its step |

Where steps 3 and 4 differ from the text above:

- **The end of a long answer.** The service manager lets one unit have 1 MiB of credentials in all. Of an
  answer over 512 KiB only the end is handed over, from the start of a line, and the request says so
  (`answer_cut`, `answer_bytes`). The report's block stands at the end. A second block in the part left
  out is therefore not seen, so not `ambiguous`. A block with more than 512 KiB behind it is lost
  (`none`), and so is one after the first 1 MiB, which is all a job stores.
- **Catching up.** The running controller does it at its start and once an hour. `controller report
  --pending` is for a controller that does not run; beside a running one it does nothing, and a
  controller cannot start until it has ended.
- **A folder that is gone** gives the class `no-record` once.
- **A new site.** The deploy makes the memory's state and deny files (`hnx agent memory init`) as root: the
  deny file is root's, the state file its directory's owner's.

Where step 5 differs from the text above:

- **The pass's row** is stored under the agent key `pass.<key>`, which can name no profile. A controller
  from before this step therefore fails a queued pass instead of running it with the profile's tools.
- **Bounds.** A pass is given at most 4999 finished runs and 1 MiB of them. Over that it fails with
  `pack-over-bound` and says the number: a part of the runs would skip the rest for good.
- **What a pass may read** is in ADR-0050, "Where step 6, part b, differs".

Where step 6 differs from the text above:

- **The claim is a setting of the site.** The controller reads no manifest. `runner.agent.contract_version` (the
  role's `orchestration_agent_contract`, default `1.0`) says which version the provider claims.
- **When the pack is left out.** A run gets the pack, in a credential named `pack` that holds `pack.json`, only when
  it has the digest the result names and fits one unit's 1 MiB with the prompt, 64 KiB to spare. Otherwise the run
  has spec 1.0 and its prompt.
- **The report file** is copied for every provider, as since step 4. The controller asks for no feature.
- **The suite's report.** The protocol has `report(handle, mark)`, so a check can see which report a launcher takes.
  `end-says-whether-a-report-was-written` holds `end.report` to whether the file is there, not to what it says.
- **The sibling check** is in the unit launcher's suite, which needs systemd.

Where step 7 differs from the text above:

- **Six parts.** `dispatch-1-task`, `-2-registers`, `-3-facts`, `-4-state`, `-5-live` and `-6-rules`, only with
  `prompt_context.run_pack_parts`. The blocks keep their bytes; the state blocks move together and the contracts to the
  end. Without the setting the request and the pack are as before.
- **Items for lessons and runbooks only.** Each is named by its uid and the digest of its record file as the
  controller read it at its start. The digest covers the record file, not its events folder. A fact's id is a slug,
  which a source cannot be.
- **A state block has no digest,** where decision 3 says it would. It is what an earlier run of the same agent wrote.
  As a source it would let an agent verify a fact on its own earlier words, and it has no uid, which an item needs.
- **The controller resolves a register uid.** The helper has no register access, and checks that the uid stands in the
  text. The controller already decides every byte of that text.
- **A retraction** of a lesson or runbook leaves the whole register part out of later packs while the record still
  matches, and the result names it. No single record can be cut out of a section.

### Operator decisions

Decided on 2026-12-28: all four as this record is written, each the default below.

1. **A pack that cannot be built.** Default: an ordinary run goes on with today's prompt and
   without memory, and the job says why; a memory pass does not run. The alternative fails the
   run, which makes a memory fault an outage of the agent.
2. **How a report comes back.** Default: a marked block at the end of the answer, for every
   runtime; a file for a runtime that declares it; no broker tool. The alternative, a broker
   tool, lets a model correct a refused report within its run, and costs a memory writer in the
   broker and a tool for a pass that must have none.
3. **How long a run's records are kept.** Default: 30 days, on the controller's host, owned by
   the platform's memory user and readable by the controller's group. The floor is the activity
   store's retention.
4. **Helpers per run, or a service.** Default: two short units per run, measured in step 2. The
   alternative is one always-on local service on a socket: faster per run, and one more process
   to keep alive.

## Alternatives

- **Amend ADR-0051 or ADR-0026 instead.** Both are accepted and built, and the contract is
  frozen. A design with its own build table inside either would be hard to find and to accept
  on its own. Rejected for a record that amends them in three places.
- **The controller assembles the pack, in Go.** One process fewer. But the assembler, the
  screen, the label rules, the deny check and the canonical hash would exist twice and have to
  agree to the byte, and the controller's user would need the deny file and the memory state.
  Rejected.
- **The runner body assembles the pack.** It runs as the agent's own user, in provider code. The
  record of what an agent was shown would be written by the party it is a check on. Rejected.
- **Keep the controller's prompt and store a pack beside it.** Two texts that should agree and
  no reason they would. The record's first rule is that there is one. Rejected.
- **Screen the controller's text like other input.** The screen replaces every address and
  e-mail, so a facts block would lose what the agent needs from it. Rejected for one unscreened
  section now and typed sections later.
- **A report as a tool call at the broker's MCP front.** The broker knows the caller and the
  run, and a model that gets a refusal can try again. But the broker would have to read packs
  and write memory, which ADR-0050 keeps out of it; a pass has no tools; the wrap-up tool list
  would need a new member; and a model that cannot write the block cannot fill the tool's
  arguments either. Rejected for now. The file feature leaves room for a body to offer a local
  tool of its own.
- **A report as the whole final text.** No mark, so any JSON the agent quotes could be taken for
  a report. Rejected for the marked block.
- **Let the model write `pack_id`.** A small model miscopies a 64-digit hash, and the binding
  it gives is weaker than the run's own folder. Rejected: the platform writes it.
- **Apply the good updates of a bad report.** ADR-0037 refuses a report whole, and a partial
  write would hide which update the model got wrong. Rejected.
- **Wait for the report before the run counts as finished.** A slow or broken helper would hold
  a backend and delay the finished event. Rejected: the run counts first.
- **A long-running assembler service.** Faster per run, but a new process, a socket and its own
  health to watch, for a dozen agents. Kept as the later option of decision 15.
- **Run the helpers as the controller's user.** No unit and no polkit line. But facts commands
  and exec-runner sessions run as that user, and it would hold the memory state. Rejected
  outside the development launcher.
- **Fail the run when its pack fails.** Simpler to reason about, and the one rule for a memory
  pass. For an ordinary run it turns a fault in memory into an agent that does not work.
  Rejected as the default; it is operator decision 1.
