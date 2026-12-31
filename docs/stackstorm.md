---
summary: 'StackStorm decides when workflow packs run: ownership, pack mapping, lookup tables, automations, approved requests, CTI schedules and watches, shadow, secrets.'
summary_of: outline:sha256:c6486275dd5f89b1
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# StackStorm: when workflow packs run

A [workflow pack](workflows.md) ([[workflows]]) says *what* happens when an event arrives. StackStorm
decides *when*: it takes events from the bus and ticks from its own clock, filters them with rule
criteria, holds a burst back, and starts one run per admitted event. Everything a run changes goes
through the [broker](broker.md) ([[broker]]). StackStorm holds no credential for any target.

**Blocking** (back in the blocking set since 2026-12-19; it was experimental from 2026-10-31): `hnx workflows st2
check` runs as invariant R-09 in `make invariants` (CI's invariants job and the precheck), the StackStorm tests
(`tests/workflows/test_workflows_st2.py`, `tests/workflows/test_st2_bridge.py`) run in the blocking
test job. The packs themselves stay the
product-neutral spec ([workflows](workflows.md)), and the orchestration controller stays the
agent-session scheduler: the two do different jobs (the table below).

Command: `hnx workflows st2 render | check | bridge`. Library: `homelabnext.workflows.st2` (the renderer
and its checks), `homelabnext.workflows.st2_runtime` (what a run executes) and
`homelabnext.workflows.st2_bridge` (the event bridge). Binding:
`workflows/stackstorm.yml` (`schemas/workflows/stackstorm`). Rendered pack, committed:
`workflows/stackstorm/`. `make invariants` (R-09) fails when
that tree drifts from its inputs.

## Who owns what

| Concern | Owner | Here |
|---|---|---|
| When a pack runs: events, schedules, burst control, shadow or live | **StackStorm** | rules and CronTimers rendered from the binding |
| What a run does: the steps, in order, with the offline runner's semantics | **workflow pack** | `workflows/packs/`, pinned by digest in `workflows/deploy.yml` |
| Every effect, every approval, every audit record | **broker** | the actions in `workflows/broker.manifest.json` (a decision table: the served manifest adds the site's handlers and is checked against it with `hnx broker validate --decision-table`, [workflows](workflows.md)), called over its Unix socket |
| Agent sessions: queue, admission against live load, leases, failover, in-run retries (`max_attempts`) | **orchestration controller** | reached only through the broker action `agent.job.submit` |

StackStorm never runs an agent and never calls the controller. To run agent work it asks the broker
for `agent.job.submit`, and the broker's handler puts one job on the controller's queue. A burst of
events therefore becomes queued jobs that the controller admits at its own pace (the LL-399 burst
risk), never a burst of agent processes.

## How a pack maps

`hnx workflows st2 render` reads the binding, the deploy pins and the packs. It writes this tree:

| File | From | What it is |
|---|---|---|
| `homelabnext/pack.yaml`, `config.schema.yaml`, `requirements.txt` | the binding | the StackStorm pack (`st2_pack`, `version`) |
| `homelabnext/actions/admit.{yaml,py}`, `step.{yaml,py}` | fixed | Python shims over `st2_runtime.admit` and `st2_runtime.step` |
| `homelabnext/actions/container_crash_triage.{yaml,py}` | fixed | read-only classifier action: accepts Docker inspect JSON and a bounded log tail, returns the structured deterministic diagnosis |
| `homelabnext/actions/<pack>.yaml` | each bound pack | an `orquesta` action with one string input: `event` (the encoded webhook body) or `fired_at` |
| `homelabnext/actions/workflows/<pack>.yaml` | each bound pack | task `admit`, then one task per pack step, in order. A task names its pack and step id; it never carries a step document, a mode or event data in clear. |
| `homelabnext/pinned/<pack>.json` | each bound rule | what the actions run: the pack document and its digest, the rule's `mode`, each step's risk, the coalesce window and the schedule |
| `homelabnext/rules/on_<pack>.yaml` | each bound rule | the trigger and criteria below; the one parameter is the encoded body |
| `configs/homelabnext.yaml` | the binding | the pack config: `broker_socket`, plus any `config` entries |
| `bridge.json` | the bound event types | the bus subjects the [event bridge](#the-event-bridge) relays to the webhook, and the producers (`source`) each subject's rules pin |
| `provenance.json` | everything | the binding digest and, per pack, the pinned digest and mode |

**Triggers.** An event-triggered pack becomes a `core.st2.webhook` rule on `url: <webhook>`. Its
criteria are the pack trigger:

| Pack trigger | Rule criterion |
|---|---|
| `event: homelabnext.x.y` | `trigger.body.type` `equals` `homelabnext.x.y` (always present) |
| `{ref: $event.data.a, equals: v}` | `trigger.body.data.a` `equals` `v` |
| `{ref: $event.data.a, in: [..]}` | `trigger.body.data.a` `inside` `[..]` |
| `{ref: $event.data.a, exists: true/false}` | `exists` / `nexists` |
| `$event.data.list.0.kind` | `trigger.body.data.list[0].kind` |

Every event-triggered pack pins its producer: its `where` has `{ref: $event.source, equals: <id>}`
(`st2-source`), so the rule fires, and `admit` admits, only events that name that source. A01 takes
`svc:broker`, A02 the controller's `svc:orchestrator` (its default `events.source`) and, for the one-release overlap of ADR-0026 decision 16, the private controller's `svc:llm-orchestrator` (`ORCHESTRATOR_SOURCES` in `homelabnext.workflows.st2`, an `in:` list; `st2-bound` requires both). The source is what the producer writes, not proof of who
sent it: who may post to the webhook (the bridge's API key) and publish the subject on the bus are
the bounds that make it mean something.

**What crosses StackStorm is encoded.** StackStorm renders every action parameter that contains
`{{` or `{%` with an unsandboxed Jinja environment: a datastore read (`st2kv ... decrypt_kv`), and
code on the action runner. Events carry text their producers do not control in full (a proposal's
title is any agent's that may file one). So:

- the rule's only parameter is `event: '{{ trigger.body | to_json_string | urlencode }}'`
  (`to_json_string` is st2's filter, `urlencode` Jinja's own): `{`, `%` and `<` arrive as `%XX`,
  whatever the event says, and rendering the result again changes nothing;
- `admit` decodes it in Python and hands the admitted event on encoded the same way
  (`st2_runtime.encode`); each step returns its outputs and calls as one encoded `state`. A
  workflow task's input is a literal or one of `<% ctx(event) %>`, `<% ctx(state) %>`,
  `<% ctx(fired_at) %>`; no event field is ever an expression;
- the broker refuses a records-inbox note whose front matter holds `{{`, `{%`, `<%` or `%>`
  (`lane-content-invalid`), so a proposal title never carries one in the first place.

`st2-template` checks the rendered tree for both: a rule parameter other than the encoded body
(or the CronTimer's `fired_at`), and a task input that is any other expression.

The `admit` task checks the event against its schema and re-checks the same trigger with the
offline runner's code, so the rule and the pack cannot disagree about what fires. A pack triggered by
`homelabnext.schedule.fired` instead takes a `schedule: {id, cron}` in its rule and becomes a
`core.st2.CronTimer` rule (UTC; day of week rendered as names, because cron counts 0 = Sunday and
the timer's scheduler counts 0 = Monday; a range that starts at Sunday is split, so `0-4` becomes
`sun,mon-thu`, never the backwards `sun-thu`). A schedule may not restrict both day of month and day of
week (`st2-cron`): cron fires when either matches, the CronTimer's scheduler only when both do;
bind two schedules instead. `admit` builds the event from the firing. Its id derives
from the schedule and the firing time, so a timer that fires twice for the same time makes one event.
The pack's `where` must pin `$event.data.schedule` to that id.

**Steps.** `st2_runtime.step` takes a pack name, a step id, the encoded event and the previous
state. It loads `pinned/<pack>.json` from the installed pack, re-checks its digest, looks the step
up there and re-checks the event against the pack's trigger. The mode is the one the rule was
rendered with and the risk the manifest's; neither is a parameter, so `st2 run homelabnext.step`
can run only a pinned step, only in the mode it was promoted to. It runs the step exactly as
`hnx workflows run` does. A step whose `when`
does not hold is skipped. `enrich` `pick` and `extract-iocs` are computed. An `action` step builds the
broker request with the runner's own `action_request`. A `lookup` step reads its row from a table the
binding declares ([Tables](#tables)); a `lookup` on any other table, and `decide` and `prompt` steps,
do not run on StackStorm, and the renderer refuses a pack that has one (`st2-step`). The two packs that
use them (`new-critical-alert` and `phishing-report`) stay unbound until the runtime can reach the
table and decision services. Those two and `case-opened-notify` are also not in `workflows/deploy.yml`:
their handlers (`notify-post`, `dns-block-domains`, and a `case-open` that takes a SIEM event's title) are
site code that is not in this tree, and their triggers pin no producer, which `hnx workflows validate` refuses for any pin
(`docs/workflows.md`, Deploying) just as the render does (`st2-handler`, `st2-source`).

### Tables

A binding may declare the tables a bound pack's `lookup` steps read (`tables`, binding schema 1.2):

```yaml
tables:
  table:lab.checks:
    path: /opt/hnx-tables/lab-checks/lab-checks.hourly.json   # inside the action runner
    format: invariants-results
    max_age_s: 7800                                            # older: the run fails
    keys:                                                      # invariants-results only
      watch-llm-server: [N-07, N-08, N-09, N-10]
```

The renderer accepts a `lookup` only on a declared table (`st2-step` otherwise) and pins the
declaration into `pinned/<pack>.json`, so a run reads what the rule was rendered with and no
parameter names a file. `st2_runtime.read_table` opens the file without following a link, refuses
anything but a regular file of at most 1 MiB, and returns `{key: row}`; the step's output is the
offline runner's, `{key, found, row}`.

| `format` | The file | A row |
|---|---|---|
| `json-map` | a JSON object of rows (objects) by key | the object under the key |
| `invariants-results` | the invariants runner's results document (`homelabnext.invariants.results/1`, `hnx invariants run --out`) | per key of `keys`: `{ok, criteria, red, summary}` over the listed criteria; `ok` only when every one is `pass` (a `fail`, `error`, `skip`, unrecognised status or a criterion missing from the document is not ok, and `summary` names each) |

**It fails closed.** A table that cannot be opened, is not a regular file, is too large, older than
`max_age_s`, not JSON, not of its format, or (`invariants-results`) holds no results raises
`TableError`: the execution fails, and the hub's StackStorm source shows a failed execution. It never
reads as `found: false`, which only a table that was read and lacks the key returns. A key's row is
the binding's, not the pack's: the pack looks up its own schedule id, and the site's binding says
which of its register's criteria that is.

The file reaches the runner through the automation module: `stackstorm_table_mounts` mounts a host
directory read-only at `/opt/hnx-tables/<name>` and gives the runner its group (the module README).
For the lab checks, lab-checks' opt-in `lab_checks_results_group` makes the results document
group-readable (0640 in a 02750 directory; default root's alone).

**Actions and approvals.** In `live` mode a risky action goes to the broker as `submit`. Risky means
the manifest gives it tier `execute` or `privileged`, or sets `requires_approval`. The broker holds
the request and emits `homelabnext.decision.requested`, and the run ends `held`. The step records
the held request in the runner's state file (`homelabnext.submitted.<keyed hash of the broker's request id>`, kept
7 days): its pack, step, action and a fingerprint of what it asks for. Once a person approves it,
the [approved-run rule](#running-an-approved-request-a03) runs it. Any other action is
a `call`, and the broker decides it as usual. When it answers that an approval is needed (its
[risk gate](broker.md#risk-gate) holds the action), the step files the request after all, and it ends
`held` like a risky one ([ADR-0054](adr/0054-the-broker-scores-each-actions-risk-and-holds-risky-ones.md) decision 14). The approval and its digest
binding are the broker's ([ADR-0017](adr/0017-broker-service.md)). StackStorm inquiries
(`core.ask`) are not used.

What a live step ends as, by what the broker answers:

| The broker answers | default (`on_hold: submit`), risky | default, any other action | `on_hold: drop`, any action |
|---|---|---|---|
| it may run | `submitted`: filed, nothing to wait for | `executed` | `executed` |
| it needs an approval | `held`: filed, waits for a person, A03 runs it | `held`: filed after the refused call, waits for a person, A03 runs it | `dropped`, reason `approval-required`: nothing is filed |
| `risk-operator-only` or any other refusal | `denied` | `denied` | `denied` |

None of them fails the execution; a broker that cannot be reached does. A request the broker will not
keep (too many of this caller wait already) ends `denied` with that reason.

## The automations

| Id | Pack | Trigger | Does | Replaces |
|---|---|---|---|---|
| A01 | `proposal-validate` | `homelabnext.proposal.created`, which the broker emits when a note is filed through the records-inbox lane (`proposal.file`) | `agent.job.submit` of one `proposal-validator` job whose `task_description` is the note's path in the records inbox, the event id as idempotency key | the proposal-validator dispatch timer |
| A04 | `proposal-validate-vault` | `homelabnext.decision.requested` from the broker with action `vault.gate`: the vault bridge filed a proposal for approval (A01 covers only the records-inbox lane, which the vault bridge does not use) | `agent.job.submit` of one `proposal-validator` job at priority 40, the event id as idempotency key, **no task** (the event names the broker request, not the proposal's file); one job per ten minutes | the interim per-proposal dispatcher timer on the agents guest |
| A02 | `agent-job-retry` | `homelabnext.agent.job.failed` from `svc:orchestrator` or, for the overlap, `svc:llm-orchestrator`, with `reason` (the failure class) in capacity, stall, timeout, backend-down, `resubmits` = 0, and neither `auto_retry_scheduled` (the scheduler retried it itself) nor `retried_by_run_id` | `agent.job.submit` again, at priority 90, with `retry_of_run_id`, `reason` and the failed run's id as idempotency key, and no payload: the controller replays the parent's | ad-hoc reruns of failed jobs |
| A03 | `approved-run` (built in) | `homelabnext.decision.returned` from the broker: a person approved a request | `run` of that request, only one a live step here submitted ([below](#running-an-approved-request-a03)) | running held requests by hand as the StackStorm user |
| N05 | `decision-waits-notify` | `homelabnext.decision.requested` from the broker, for an action a person is asked about (`vault.gate`, `agent.job.submit`, `dns.block-domains`, `host.isolate`) | `notify.page` (rota `lab-watch`) with fixed words that a decision waits, nothing of the request; normally one page per half hour for all agents together | keeping the Approvals page open to see whether anything waits |
| N02 | `agent-accepted-page` | `homelabnext.agent.job.accepted` from the controller (`svc:orchestrator`, `svc:llm-orchestrator` or `svc:agent-jobs`) with `verdict` = `page`, real lane only (`shadow` false) | `notify.page` (rota `lab-watch`) naming the agent and the run | the verdict-notify timer, once its pages match |
| N04 | `agent-rejected-escalate` | `homelabnext.agent.job.rejected` from the same sources, real lane only (`shadow` false) and `mode` = `enforce` | `notify.page` naming the agent, the run and the failed check ids (`checks_failed`) | a person reading a shadow contract's results |
| X01 | `approved-dispatch` | `homelabnext.decision.returned` from `svc:broker` with `verdict: accept`, any `tier_used` the broker emits (`human`, `agent`, or `policy`) | `agent.job.submit` of one `executor-dispatch` job, **no task** (the dispatcher lists `human/approved/` itself), the event id as idempotency key; the site's rule coalesces on the source for 300 s | waiting for the next sweep |
| X02 | `approved-sweep` | `homelabnext.schedule.fired`, schedule `approved-sweep`, `*/30 * * * *` (UTC) | the same single step as X01 (priority 40): the guarantee behind it, for bridge lag and lost events | nothing (new) |
| X03 | `executor-digest` | `homelabnext.schedule.fired`, schedule `executor-digest`, `0 13 * * *` (UTC) | `agent.job.submit` of one `executor-digest` job at priority 70, no task; the job itself pages (counts per state and lane, stuck items, "none" when idle), the pack only wakes it | a person reading the approved folder |
| G01 | `gate-canary` | `homelabnext.schedule.fired`, schedule `gate-canary`, `*/15 * * * *` (UTC) | `call` of the broker's three test actions, each `on_hold: drop`: one the risk gate must let run, one it must hold, one on its deny list. The broker's audit trail judges the answers, not this run ([broker](broker.md#the-test-actions)); pinned, and bound by the site, not in the committed binding | nothing (new) |
| D01 | `alert-diagnose` | `homelabnext.ops.alert.firing` from `svc:metrics`: a metrics alert started firing (the forwarder of `modules/prometheus`, off until a site sets its intake URL) | `agent.job.submit` of one `alert-triage` job at priority 70, the event id as idempotency key, **no task** (the profile's standing task reads the firing alerts itself); one job per ten minutes, however many alerts start | a person reading the alert page and opening an agent session |
| D02 | `crash-loop-triage` | `homelabnext.ops.alert.firing` from `svc:metrics` for `ContainerCrashLooping` or `ContainerRestartingRepeatedly`, with an instance | `container.triage` (broker tier `read`): the handler reads the crash-looping containers of its host (`docker ps`, `inspect`, `logs --tail`) and returns the deterministic classifier's verdict per container; one that stopped more than seven days ago and never restarted is left out, and the result says how many were (`homelabnext.container_triage`; its evidence lines have credentials redacted by the agents' screener, addresses and names kept); one triage per instance per ten minutes. Nothing acts on the verdict: it is evidence for a person and for the watch-keeper agent (PRJ-067) | a person running `docker inspect` and `docker logs` on the host |
| D03 | `security-alert-diagnose` | `homelabnext.ops.alert.firing` from `svc:alert-intake`: the SIEM's alert webhook recorded a new security alert (`modules/alert-intake`, off until a site sets its intake URL) | `agent.job.submit` of one `security-triage` job at priority 65, the event id as idempotency key, **no task** (the profile's standing task reads the alerts itself); one job per eight minutes, however many alerts arrive | a person reading the page and opening an agent session |
| D04 | `actor-update-detect` | `homelabnext.agent.job.accepted` from the controller (the same sources as N02) with `agent_key` = `actor-analyst`, real lane only (`shadow` false): the analyst had its turn at the threat-actor dossiers | `agent.job.submit` of one `detection-engineering` job at priority 80, the event id as idempotency key, **no task** (the event names the run, not the dossier; the profile's standing task picks the dossier updated last); one job per hour, however many runs | the detection agent finding the update by chance on its own schedule |
| D05 | `alert-case` | `homelabnext.ops.alert.firing` from `svc:metrics` with severity `critical` | `case.open` with the alert's reference and severity: the handler asks the metrics service whether that alert fires and opens one alert in the case store while none is open for it ([broker](broker.md#opening-a-case-from-a-metrics-alert-caseopen)); pinned, and bound by the site, in shadow first, with `coalesce: {key: $event.data.alert_ref, window_s: 600}` (never longer than 900: the alert can be closed after that) | a person remembering an alert that rang and stopped |
| D06 | `alert-case-follow-up` | `homelabnext.schedule.fired`, schedule `alert-case-follow-up`, `*/15 * * * *` (UTC) | `case.open` with `follow_up: true` and nothing else: the handler closes the alerts D05 opened that have stopped firing, each only when its name is on the site's list (`self_ending`) and no other account has touched it ([broker](broker.md#opening-a-case-from-a-metrics-alert-caseopen)). D05 goes live only together with it | nothing |
| D07 | `patch-report-followup` | `homelabnext.agent.job.accepted` from the controller (the same sources as N02) with `agent_key` = `j66-patch-manager`, real lane only, verdict `no-page` | `agent.job.submit` of one `pm-agent` job at priority 80, the event id as idempotency key, with a fixed task: read the newest patch report and file at most one proposal; one job per 20 hours | a person reading the report and putting its proposals on the board |
| D08 | `act-finding-request` | `homelabnext.agent.job.accepted` from the controller (the same sources as N02) with `agent_key` = `alert-triage`, real lane only, verdict `page` | `agent.job.submit` of one `host-health` job at priority 60, the event id as idempotency key, with a fixed task: read the newest alert finding and file at most one repair request; one job per hour | a person reading the finding and writing the request |

**Acceptance packs (N02, N04).** The orchestration controller's acceptance verifier
(`docs/orchestration-controller.md`, "Acceptance") publishes `homelabnext.agent.job.accepted` or
`.rejected` for a run that exited cleanly and whose profile has a contract. Both events are closed
and carry names, counts and codes: `run_id`, `agent_key`, `profile_revision`, `shadow` (the lane),
`mode` (the contract's, shadow or enforce), `checks_failed` (ids), `verdict` (an enum token the
controller parsed from the answer's `VERDICT:` line: `page`, `no-page`, `could-not-measure`, `none`)
and `resubmits`. Both packs match real-lane runs only (`data.shadow` false): a shadow-lane job is a practice run and
never pages. N02 pages only on accepted with verdict `page`, whatever the contract's mode: a contract
in `mode: shadow` still pages on a real-lane PAGE verdict, because the agent's verdict is real even
while acceptance is only being observed. N04 pages only on a rejected run of a contract in
`mode: enforce` (the job also failed with class `rejected`, which A02 never retries); a contract
still in shadow mode is being observed, and its rejects show in the hub and the digest, not as a
page on every reject. The N04 page
carries `checks_failed`, a list param of `notify.page` whose items are check ids (the handler's
schema refuses a sentence). A run whose checks could not be measured publishes neither event. Both
packs only notify, so the renderer's `st2-coalesce` rule (a pack that dispatches agent work) does not
require a window; a site still binds them with `coalesce: {key: $event.data.agent_key, window_s: 600}`
so a burst of one agent's pages is one page, and in shadow first (the page it would send is
recorded). They are pinned in `workflows/deploy.yml` and not in the committed binding.

**The executor packs (X01-X03).** The three packs that wake the executor of approved vault proposals
are pinned in `workflows/deploy.yml` and, like the hand-off packs, not in the committed binding: a site
binds them, in shadow first (X02 with schedule `*/30 * * * *`, X03 with `0 13 * * *`, X01 with coalesce
`{key: $event.source, window_s: 300}`). They hold no logic: the dispatcher and its ledger are the site's
(`executor-dispatch`, `executor-digest` jobs). They need nothing new of the broker: `agent.job.submit` is
already in `profile:workflow-agents`.

**Hand-offs.**

Four more packs make agent starts event-driven. They are not in the committed binding (a site binds
them, in shadow first, like the CTI packs), and two are reference packs whose handler is site code.

| Id | Pack | Trigger | Does |
|---|---|---|---|
| H01 | `agent-handoff` | `homelabnext.agent.handoff.requested`, kind rfi, task, alert, case or findings, depth below 3, from the hand-off watcher (`svc:handoff-watch`) | `agent.job.submit` of the asked agent (`to_agent`), the request note's path as the task, the request's priority, the event id as idempotency key |
| S01 | `agent-stale-rerun` | the same event, kind `stale-rerun`, from the freshness watcher only | `agent.job.submit` of the stale agent at priority 80 |
| E01 | `agent-escalate` (reference) | the same event, kind `escalation`, with one of four reasons | `escalation.file`: one escalation note, id = the request's id |
| E02 | `agent-job-escalate` (reference) | `homelabnext.agent.job.failed` with `resubmits` = 1 (failed, resubmitted by A02, failed again) | `escalation.file`: one escalation note, id = the failed run's id |

`homelabnext.agent.handoff.requested` (`schemas/events/agent.handoff.requested.schema.json`, a draft)
is the one contract for "an agent asks another agent for work". The request is a note in the records
(ADR-0044: a `task` note, `kind: rfi` for a request for information); the event carries ids, names
and numbers only (`handoff_id`, `kind`, `from`, `to_agent`, `note`, `priority`, `depth`, and
optionally `reason`, `budget_class`, `parent_run_id`, `deadline`) and its `data` is closed, so no
request text is ever routed on or rendered. `depth` counts the hand-offs behind a request and
bounds a loop of agents asking each other. A site's rule coalesces H01 and S01 by `to_agent` (the
asked agent reads every open request addressed to it, so a burst is one run) and E01 and E02 by the
escalation id. An escalation is a note and nothing more: who answers it is the site's, and whatever
the answer proposes goes through the broker like any other request.

`homelabnext.agent.job.failed` (`schemas/events/agent.job.failed.schema.json`) is what the
controller emits: `state`, `reason` (its failure class, also as `failure_class`),
`retry_of_run_id`, `retried_by_run_id` (set when the run was retried, by a resubmit or by the
scheduler), `auto_retry_scheduled` and `profile_revision_drift` (each present only when true) and
`resubmits`, the whole-job resubmits in the run's
`retry_of_run_id` lineage. The controller sets it from the parent run, so A02's trigger bounds
the chain: a resubmitted job that fails again has `resubmits: 1`, and A02 does not fire. Retries
inside one run stay the controller's (`max_attempts`). The resubmittable classes are stall,
backend-down, capacity and timeout; the others (deadline, turn-cap, budget, resource-limit,
rejected, handler-error, cancelled, unknown) never match.

The controller holds the bound itself as well: a `POST /jobs` with `retry_of_run_id` is refused
with 404 `unknown_run`, 422 `agent_key_mismatch`, `not_failed`, `not_retryable`,
`reason_mismatch`, `payload_override` or `idempotency_key_mismatch` (a key reused for another
run), or 409 `already_retried` or `retry_chain_spent`, and
`reason` must be the class it recorded. It ignores a `resubmits` in the request and refuses
`input` (400 `input_unsupported`), so a dispatch step never sends either, and a resubmit sends no
`task_description` (`st2-bound`).

**A02 pages the operator on every retry.** After the resubmit, `page-resubmitted` sends one
`notify.page` (`svc:notify`, rota `lab-watch`) with the agent, the failed run id, the failure
reason and the new run id (the `run_id` of the controller's answer, when it names one), and
`page-refused` sends one when the controller refused the resubmit for good, with its reason. A
back-pressure skip (nothing resubmitted, nothing refused) and a broker denial are not paged: the
first is a drop by design, the second is in the broker's audit. In shadow both pages are recorded
as would-act, like the resubmit. The page topic and its publish token are the broker's secrets,
resolved by name for the handler; the pack carries none. A later step reads an earlier action's
handler answer as `$steps.<id>.output.<path>` (the object its stdout parses to; in a pack
fixture, the `outputs` key gives it). `notify.page` takes the optional params `agent`, `run_id`,
`reason`, `new_run_id`, `refusal` and `quiet` for this.

**Bounds the renderer enforces:**

- `st2-coalesce`: a rule whose pack dispatches agent work has a coalesce window.
- `st2-bound`: a pack that reacts to `agent.job.failed` by dispatching pins `$event.data.resubmits` to
  integers below 3 and `$event.source` to both of the controller's sources (`svc:orchestrator`, `svc:llm-orchestrator`), requires `auto_retry_scheduled`
  and `retried_by_run_id` to be absent, and carries `retry_of_run_id: $event.data.run_id` and the
  same run id as `idempotency_key`; no dispatch step sends `input` or `resubmits`, a
  resubmit sends no `task_description`, and `reason` goes only with `retry_of_run_id`.

## Diagnosing a firing alert (D01)

D01 (`alert-diagnose`) starts a diagnosis agent when a metrics alert starts firing. The metrics
service's alert forwarder (`modules/prometheus`, "Alert events") publishes one
`homelabnext.ops.alert.firing` event per firing episode, and the rule queues one `alert-triage` job
through the broker's `agent.job.submit`. The forwarder only does so when a site sets
`prometheus_event_intake_url`; until then no such event exists and D01 never fires.

**The job gets no task.** A job's `task_description` replaces the profile's default task
(`orchestrator/internal/queue/execute.go`), so a step that sent the alert's name would strip the
agent of its instructions. D01 sends only `agent_key`, `idempotency_key` and `priority`; the
`alert-triage` profile's standing task reads every firing alert from the metrics service itself and
diagnoses the ones it has no finding for. One job therefore covers a burst, and the rule coalesces
on `$event.source` (the same for every alert) with a window of 600 s: the first event starts a job,
the others inside the window fold into it. The event still names its episode (`alert_ref`,
`active_at`) for the dedupe, the logs and later rules. An alert that starts after the job has read
the metrics service waits for the next event past the window, not for the next day; the
forwarder's retry of an owed event keeps the same id, so it is a duplicate, not a second job.

**The event is names only.** `data` is closed: `alert_ref`, `alertname`, `severity`, `instance`,
`active_at`. It carries no summary, description or other label, because alert text is chosen by
anyone who can write a metric and this event starts an agent (`schemas/events/ops.alert.firing.schema.json`).
The forwarder skips an alert whose name or instance is outside the schema's character set, and
never sends the alerts about agent jobs or the event bridge (`AgentJobFailed`, `EventBridge*`), so
a failed diagnosis cannot start another. The pack pins `$event.source` to `svc:metrics`, the
forwarder's default `prometheus_event_source`.

**What a site declares.** The bridge file is generated (`bridge.json`: durable
`st2-ops-alert-firing`, subject `homelabnext.ops.alert.firing`, source `svc:metrics`, rule
`homelabnext.on_alert_diagnose`). The site adds:

- **Intake**: a publisher entry for the forwarder, `{name: <slug>, token: secret:<name>, types:
  [homelabnext.ops.alert.firing], sources: [svc:metrics]}` ([events](events.md#the-intake-the-forwarder-that-publishes-hnx-events-intake)),
  and the same token as the role's `prometheus_event_intake_auth_ref`.
- **Stream**: its subjects must cover `<prefix>.homelabnext.ops.alert.firing`.
- **Durable**: one pull durable for `hnx-st2-bridge` in `events_bus_durables`, name
  `st2-ops-alert-firing`, filter `<prefix>.homelabnext.ops.alert.firing`, `max_deliver: 100`,
  `ack_wait: 30`, `replay_s: 86400`, explicit acks, no `deliver_subject`.
- **ACL**: the bridge's `CONSUMER.INFO` and `CONSUMER.MSG.NEXT` on `<stream>.st2-ops-alert-firing` and
  its two `$JS.ACK` forms (v1 and v2, as above) for that durable, no `CONSUMER.CREATE`. Publish on
  `<prefix>.homelabnext.ops.>` goes to the intake's bus user only and is denied to every other
  user, the bridge's included: otherwise anyone on the bus can start the agent.
- **Agent**: the `alert-triage` profile and its standing task are the site's.

It ships in shadow (`mode: shadow`, rule D01 in `workflows/stackstorm.yml`): it records the request
it would make and submits nothing, until a reviewed promotion.

## Triage of a new security alert (D03)

D03 (`security-alert-diagnose`) starts a triage agent when the case store gets a new security alert.
The SIEM's alert webhook (`modules/alert-intake`, "An event for a triage agent") publishes one
`homelabnext.ops.alert.firing` event of source `svc:alert-intake` for each new alert that is not a
canary, after it has recorded and paged it; the rule queues one `security-triage` job. Until a site
sets `alert_intake_event_intake_url` no such event exists and D03 never fires.

It follows D01: the step sends **no task** (a `task_description` would replace the profile's standing
task), the event names only the case store's alert id (the title and entities are chosen by whoever
caused the alert), and the rule coalesces on `$event.source` for 600 s, so a burst is one job. The
standing task of `security-triage` therefore has to find the untriaged alerts itself. An alert that
arrives after the job has read the case store, but inside the window, waits for the next new alert
past it. D01 and D02 pin `svc:metrics`, so these events never start them.

An agent may also look before the events behind a new alert are readable where it looks. A site can then set
`alert_intake_event_second_look_min`: the intake posts the event once more, under an id of its own, when the alert
is still new after that time, and D03 queues a second job. The setting has to be longer than the 600 s window (11
minutes or more), or the second event is folded into the first one's job.

**What a site declares**, besides what D01 lists (the durable `st2-ops-alert-firing` is the same one,
its `bridge.json` sources now both producers):

- **Intake**: `{name: alert-intake, token: secret:<name>, types: [homelabnext.ops.alert.firing],
  sources: [svc:alert-intake]}`, the same token as the role's `alert_intake_event_intake_auth_ref`.
- **Agent**: the `security-triage` profile and its standing task.

It ships in shadow (`mode: shadow`, rule D03 in `workflows/stackstorm.yml`).

## From an actor update to a detection (D04)

D04 (`actor-update-detect`) starts the detection agent after an accepted run of the actor analyst,
whose product is the updates it adds to threat-actor dossiers. A dossier update changes nothing by
itself; a detection written from it does. Accepted means that the run met its contract, not that a
dossier changed: a run that found nothing new starts the job as well. The rule fires on `homelabnext.agent.job.accepted` with `agent_key` =
`actor-analyst` in the real lane (a shadow-lane run writes no dossier) and queues one
`detection-engineering` job.

It follows D01: the step sends **no task**. The event is closed and names the run, never the dossier,
and a `task_description` would replace the profile's standing task. **The standing task of
`detection-engineering` therefore has to look for the dossier that was updated last.** A profile that
takes its dossiers in an order of its own makes D04 one more ordinary run and nothing else. The rule
coalesces on the agent key for 3600 s; a run inside the window starts no second job. One job takes
one dossier: when the analyst updates several, the others wait for a later run of the detection
agent, and some are never taken when updates come faster than detections are written. The detection agent's own accepted run has another
`agent_key`, so D04 cannot start itself.

**What a site declares**: the `actor-analyst` and `detection-engineering` profiles, an acceptance
contract for `actor-analyst` (a run without one publishes no accepted event), and the durable
`st2-agent-job-accepted`, the same one as N02's.

It ships in shadow (`mode: shadow`, rule D04 in `workflows/stackstorm.yml`).

## A decision that waits (N05)

N05 (`decision-waits-notify`) pages when the broker holds a request for a person. The broker emits
`homelabnext.decision.requested` for every request it holds, so it needs no notifier and no network:
the page is one `notify.page` call by the workflow runner, and its handler runs with its own token.

**The words are fixed**: "Something is waiting for your decision on the Approvals page". No title,
file name, parameter, actor or action of the request is in the page, since a page is read on a lock
screen and an agent chooses much of a request. There is no link either: the event's `link` is only
what its producer wrote, and `notify.page` has no field for a click target.

**What does not page**: an approval drill (`approval.test`), another producer, and any action that is
not in the pack's list. A site that holds another action for a person adds it to the list, or is not
told of it. The event says that a request was filed, not that it still waits, so a request withdrawn
a second later, or filed again in place of an older one, pages like any other.

**Coalescing loses the last request.** The rule keys on the source with a 1800 s window, so a burst
of thirty requests is normally one page; two requests in the same moment may give two, since the
window is read and then written (no compare-and-set). The window is a leading edge: a request filed inside it is never
paged, also not when the first one is decided meanwhile and the later one is what still waits. The
owner then has the earlier page and finds the later request on the Approvals page. Nothing looks
again: the runner cannot list what waits, and an unused approval emits no new event.

**A page cannot lead to a page.** The step calls `notify.page` or, when the site's broker manifest
holds it (`requires_approval`), submits it, and a held request emits `homelabnext.decision.requested` like any other. What stops the
loop is the pack's list of actions: `notify.page` is not in it. A page that is held or refused is not
sent then, and the pack does not try again.

**What a site declares**: the durable `st2-decision-requested` (A04's subject), `notify.page` for the
runner's identity, and `on_decision_waits_notify` among the enabled rules. It ships in shadow.

## From a patch report to one proposal (D07)

A patch reporter that installs nothing leaves what a person should do in its finding, and nobody is
told. D07 (`patch-report-followup`) queues one `pm-agent` job after an accepted real-lane run of
`j66-patch-manager`, to turn the finding's PROPOSED part into at most one proposal in the records'
`proposed/` lane, which a person decides.

**What the rule cannot see.** `homelabnext.agent.job.accepted` is closed: it names the run and holds
neither the finding's path nor its rows. So the pack starts a job after every accepted report that
measured (verdict `no-page`), also when nothing in it is bad. The step's task, a fixed text in the
pack, names the report's one folder (`agents/findings/j66/`), takes the newest file there, and files
nothing when no row is `bad`, while an earlier follow-up proposal still waits, or when a decided one
already names everything. Those refusals are the agent's, not the engine's. What the engine refuses it
records: a redelivered event is a `duplicate`, a second report inside 20 hours is `coalesced`, and a
shadow-lane, rejected or unmeasured run does not trigger.

The task replaces the profile's standing task for that run. It still writes one finding (the pm-agent
contract asks for it), titled `patch follow-up ...`: **every standing task that takes the newest
finding of that folder (as its own cursor, or as the project manager's digest) must skip those
titles.**

**The report may not have arrived.** The event is published when the run ends; a site whose records
server shows another agent's new note only after a sync can start this job before the report is
there. The job then takes the report before it (never one older than yesterday) and the proposal
names that report's date; the newest report waits for the next day's job. Measure that before the
rule goes live.

**What a site declares**: the two profiles, an acceptance contract for `j66-patch-manager`, a
`pm-agent` that may read the report's folder and file a proposal, and the durable
`st2-agent-job-accepted`, the same one as N02's and D04's.

It ships in shadow (`mode: shadow`, rule D07 in `workflows/stackstorm.yml`).

## From a finding that says act to one request (D08)

An `alert-triage` finding whose verdict is `page` tells a person to act, and then only sits in its
folder. D08 (`act-finding-request`) queues one `host-health` job after such an accepted real-lane run,
which files at most one request in the records' `proposed/` lane. A person approves or denies it; the
rule repairs nothing.

The acceptance event names the run and never the finding, so the task, a fixed text in the pack, names
the folder (`agents/findings/alerts/`) and takes the newest file there. It files nothing when that
file is old or does not escalate, when a lesson says it stays as it is, when the alert is gone, or
when the repair is the owner's own step. Whether the same thing already waits, was approved or was
denied is not looked up by the agent: the records server searches the older notes when the request is
filed and refuses it (`docs/mcp.md`, "Older notes about the same thing"), and the task takes that as
the answer.
Those refusals are the agent's, not the engine's. The engine records a redelivered event as
`duplicate` and a second page inside an hour as `coalesced`: that second finding gets no job of its
own. The follow-up's run is of `host-health`, so it cannot start the rule again.

The task replaces the profile's standing task for that run and writes one finding titled
`act request ...`, which a standing task that reads that agent's newest finding must skip. The event
can arrive before the records server shows the new finding; measure that before the rule goes live.

**What a site declares**: the two profiles, an acceptance contract for `alert-triage`, a
`host-health` that may read the alert findings and the runbooks, file a proposal and write a finding,
a proposal form in the mode `require` with `alike` set (in the mode `report` the server files a
repeated request and only says so), and the durable `st2-agent-job-accepted`, the same one as N02's.

It ships in shadow (`mode: shadow`, rule D08 in `workflows/stackstorm.yml`).

## Running an approved request (A03)

A held request belongs to StackStorm's broker identity (the binding's `actor`), and only its owner
may run it, so something on StackStorm has to. That is the built-in rule `approved_run` of the
binding (`on_approved_run`, pack `approved-run`, rendered by the renderer, not a workflow pack in
`workflows/packs/`):

```yaml
approved_run: {id: A03, mode: shadow}     # source: svc:broker by default; promotion when live
```

It triggers on `homelabnext.decision.returned` from the broker with `verdict: accept` and
`tier_used: human` (what the broker emits when a person approves; an approver of kind agent,
admitted by the manifest's `allow_agent_approvers`, emits `tier_used: agent` and never matches,
and a denial is `reject` and never matches either). That match is a filter, not the guard: an
event's `tier_used` is whatever its publisher wrote. Its one step, `run`, asks the broker to run
`data.decision_id`, and only when all of this holds, else the run ends `refused` with the reason,
logged:

| Check | Refusal |
|---|---|
| the id is a broker request id | `invalid-request-id` |
| a live step of this StackStorm recorded it at submit (an agent's own request, or any other id, is not) | `not-st2-submitted` |
| the recorded pack is bound here, its step is a risky action step for the same action | `pack-not-bound`, `step-not-bound` |
| that pack's rule is live | `pack-not-live` |
| the broker shows the request to this caller (the owner) | `not-request-owner` |
| its actor is this actor, and it still asks for what was submitted (the fingerprint) | `other-caller`, `request-mismatch` |
| it is still pending, and its latest decision is an approval | `not-pending`, `not-approved` |
| the broker says that approver is a person: `approver_kind: human` on the approval in its `status`, judged against the manifest when asked, whatever the event's `tier_used` says | `not-human-approved` |

The broker then re-decides anyway: the approval's digest binding, expiry and single use, the
owner. A run happens at most once (the broker claims the request first), so a redelivered or
forged `accept` costs a refusal, never a second run or a run of anything not approved. A broker
refusal at run time ends the step `denied` with the broker's reason (`approval-expired`: approve
again, which emits a new event and a new run). In `shadow` mode the step makes every check that
needs no broker and stops before the socket (`shadow`, `st2-shadow`). Like any rule it ships in
shadow, and `live` needs `promotion` (`st2-live`). A request approved more than 7 days after it was
held is no longer recorded and is refused; cancel it or file it again.

What A03 does not do, or cannot do yet:

- **A request with a secret parameter never passes.** The broker holds a secret argument apart and
  does not show it in `status`, so the fingerprint of what the broker shows never matches the one
  the step recorded: `request-mismatch`, and nothing runs. This fails closed on purpose; a pack
  whose risky step takes a secret runs only by hand.
- **One action of today's manifest can reach it.** Of what the broker identity of the binding
  (`profile:workflow-agents`) may ask for, only `container.restart` is held (tier `execute`,
  `requires_approval`), and the pack that asks for it, `unhealthy-container-restart`, is a reference
  that no binding names: nothing is held until a site binds it. Every other action of that identity
  is a plain `call`. For its approved request to run by itself, the pack's rule must be live and the
  pack needs `approved_run: {mode: live}` with its own `promotion`; without that a person runs it.
- **`tier_used` is advisory.** The broker emits `tier_used: agent` for an approval by an agent
  approver the manifest admits (`allow_agent_approvers`) and `human` otherwise, and the rule
  filters on it, but a forged event (published by anyone the bus ACL lets publish
  `decision.returned`, or POSTed with the webhook key) can say `human`. The step therefore asks the
  broker: each approval in `status` carries `approver_kind` (`human`, `agent`, or null for an
  approver no longer in the manifest), and anything but `human` on the latest one is refused
  (`not-human-approved`). An agent approval of a request StackStorm submitted is therefore never
  run by A03; run it by hand if that is what you want.

```mermaid
sequenceDiagram
    participant Bus as Event bus
    participant Bridge as Event bridge
    participant St2 as StackStorm
    participant KV as runner state file
    participant Broker
    participant Hub as Approvals page
    Bus->>Bridge: homelabnext.agent.job.failed (svc:orchestrator)
    Bridge->>St2: POST webhook (St2-Api-Key, Idempotency-Key)
    St2->>St2: rule on_<pack>, admit (schema, trigger, dedupe, coalesce)
    St2->>Broker: submit (risky step, live)
    Broker-->>St2: request_id, awaiting approval
    St2->>KV: homelabnext.submitted.<id> = pack, step, fingerprint
    Broker->>Bus: homelabnext.decision.requested
    Hub->>Broker: approve (a person, via the relay)
    Broker->>Bus: homelabnext.decision.returned (accept, human)
    Bus->>Bridge: decision.returned (svc:broker)
    Bridge->>St2: POST webhook
    St2->>St2: rule on_approved_run, admit
    St2->>KV: read the submit record
    St2->>Broker: status (owner, state, approvals, fingerprint)
    St2->>Broker: run request_id
    Broker->>Broker: re-decide, claim, consume the approval, run the handler once
```

## The CTI packs: schedules and watches

Two sets of packs run the threat-intelligence pipeline's clock and its freshness checks. Both
reach the pipeline only through the broker and the orchestration controller.

**`cti-schedules`** (`workflows/packs/cti-schedule-*.yml`, pinned in `workflows/deploy.yml`,
rules C01-C25, generated by `python -m homelabnext.workflows.cti_schedules --write`; the table in
that module is the one source and `--check` fails on drift). The rules are not in the committed
`workflows/stackstorm.yml`: rendering them adds 100 files under the engine's own directory, which
the product-name baseline refuses to grow. `--binding-out FILE` writes the binding with the 25
rules for the site to render (`hnx workflows st2 render --binding FILE --out DIR`), and a test
renders and checks it. One pack per old timer (and per job the new lab added: C24, C25), because a pack and a schedule are
each bound once: a CronTimer (UTC) fires, the pack asks for one `agent.job.submit` whose
idempotency key is the firing's event id (a timer that fires twice is one job), and the controller
admits it against live load. The agent key is the job's: the dispatcher maps it to the module's
unit and the site needs one controller profile per key. **Two different "shadow"s:** the rules ship
in StackStorm `mode: shadow` (log the broker request, send nothing: promotion to `live` needs the
shadow window and evidence, above), and the packs choose the controller's lane. The committed packs
are the **real** lane (`cti_schedules.LANE`, since the pipeline's switch on 2026-11-22 retired the
controller's shadow lane): they send no `shadow` flag, so a rule's shadow record is exactly the
request the live pipeline would be sent (agent key, priority, the real lane), the parity a
promotion is judged on against the scheduler it replaces. Only the idempotency key and the task
description differ by construction (the firing's event id, the rule's own wording).
`--lane shadow --write` renders the other lane (`shadow: true`: the job's unit writes only the
shadow lake schema and never publishes) and re-pins the digests, for a site that still runs one;
there the controller allows one unfinished shadow job per agent, so a firing that lands while the
previous one still runs is refused (429), which matters for the hourly `cti-fresh` (240 min
budget) and the ten rotation slots.

| Old timer | Rule | Pack | Cron (UTC) | Agent key | Priority |
|---|---|---|---|---|---|
| `cti-fresh.timer` | C01 | `cti-schedule-fresh` | `0 * * * *` | `cti-fresh` | 50 |
| `cti-publish.timer` | C02 | `cti-schedule-publish` | `20 * * * *` | `cti-publish` | 30 |
| `cti-extract.timer` | C03 | `cti-schedule-extract` | `10 */4 * * *` | `cti-extract` | 60 |
| `cti-cve.timer` | C04 | `cti-schedule-cve` | `30 9 * * *` | `cti-cve` | 60 |
| `cti-enrich-honeypot.timer` | C05 | `cti-schedule-enrich-honeypot` | `30 21 * * *` | `cti-enrich-honeypot` | 70 |
| `cti-graph-sync.timer` | C06 | `cti-schedule-graph-sync` | `0 13 * * *` | `cti-graph-sync` | 70 |
| `cti-graph-report.timer` | C07 | `cti-schedule-graph-report` | `30 13 * * 0` | `cti-graph-report` | 70 |
| `cti-actor-rotation-slot-1.timer` | C08 | `cti-schedule-rotation-01` | `40 11 * * *` | `cti-rotation` | 70 |
| `cti-actor-rotation-slot-2.timer` | C09 | `cti-schedule-rotation-02` | `58 11 * * *` | `cti-rotation` | 70 |
| `cti-actor-rotation-slot-3.timer` | C10 | `cti-schedule-rotation-03` | `16 12 * * *` | `cti-rotation` | 70 |
| `cti-actor-rotation-slot-4.timer` | C11 | `cti-schedule-rotation-04` | `34 12 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-5.timer` | C12 | `cti-schedule-rotation-05` | `52 12 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-6.timer` | C13 | `cti-schedule-rotation-06` | `10 13 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-7.timer` | C14 | `cti-schedule-rotation-07` | `28 13 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-8.timer` | C15 | `cti-schedule-rotation-08` | `46 13 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-9.timer` | C16 | `cti-schedule-rotation-09` | `4 14 * * *` | `cti-threat-research` | 70 |
| `cti-actor-rotation-slot-10.timer` | C17 | `cti-schedule-rotation-10` | `22 14 * * *` | `cti-threat-research` | 70 |
| `cti-podcast-weekly.timer` | C18 | `cti-schedule-podcast-weekly` | `0 0 * * 1` | `cti-podcast-weekly` | 80 |
| `cti-podcast-monthly.timer` | C19 | `cti-schedule-podcast-monthly` | `0 0 1 * *` | `cti-podcast-monthly` | 80 |
| `cti-podcast-quarterly.timer` | C20 | `cti-schedule-podcast-quarterly` | `0 2 1 * *` | `cti-podcast-quarterly` | 80 |
| `cti-podcast-semiannual.timer` | C21 | `cti-schedule-podcast-semiannual` | `0 4 1 * *` | `cti-podcast-semiannual` | 80 |
| `cti-podcast-yearly.timer` | C22 | `cti-schedule-podcast-yearly` | `0 6 1 * *` | `cti-podcast-yearly` | 80 |
| `cti-country-landscape.timer` | C23 | `cti-schedule-country-landscape` | `0 5 1 1,7 *` | `cti-country-landscape` | 80 |
| (none: new in this lab, 2026-12-07) | C24 | `cti-schedule-research-library` | `45 3,9,17,21 * * *` | `cti-research-library` | 70 |
| (none: new in this lab, 2026-12-07) | C25 | `cti-schedule-threat-digest` | `30 15 * * *` | `cti-threat-digest` | 70 |

C24 renders the curated intelligence into the research service's document library; its hours keep it
out of the rotation window (11:40-14:22 UTC, the rotation's research jobs share that service).

The ten research slots are split by `ACTOR_ROTATION_SLOTS` in `cti_schedules.py` (3 since 2026-12-07):
slots 1-3 profile nation-state actors (`cti-rotation`), slots 4-10 research commodity and agentic
threats ranked against the lab's own exposure (`cti-threat-research`, cti-agent `cti.threat_research`,
leads to the lake's `cti.threat_lead`). Slot ids, times and the old timers they replace do not move.
Both jobs take one research-service lock, so a long slot delays the next rather than overlapping it.
C25 posts the day's leads that match our stack to the pipeline's notification topic, after the window.

Local-time timers are converted at PST (UTC-8), so a fixed-UTC job drifts an hour at DST. The
three podcast periods above monthly fire on the 1st of every month, as the old timers do; the app
decides which period is due.

**`cti-watch`** (`workflows/packs/cti-watch-{site,lake,fallback}.yml`, checks in
`homelabnext.workflows.cti_watch`). Every 30 minutes each pack looks up its row of
`table:cti.watch` and pages (`notify.page`: site, lake) or posts (`notify.post`: fallback) when it
is stale:

| Check | Source | Stale when |
|---|---|---|
| `site` | LL-134: the published page's own top-level `generated_at`, fetched through the public edge | older than 3 h, unreadable or from the future |
| `lake` | LL-542 and LL-134's dead air: rows per hour of the reporting table, and the last extract runs' `failed` | no rows in 2 h; under 20% of the trailing 7-day median for the same 3 h; or `failed` > 0 in each of the last 3 extract runs |
| `fallback` | D1: the app's `llm-route-fallback:` WARNING lines or `LLM_ROUTE_LOG` JSONL | more than 5 claude-cli fallbacks in 3 h (`--fallback-threshold`) |

A check that cannot read its input is stale, never fresh. The checks are pure functions (tested
without a network); `python -m homelabnext.workflows.cti_watch --site-file F --lake-json F
--route-log F` prints the table rows and exits 1 if any is stale. The packs are reference packs,
like `new-critical-alert`: nothing writes `table:cti.watch` as a file a binding can declare
([Tables](#tables)) and `notify.post`'s handler is the site's, so they are not pinned in
`workflows/deploy.yml` or bound in `workflows/stackstorm.yml`. The route-log record shape (`event`, `fallback`, `ts`)
is a contract the app's `LLM_ROUTE_LOG` has to meet. The lake row-count query is
`cti_watch.lake_rows_sql(schema)` (the schema must be a plain identifier; the column name is the
site's). It buckets in explicit UTC (`at_timezone`, LL-392) and runs through the repository's lake
client, which pins the session to UTC (`X-Trino-Time-Zone`). `site` reads the page's top-level
`generated_at` of its embedded `DATA`, never a nested one, and a missing `extract_failed` makes `lake`
stale. A 429 from the controller (shadow back-pressure) is a clean skip in the submit handler.

**The lab-check watchers** (`workflows/packs/watch-{cti-freshness,llm-server,honeypot-lake}.yml`,
pinned in `workflows/deploy.yml`). Three old-lab timers already have a new home as criteria of the
lab's checks register, which `lab-checks` runs hourly at :07 and pages state-diffed. The watchers
bind them to StackStorm as well, **in shadow only**, so a later promotion can be decided on evidence:

| Old timer | Rule (site) | Pack | Criteria (the site's register) |
|---|---|---|---|
| `cti-freshness-watch` | W01 | `watch-cti-freshness` | job freshness and handoff health |
| `llm-server-watch` | W02 | `watch-llm-server` | the model gateway, the small and large backends, the orchestration controller |
| `honeypot-lake-freshness-check` | W03 | `watch-honeypot-lake` | the honeypot lake writer's and daily report's last runs |

Each is a CronTimer at `15 * * * *` (it reads the document the :07 run wrote; every 30 minutes, the
old cadence, would read the same document twice), one `lookup` of `table:lab.checks` keyed by its
schedule id, and one `notify.page` (`svc:notify`, rota `lab-watch`) when the row is not ok, or a
second one when the binding maps no criteria to the key. Like C01-C23 they are the site's rules, not
the committed binding's (a rendered rule grows the product-name baseline); a test renders a binding
with them, the table declaration and the three rules in shadow. In shadow a red row is recorded as
the page it would send (`result: shadow`) every hour it stays red: unlike lab-checks, the rule has no
paging state, which is a promotion question, not a shadow one. `notify.page`'s handler is in the tree
(below), so the packs are deployable; the cti-watch packs above stay reference packs until something
writes their `table:cti.watch` as a file a binding can declare.

**What the rules do not carry over from systemd.** The old timers all had `Persistent=true`, and
the rules are a plain clock, so these differences are real:

- **No catch-up after downtime.** A timer missed while the engine, its host or the bridge was down
  ran once on the next start; a CronTimer that was not running when it was due simply does not fire.
  After an outage the hourly jobs resume on the next hour; the daily, weekly, monthly and half-yearly
  ones (`cti-cve`, the podcasts, `cti-country-landscape`) wait for their next period, so a missed
  Monday episode or 1 January landscape is not made up. Run it by hand (`agent.job.submit` for the
  agent key) or watch for it: `cti-watch` sees the stale site and lake, not a skipped episode.
- **No jitter.** The old timers used `RandomizedDelaySec` (30 s to 10 min) to spread the load; every
  rule fires on its exact minute, so `cti-fresh` (minute 0), `cti-podcast-*` and the `*/4` extract
  start together at 00:00 UTC. The controller's admission queues them, which is the point of
  going through it.
- **No `.ldr.lock` serialisation across jobs.** The old podcast, rotation and landscape units ran
  under `flock .ldr.lock`, so they ran one after another. Now two runs of the same agent serialise
  on the module's unit instance (the dispatcher locks it), which covers the ten rotation slots
  (one agent). It does not cover different agents: the podcast periods are five agents plus
  `cti-country-landscape`, so they may overlap. The controller's one-unfinished-job-per-agent rule is
  for the shadow lane only and is per agent, so it does not help either. Does it matter? On the 1st the
  monthly episode (00:00, up to 5 h) overlaps the quarterly (02:00), semiannual (04:00) and yearly
  (06:00) ones, and the weekly one when the 1st is a Monday. The quarterly, semiannual, yearly and
  landscape profiles are `exclusive` (the controller gives each the backend alone), so they do not run
  beside any other job on it. The weekly and monthly ones are not, so they can overlap each other and
  one `exclusive` job waits for them. The cost is CPU and memory on the host (the voice synthesis
  and renders of two episodes at once, against the plan's 12 vCPU and 32 GiB), not correctness: the
  jobs write different files. LDR's own research calls were what the lock protected (LL-239). A
  site that sees contention should stagger the episode crons further or give the podcast profiles
  one shared `exclusive` tag.
- **DST drift on the formerly local-time timers.** The old `cti-cve`, `cti-graph-sync`,
  `cti-graph-report` and rotation timers followed the host's local time, and `cti-enrich-honeypot`
  was pinned to `America/Los_Angeles`. The rules are fixed UTC converted at PST, so in daylight time
  each runs an hour later by the clock on the wall: `cti-enrich-honeypot` at 14:30 PDT instead of
  13:30. For it that is the safe direction (the honeypot load is at 12:00 PST and 13:00 PDT, so it
  still runs after it); nothing else depends on the local hour. The podcasts and the landscape were
  UTC already.
- **A late refire after a restart can duplicate.** The event id, and so the controller's idempotency
  key, comes from the schedule and the firing time the engine reports. A timer that fires twice for
  the same time is one job, but if the engine restarts and fires a missed tick late, that is a
  different time and a different key, so it can queue a second job for the same period. The rule's
  coalesce window folds the second firing when it lands inside the window (half the period for the
  hourly jobs, up to a day for the daily and longer ones); outside it, a duplicate is possible. A
  repeated hourly or daily job is harmless work, but a repeated podcast period would make a second
  episode.

## Redeliveries

A StackStorm webhook starts one run for every POST and ignores an `Idempotency-Key` header, and the
event bridge delivers at least once (a POST that timed out after StackStorm took it is sent
again). So `admit` drops an event id it has already taken for the same pack: it remembers the id
in the runner's state file (`homelabnext.seen.<keyed hash of pack and id>`) for a day, or for the coalesce window
when that is longer, and a second delivery ends its run `duplicate` before any step runs. A
CronTimer that fires twice for the same time builds the same event id, so it is one run too. The
bound that holds when two deliveries race inside the same instant is the same as for coalescing
(below): the controller's idempotency key.

`admit` records the id when it admits the event, before any step runs, and the bridge acknowledges
a delivery once the webhook answers 2xx, which is before the workflow runs. So a run that fails
after `admit` (a broker outage, a runner crash) is not redelivered: a second delivery of the same
event inside the window ends `duplicate`. That run's failure is visible in StackStorm's execution
history, not recovered. There is no replay command yet. Recovering means re-emitting the event, by
hand, under a new id from its producer.

## Coalescing bursts

`coalesce: {key, window_s}` on a rule. The first event of a key opens a window. That is a state
entry `homelabnext.coalesce.<keyed hash of pack and key>` with TTL `window_s`. Every later event of the key
inside the window ends its run `coalesced`, before any step runs, and records which event it was
folded into. A02 keys on `$event.data.agent_key` with a ten-minute window. When a backend goes down
and fails every running job of an agent at once, A02 makes one resubmit, not one per failure. A01
keys on `$event.data.proposal_id`, so a redelivered event is a no-op. The state key also
hashes the event's `source`, and an event from another producer is `not-triggered` before the
state is touched, so it opens no window.

A forged event that names the right source can still open a window and fold the genuine one into
it (an A02 resubmit lost for ten minutes). StackStorm cannot tell the two apart: it does not ask
the controller whether `run_id` failed. The bounds are outside it, and the controller must hold
them: the bridge's webhook-only API key and the bus's publish permissions decide who can inject an
event, and the controller refuses a submit whose `retry_of_run_id` is not one of its own runs that failed
for a resubmittable class and was not resubmitted yet, whatever the event said (above).

The runner state has no compare-and-set (get then set), so two events in the same instant can both pass
the window. Two things still hold in that case:

- the controller's idempotency key (A01: the event id; A02: the failed run's id), so a redelivered
  event, or a second report of the same failure, cannot queue twice;
- the trigger's `resubmits` cap, so a race costs at most one extra queued job and never a loop.

This is leading-edge debounce. Batching (one job that carries every event of the window) needs the
controller's job input to take a list, and is not built yet.

## Shadow, then live

Every rule ships with `mode: shadow`. A shadow run does everything up to the broker: it admits,
coalesces, evaluates every step and builds each broker request. It then records the request with
result `shadow` (reason `st2-shadow`), together with its `request_id` and `request_digest`, and
**sends nothing**. Shadow mode never opens the broker socket. The id and digest are the ones `hnx
workflows run PACK` prints for the same event, so a shadow log can be compared line by line with
the offline fixtures and with what the timer it replaces actually did (the parity method of
[swap.md](swap.md), [[swap]]). The mode is in `pinned/<pack>.json`, rendered from the rule, so a
run started by hand is in the rule's mode too: no parameter turns a shadow rule live.

**Where the shadow records are.** A shadow record is the `homelabnext.step` execution itself:
its result carries `result: shadow` and the encoded state with the call record (action, params,
`request_id`, `request_digest`); a step whose `when` did not hold is `skipped`. StackStorm keeps
them for `stackstorm_retention_days`. The status hub counts them per rule
(`poll-stackstorm` with `builtin: automation-shadow`, [status](status.md) section 7, the
module's source `stackstorm-shadow`): would-act, quiet and failed runs and the first and latest
record over the source's window (7 days by default), which is what a promotion review reads before it writes the parity evidence.

To promote a rule, change `mode: live` in `workflows/stackstorm.yml` and add:

```yaml
promotion: {shadow_from: "2026-01-01", live_from: "2026-01-08", evidence: docs/parity/a02.md}
```

`st2-live` requires a shadow window of at least the rule's own minimum and evidence that git
tracks: the parity comparison that justified the change. The minimum is 7 days unless the
promotion says otherwise with `min_shadow_days` (an integer of at least 0; longer than 7 needs
nothing). A minimum below 7, 0 included, needs a `ruling` (`by`, `on`, `why`: who decided it, when and why), and
the check refuses one without it:

```yaml
promotion:
  shadow_from: "2026-12-14"
  live_from: "2026-12-15"
  evidence: docs/parity/a02.md
  min_shadow_days: 1
  ruling: {by: operator, on: "2026-12-14", why: "one day of shadow is enough for the A02 resubmit"}
```

The hub's shadow counter stays a fixed rolling window (7 days, `mapping.window_s` of its source
when the site sets one): one source reads every rule over one window, and the window is what the
counter shows, not the gate. A rule with a shorter minimum is read in the same counter and the
review reads its first and latest record against its own `shadow_from`. Re-render and commit the tree in the same change. Retire the
timer that the rule replaces only after the rule has run in shadow beside it and matched it.

## Secrets

The pack's actions talk only to the broker's Unix socket. The broker takes the caller from the
peer's credentials (the manifest maps the StackStorm runner's user, or for a remote guest the login's user on the broker host, to the binding's `actor`), so the
pack needs no token. A `config` entry is a literal (`{value: ...}`) or a datastore key
(`{st2kv: name}`). A datastore key is rendered as `{{ st2kv.system.<name> }}` and marked
`secret: true` in `config.schema.yaml`: StackStorm decrypts a value so marked itself and refuses the
`decrypt_kv` filter on it ("Values specified as secret: True ... automatically decrypted"). `st2-secret` refuses a literal under a name that looks like a
secret. The event bridge's StackStorm API key appears only as a secret-store name
(`bridge_api_key: secret:stackstorm/webhook-key`). It belongs to a StackStorm user whose RBAC role
can only post webhooks.

**Who may run the pack's actions.** Turn StackStorm RBAC on (`[rbac] enable = True`, backend
`default`). Rules run their actions as the system user (`stanley` by default), which has no password
and no token anyone holds. StackStorm checks a run's datastore reads as that user (3.9.0: the
config loader needs `key_value_pair_view` on the key behind a secret config value), so it holds the
role `hnx_runner`: that one grant, nothing else (the runtime's own state is a file, see "Where the
runtime's state is" below);
nobody who signs in gets `action_execute`. Operators get `pack_view`, `action_view` and `rule_view`
for the shadow logs (the executions list needs `execution_list`; there is no per-pack
`execution_view`), never `action_execute`; the status key lists executions and views the actions of
the packs it names; the bridge's user gets `webhook_send` and nothing else. Without RBAC every authenticated user can `st2 run
homelabnext.step` with an event of their own. The step still runs only pinned steps in their pinned
mode, and the broker still decides, but the event is theirs.

**Where the runtime's state is, and who may run a runner action.** The runtime keeps its state in a
small locked file (`homelabnext.state.StateStore`) on a volume that only the action runner mounts (`<data root>/state`, mounted at
`/opt/hnx-state`; `st2_runtime.StateKV`): `homelabnext.seen.*` (an event id already taken),
`homelabnext.coalesce.*` (an open window) and `homelabnext.submitted.*` (what a live step submitted,
which A03 trusts). It is not in StackStorm's datastore on purpose. StackStorm checks a run's
datastore calls as the run's user (`stanley`), and its RBAC grants name one key's uid, while these
names are HMACs nobody can list in advance: reaching them through the datastore would need
`system_admin`, which is also persistent API keys, rules, the `core` pack's `local` action and every decrypted value.
With the state in a file, `stanley` holds one grant (role `hnx_runner`): `key_value_pair_view` on
`homelabnext.kv_key`, which the config loader checks before it decrypts the pack config's `kv_key`
(StackStorm 3.9.0, `KeyValueLookup._get_kv`).

The inputs of the names are predictable (a schedule's event id is built from the schedule and the
time; a broker request id is in the `decision.requested` event), so with a plain hash anyone who can
write the file could pre-seed a `seen` or `coalesce` entry and suppress an event, or write a
`submitted` record that makes A03 run a request StackStorm never submitted. The runtime therefore
keys every one of those names with an HMAC under the pack config's `kv_key`, an encrypted datastore
value (`homelabnext.kv_key`, at least 32 characters; the actions refuse to run without it). Only the
st2 user in the runner can read the file. That is a bound only while nobody else can run a
command as that user:

- deny `action_execute` on the `core` pack's `local`, `local_sudo`, `remote` and `remote_sudo`
  actions and every other runner action (all of `core`, `linux`, any pack that runs a command or
  a script) to everyone. They run as the runner user (`stanley`), which can read the state file, the
  datastore's encryption key and the pack config, so it holds `kv_key`, and which is the peer the
  broker maps to the binding's `actor`: a shell as that user reaches the broker socket directly, as
  StackStorm. The role's RBAC gives nobody who signs in `action_execute` (operators and the status
  hub only view);
- keep `key_value_pair_set` and `key_value_pair_delete` on the system scope to administrators, and
  `st2.kv.set` (an action too) unexecutable: the datastore no longer holds the runtime's state, but
  it does hold `kv_key`.

The broker still bounds the damage of a forgery: it shows and runs a request only to its owner,
only while it is pending, only with a matching approval, and at most once. What a forger gains is
the choice of *which* pending, approved request of the actor runs, or suppressing an event.

**Handlers.** Every broker action a bound pack calls has its handler in the tree, pinned
(`st2-handler`): `agent.job.submit` is `workflows/handlers/agent-job-submit.sh`, with
`agent-job-submit.handler.json` beside it naming its digest. It posts the validated params to the
controller's `POST /jobs` (the params' `idempotency_key` also as the `Idempotency-Key` header),
whose URL the broker resolves by name like a secret
(`ORCHESTRATOR_JOBS_URL`), so no endpoint is in the tree. The controller authenticates `POST /jobs`
with a bearer token when its opt-in auth is on (scopes `jobs`, `read`, `status`, `metrics`, `admin`; the token
is read only from the `Authorization` header): the handler sends `Authorization: Bearer` with the second secret it declares,
`ORCHESTRATOR_JOBS_TOKEN`, resolved by the broker the same way (with the default resolver, the
broker's `HNX_BROKER_SECRET_ORCHESTRATOR_JOBS_TOKEN`). Issue it with the `jobs` scope and nothing
else. The handler writes the header to a 0600 file in the run's private `TMPDIR` and passes it as
`--header @file`, so the token is never in curl's argv (which every local user can read in `ps`)
or in a log line, and removes the file after the POST. Run by the broker, it also sends
`On-Behalf-Of` with the actor the broker took from the peer (`HNX_BROKER_ACTOR`, never a
request's field), so the controller records whom the job is for
([who a job is for](orchestration-controller.md#the-job-api)). The controller must run a release
that knows this and its tokens file must mark this token `names_actors: true`, else it answers 403. Without the token (or with one that is not
a single line) the handler exits 1 before any request; set it even while the controller's auth is
off, so turning auth on breaks nothing. A 2xx (queued, or the idempotency key's
original run) and 409 `already_retried` (an earlier delivery resubmitted it) are success. 404, 422
and any other 409 are the controller refusing this resubmit for good: the handler logs it on
stderr and exits 0 with `{"refused": true, "status", "reason"}`, so nothing retries it. 401 and 403
are the controller refusing the token (missing, wrong, without the `jobs` scope, or not marked
`names_actors` when an actor is named): logged as such
on stderr, exit 1. Anything else (400, 5xx, no answer) exits 1 too (`handler-failed`).

`notify.page` is `workflows/handlers/notify-page.sh` (`notify-page.handler.json`), built the same
way: the page topic's publish URL (`NOTIFY_PAGE_URL`) and a publish-only token (`NOTIFY_PAGE_TOKEN`)
are resolved by the broker by name, the token goes through a 0600 header file in the run's `TMPDIR`
and never into argv, and only https is spoken. The message is the validated params (`alert_id`,
`rota`, `title`), the title `page <alert_id>`. A page rings (priority 4, tag `rotating_light`);
`quiet: true` sends it at priority 2 without the tag, and only that boolean does, never text inside
another param. No rule uses `quiet` yet. **Install the broker's new handler and document before a pack that sends `quiet`**:
an older handler document refuses the unknown param and the page is lost. A 2xx is success; 401 and 403 are the service
refusing the token, and anything else (429 included: a page is never dropped quietly) is a failure,
exit 1. The binding's actor holds a grant for it (`profile:workflow-agents`, tier `write`); the
broker manifest a site serves must carry the same grant and the handler document before a watcher
can go live.

No literal in a bound pack may contain `{{`, `{%` or `<%` (`st2-template`). StackStorm renders
those in criteria, parameters and Orquesta inputs, so a literal would become an expression. Event
data never reaches them in clear (above).

## Installing the rendered pack

The deployed way is the automation provider module, `modules/stackstorm/` (its README): the
containerised 3.9 stack, this tree mounted read-only, the bridge and the broker link (a local socket; each connection is one ssh login to the broker host's stdio relay, declared there in `broker_remote_peers`, no `permitopen` and no `-L`). What follows
is the manual path on a host that has StackStorm packages. Either way the pack's actions need
**Python 3.11**: `homelabnext` imports `tomllib`, `datetime.UTC` and possessive regex quantifiers,
and StackStorm 3.9's images and Ubuntu 22.04 packages carry 3.10, so point `[actionrunner]
python_binary` at a 3.11 interpreter before creating the pack's virtualenv (the module does).

On the StackStorm host (3.8 or later; the official production minimum is 16 GB and 4 cores):

```bash
git checkout <a commit on main whose CI passed>    # the same rule as docs/workflows.md
hnx workflows validate && hnx workflows st2 check
sudo cp -r workflows/stackstorm/homelabnext /opt/stackstorm/packs/
sudo cp workflows/stackstorm/configs/homelabnext.yaml /opt/stackstorm/configs/
sudo st2 run packs.setup_virtualenv packs=homelabnext   # creates the pack's virtualenv
sudo /opt/stackstorm/virtualenvs/homelabnext/bin/pip install '.[core]'   # this checkout, not PyPI
sudo st2ctl reload --register-all
st2 key set homelabnext.kv_key "$(openssl rand -hex 32)" --encrypt   # keys the runtime's names
st2 key set homelabnext.<name> <value> --encrypt         # only for config entries with st2kv
```

Install `homelabnext` into the pack's virtualenv from the same checkout, so the runtime and the
rendered steps come from one commit (`provenance.json` names the digests). Then run the event
bridge (below).

## The event bridge

`hnx workflows st2 bridge` (`homelabnext.workflows.st2_bridge`) carries events from the bus to the
webhook. Per entry of `bridge.json` it is one durable JetStream consumer on the subject
`homelabnext.<type>` (under the stream's subject prefix), and it POSTs each event to
`/api/v1/webhooks/<webhook>` as `application/json` (StackStorm's webhook does not take
`application/cloudevents+json`). It runs until SIGTERM, then stops fetching (no further subject is
fetched in the pass it lands in), lets the POSTs in flight finish and settles them; an unsettled
delivery is redelivered by the bus anyway. A fetch the bus fails backs that subject off like a
failed POST; a transport failure also drops the connection, and the next pass reconnects (backing
off, 1 s doubling to 60 s, while it cannot) and reopens the durables, so a bus restart costs
retries, not the process.

| What arrives | What the bridge does |
|---|---|
| a valid event of the subject's type, from a producer the subject's rules pin (`sources` in `bridge.json`) | POST it with `St2-Api-Key` and `Idempotency-Key: <event id>`; **ack only after a 2xx** |
| no answer (refused, timeout, TLS), a redirect, 401, 403, 404, 408, 429, 5xx | **nack** (redelivered) and back off exponentially (1 s doubling to 60 s) before fetching that subject again (every other subject goes on); after `--max-deliver` attempts (default 100; a durable that already exists keeps the limit it was created with, and the bridge counts by that one) the bus dead-letters it |
| 400, 413, 415, 422 (StackStorm refuses the body) | poison |
| a body that is not JSON, fails the envelope or its type's schema, has another type than the subject, names a producer the rules do not pin, or a `Nats-Msg-Id` that is not its id | poison |
| a body over 256 KiB (`too-large`, refused before it is parsed), or nested too deeply to parse (`not-json`) | poison |
| anything else that raises while a delivery is checked (`unprocessable`) | poison: that one delivery, never the bridge |

A settlement (ack, nack, term) the bus fails is logged and left to the bus, which redelivers the
delivery once its lease lapses; one bad delivery or one failed settlement never stops the bridge,
so a hostile body cannot crash-loop it on every redelivery.

Poison is **terminated** (`term`): JetStream's dead-letter stream is the quarantine. It is never
retried and never forwarded, and it is counted by reason and logged with the event id (never the
event's content). StackStorm's webhook ignores `Idempotency-Key` and starts one run per POST, so a
POST that timed out after StackStorm took it runs twice unless `admit` drops it: it does, by event
id ([Redeliveries](#redeliveries)).

At most `--max-in-flight` POSTs run at once (default 8; one fetch takes at most that many
deliveries). `--stats-file` writes, atomically and at most every 30 s, the counters per subject
(`forwarded`, `retried`, `dead_lettered`, `quarantined` by reason, `consecutive_failures`), the
longest run of consecutive failures and
`state` (`ok`, `warn` while retrying (a dead letter is final, and a fetch that finds nothing
pending ends the run), `fail` for 24 hours after an event was dead-lettered; the `dead_lettered`
counters and `last_dead_letter` keep the history, so it clears without a restart).

**The key and TLS.** The API key is the secret-store name in `bridge.json`
(`secret:stackstorm/webhook-key`), read at every POST from `HNX_SECRET_STACKSTORM_WEBHOOK_KEY` and
never logged. Create it for a StackStorm user whose only RBAC grant is `webhook_send` on the
`homelabnext` webhook (`st2 apikey create -u <that user>`). The StackStorm URL is https with
certificate verification (`--ca-file` for a private CA); plain http is accepted only to loopback,
or with `--allow-plaintext`. No redirect is followed, so the key never reaches another URL, and no
proxy is used (`HTTP_PROXY`/`HTTPS_PROXY` are ignored), so the key never reaches a proxy either.

```ini
# /etc/systemd/system/hnx-st2-bridge.service
[Unit]
Description=homelab-next event bridge (bus -> StackStorm webhook)
After=network-online.target
Wants=network-online.target

[Service]
User=hnx-st2-bridge
Environment=HNX_ENDPOINT_EVENTS=tls://events.lab.example
EnvironmentFile=/etc/hnx-st2-bridge/secrets.env   # HNX_SECRET_STACKSTORM_WEBHOOK_KEY=...
ExecStart=/opt/hnx/bin/hnx workflows st2 bridge \
  --bridge-file /opt/hnx/workflows/stackstorm/bridge.json \
  --st2-url https://st2.lab.example --ca-file /etc/hnx-st2-bridge/ca.pem \
  --stream HOMELABNEXT --subject-prefix lab \
  --events-user hnx-st2-bridge --events-password-secret secret:events/st2-bridge-password \
  --events-ca-file /etc/hnx-st2-bridge/nats-ca.pem \
  --events-api-prefix JS.HNX.API \
  --stats-file /var/lib/hnx-st2-bridge/stats.json
StateDirectory=hnx-st2-bridge
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

While the bus listens on loopback on its own host (the `events_bus` role has no TLS listener),
the module's **bus forward** carries the bridge there instead: `stackstorm_events_forward_enabled`
keeps `ssh -N -L <loopback>:<port>:<the bus>` up as `hnx-st2-events-tunnel.service` (its own user,
the bus host's key pinned), as a login the bus host's `events_bus_forward_logins` holds to that one
forward ([broker.md](broker.md#deploying-with-ansible)), and the bridge's endpoint is the forward's
loopback end (`nats://<loopback>:<port>`, which the adapter accepts in plaintext because it is
loopback; the leg between the hosts is SSH). The bridge's unit starts after the forward.

It needs the `nats` extra (`pip install 'homelabnext[nats]'`). Over `tls://` it does the TLS
handshake first, so the bus's `tls` block needs `handshake_first: true` (nats-server 2.10.3 or
later; broker.md has the line): a client that waits for the server to ask for TLS would send its
password in clear to a server, or a man in the middle, that never asks. Exit 2 is a configuration error
(the bridge file, the URL, the endpoint variable, the first connection, a stream that is missing
or unbounded, a durable that is missing, is a push consumer or has another filter, a durable whose
lease is too short). The bus user it uses
needs to look up the stream and its DLQ and read through its own durables (one per subject in
`bridge.json`), nothing else: no publish on any event subject, no `STREAM.CREATE`, `PURGE`,
`UPDATE`, `DELETE` or `MSG.DELETE`, no other durable, **no consumer create**, and replies on its own
inbox prefix. **The bridge creates no durable: it binds to ones the provisioner created.** A
consumer create (`CONSUMER.CREATE`, `CONSUMER.DURABLE.CREATE`, even the filtered
`...CREATE.<stream>.<durable>.<filter>` form) takes any configuration, a push `deliver_subject`
included, and the server delivers a push consumer's messages as itself: the creator's publish
allow-list never applies, so a user who may create a durable can have the stream delivered to any
subject, another user's `_INBOX` included. So the events bus role's provisioner
(`events_bus_admin_user`) pre-creates one PULL durable per subscription (no `deliver_subject`,
explicit acks, the subscription's filter), declared in `events_bus_durables` with `user:
hnx-st2-bridge` (`homelabnext.conform.adapters.nats_jetstream.provision_consumers`); the role
refuses a `CREATE` grant to any other user and a consumer grant that names a durable not declared
for that user, and its health hook fails on any consumer with a `deliver_subject`. A durable
starts where its `deliver_policy` says when it is created (`new`: what is published after;
`replay_s`: that many seconds back, the bridge's `REPLAY_S` for a first start that should forward
what the relay published before it). **Declare each with `max_deliver: 100`**, the bridge's
`--max-deliver`: the server dead-letters at the durable's own count, and the provisioner's default
(5) would dead-letter an event after five failed POSTs (the bridge warns at bind when a durable's
`max_deliver` is below its own), and `ack_wait: 30` (the bridge's `ACK_WAIT_S`; it refuses a
shorter lease). The bridge holds `CONSUMER.INFO` and `CONSUMER.MSG.NEXT` of
each and its acks, through imports: on the events bus role it lives in an account of its own
(`HNX-hnx-st2-bridge`, JetStream off) that imports those calls from the bus account, its
JetStream calls under `JS.HNX.API` (run it with `--events-api-prefix JS.HNX.API`), because a
reply subject is not permission-checked and in the stream's own account a pull or an ack answered
to `$JS.API.STREAM.DELETE.<stream>` deleted the stream (docs/broker.md, "The bus ACL"). Its
acks go to the delivery's reply subject, in one of ADR-15's two forms: v1
`$JS.ACK.<stream>.<durable>.<delivered>.<stream seq>.<consumer seq>.<timestamp>.<pending>`
(nats-server 2.15.1 sends this) or v2, with `<domain>.<account hash>` after `ACK` (upstream main
enables it, the `js_ack_fc_v2` feature flag, in 2.16 and removes the flag in 2.17). Grant both,
each token for token as the consumer subscribes to it:
`$JS.ACK.<stream>.<durable>.*.*.*.*.*` (exactly nine tokens) and
`$JS.ACK.<domain>.<account hash>.<stream>.<durable>.*.*.*.*.>`, the domain `_` when the server
sets none and the hash of the account that holds the stream (the bus account, not the bridge's)
as the server computes it (`server/events.go` `getHash`: the first 8 bytes of the SHA-256 of the
account name, each mod 62 into `0-9A-Za-z`; the role refuses any other domain token, and a hash
token that is not 8 of `[A-Za-z0-9]`). Never put a
wildcard in the domain, hash, stream or durable token, nor end the v1 grant in `>`:
`$JS.ACK.*.*.<stream>.<durable>.>` also matches the nine-token v1 ack subject of *another*
stream's consumer (`$JS.ACK.<other stream>.<other consumer>.<stream>.<durable>...`), and an ack
subject takes `+NXT`, so a client granted it could pull that consumer's messages to its own inbox
and burn their deliveries. A grant of one form alone refuses every ack once the server sends the
other, and each delivery then runs to `max_deliver` and into the DLQ. The
lab-in-a-box enforces exactly this (stream `HNXLAB_BROKER`; `tests/compose` fails when this
excerpt drifts from it):

```text
# compose/lab-in-a-box/config/nats/nats.conf (excerpt: the bridge's user, in its own
# account HNX-hnx-st2-bridge, its JetStream calls under the import prefix JS.HNX.API)
[
{"user": "hnx-st2-bridge", "password": $LAB_EVENTS_ST2_BRIDGE_PASSWORD,
 "permissions": {
   "publish": {"allow": ["JS.HNX.API.STREAM.INFO.HNXLAB_BROKER",
                         "JS.HNX.API.STREAM.INFO.HNXLAB_BROKER_DLQ",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-accepted",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-accepted",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-accepted.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-accepted.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-failed",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-failed",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-failed.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-failed.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-agent-job-rejected",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-agent-job-rejected",
                         "$JS.ACK.HNXLAB_BROKER.st2-agent-job-rejected.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-agent-job-rejected.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-decision-returned",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-decision-returned",
                         "$JS.ACK.HNXLAB_BROKER.st2-decision-returned.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-decision-returned.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-ops-alert-firing",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-ops-alert-firing",
                         "$JS.ACK.HNXLAB_BROKER.st2-ops-alert-firing.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-ops-alert-firing.*.*.*.*.>",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-proposal-created",
                         "JS.HNX.API.CONSUMER.INFO.HNXLAB_BROKER.st2-decision-requested",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-proposal-created",
                         "JS.HNX.API.CONSUMER.MSG.NEXT.HNXLAB_BROKER.st2-decision-requested",
                         "$JS.ACK.HNXLAB_BROKER.st2-proposal-created.*.*.*.*.*",
                         "$JS.ACK.HNXLAB_BROKER.st2-decision-requested.*.*.*.*.*",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-proposal-created.*.*.*.*.>",
                         "$JS.ACK._.hKkTAyOX.HNXLAB_BROKER.st2-decision-requested.*.*.*.*.>"]},
   "subscribe": {"allow": ["_INBOX.hnx-st2-bridge.>"]}}}
]
```

Who may *publish* each subject is the bound that makes a pinned `source` mean something.
`<prefix>.homelabnext.agent.job.>` (`agent.job.failed`, pinned to the controller's `svc:orchestrator` and `svc:llm-orchestrator`, which A02
resubmits on) belongs to the orchestration controller's NATS user: grant it publish there and
deny it to every other user, the bridge's and the broker's included, or anyone on the bus can make
A02 resubmit a job of their choosing (bounded by `resubmits` and the controller's idempotency key,
but theirs to trigger). The lab-in-a-box runs no controller, so nobody there may publish it.

**The streams are provisioned, never created by the bridge.** It refuses to start unless the event
stream and its dead-letter stream (`<stream>_DLQ`, which captures JetStream's max-deliveries and
terminated advisories for the stream) both exist and each has a `max_bytes` limit: every poison
body is terminated into the DLQ, so an unbounded DLQ lets a flood fill the server's disk. Create
both once, with limits sized for the lab (`discard: old` drops the oldest, never refuses a
publish):

```json
{"name": "HOMELABNEXT", "subjects": ["lab.>"], "retention": "limits", "discard": "old",
 "storage": "file", "num_replicas": 1, "duplicate_window": 86400000000000,
 "max_age": 2592000000000000, "max_bytes": 1073741824, "max_msgs": 1000000, "max_msg_size": 262144}
```

```json
{"name": "HOMELABNEXT_DLQ", "retention": "limits", "discard": "old", "storage": "file",
 "num_replicas": 1,
 "subjects": ["$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.HOMELABNEXT.*",
              "$JS.EVENT.ADVISORY.CONSUMER.MSG_TERMINATED.HOMELABNEXT.*"],
 "max_age": 2592000000000000, "max_bytes": 268435456, "max_msgs": 100000}
```

(`nats stream add --config <file>`; durations are nanoseconds: 30 days, one day.) The duplicate
window is the stream's: the broker's relay (docs/broker.md) dedupes a republish after a crash only
inside it, and refuses to start on a stream whose window is shorter than its target's
`duplicate_window` (one day), so a setting that would do nothing is a configuration error.

A dead letter is an advisory that names the original's stream sequence, so the original must
still be in the event stream to be read back: keep the DLQ's `max_age` no longer than the event
stream's.

**Where a new durable starts.** The provisioner creates each durable (above); declare it with
`replay_s: 86400` (the bridge's `REPLAY_S`) and it starts one day back (`deliver_policy:
by_start_time`, `opt_start_time` = creation time minus 24 h), not at what is new: on the first
start, or after a durable was lost and re-provisioned, the events the relay published meanwhile
are forwarded instead of skipped for good. One day is `admit`'s memory ([Redeliveries](#redeliveries)): an
event an earlier durable already forwarded inside that day ends `duplicate`, and the stream's 30
days of history are never replayed. An event older than a day that no durable ever forwarded is
not forwarded either; replay it by hand if it still matters. A durable that already exists keeps
its position, so a restart neither skips nor replays anything.

**The lease.** Declare each durable with `ack_wait: 30` (30 s), longer than a POST (10 s
timeout) plus 15 s to settle it, so the bus never hands a delivery out again while it is being
posted. A durable keeps the `ack_wait` it was created with; the bridge refuses to start on one
whose lease is shorter. Raise it in place, `nats consumer edit <stream> <durable> --wait 30s`
(JetStream updates `ack_wait` on an existing consumer), never by deleting the durable: a deleted
durable takes its pending and unacknowledged deliveries with it. A restart after a crash waits one
lease (in all, not one per durable) before the unsettled deliveries come back.

**The broker's subjects belong to the broker.** The broker's events reach the bus through its
outbox relay (`hnx broker relay`, [broker.md](broker.md#publishing-events-the-outbox-relay)), as
the broker's own NATS user, with source `svc:broker` (`BROKER_SOURCE` in
`homelabnext.broker.relay`, the value A01 and A03 pin). Grant publish on
`<prefix>.homelabnext.decision.>` and `<prefix>.homelabnext.proposal.>` to that user only, and deny
it to every other account, the bridge's included: otherwise any client of the bus can publish a
`decision.returned` with `source: svc:broker`, `verdict: accept`, `tier_used: human`, and A03 asks
the broker to run it. The broker still re-decides with the approval it holds (digest, expiry,
single use), so a forged event cannot run an unapproved request, but it can trigger runs and fill
the refusal log; the ACL keeps the pin honest. broker.md has the broker's half of the lab's
`nats.conf`, and the lab's broker scenario proves a forged `decision.returned` from the bridge's
user is refused (`bus-acl`).

The stats file is a status source with the existing `poll-file` kind:

```yaml
- id: st2-bridge
  kind: poll-file
  target: {file: st2-bridge/stats.json}   # copied under the status root
  interval_s: 60
  timeout_s: 10
  mapping: {state: state, summary: last_error}
  what: The StackStorm event bridge; warn while it retries, fail for a day after an event was dead-lettered.
```

A quarantined event does not change `state` (poison is refused by design), so the count is alerted
on its own: the `event_bridge` collector of the `hardware-metrics` control reads this file
(`event_bridge_stats_files`) and the metrics module's `EventBridgeEventsQuarantined` fires when
`quarantined` rises. The bridge runs from the runtime release: a release switch restarts it (role
`hnx_runtime`), and `RuntimeServiceOnReplacedRelease` fires if one did not.

## Checks

`hnx workflows st2 check`, rule by rule (the module docstring has the full list):

| Rule | Fails when |
|---|---|
| `st2-binding` | the binding is not schema-valid |
| `st2-pin` | a bound pack is not pinned at the digest of the pack in the tree, or does not validate |
| `st2-duplicate` | a pack or a schedule id is bound twice, or a bound pack is named `approved-run` |
| `st2-actor` | a bound pack's `actor` is not the binding's `actor` |
| `st2-step` | a step does not run on StackStorm (`decide`, `prompt`, a `lookup` on a table the binding does not declare) |
| `st2-template` | a literal holds `{{`, `{%` or `<%`; a rendered rule passes anything but the encoded body (or `fired_at`); a task input is an expression other than the encoded `event`, `state` or `fired_at` |
| `st2-source` | an event-triggered pack does not pin `$event.source` to one producer, or a rendered webhook rule does not test `trigger.body.source` for equality |
| `st2-handler` | an action a bound pack calls has no handler file in the tree, or none whose `handler.json` digest matches |
| `st2-trigger`, `st2-cron` | a schedule does not match its pack's trigger, is not five valid fields, or sets both day of month and day of week |
| `st2-live` | a live rule has no promotion, too short a shadow window, or untracked evidence |
| `st2-coalesce`, `st2-bound` | agent dispatch without a window, or job-failed retries without a cap |
| `st2-secret` | a secret-like config key holds a literal |
| `st2-shape` | a rendered document lacks a field StackStorm requires, uses a task action that is not a shim, or a runner other than `python-script` or `orquesta` |
| `st2-criteria` | a webhook rule does not test `trigger.body.type` for one event type (it would match everything), or the approved-run rule does not test `verdict` = `accept` and `tier_used` = `human` |
| `st2-drift` | the committed tree differs from the rendered one |

The required fields are encoded from st2 3.8.1's `st2common` API models (pack, action, rule), its
trigger parameter schemas (webhook, CronTimer) and the Orquesta native spec. `st2common` itself is
not a dependency. `tests/workflows/test_workflows_st2.py` evaluates every rendered rule's criteria,
with a transcription of st2's rule filter and operators, against every event example and fixture in
the repository. A rule must fire for exactly the events its pack triggers on. The test also asserts
that a rule with its type criterion removed fires on all of them, which is the failure
`st2-criteria` exists for.

Not checked offline: that the Orquesta files pass `orquesta`'s own inspector, because that would add
a dependency. They pass it with orquesta 1.6.0, and its conductor runs the A02 workflow through both
the admitted and the coalesced path.
