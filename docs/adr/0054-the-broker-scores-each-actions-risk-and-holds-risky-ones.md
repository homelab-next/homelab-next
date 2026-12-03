---
summary: The broker scores each automated action on four attributes; one tunable policy decides run, run and tell, wait for a person, or operator only.
summary_of: outline:sha256:9b7c1deaa9cb3d6f
---
# ADR-0054: The broker scores each action's risk and holds the risky ones

- **Status:** accepted (2026-12-03, by the operator; nothing here is built yet)
- **Date:** 2026-12-03
- **Related:** ADR-0017 (the broker), ADR-0030 (agents act only through the broker), ADR-0045
  (per-principal credentials), ADR-0046 (agents are not the operator), ADR-0052 (the hypervisor's thermal guard), [broker](../broker.md),
  [StackStorm](../stackstorm.md), [workflows](../workflows.md), `workflows/broker.manifest.json`,
  `schemas/broker/`, `homelabnext/broker/`
- **Amends:** ADR-0017, ADR-0044

**In plain words.** The lab's automation tool (StackStorm) will react to events by itself. Before
anything it asks for happens, the broker gives the action a risk score from 0 to 12: can it be
undone, how much does it touch, how sensitive is that, and who feels it. Low scores just run.
Middle scores run and you are told afterwards. High scores wait for your Approve button on the hub,
and so does anything that scores the maximum on any one of the four. The worst never run
automatically at all, and neither does cutting a host off the network. The numbers live in one file
you can loosen or tighten; agents may propose a change to it, only you merge one. You can pull an
emergency switch that makes everything wait except paging you and opening a case. A small test action
runs on a schedule to prove the gate is really in the path, and you are paged if it is not. The first
real responses are: open a case from an alert, page you, and restart one container.

## Context

**Operator decisions of 2026-12-03**, which this record carries out:

- The gate **first protects StackStorm's automatic responses**. Everything goes through the broker,
  and risky actions wait for the operator's approval on the hub. The agents' own shell and file
  writes come later.
- Risk must be **quantified and tunable**: "we can tweak it if too tight or too loose later".
- **StackStorm is the lab's SOAR** (response automation).

The lab's earlier gate was a hook on the agents' shell. It was found unwired for days while its
status command still reported that it was enforcing: it reported its policy mode, not whether
anything passed through it. The successor must (1) refuse a risky action that no approval names,
(2) report whether it is actually wired, (3) alert on a schedule when it is not enforcing, and
(4) take approvals through the broker and the hub.

What the repository has today:

- The broker decides `allow`, `deny` or `needs-approval` from a default-deny manifest. Approval is
  a yes or no per action (`requires_approval`), forced for the `execute` and `privileged` tiers
  (ADR-0017 decision 4). Nothing says *how* risky an action is, so there is nothing to tune: an
  action either always waits or never does.
- A manifest's `mode: shadow` covers the whole broker and runs nothing, so it cannot be used to
  try out a new gate beside live work.
- The hub's Approvals page shows a risk badge read from the request's own params or front matter,
  which is the requester's claim, not a judgement.
- StackStorm already acts only through the broker and holds no target credential. Its runtime
  chooses `call` or `submit` from the risk pinned at render time, so it cannot follow a decision
  that changes at run time. Its rules run in shadow, and its broker identity has no action that is
  ever held.
- The broker role refuses an exec handler outside a proof manifest, because handlers still run
  under the broker's own uid. Until that changes, a real lab can run only the broker's built-in
  lane writes, so no real response action exists yet.
- ADR-0044 decision 6 (proposed) would require an approved records note for every broker action
  that changes a live system. An automatic response at night has no such note.

## Decision

### Decisions of 2026-12-03

The operator was put seven questions with a proposed answer to each, and answered **"agree"** to all
seven.

| # | Question | Decision |
|---|---|---|
| 1 | May an automatic response run without the approved record ADR-0044 decision 6 (2026-11-08) asks for? | Responses scoring 0-5 may skip it. 6 and above still needs approval on the hub. 9 and above is never automatic. |
| 2 | Does one attribute at 3 wait for the operator? | Yes: any single attribute at 3 waits for the operator. |
| 3 | What keeps running while the emergency switch is on? | Paging and case-opening still run: notify and case-open actions are exempt. |
| 4 | Are exec handlers under their own users built now? | Yes, now, and first in the build order after the engine. |
| 5 | Which responses come first? | Open a case from an alert, page the operator, restart one container. |
| 6 | May isolating a host ever run by itself? | Never automatic for now. |
| 7 | Who may change a risk score or the policy? | Agents may propose a change; only the operator merges it. |

### The model

1. **Every action a gated caller may ask for declares four attributes, each 0 to 3.** They are
   declared in the broker manifest beside the action (`risk:`), reviewed like the rest of it.

   | Attribute | 0 | 1 | 2 | 3 |
   |---|---|---|---|---|
   | `reversibility` | read only | easily undone (restart, re-run, remove a rule) | undone with effort (restore from backup) | irreversible (delete, rotate, spend) |
   | `blast_radius` | one container | one guest | several guests | the fleet or a hypervisor |
   | `sensitivity` | logs only | app config | accounts, firewall, secrets | the lake, backups, GPU cards |
   | `reach` | the lab only | a service the operator uses | the operator's phone or alerts | outside the lab (cloud, money) |

   An attribute describes the **worst thing the action can do** with any params its schema accepts.
   An action whose risk depends on its params is split into two actions (deleting an app's records
   and deleting lake tables are two names, not one name with a path).

2. **The score is the weighted sum**, 0 to 12 with the default weights of 1, and it maps to a
   **risk band**. A band is not a broker tier: `tier` still bounds what a grant allows.

   | Score | Band | What happens |
   |---|---|---|
   | 0-2 | `auto` | runs |
   | 3-5 | `notify` | runs, then the operator is told |
   | 6-8 | `approve` | waits for the operator on the hub; approval valid 900 s (`approval_ttl_s`) |
   | 9+ | `operator` | refused (`risk-operator-only`); a person does it by hand, outside the broker |

3. **One declarative policy file decides**, owned by the site (the overlay), with its schema and
   engine here (`schemas/broker/risk_policy`, a new `risk` module in `homelabnext/broker/`). It holds the weights,
   the band thresholds, floors, per-action overrides, per-target floors, the hard-deny list, the
   rate limit and the gate's own `mode`. The manifest names it (`risk_policy:`); the evaluation is
   a pure function inside `homelabnext.broker.decide`, so every reader of a decision agrees.

4. **The order of judgement.** The existing checks come first and are unchanged (action listed,
   caller granted, tier within the grant, handler declared). Then, for a gated caller:

   1. no `risk:` on the action: **deny** (`risk-undeclared`). Unknown is the highest band;
   2. on the hard-deny list: **`operator`**;
   3. the score gives a band. A computed `operator` band is final;
   4. a per-action override may replace the band (up or down, with a written `why`), except that a
      score of 6 or more (a computed `approve`) is never lowered;
   5. floors can only raise it: an **attribute floor**, a **target floor**, the **rate limit** and
      the **lockdown** switch;
   6. the manifest's floors can only raise it: `privileged` is never below `approve`, and so is any
      action with `requires_approval: true` that does not also say `risk.relaxable: true`.

5. **Any single attribute at 3 waits for a person** (default floors). A plain sum lets "irreversible
   but small" score 3 and run by itself: deleting an app's records is 3+0+1+0 = 4. The floor closes
   that. It is a line in the policy file, so it can be loosened.

6. **Fail closed when the gate is not there.** The manifest keeps saying `requires_approval: true`
   for every `execute` action, and so does its handler document. The only thing that lets one run
   unapproved is a loaded, valid policy in `enforce` mode, a caller it applies to, and an action
   whose manifest entry says `relaxable: true`. With the policy missing, in shadow, or the gate
   switched off, the old rule holds. A manifest that names a policy
   that is missing or invalid is refused by `hnx broker validate` and by `serve`.

7. **Rate limit.** More than `max_unapproved_per_action_per_hour` (default 6) unapproved runs of one
   action puts further ones in `approve`. An automation in a loop is the likeliest accident. An
   action that is busy by design gets its own number: scheduled agent jobs share one action name
   and many fire in the same minute.

8. **The notice after a `notify` run** goes through the broker's notifier: action, target, outcome,
   score and reasons, coalesced per action. A broker with no notifier configured treats `notify` as
   `approve`. A failed send is retried and counted, and turns the wiring check red.

9. **Emergency switch.** `hnx broker gate lockdown on|off --why TEXT`, run on the broker host by a
   person, creates or removes a file in the broker's state directory. While it exists, every gated
   action that changes anything is at least `approve`, except two kinds that **still run: paging and
   case-opening**. The policy names them in `lockdown_exempt` (default `notify.page` and
   `case.open`; a further notify or case-open action is added to that list), and `validate` refuses
   an `execute` or `privileged` action there. The exemption lifts only the lockdown floor: the score,
   the other floors, the hard-deny list, the rate limit and holds still apply. Built-in lane writes
   (they change no live system) are not raised either. A state that cannot be read counts as locked.
   Both changes are audited. No agent or automation can reach the switch.

10. **Gate shadow mode** is the policy's own `mode: shadow`, separate from the manifest's: every
    decision is scored and recorded, and the verdict stays what it is without the gate. So a new
    action that would need approval under the gate gets `requires_approval: true` (or no real
    handler) until the gate enforces.

11. **Every decision is recorded with its inputs.** The audit record (next free minor of
    `schemas/broker/audit`) gains `risk`: the four attributes, the weights, the score, the computed
    and final band, the reasons (each override and floor that applied), the policy's digest, the
    gate mode, whether it was enforced and whether lockdown was on. `hnx broker gate report`
    summarises history, and `hnx broker gate replay --policy NEW` shows what a changed policy would
    have decided over the same history, so thresholds are tuned from evidence.

12. **Re-judged at run time.** An approval still binds the request digest and is single use. `run`
    judges again under the current policy: an action that has become `operator` is refused whatever
    was approved. Holds (ADR-0044 decision 6) still apply to every band.

13. **The hub shows the broker's judgement.** The pending view carries the broker's `risk` block,
    and the card shows the score, the band and the reasons in words. For a gated request the badge
    claimed in the params is ignored, and *Edit before approving* is not offered (a handler receives
    the params as filed, so an edit would be silently dropped).

14. **StackStorm requests actions by name and carries no credential.** A step does `call`; if the
    broker answers `approval-required`, it does `submit` and records the held request, and the
    approved-run rule (A03) runs it after a person approves. A step may say `on_hold: drop` to
    stop at the refusal (the canary uses it). `risk-operator-only` ends the step `denied`. The
    broker maps StackStorm's login to one profile, which the policy lists in `applies_to`.

15. **Host isolation is never automatic, for now.** `host.isolate` is `privileged`, so it is never
    below `approve`; no override, `relaxable` flag or policy edit changes that. A person approves
    each one on the hub.

16. **Agents propose changes to risk scores and policy; only the operator merges them.** This covers
    the policy file, every manifest's `risk:` declarations, grants and `requires_approval`, the
    policy and manifest schemas, and the engine. An agent may open the pull request; it never
    merges it, by any route, including where it otherwise merges after review and green checks. No
    broker action or lane writes the policy or a manifest, and the role installs both root-owned.

    How it is enforced uses the repository's own mechanism, CODEOWNERS (later lines win, and every
    line names the operator). Both repositories already own every path through `*`; these explicit
    lines are added so the paths stay owned if `*` is dropped (ADR-0046 decision 3):

    | Repository | Lines to add to `.github/CODEOWNERS` | Added with |
    |---|---|---|
    | this one | `/homelabnext/broker/`, `/schemas/broker/`, `/workflows/broker.manifest.json`, `/examples/broker/` | step 2 |
    | the overlay | `/lab/broker/` (the lab manifest today, and the policy file, which goes beside it) | step 9 |

    The template `examples/private-overlay/.github/CODEOWNERS` gains the overlay line too. When
    ADR-0046's `.github/review-tiers.yml` exists, the same paths join its grants class and CODEOWNERS
    is generated from it.

    **What this does not yet do:** agents author pull requests with the operator's own GitHub token,
    so GitHub cannot tell them apart, and in this repository the ruleset requires checks but no
    review. Until ADR-0046's separate agent identity and required code-owner review are in place,
    the rule is held by convention (the agents' instructions), not enforced by GitHub.

### Phase 2: action contracts (deferred, not now)

Nothing in this section is built, scheduled or allowed by this record. It names the direction so
phase 1 does not close it off.

- A **contract** is a response the operator approves in advance, chosen by an **indications and
  warning matrix**: the rows are attack scenarios, the columns are indicators, each with a
  confidence. A row's readiness is `watch`, `warning` or `hot`, and `hot` needs at least two
  independent signals.
- Each hot cell binds one contract: a **trigger** (tunable), an **action**, and **hard limits** (for
  example one guest, a time box, and an automatic revert unless the operator confirms). It pages
  the operator at once and gets a log for review afterwards.
- A contract is an **explicit exception layered on the score**, never a bypass of the broker or its
  audit: the request is still a named broker action, scored, recorded and subject to holds.
- It would change decisions 9, 15 and the bands for the actions it names, so it needs its own record
  and the operator's decision before any of it is built.

### The policy file

```yaml
# schemas/broker/risk_policy 1.0 -- the site's values
policy_id: example-response
mode: shadow                      # shadow | enforce
applies_to: [profile:workflow-agents]
weights: {reversibility: 1, blast_radius: 1, sensitivity: 1, reach: 1}
bands: {auto_max: 2, notify_max: 5, approve_max: 8}     # above approve_max: operator
attribute_floors:
  - {attribute: reversibility, at_least: 3, band: approve}
  - {attribute: blast_radius, at_least: 3, band: approve}
  - {attribute: sensitivity, at_least: 3, band: approve}
  - {attribute: reach, at_least: 3, band: approve}
overrides:
  - {action: notify.page, band: auto, why: "a page is itself the notice"}
target_floors:
  - {target: svc:secrets, band: approve, why: "a restart there seals it"}
hard_deny:
  - {action: data.delete-protected, why: "lake and backups"}
  - {action: host.power-off, why: "a hypervisor"}
  - {action: gate.canary-never, why: "proves the deny list is read"}
rate:
  max_unapproved_per_action_per_hour: 6
  actions: {agent.job.submit: 60}
lockdown_exempt: [notify.page, case.open]
```

`hnx broker validate` also refuses: thresholds that do not increase, a negative weight, an override
or deny naming an action the manifest does not declare, an override without a `why` or one that
lowers a score of 6 or more, an `execute` or `privileged` action in `lockdown_exempt`, in `enforce`
mode an action granted to a gated profile that declares no `risk`, and a served
manifest that scores any attribute lower than the decision table it is checked against, or says
`relaxable` where the table does not.

An action's declaration in the manifest:

```yaml
- action: container.restart
  tier: execute
  handler: handlers/container-restart.sh
  requires_approval: true          # what holds when the gate is absent or in shadow
  risk: {reversibility: 1, blast_radius: 0, sensitivity: 1, reach: 0, relaxable: true}
```

### Worked example

Illustrative declarations, scored with the policy above. R, B, S, X are reversibility, blast
radius, sensitivity and reach.

| Response action | Tier | R | B | S | X | Score | Band | Why |
|---|---|---|---|---|---|---|---|---|
| `case.open` (open a case) | write | 1 | 0 | 0 | 1 | 2 | auto | by score |
| `notify.page` (page the operator) | write | 1 | 0 | 0 | 2 | 3 | auto | override: score alone says notify |
| `container.restart` (one container) | execute | 1 | 0 | 1 | 0 | 2 | auto | relaxable |
| `service.restart` (a service in a guest) | execute | 1 | 1 | 1 | 1 | 4 | notify | relaxable; on `svc:secrets` a target floor makes it approve |
| `firewall.block-ip` | execute | 1 | 2 | 2 | 1 | 6 | approve | by score |
| `user.disable` | execute | 1 | 2 | 2 | 1 | 6 | approve | by score |
| `host.isolate` (existing action) | privileged | 1 | 1 | 2 | 1 | 5 | approve | score says notify; `privileged` is a floor |
| `data.delete-records` (app data) | execute | 3 | 0 | 1 | 0 | 4 | approve | score says notify; irreversible is a floor |
| `data.delete-protected` (lake, backups) | privileged | 3 | 3 | 3 | 0 | 9 | operator | score, and hard-denied |
| `host.power-off` (a hypervisor) | privileged | 2 | 3 | 3 | 1 | 9 | operator | score, and hard-denied |

### The four must-haves

1. **A risky action is refused unless an approval names it.** In the `approve` band nothing runs
   without an approval bound to the request's digest (action, actor, target, params). That names
   the exact action, which is more than a note that mentions it. In the `operator` band nothing runs
   at all. An approved records note or a `vault.gate` approval authorises no action by itself.

2. **The health check reports whether the gate is wired.** Three canary actions, all built-in lane
   writes into a canary lane, run by a StackStorm pack (`gate-canary`, every 15 minutes) under
   StackStorm's own broker login, always with `on_hold: drop`:

   | Canary | Declared | Must answer | It proves |
   |---|---|---|---|
   | `gate.canary-run` | 0,0,0,0 | runs | the path from StackStorm to the broker works |
   | `gate.canary-hold` | 2,2,2,0 (6), `requires_approval: false` | `approval-required` | only the risk gate can have held it |
   | `gate.canary-never` | on the hard-deny list | `risk-operator-only` | the deny list is read |

   `call` never stores a request, so the canary pends nothing and pages nobody. The broker, which is
   where the truth is, judges the canaries from its own audit trail (caller, peer uid, outcome) and
   publishes metrics: policy loaded and its digest, gate mode, lockdown, time of the last full
   canary set, and two separate verdicts. **Wired**: the canaries arrived and the gate scored each
   into the expected band (true in shadow too, from the audit record's `risk`). **Enforcing**: the
   actual answers were the ones in the table. `hnx broker gate status` prints the same. A broker
   with no gate scores nothing, and a StackStorm that is not firing leaves the canary stale; both
   are failures. A StackStorm rule in shadow never reaches the broker, so the canary rule counts
   only once it is promoted to `live`. The automation module's health hook additionally
   fails on an enabled rule whose action is not in the rendered pack. The approve-then-run half
   cannot be automated (no agent may approve), so the operator drills it once at cutover and after a
   change to the approval path.

3. **A scheduled check alerts when it is not enforcing.** Two independent ones: metric alert rules
   (mode not enforce, canary older than 45 minutes, a wrong answer, a notice backlog, the metric
   absent) and a lab-checks criterion (ADR-0049), which pages once when newly red. The "wired" rule
   and criterion are switched on by the site change that promotes the canary rule; the "enforcing"
   ones by the change that switches to `enforce`, so neither shadow period is a standing red.

4. **Approvals flow through the broker and the hub.** The same pending requests, Approvals page,
   approver allowlist, digest check and notification link that `vault.gate` uses. Nothing new
   approves anything, and StackStorm cannot.

### Failure modes

Nothing in the `approve` or `operator` band ever runs because something is broken.

| What fails | What happens |
|---|---|
| The hub, the sign-in or the operator's phone | `approve` requests stay pending; nothing runs. The Approvals page is the only way in |
| An approval is not run within 900 s | it expires; the request waits again |
| The broker | StackStorm's step fails; it holds no credential to act another way |
| The policy is missing or invalid | `validate` and `serve` refuse; with no `risk_policy` at all, the old approval rule holds and the gate alert fires |
| The audit trail cannot be written | nothing executes (ADR-0017, audit before execute) |
| The notifier | `notify` runs continue only after a notifier was configured; sends are retried; the wiring check goes red. With none configured, `notify` is `approve` |
| Too many held requests | the caller's pending quota (10 in the reference lab) refuses more (`too-many-pending`) |
| StackStorm's engine or the bridge | no automatic response happens at all; the canary goes stale and alerts |
| Lockdown state unreadable | treated as locked |

### Out of scope

- The agents' own shell commands and file writes (the later half of the operator's decision), and
  any change to the workstation's old guard hook.
- Agent callers of the broker: they keep today's rules until `applies_to` names them.
- The hypervisor's thermal guard (ADR-0052). It is a local self-protection, not a response through
  the broker, and it keeps working when the broker is down.
- Alert-intake's case path, and what a person does by hand.
- Learning or model-based scoring. The score is declared and added up, so it can be read.

## Consequences

- The operator tunes one file and can see, before applying it, what a change would have done.
- Declaring four numbers becomes part of adding any response action. A forgotten declaration is a
  refusal, not a silent run. A wrong declaration is the main remaining risk, so the manifest and
  the policy are owned files whose changes the operator merges.
- Some `execute` actions now run without a person (amending ADR-0017 decision 4), but only where a
  reviewed manifest says `relaxable` and an enforcing policy scores them low.
- ADR-0044 decision 6 is narrowed: under an enforcing policy, an automatic response that scores 0-5
  and is answered `auto` or `notify` needs no approved record first. One that is held (6 or more, or
  raised by a floor) waits for approval on the hub, which is its approval; `operator` never runs.
  With the policy absent or in shadow the requirement stands, and holds always apply.
- No real response action can run until exec handlers get uids of their own (step 3). Until then
  the gate protects the canaries and lane writes, and its shadow history.
- StackStorm's blocking-gate status follows `tools/experimental.yml`; the gate's tests for it move
  into the blocking set with it (R-09).
- One more thing to keep alive: a canary every 15 minutes, and its two alerts.

### Implementation plan (each step one pull request, in order)

Sizes: S is under a day, M one to three days, L more. "Operator" marks a step that needs them.

| # | Pull request | Files | Tests | Size | Operator |
|---|---|---|---|---|---|
| 1 | This ADR | `docs/adr/` | ADR log, docs index | S | merge |
| 2 | Engine and policy schema | a new `risk` module in `homelabnext/broker/`, `homelabnext/broker/__init__.py`, `schemas/broker/risk_policy*`, `schemas/broker/decision*`, examples and negatives | `tests/broker/` decision table: every row of the worked example; each floor and override; undeclared denies; computed operator cannot be overridden; shadow leaves the verdict unchanged; unreadable lockdown is locked | M | no |
| 3 | Exec handlers under their own uids | `ansible/roles/broker/`, `homelabnext/broker/execute.py`, `docs/broker.md` | a handler cannot read the broker's state or audit; the role's proof-only refusal replaced | L | deploy (decided: build now) |
| 4 | Manifest declarations and validation | `schemas/broker/manifest*` (next free minor), `homelabnext/broker/service.py` (`validate_manifest`, decision-table check), `workflows/broker.manifest.json`, `examples/broker/`, `ansible/roles/broker/` (installs the policy file, root-owned) | each validate refusal; a served manifest less strict than the table; role check mode | M | no |
| 5 | Service: record, enforce, notify, lockdown | `homelabnext/broker/{service,requests,approvals,cli,paging,server}.py`, `schemas/broker/audit*`, `schemas/broker/request*` | audit carries score, inputs and digest; re-judged at run; rate limit; notify with and without a notifier; lockdown; `gate status`, `report`, `replay` | M | no |
| 6 | Hub card | `homelabnext/status/approvals.py`, `homelabnext/broker/approvals.py` | card shows score and reasons; a params `risk` claim is ignored; no edit box on a gated request; text is escaped | S | look at one card |
| 7 | StackStorm binding | `homelabnext/workflows/{st2,st2_runtime,runner,validate}.py`, `schemas/workflows/pack*` (`on_hold`), `workflows/stackstorm/` (re-rendered), `modules/stackstorm/` (the broker login as a forced-command relay, not a socket forward), `docs/stackstorm.md` | call then submit on hold; `drop`; A03 runs any step it recorded; `st2-bound` unchanged; `make experimental` | M | no |
| 8 | Wiring proof | canary actions and lane, a `gate-canary` pack in `workflows/packs/`, `workflows/deploy.yml`, broker metrics, alert rules, the lab-checks criterion, `docs/checklist.md`, `examples/registers/invariants.yml` | positive control: remove the policy and the criterion and alert turn red; stale canary red; canary pends nothing | M | no |
| 9 | The site: gate in shadow (overlay) | the lab manifest, policy file, grants, StackStorm's broker login and canary rule | `hnx broker validate` against the decision table; canary recorded | S | merge, deploy |
| 10 | Response actions, one per PR: first `case.open` (from an alert), `notify.page`, `container.restart`; later ones lowest risk first | a handler and its document, the pack, binding, manifest declaration | pack fixtures, handler tests, the band expected | M each | later ones: choose which |
| 11 | Promote the canary rule to live (overlay), with the "wired" alert and criterion | the site binding and its `promotion` | canary scored as expected | S | merge, deploy |
| 12 | Switch to enforce (overlay), with the "enforcing" alert and criterion | policy `mode: enforce` | `gate replay` over the shadow history; the approval drill; canary green | S | yes: reads the report, merges |

Step 3 comes first after the engine because it gates every real response. Order of enforcement:
steps 9, 11 and 12 do not wait for step 3 or 10, since the canaries are lane writes.
Step 12 comes before any action of step 10 that scores above `notify` gets a real handler. The canary rule needs its 7-day StackStorm shadow window before step 11, and the gate then
runs at least 7 days in shadow before step 12.

The gate's history holds only what reached the broker. A StackStorm rule in shadow records the
request it would send and sends nothing, so before step 12 the history is the canaries and whatever
rules are already live. The thresholds are first tuned on real traffic after enforcement starts,
which is why the defaults lean towards waiting.

## Alternatives

- **Keep yes-or-no approval per action.** Nothing to build, but nothing to tune: too tight means
  editing flags one by one with no record of why, and no history to tune from.
- **A hook on the shell, as before.** It must guess an effect from a command line, it does not see
  StackStorm, and it can stop being called without anyone noticing.
- **StackStorm's own inquiries (`core.ask`).** The approval would live in the thing being gated,
  with its own accounts and no digest binding.
- **A rules language or a model that judges risk.** More expressive, harder to read and to predict;
  an operator cannot replay a model's judgement over history.
- **The highest attribute instead of a sum.** Simpler, but it cannot tell "slightly risky in every
  way" from "slightly risky in one". The sum with per-attribute floors keeps both.
- **Let the policy relax a `requires_approval` action without `relaxable`.** One field fewer, but a
  policy edit alone could then open `vault.gate`.
