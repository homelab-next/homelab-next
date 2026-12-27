---
summary: A person-started emulation chain runs only on tagged, isolated range guests behind a guard with no override; each step is scored and each miss is a proposal.
summary_of: outline:sha256:67196a4ed4d9246e
build: partly
---
# ADR-0064: Run an emulation chain only on tagged range guests, score each step, and propose a rule for each miss

- **Status:** accepted (by the operator, 2026-12-22)
- **Date:** 2026-12-18
- **Related:** ADR-0006, ADR-0027, ADR-0044, ADR-0056, ADR-0060,
  [detections](../detections.md), [network scope](../modules/network-scope.md),
  `homelabnext/exercise/`, `modules/caldera/`
- **Depends-on:** ADR-0027

## Context

The adversary-emulation module packages the server and nothing more: which guests an assessment
touches is left to the operator, and nothing records whether the SIEM saw a step. A lab that
attacks itself has one property that matters above the rest: it must never run a step on a guest
that is not a range target. An instruction, a prompt or a flag can be argued with; code that has
no flag cannot. A missed step is only useful if it becomes a rule that is tested before it is
loaded, and a finding caused by an exercise must not read as a real one.

## Decision

1. **`hnx exercise`** in the runtime release, in two halves: `run` talks only to the emulation
   server on its own guest; `score` and `propose` talk only to the lake. A run record file is all
   that passes between them.
2. **The target guard is code with no override.** A run is refused whole when the target set is
   empty, or any target is not a known guest, lacks the tag `range-target`, carries a protected
   tag, is not live, is not in an isolated zone, or lies in `scope.exclude.offensive`; when an
   agent in the run's group does not map to exactly one target by name and address; when any agent
   is enrolled on a guest with a protected tag; or when the guest inventory is missing or stale.
   The protected tags are a constant a site can add to and never shorten. There is no flag,
   variable or setting that skips a check, and a test holds the guard's signature and the
   command's options to that.
3. **The guard runs twice:** before the operation is created, and on the group's real agents
   while the operation is still paused. A mixed set is refused, never filtered.
4. **A chain is a reviewed file:** ability ids of the pinned release, or an ability the file
   itself defines with a fixed command and its cleanup, each with technique, tactic, platform and
   `local_only: true`; at most ten steps; abilities outside the repository's allow
   list are refused. One run at a time, a step and a time limit, cleanup at the end.
5. **A person starts a run.** Nothing schedules one in this release.
6. **Each step gets one verdict**, by a pure function of the run record and the lake: `not_run`,
   `not_yet` (`settle_minutes` have not passed since the window's end), `blind` (not measured, with
   the reason: the host sent nothing in the window or after it, the step did not finish, only
   another form of the host's name has a finding or events, or a finding cannot be told apart from
   a later step's), `caught` (a finding names the technique, exact or related), `seen_other`,
   `missed`.
7. **Results are rows in `purple.exercise_run` and `purple.exercise_step`** with `kind: exercise`,
   `red`. Exercise results are counted on their own and never added to live detection counts.
8. **A range target is never risk-scored.** The risk scorer lists it as `exercise-target`, with no
   score, so an exercise cannot become part of a baseline.
9. **A miss becomes a proposal, never a loaded rule.** With no event of the step in the lake, the
   proposal is a telemetry fix. Otherwise it is a draft Sigma rule with must-fire fixtures (the
   step's events) and must-not-fire fixtures (the host's earlier events), run through lint and the
   fixture runner and filed with the result. The package has no SIEM client; a rule reaches the
   engine only through a detection root and the lane's own gates.
10. **A person rules, any time.** `hnx exercise rule` appends a verdict to `purple.exercise_ruling`;
    the scorer's verdict stays beside it. The guard is the one thing no command overrules: a
    guest becomes a target by a reviewed change to its record.

Example: the range guest `range-a` carries `range-target` and sits in the
isolated zone; a chain of six local steps runs; four are caught, one is blind, one is missed and
gets a draft rule. A run naming `db-a` (tag `prod`) with `range-a` is refused whole.

## Consequences

- Coverage is measured by doing, per technique, on real telemetry.
- An exercise cannot reach a guest by mistake in a command; it can only by a wrong guest record,
  which is reviewed and which the network isolation still stands behind.
- Range guests must exist and be kept; they are not scored for risk.
- Until alerts carry an exercise mark, a run's alerts reach triage as real ones; the run posts a
  notice at start and end.
- The chain allow list and the protected tag list are code to maintain.

### Build state

| Part | State |
|---|---|
| Target guard (decisions 2, 3) | built |
| Chain file and allow list (decision 4) | built |
| `hnx exercise run` (decisions 1, 3, 4, 5) | built; tried only against a fake server |
| Start and end notice | built (`run --notify`, off without it) |
| Lake tables `purple.exercise_run`, `purple.exercise_step` (decision 7) | built; tried only against a fake engine |
| Score from the lake, propose, rule (decisions 6, 9, 10) | built; tried only against a fake lake. A proposal is written to a folder the caller names; it is not filed anywhere |
| Risk scorer's `exercise-target` (decision 8) | built; a site lists each range guest with that kind |
| First real chain | not run |

## Alternatives

- Filter out bad targets and run the rest: rejected, a typo should stop the run, not shrink it.
- An override for emergencies: rejected, there is no emergency that needs an attack on production.
- Load a drafted rule straight into the SIEM in test mode: rejected, the fixture gates are the
  point.
- Use the deconfliction ledger of ADR-0044 first: deferred, it is not built; a notice and a
  never-scored range guest cover the first release and the ledger can replace the notice.
- Let a model plan the chain: rejected for this release; a fixed, reviewed chain is repeatable and
  its scores compare run to run.
