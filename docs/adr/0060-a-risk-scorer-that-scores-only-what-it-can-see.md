---
summary: The risk scorer keeps findings in a local ledger and scores only hosts it can prove it sees; a host it cannot see has no score; it notifies nobody.
summary_of: outline:sha256:8aa38099168e3e13
---
# ADR-0060: A risk scorer that scores only what it can see

- **Status:** proposed (approved by the operator 2026-12-19; accepted once ADR-0049, which it
  depends on, is accepted)
- **Date:** 2026-12-16
- **Related:** ADR-0027, ADR-0049, [risk](../risk.md), [modules](../modules.md),
  [log pipeline](../log-pipeline.md), `homelabnext/risk/`, `modules/risk-score/`
- **Depends-on:** ADR-0027, ADR-0049

## Context

Single findings are cheap and noisy; what is worth a person's eye is one host showing several different
kinds of suspicious behaviour over hours or days. The lake already holds the findings and the raw archive
that proves a host is sending. The first release only has to score, remember, show and prove coverage,
on real data, before anything acts on a score.

## Decision

1. **A feature module `risk-score`** with the code in the runtime release (`hnx risk`), as the source
   census is: the module places settings, the reader's credential, the expected host list, one service
   and one timer (every ten minutes, `Persistent=true`, a small random delay), and reports its runs to
   the shared last-run record. It has no `OnFailure`: a failed run is read from that record.
2. **One SQLite ledger** (`ledger.db`, mode 0600, WAL, one writer under a file lock). Findings are read
   as hourly buckets (entity, rule, hour) in spans of at most six hours; reading a span again replaces
   it, so nothing is counted twice. The ledger holds observations for 35 days, snapshots and coverage
   for 90.
3. **A host is scored only when it is proved visible.** Every run compares the expected list with who
   sent events. A seen host with no finding stores a score of 0; a host that is dark, never seen, without
   a sensor, or under a stale findings feed gets no snapshot at all. Unlisted names are scored and marked.
   Host names are folded for letter case, and the expected list's spelling is used.
4. **A run that could not read the findings whole stores no snapshot**, records its coverage, marks
   itself not ok and exits 1. A score from a half-read window must not become baseline.
5. **A snapshot is (entity, window, time, value, breadth).** The tree behind it is recomputed by
   `explain` from the stored observations and the score settings, whose fingerprint each run records.
6. **`top`, `explain` and `coverage` read the ledger only**; `coverage` exits 1 when any host is blind.
   Text from data (a host name, a rule, a title) is stripped of control characters before it is printed.
7. **Backfill** reads history in spans and stores a snapshot for an hour only when the whole window
   behind it was read in that run.
8. **The package cannot notify.** No notify, event or webhook function is imported or defined in it, and
   a test proves it. What a high score should do is a later decision, taken on real data.

## Consequences

- A silent host reads as a finding in `top` and `coverage`, never as a clean zero.
- The scorer needs only a read login on two tables, and holds no secret beyond it.
- Baselines start the day it is deployed, or from a backfill of the lake's own history.
- Weights, confidences and half-lives are starting values; per-rule overrides live in the site's
  settings.
- Out of this release: bars, episodes, any event or page, users and addresses as entities, habit and
  chain terms.

## Alternatives

- Score every name seen in the findings: rejected, a host that went silent would look quiet.
- Keep a snapshot whole (the tree with it): rejected, the observations are the single source and a
  tree stored beside them can disagree with them.
- Page from the scorer directly: rejected for this release, the score is not yet calibrated.
