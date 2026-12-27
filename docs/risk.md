---
summary: "How to read the risk scorer: what a score means, how a host it cannot see is shown, how top, explain and coverage read, and unscored rollout changes."
summary_of: outline:sha256:f3e7cf6e91b08390
---
# The risk scorer

Many small findings on one host, remembered for days and added up by how *different* they are. The
scorer is `hnx risk` (the [`risk-score`](../modules/risk-score/README.md) module runs it every ten
minutes); the decisions are in [ADR-0060](adr/0060-a-risk-scorer-that-scores-only-what-it-can-see.md).

## What a score means

A score is one number for one host over one window, 24 hours or 7 days. It answers: *how much, and
how varied, was the suspicious behaviour of this host lately?*

- Each kind of finding (a rule) counts once per window. Ten thousand repeats of one rule are worth the
  same as one; the repeat count is shown, never scored.
- A finding is worth its severity times how far the rule is trusted, and it fades with age (a few hours
  for noisy kinds, days for ones that matter long, such as persistence).
- Findings are placed under the ATT&CK tactic of their technique. A tactic can only add so much.
- A host that shows several *different* tactics scores more than one that shows a lot of one: the
  total is multiplied by a breadth factor.

Higher is more worth a look. Nothing is decided by it: it does not page, open a case or block anything.
Read it next to the host's own history, not against a fixed line.

## What it does not mean

- It is not a probability of compromise. A quiet host may be quiet because it logs little.
- The numbers are starting values (`hnx risk explain` shows every one used); a rule that is loud and
  harmless should be given a lower trust in the settings, not ignored by eye.
- A score from the past is recomputed, not remembered whole: the ledger keeps the hourly findings, and
  `explain` rebuilds the tree from them with the current settings. If the settings or a late read
  changed things since, `explain` prints the stored value beside the new one and says they differ.

## A host that cannot be seen

The scorer proves, on every run, which of the hosts on the expected list it can see. A host is:

| state | meaning | score |
|---|---|---|
| `seen` | events arrived recently | a number; **0 when it had no finding** |
| `dark` | it has a sensor and has gone silent | **none**, listed first |
| `never-seen` | it has a sensor and nothing ever arrived | **none**, listed first |
| `no-sensor` | declared without one, with a reason | none, listed as "cannot be scored" |
| `unknown` | the findings feed itself is stale, so nothing can be said about any host | none, all listed first |
| `unlisted` | a name in the data that is not on the list | scored, and marked |
| `exercise-target` | listed with `kind: exercise-target`: a range guest the drills attack | none, ever, so a drill never becomes part of a baseline |

List every range guest of `hnx exercise` with `kind: exercise-target` (ADR-0064), by the name its
sensor reports. A range guest left off the list is `unlisted`, and is scored.

A zero means "seen, and quiet". No number means "not seen". They are never mixed: a silent host must
read as a finding, not as a clean one.

## Reading it

```
hnx risk top [--window 24|168] [--json]    blind hosts first, then hosts by score
hnx risk explain HOST [--window] [--at T]  the tree behind one score
hnx risk coverage [--json]                 who can be seen; exit 1 when any host is blind
hnx risk pairs [--days N] [--host H]       new parent/child program pairs (when switched on)
hnx risk backfill --hours N                read history once (needs the lake)
```

`top` shows, per host: the score, how many tactics counted (breadth), the factor they earned, and the
three rules that gave the most points. `explain` prints the whole tree:

```
host-a  window 24h  at 2026-03-02 11:00Z  state seen
score 55.50 = points 37.00 x breadth factor 1.50 (breadth 2 tactics)
stored value 55.50  (the same)
  credential-access  22.50
    T1110  22.50
      siem:5710  22.50 pts  x12 findings  last 2026-03-02 09:58Z  "brute force"
  execution  14.50
    T1059  14.50
      siem:5902  14.50 pts  x1 findings  last 2026-03-02 10:41Z  "shell spawned"
```

The points of the rules add up to the tactic lines, the tactic lines to "points", and points times the
factor is the score. `top`, `explain` and `coverage` read only the local ledger.

## Changes your own rollout explains

Optional, off by default (the `expected_change` settings section). A file change that was applied by
your own rollout would otherwise score on every host the rollout reached. When an applies file names
the hosts and times of the rollout, a finding is **expected**, and scores nothing, only if a host has
an apply that covers the time it was seen **and** the same change (same file, same hash) was seen on
at least two applied hosts. One finding in the hour that is not explained keeps the whole hour's
points, and any doubt, missing file or failed read leaves the score as it was. Expected lines are not
hidden: `explain` lists them under "expected change (no points)", and the run summary counts them.
Paths such as the account, sudo, ssh and pam files and `authorized_keys` are never expected, and a
site can name paths its sensor reports at once, which get a 15 minute lag instead of 13 hours. The
limit: any identical change on two or more hosts that were both rolled out to shortly before looks
like the rollout, whether or not it went through the deploy path; those lines stay visible in `explain`.

## When a run fails

A run that could not read the findings, or is behind, stores **no** score: a score from a half-read
window would become part of the baseline. The run is marked not ok and its unit fails (visible in the
status hub); nothing is paged. `coverage` and `top` say so at the top. The next run catches up.
