---
group: Added
---
Decision questions (ADR-0055): a gold set is frozen by hash (`hnx decide questions freeze`), `eval` refuses an unfrozen or changed file and any overlap with a training pool (`--train-pool`), and every report carries `gold_sha256`. New `sample`, `sheet` and `apply-sheet` actions build a gold set from a sheet a person checks. A question at `eval` or `live` records `eval_set.gold_sha256`, and `live` records a `measured` block. The gold folder is the `HNX_DECIDE_DATA` setting (recommended: the overlay's `lab/model-evals/`). See `docs/decide/gold-sets.md`.
