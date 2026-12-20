---
summary: How to make, check, freeze and run a question gold set; eval refuses a changed file or any overlap with training data.
summary_of: outline:sha256:fb7ac930e001009b
---
# Gold sets for decision questions

[ADR-0055](../adr/0055-clef-decision-questions-and-distillation.md) decision 5: a question is
graded only on a gold set a person checked, the set is frozen by hash, the hash is in every
report, and no gold item is also training data. Code: `homelabnext/decide/goldset.py`.

## Where the files live

Gold text is lab text, so it stays out of this repository. Set `HNX_DECIDE_DATA` to the private
data folder. The recommended value is the overlay's `lab/model-evals/` folder, one sub-folder
per question; a question's `eval_set.gold` (for example `vault-overlap/gold.jsonl`) is read
relative to it. Without the setting, pass `--data`.

## Make one

1. `hnx decide questions sample QUESTION --data POOL --out SAMPLE --by label --per-stratum 30`
   draws the same items every time (hash order, seed `--seed`).
2. `... sheet QUESTION --data SAMPLE --out SHEET.yml` writes one entry per item: the text a
   person reads, an empty `gold:` and `checked: false`. No model label is shown.
3. The operator fills `gold:` with a label and sets `checked: true`. A row left unchecked is
   not gold.
4. `... apply-sheet QUESTION --data SAMPLE --sheet SHEET.yml --out gold.jsonl` keeps only the
   checked rows with a real label and drops any silver label.
5. `... freeze QUESTION --data gold.jsonl` writes `gold.jsonl.sha256`. It never overwrites one;
   a changed gold set is a new file with a new hash.

## Run one

`hnx decide questions eval QUESTION --base-url URL [--data gold.jsonl] [--train-pool POOL]`

- The file must be frozen and match its hash, or the command exits non-zero before any call.
- The report carries `gold_sha256`.
- `--train-pool` refuses any item whose `source` (else `id`) is also in the pool.
- `--allow-silver` measures an unfrozen set; it is never a pass.

## What the question file records

- `eval_set.gold_sha256`: the frozen hash. Required once `status` is `eval` or `live`.
- `measured`: required for `live`: `{date, gold_sha256, served_by, headline, macro_f1}`, with
  the same hash as `eval_set.gold_sha256`.
