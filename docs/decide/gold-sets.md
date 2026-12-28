---
summary: How to make, check, freeze and run a question gold set; eval refuses a changed file or any overlap with training data.
summary_of: outline:sha256:17bad673de9ae5d2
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
- `measured`: required for `live`: `{wording, version, date, gold_sha256, served_by, items,
  headline, macro_f1, latency_p95_ms, error_rate}`, and `label_recall` (label to recall) when the
  bar has `label_recall_min`. Copy them from the eval report (`headline` is `headline.rate`,
  `latency_p95_ms` is `latency_ms.p95`, the recalls are `per_label.<label>.recall`). `wording`
  and `version` must be the question's own, `gold_sha256` is `eval_set.gold_sha256`, and for
  `live` every number passes the file's `pass_bar`.

## Candidates from the audit

`hnx decide audit queue label` (see [decide](../decide.md#the-audit-of-live-answers)) writes what a
person labelled to `candidates.<question>.v<next version>.jsonl` in the sample directory. It is not
a gold set: join the rows you want into the next version's set, outside that directory, and freeze
it as above.

## Change a question's wording

`wording.lock.json`, beside the question files, holds a hash for every question and version: of
what the request carries (`type`, `instructions`, `criteria`), every label's id and definition in
order, and the kind of `state`. `summary`, `notes` and `input.description` are not in it.

1. Change the wording and raise `version` by one.
2. Remove `measured`; set `status` to `eval` or lower.
3. `hnx decide questions lock QUESTION` adds the entry. It never replaces one. Commit both files.
4. Check the gold set against the new wording and run it again.

`hnx decide questions check` (and the tests) refuses a changed wording under the same version, a
version that goes back or skips, a removed entry between two others, a question without an
entry and an entry without its file (a question that ends gets `status: retired`; its file
stays). For the built-in questions it also holds the text of a safety spec of the same name to
`instructions`. With `--base REV` it also refuses any entry of that commit that was changed or removed;
CI runs that against the base of a change.

A directory of your own (`--dir`) without a record is accepted with a note.
`hnx decide questions lock --dir DIR` starts its record; from then on the same rules hold.
