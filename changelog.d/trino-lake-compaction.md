---
group: Added
---
`trino` role: opt-in compaction in the lake maintenance run (`trino_compaction_enabled`, `trino_compaction_tables`, and the `trino_compaction_*` settings). For each opted-in table, after its `expire_snapshots` succeeded and before orphan removal, one `optimize(file_size_threshold => ...)` per settled UTC day-partition (never today's or yesterday's), bounded by a per-table partition count, a lookback window and a per-run time budget; a commit conflict with a writer is skipped until the next run, never retried in a loop; the result is in the state file's `compaction` section.
