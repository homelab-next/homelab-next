---
group: Added
---
- The lake maintenance run can merge yesterday's small files too: `trino_compaction_settle_days: 0`. Today's are never
  merged, and the default stays 1 ([README](modules/trino/README.md)).
