---
group: Changed
---
- `hnx vault mcp`: `write_proposal` now requires `modifies_access`, `deletes_existing` and `affects_other_systems` (each `yes`, `no` or `unsure`) and refuses a call without them; `write_verdict` is unchanged.
