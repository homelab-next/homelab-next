---
group: Added
---
orchestration controller, acceptance contracts: the `front_matter` list form takes `row_rules`, a closed per-row consistency (`when` a field is in a set, `require` another field `not_null`, `null` or `not_in` a set, or `iff_null` for two fields that are null together); a failing row is named by index and rule id in the job's failure reason, never by its text.
