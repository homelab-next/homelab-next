---
group: Added
---
`ci-rerun` workflow (`tools/ci_flakes.py`): when `ci` fails on a push to main or in the merge queue and every failed job is a test shard, key-order shard, coverage part or their aggregate, the failed jobs are rerun once; a test that failed in attempt 1 and passed in the rerun is recorded as an issue labelled `flake` (a comment on a repeat), owner unassigned. Attempt 1 stays red in the run's history, and a second red stays red.
