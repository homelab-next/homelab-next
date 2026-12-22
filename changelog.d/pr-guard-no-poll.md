---
group: Changed
---
`pr-guard` passes in seconds, without waiting for `ci` or repeating its result, on every pull request that could not have switched the tests off; a red `ci` no longer turns it red there. It still requires the test shards to have run and passed (and still waits for them) when a pull request changes a workflow, a composite action, the lane or selection tools or what the `lane` job imports (`tools/pr_guard.py`); the base rule the `lane` job imports is newly guarded. Not required yet.
