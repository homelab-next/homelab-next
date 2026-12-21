---
group: Changed
---
- CI selects by change on pull requests (`tools/test_selection.py`, main's copy, run by the `lane` job): when every changed path lies in a role, a module, a test file or the docs lane, the test shards leave out the `tests/roles` and `tests/modules` files that name other roles and modules (`HNX_TEST_IGNORE`, `tests/suite_policy.py`) and fewer of the 48 shards have work, `test-role-keyorder` reruns only those role tests, and the coverage floor runs only the parts whose units or tests the change touches; a shard or part with no work skips its steps and reports success, so the check names and the required checks are unchanged. Shared code, an unknown path, the `full-ci` label, a push to main and the nightly run everything.
