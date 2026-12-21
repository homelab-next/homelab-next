---
group: Changed
---
The test shard count is a repository variable, `HNX_TEST_SHARDS` (default 48; `docs/ci-capacity.md` has the measurement), read by `ci.yml` and `tools/pr_guard.py`; `merge_group` runs may use the runner pool like a push; an automatic pool switch (`ci-pool-switch.yml`, off until its token is added) follows the hosted queue.
