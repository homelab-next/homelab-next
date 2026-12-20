---
group: Changed
---
CI: the test shards and `test-ok` run on the self-hosted pool while the repository variable `HNX_CI_SHARDS_POOL` is `on` (and the existing pool conditions hold), and stay hosted otherwise; the suite time budgets are scaled for the pool's speed while they do (`suite_budget_pool_scale`).
