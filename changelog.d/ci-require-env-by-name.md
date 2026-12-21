---
group: Fixed
---
CI hands every `HNX_` variable of a step that runs pytest under `sudo` to `env` by name. The hosted image's sudo ignores `-E`, so the `HNX_REQUIRE_*` lists never reached the tests: a broken extra, tool or Go build skipped instead of failing. A test now fails any `sudo -E` step that sets an `HNX_` variable without naming it.

The register decider's descriptor test counts only descriptors under its inbox: a whole-process count also moved when an earlier test's leftover object was collected mid-test (seen once the restored requirements let more tests run in the shard).
