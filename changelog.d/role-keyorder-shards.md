---
group: Fixed
---
CI: `test-role-keyorder` runs as 8 shards (`make test-role-keyorder SHARD=I/N`). As one job, the role suite (about 25000 s of test time) needed ~100 minutes on a 4-CPU runner, so it hit its 30-minute timeout and was cancelled on main and on every pull request without ever reporting.
