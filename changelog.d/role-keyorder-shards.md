---
group: Fixed
---
CI: `test-role-keyorder` runs as 8 shards (`make test-role-keyorder SHARD=I/N`) on hosted runners (the self-hosted pool is one host: 8 shards there took 27-29 min each and starved its required jobs). As one job, the role suite (about 25000 s of test time) needed ~100 minutes on a 4-CPU runner, so it hit its 30-minute timeout and was cancelled on main and on every pull request without ever reporting.
