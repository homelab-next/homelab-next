---
summary: The measured hosted CI ceiling, queue times and job-minutes, and the HNX_TEST_SHARDS budget that follows from them.
summary_of: outline:sha256:2e7dde2b96e62886
---
# CI capacity: the test shard budget

Measured 2026-12-21 (runs since 10:00Z, the repository's hosted jobs, from each job's created, started and completed times):

* Hosted jobs running at once: at most 195 (14:39Z); while a queue stood, half the time 163 or fewer and 90% of the time 190 or fewer. Not the 500 the Enterprise plan lists (docs.github.com, Actions limits). Where the cap sits (the account's plan, an org setting, a support-raised limit) is not readable with a repository token: ask in the organization's billing and Actions settings, or GitHub Support, which raises job concurrency on request.
* A hosted job waited 8 s (median), 325 s (90th percentile), 570 s (99th); the queue was empty 59% of the time and over 50 jobs deep 22% of it.
* A full run at 96 shards is 167 hosted jobs and about 700 job-minutes; at 48 shards 119 jobs and about 535. Each extra shard cost about 3.5 job-minutes of setup and collection, so shards beyond what the cap can run at once only add work.
* Until 2026-12-30 every xdist worker of a shard collected the whole suite and then dropped all but its share (merge-queue run 52840572364, 48 shards of 4 workers: median 212 s of a shard's 605 s pass before its first test). A shard now imports only its own test files (CONTRIBUTING.md, Shards): collecting shard 1 of 48 took 9 s against 111 s before, on one 48-CPU machine. Measured in the merge queue at 48 shards, three runs before (52846673265, 52849831749, 52855482525) and four after (52855601546, 52861432111, 52865001928, 52874583236): a shard's pass took a median of 650-689 s before and 394-419 s after, the slowest shard 876-980 s and 572-598 s, all 48 together 516-544 and 323-337 minutes. The job-minutes of whole runs in the first two points are from before.
* Since 2026-12-22 a push to `main` whose commits the merge queue all ran green is not a second full run: it runs the lane job and the five jobs that save caches (`ci.yml`, the comment above `jobs:`).

The budget is the repository variable `HNX_TEST_SHARDS` (default 48, a number from 1 to 256; anything else is 48). `ci.yml`'s lane job lists the matrix from it and `tools/pr_guard.py` waits for exactly that many `test (3.13, n/N)` checks, so it changes without a pull request (a run in flight keeps its own count; change it between runs). Fewer shards: shorter queue, longer shards. More: the other way round.

Rule of thumb: jobs per run times concurrent runs should not exceed the cap. Concurrent `ci` runs were 1 for 33% of the time, 2 for 29%, 3 for 10%, 4 for 11%, 5 for 14%. With a cap near 160, a 119-job run fits once, a 167-job run not even once. The keyorder rerun (40 jobs, a quarter of a run's job-minutes) and the coverage parts (18) are the next levers after the shards.

The automatic pool switch (`.github/workflows/ci-pool-switch.yml`) puts the shards on the pool above 50 queued hosted jobs and back after 15 minutes under 10. It is off until the operator adds the `HNX_VARS_TOKEN` secret (Variables: read and write, Actions: read, Administration: read) and sets `HNX_POOL_SWITCH` to `on`.

The merge queue does not stop the runs of a group it replaces or ejects, and Actions has no event for that: `merge_group` triggers workflows for `checks_requested` only (the `destroyed` webhook goes to GitHub Apps). Measured 2026-12-21 20:17Z to 2026-12-22 about 13:40Z: 3644 of 37421 job-minutes of merge-group runs (9.7%) ran after their group's branch was gone. `.github/workflows/queue-janitor.yml` cancels such runs when the next group is created, so a group that dies with no later one runs to its end; by the same data it would have reached about 2330 of those minutes.

Open points: the public repository's `merge_group` runs stay hosted and refused by the runner pool's job-started hook (`modules/ci-runner/roles/ci_runner/files/hnx_ci_job_started.sh`), which accepts for it only a push to main and a same-repository pull request. A private repository's merge-queue, scheduled or dispatched jobs run on the pool only when the operator lists them (`ci_runner_private_jobs`). The pool switch moves the shards off the hosted queue, which lowers the queue it reads, so its 15-minute hold is what stops it flapping.
