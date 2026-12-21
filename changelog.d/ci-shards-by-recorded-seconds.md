---
group: Changed
---
CI: the test shards (96, from 48) are dealt out by each test's recorded seconds (`tests/shard_timings.json`, longest first to the least loaded shard) instead of by node id hash, so they take about equally long; the shard reports record per-test seconds, and `python -m tests.shard_report --write-timings FILE DIR` refreshes the file.
