---
group: Fixed
---
CI runner pool: the feeder uses far less of the forge's REST allowance. A second repository's queued jobs are asked once for all hosts and at most every `--demand-interval` seconds (default 15), GETs are conditional, and on a rate limit it waits instead of asking again every round. It prints its number of calls once an hour.
