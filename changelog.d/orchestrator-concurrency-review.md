---
group: Fixed
---
orchestrator: keep backend admission within probed capacity during failover, release abandoned local reservations before cloud fallback, preserve queued exclusive drains while scheduler slots are full and warn on every third drain give-up while the job stays queued (a wait is not a failure), report unavailable load probes and disabled concurrency limits, contain executor panics to their job, and clamp priority aging for future-dated jobs.
