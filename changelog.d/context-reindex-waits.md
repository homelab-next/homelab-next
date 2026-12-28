---
group: Fixed
---
`modules/context`: the reindex job waits for a run that is already at work (the service's own at its start) and then does its own, inside `context_reindex_timeout_s`; it also gives a service that starts five minutes to listen. It used to fail at once, so a restart of the machine could raise a failed-unit alert. A run that hangs still fails the job, when that time is up.
