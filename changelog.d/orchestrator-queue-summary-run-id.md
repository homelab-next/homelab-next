---
group: Fixed
---
orchestration controller: `GET /admin/queue-summary` gives `oldest_queued_run_id` only to a request that `GET /jobs` would list that job to. A `status` token, and a request naming another actor, still get the age but no longer the id.
