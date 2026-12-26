---
group: Added
---
orchestration controller: a token scope `status` that reads `GET /admin/queue-summary` and nothing else, for a page that shows only the queue's counts (`read` also lists every caller's job summaries). The orchestration module accepts it for `orchestration_extra_callers`. A controller built before it refuses a tokens file that names it, so install the binary first.
