---
group: Added
---
controller: a job can be a memory pass (`purpose: consolidate`), started by a token with scope `admin` only: it runs one at a time with its profile's runs, only with its run pack, with no toolset, server or broker token and with the pass's budgets (ADR-0068 step 5, part b). Its `agent.job.finished` record names the purpose (1.5, so `orchestration_export` 1.5): update consumers of 1.4 before a pass is started. Off unless such a job is submitted.
