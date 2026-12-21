---
group: Added
---
workflows: three packs wake the executor of approved vault proposals (X01 `approved-dispatch` on an accepted decision, X02 `approved-sweep` every 30 minutes, X03 `executor-digest` daily); each queues one `agent.job.submit` and sends no task. Pinned in `workflows/deploy.yml`, bound by the site.
