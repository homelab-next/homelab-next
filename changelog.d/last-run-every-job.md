---
group: Fixed
---
last-run records: each `compose_app` dump has its own job id (`timer:compose_app/export-<application>`), so two applications of one host no longer share a record (the old record is removed once the new one is written). An enabled timer whose job has no record is now `hw_job_never_ran` and, once its first run was due, the alert `JobNeverRan`. The cape results job now writes its record (its writer ran without root and failed silently).
