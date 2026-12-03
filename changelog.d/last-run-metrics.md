---
group: Added
---
role `hardware_metrics`: a `last_runs` collector exports every scheduled job's last-run record (`hw_job_last_run_timestamp_seconds`, `_age_seconds`, `_running`, `_ok`, `_duration_seconds`, `hw_job_next_run_due_timestamp_seconds`, `hw_job_last_run_unreadable_total`; labels job and unit, the job id queried as `exported_job`). Not in a default list: a site adds `last_runs` to the `hardware-metrics` control's collectors. Module `prometheus`: rules `JobLastRunFailed` (`prometheus_alert_job_failed_for`, 15m) and `JobNotRunRecently` (`prometheus_alert_job_overdue_for`, 1h; only where the next run follows exactly from the installed timer's calendar). A job that never ran has no record and is not reported.
