---
group: Fixed
---
prometheus: JobNotRunRecently judges a job late as the collector saw it, not as of the evaluation. A job that runs every minute is due again seconds after the collector writes its record, so it looked overdue at almost every evaluation and the alert never cleared (the pull request that adds this file)
