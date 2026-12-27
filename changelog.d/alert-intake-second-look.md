---
group: Added
---
modules/alert-intake: `alert_intake_event_second_look_min` (off by default) posts a new alert's event once more after that many minutes when the alert is still new, for an agent that looked before the events could be read. Take 11 or more where rule D03 starts the agent: it folds events within 600 s into one job.
