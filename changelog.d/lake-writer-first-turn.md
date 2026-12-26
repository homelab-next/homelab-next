---
group: Fixed
---
modules/lake-writer: the install that adds a table no longer ends red with "has never run": a table whose writer systemd has not started yet waits for its timer's first turn. A table that ran and failed, or whose timer is not armed, is still a failure (`status --not-due TABLE`).
