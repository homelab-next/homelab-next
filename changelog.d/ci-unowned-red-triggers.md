---
group: Fixed
---
`ci-unowned-red` now runs when a `ci` or `codeql` run finishes (after a failure it first waits 31 minutes), with the 10-minute schedule only as a fallback: GitHub had not fired the schedule once. The optional `ALERT_PUSH_URL` paging is removed; the issue is the alarm.
