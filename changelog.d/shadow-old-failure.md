---
group: Fixed
---
`automation-shadow` now warns only while a failure is current (newest run failed, one within a day, or over 5 of 100 failed), and records `last failure TIME` in the summary ([status](docs/status.md)).
