---
group: Fixed
---
The [honeypot](modules/honeypot/README.md) report no longer holds the raw text of every event of the day: only payload probes bring theirs, the lake answers the other fields. A day of 150,000 events had taken the unit to its 1 GiB limit, and that day had no report.
