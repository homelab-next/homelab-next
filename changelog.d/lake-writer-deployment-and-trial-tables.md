---
group: Added
---
lake writer: two more tables a site can switch on in `lake_writer_tables`. `soc.deployment` holds one row per host and configuration run (when, playbooks, tags, commits, result; no command line, no variable); `soc.detection_finding_trial` has the columns of `soc.detection_finding` for the findings of a SIEM on trial, so that no reader of the real table sees them. Neither is in the default list.
