---
group: Fixed
---
`clamav` clears the failed state of both masked one-shot updater units (`clamav-freshclam-once.timer` and `.service`, only when failed; the timer stayed "masked, failed" because only the service was reset) and drops freshclam's `NotifyClamd` line when the host has no clamd configuration (`clamav_clamd_config`), which logged "Can't find or parse configuration file" after every update.
