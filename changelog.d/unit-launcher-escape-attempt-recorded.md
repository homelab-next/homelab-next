---
group: Fixed
---
Conformance: the unit suite's escape probe records each `systemd-run` attempt's exit status and stderr tail, and for the `user-manager-reachable` launcher an escape attempt that never started is reported as "could not measure" (the mutant test refuses it) instead of a pass; the launcher fake also waits for a user manager to stop after `disable-linger`.
