---
group: Fixed
---
Conformance: the unit launcher's fake waits for a lingering agent user's manager (and its bus) to be up before a run starts, so the `user-manager-reachable` mutant no longer passes `cancel-ends-the-whole-session-past-systemd-run` when the probe's `systemd-run --user` ran before the manager had started.
