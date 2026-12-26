---
group: Added
---
Broker: three test actions (`gate.canary-run`, `gate.canary-hold`, `gate.canary-never`) and a verdict that proves the risk gate is really in the way. `hnx broker gate status` now says *wired* and *enforcing*, judged from the answers those actions got in the audit trail, with the age and the reasons (`--check` turns one into the exit code); `hnx broker gate metrics` gives the same to the host exporter.
