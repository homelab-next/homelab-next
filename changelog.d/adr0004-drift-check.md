---
group: Added
---
ADR-0004 decision 5: `hnx drift check` runs the service playbooks in `--check --diff` mode and writes a per-role unchanged/changed/failed results document; `hnx drift verdict` turns it into a lab criterion (red on any changed role, exit 100 when not measured); role `drift_check` runs it daily on the controller with a last-run record.
