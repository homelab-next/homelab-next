---
group: Added
---
Vault MCP `write_finding` takes optional `items` (at most 200 allowlisted-key rows) and `items_key` (`items` or `guests`), written as a safely quoted per-item list in the finding's front matter, so a run can meet the controller's acceptance contracts (backup-outcome-monitor `guests`; host-health, platform-health, ci-repo and pipeline-health `items`, with `not_measured_reason`).
