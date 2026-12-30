---
group: Added
---
- agent-ops: with `agent_ops_runs_file` set, the collector also writes the last runs and their steps
  (names and numbers only) to one group-readable JSON file for a status page. Off by default
  (ADR-0047 step 8).
