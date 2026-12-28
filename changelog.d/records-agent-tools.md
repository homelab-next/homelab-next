---
group: Added
---

- The broker's MCP front has the records tools (ADR-0044 step 6):
  file findings and tasks, read and list records, place and release holds, record test activity,
  match events against it, and read
  and acknowledge a recall. New read actions with the handler `builtin/records`, bounded by a
  grant's `tlp_ceiling` (manifest 1.14). Without a records lane the tools are unchanged.
