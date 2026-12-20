---
group: Changed
---

`tools/migrate/agent_audit_backfill.py` (script id `agent-audit-backfill`) is deprecated: it reads the audit database shape of one older lab only, and that move is finished. Its header says `status: deprecated` (so it needs no caller entry in `tools/scripts.allow.yml`), its docstring and `--help` say so, and the audit-trail module README marks the Backfill section. The other seven tools under `tools/migrate/` stay as product features.
