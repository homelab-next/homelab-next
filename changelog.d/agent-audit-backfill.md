---
group: Added
---
`tools/migrate/agent_audit_backfill.py`: backfill the lake's `agent_audit` table from an archived agentmetry SQLite audit database. `plan` counts it read-only, `stage` streams it into gzip NDJSON batches in the receiver's staging layout (one object per UTC hour, deterministic names and bytes from the id range, a resumable checkpoint, unparsable rows listed in `_rejected.ndjson`), and `upload` puts them into the staging bucket through the receiver's object-store adapter, skipping keys already there; a replay adds no rows.
