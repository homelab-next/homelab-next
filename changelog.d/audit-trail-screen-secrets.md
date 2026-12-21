---
group: Security
---
module `audit-trail`: an event's credentials are replaced by typed labels before its row is written (`homelabnext.agent_audit.rows.screened`), in the receiver and in `tools/migrate/agent_audit_backfill.py`. Until now `raw_data` held the event as received, on the assumption that the sender had redacted it; on a real trail the sender had missed some. Ids, hashes and commit ids stay readable.
