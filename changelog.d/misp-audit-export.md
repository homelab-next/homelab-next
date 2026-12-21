---
group: Added
---
The `misp` role can export the platform's audit log (who changed what): `misp_audit_export_enabled` (off by default) installs a timer that reads `audit_logs` read-only and appends new rows as JSON lines to a file a SIEM agent tails. Bulk feed imports become one summary line per run, the `change` column is never read, the state moves only after the lines are fsynced, and a reset table is reported and restarted from its first row.
