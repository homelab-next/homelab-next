---
group: Added
---
modules/audit-trail: the agent audit trail. An HTTP receiver (`POST /api/v1/audit/ingest` with `X-API-Key`, the path and header agentmetry used) accepts AI-agent tool-call audit events, tags each with a MITRE ATT&CK tactic and technique (`homelabnext/agent_audit`, the mapping adapted from agentmetry, Apache-2.0, in `NOTICE`; a tag the sender set is kept), spools it to disk before answering 202 and stages the spool as gzip NDJSON in the lake writer's staging layout with `labels.hnx_tlp`. A failed upload keeps the spool: nothing is dropped and an object key is never reused. modules/lake-writer: the new table `soc.agent_audit` (`agent_audit.v1.json`, `day(time)` partitions, 365 days, TLP red ceiling) makes eleven fresh tables.
