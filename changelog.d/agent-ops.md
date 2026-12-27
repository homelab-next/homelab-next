---
group: Added
---
Module `agent-ops` (draft, 0.1.0, off until a site selects it; ADR-0047 step 8, without the hub's trace view): each agent run's spans go into the lake table `agent_ops.spans`, and two invariants turn red when a finished run's trace has a gap or a run spent more than its budget. Tool-call spans are not in it: no read route gives the runner's entries. `GET /jobs` rows gain `trace_id`, `api_calls` and `profile_file_revision`; the gateway's `/healthz` gains `usage_last_dropped` after a lost usage record, and its `/v1/usage` reply `lines_skipped`.
