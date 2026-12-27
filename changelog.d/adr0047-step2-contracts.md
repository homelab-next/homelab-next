---
group: Added
---
agent runs, the contracts of ADR-0047 step 2: trace context and run tokens in `homelabnext/orchestration/trace.py` with shared vectors (`conformance/fixtures/trace_context_vectors.json`, `run_token_vectors.json`); the draft schema `telemetry/agent_span` 1.0; `agent.job.finished` 1.3 (`trace_id`, `parent_trace_id`, `budget`); agent profiles may state `max_cost_usd`, `wrap_up_tools` and `wrap_up_calls`, held to the ceiling policy; a turn record may carry five trace fields, and the export schema (`status/orchestration_export` 1.3) takes both. Nothing enforces a budget yet, and a profile without the new fields compiles as before.
