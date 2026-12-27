---
group: Added
---
agent runs, ADR-0047 step 6, the controller: every new run has a trace id that its attempts share (a retry names its parent's), a dispatch profile may set `budgets` and `gateway_key_alias`, `max_runtime_s` is the run's deadline, a spent budget ends a run `failed` with class `budget` and no retry, `run_tokens` mints a gateway run token per run and `run_usage` cancels a run past its budget. All but the trace is off until set. The store gains three nullable columns: upgrade with `orchestration_migrate: true`. A site that listed `budgets` or `gateway_key_alias` in `profile_extensions` must rename it.
