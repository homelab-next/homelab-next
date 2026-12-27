---
group: Added
---
Broker: it verifies a run's token and counts the run's requests (ADR-0047 step 5). A request may carry `trace` and `run_token` (`broker/request` 1.2), the audit record names the trace and run (`broker/audit` 1.8), and a verified run is held to its budgets, over restarts. Off unless the manifest has `run_token_keys` (`broker/manifest` 1.13).
