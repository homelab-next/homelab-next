---
group: Added
---
agent runs, ADR-0047 step 7: the controller mints a broker run token per run (`run_tokens.broker`, its own keys; the orchestration role's `orchestration_broker_run_token_keys`), and the runner bodies name the run's inputs to the broker's own stdio servers only, so their requests are recorded with the verified trace and held to the run's tool-call budget. A token file left empty is no token. Off unless set.
