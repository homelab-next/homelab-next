---
group: Breaking
---
The orchestration telemetry's LiteLLM spend-log turn source (`homelabnext.conform.adapters.litellm_spend_log`) and its fake are removed: a site that named it with `--turn-source` or `HNX_ORCHESTRATION_TURN_SOURCE` now names `homelabnext.conform.adapters.gateway_usage:make` (the project's own gateway) or a site adapter. The orchestration tests take their turns from the own gateway's usage record.
