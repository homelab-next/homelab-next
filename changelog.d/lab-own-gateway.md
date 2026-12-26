---
group: Changed
---
lab-in-a-box: the `gateway` compose profile starts the project's own gateway (ADR-0038), built from `modules/gateway/image/Dockerfile`, instead of LiteLLM; the `llm-gateway-keys` one-shot and the `litellm` postgres role are gone. A copied `.env` needs new values for the four `LAB_GATEWAY_*` keys (at least 32 bytes each, all different); `LAB_GATEWAY_DB_PASSWORD` and `LAB_GATEWAY_SALT_KEY` are no longer read (docs/llm-gateway.md, "Lab-in-a-box").
