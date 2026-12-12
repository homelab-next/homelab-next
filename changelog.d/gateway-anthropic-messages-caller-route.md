---
group: Added
---
gateway: `POST /v1/messages` answers the Anthropic Messages protocol to callers (ADR-0058, proposed), so tools that speak only that protocol (RAPTOR's Anthropic provider, Claude Code pointed at the gateway's address as its Anthropic base URL) use the lab's local roles: the same per-caller keys (`x-api-key` or bearer), key scope, TLP admission (amber and red never fail over to a cloud deployment), limits, fallbacks and usage record as `/v1/chat/completions`; text, streaming (the Messages event sequence), tool use both ways, Messages-shaped errors; `GET /v1/models` in the Messages listing's shape for a caller that sends `anthropic-version`; `count_tokens` answers 501. The `inference` conformance suite gains the features `anthropic-messages` and `anthropic-tools`.
