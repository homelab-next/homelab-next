---
group: Fixed
---
agent runner: each run's runtime config now sets the gateway's model-call timeouts explicitly (`providers.custom.request_timeout_seconds` and `stale_timeout_seconds`, `GATEWAY_TIMEOUT_S` = 900). The runtime counts an endpoint as local only by an IP, localhost, an undotted name or `*.local`, so a gateway behind a dotted service name fell to the cloud default (150s for a context over 50k tokens, capped by the run budget), and a long reasoner turn was cancelled mid-generation on every attempt.
