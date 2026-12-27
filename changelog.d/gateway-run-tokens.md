---
group: Added
---
The LLM gateway verifies run tokens (ADR-0047 step 3): a gateway spec with `run_tokens` binds caller keys to `X-HNX-Run-Token` (`required` or `optional`), bound calls are recorded with their trace and tool-call count, and local deployments receive the gateway's own `traceparent`. Off unless the spec asks. Inference suite 1.1 adds the feature `trace-context`.
