---
group: Added
---

- The gateway can give a caller a thinking budget: a key with `thinking_budget_tokens` has it set on its chat requests to local backends marked `thinking_budget: true`, so that a reasoning model that runs on is made to answer. A smaller number the caller sent stays. Unset, requests go out as before. Upgrade the gateway image before the spec carries the number.
