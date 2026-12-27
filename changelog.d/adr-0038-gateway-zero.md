---
group: Fixed
---
LLM gateway: a config that writes `priority: 0` or `max_context_tokens: 0` on a deployment is refused, as its schema refuses it; before, the zero was read as left out.
