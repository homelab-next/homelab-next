---
group: Added
---
- The controller records the last and the largest prompt of each agent run (they were always empty) and serves `hnx_orchestrator_agent_prompt_tokens_max{agent}`, so an agent that nears its model's context window shows before a run fails ([orchestration](../modules/orchestration/README.md)).
