---
group: Added
---
agent runs, ADR-0047: a run's prompt names the budgets its profile sets and the wrap-up rule (`[run-budgets]`); a profile without budgets gets the same prompt as before. `hnx mcp catalog render --client orchestrator` refuses a controller profile whose `budgets` differ from the compiled agent profile's, and notes one that has none. The agent-runner reference body passes `X-HNX-Budget-Remaining` on to the next turn, at the end of the last tool result. The checklist gains G-17, G-18, G-19, G-21 and R-10.
