---
group: Added
---
The model gateway holds each verified agent run to the token, cost and tool-call budgets of its
run token, with a short wrap-up and a 403 `run_budget_exhausted` after it (ADR-0047 step 4). The
`inference` suite gains the feature `run-budgets`.
