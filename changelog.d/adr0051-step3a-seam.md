---
group: Added
---
orchestration controller, the runner seam grows to the agent-runner contract (ADR-0051 step 3, decision 5): `runner.Session` gains `Trace`, `RunTokens`, `Credentials` (names, never values) and `Budgets`, and `runner.Server` its catalog `Kind`; two classes, `BudgetExhausted` and `ResourceLimit`, stop the attempt chain (`backends.ErrLimitStops`: never retried, moved to another backend or re-run on the cloud). A resource limit is stored as the new failure class `resource-limit` (operator decision 10), never resubmittable, published as `agent.job.failed` 1.4's `reason`; `agent.job.finished` already takes it (its `failure_class` is a pattern) as outcome `failed`; a refused budget is `budget`. `runner/exec` refuses an `exit_classes` entry naming either class.
