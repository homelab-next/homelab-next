---
group: Changed
---
StackStorm promotion: the minimum shadow window is a field of the rule's own `promotion` (`min_shadow_days`, an integer of at least 1, 7 when absent so every existing binding is unchanged); one below 7 needs a `ruling` (who, when, why) and `st2-live` refuses it without one. The hub's shadow counter stays a fixed rolling window. Rule A02 (`agent-job-retry`) now pages the operator through `notify.page` after every resubmit (agent, failed run, reason, new run id) and when the controller refuses one; a step reads an earlier action's handler answer as `$steps.<id>.output.<path>`. Binding schema 1.3, pack schema 1.2 (a fixture's `outputs`).
