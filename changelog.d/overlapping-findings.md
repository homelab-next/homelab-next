---
group: Fixed
---
- A run's acceptance contract no longer rejects it for a finding that another run of the same agent wrote at the same time: with several fresh findings such a check is `unchecked` ([orchestration controller](../docs/orchestration-controller.md)).
