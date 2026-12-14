---
group: Fixed
---
orchestration mcp: `orch_queue_now` reads the controller's `"active": null` (its answer when no job is in a now-state) as an empty list; it answered "the controller answered an unexpected shape" whenever the queue was idle, and `hnx orchestration mcp --check` failed the same way.
