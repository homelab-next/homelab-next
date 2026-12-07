---
group: Fixed
---
events intake: a caller allowed only part of a producer's event types (the orchestration controller's `agent.job.started`, `.finished`, `.failed`) is refused at start (`hnx events intake`) and by the `events_bus` role's validation (filter `hnx_bus_type_set_problems`), naming the missing types. The controller sends the three from one in-order outbox and holds a refused (403) event at its head, so a caller without `started` stopped every event behind the first job's; the bus user's publish list, held to exactly its callers' types, follows. A 403 stays a hold, not a dead letter (docs/events.md, "The intake").
