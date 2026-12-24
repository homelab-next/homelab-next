---
group: Added
---
The service half of "Send an agent" (ADR-0065 decision 6, docs/status.md): `hnx status sender`, a small broker caller of its own that answers the hub's user on a Unix socket, writes the agent's task from the hub's readings (outside text fenced as data, the person's note marked as theirs) and submits one job per item and occurrence, at most six an hour. `words.sources.<id>.agent` in views.yml names the agent. Role `status_hub`: `status_hub_sender`, off by default. No page shows a button yet.
