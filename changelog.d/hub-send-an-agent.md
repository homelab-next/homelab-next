---
group: Added
---
The service half of "Send an agent" (ADR-0065 decision 6, docs/status.md): `hnx status sender`, a small broker caller of its own that answers the hub's user on a Unix socket, writes the agent's task from the hub's readings (outside text fenced as data, the person's note marked as theirs) and submits one job per item and occurrence, at most six an hour, and no second one for an item within `status_hub_sender_hold_s` of the last. `status_hub_sender_action` can name a narrower broker action of the site's. A job whose item a list-only source dropped reads as solved. `words.sources.<id>.agent` in views.yml (views 1.25) names the agent. Role `status_hub`: `status_hub_sender`, off by default. No page shows a button yet.
