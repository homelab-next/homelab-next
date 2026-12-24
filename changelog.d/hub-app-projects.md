---
group: Added
---
Status hub, phone app: a tab *Projects* with the unfinished work of the kanban register: whose turn it is, how far each project is, its next step, and a filter for what has not moved in 14 days. It reads what `/kanban` reads (`GET /app/projects.json`) and changes nothing. Cards and steps may carry `short`, `waits_on` and `waits_for` (`registers/kanban_item` 1.1). The example lab has a board now (`examples/registers/kanban.yml`).
