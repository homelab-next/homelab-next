---
group: Added
---
orchestration controller: the fleet stop (ADR-0047 decision 11, the controller's part). A root-owned stop file or a stored flag stops every agent run at once; `POST /admin/fleet/stop` (new scope `stop`) and `/admin/fleet/start` (admin), `GET /health`, `hnx fleet stop|start|status`, and the `fleet-stop` feature of the orchestration-features suite (contract 1.1). The gateway's and the broker's parts have their own entries. The flag is a new table: an existing database needs a migration run (`orchestration_migrate: true`).
