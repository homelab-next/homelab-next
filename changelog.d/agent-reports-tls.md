---
group: Added
---
The status hub's push ingest can serve TLS without a client certificate (`status_hub_ingest_tls: server`), and the agent runner checks it, with `--activity-ca-file` for a site's own CA. Off by default ([docs/status.md](docs/status.md)).
