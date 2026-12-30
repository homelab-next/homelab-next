---
group: Added
---
The status hub's push ingest can serve TLS with the hub's certificate and ask for no client certificate
(`status_hub_ingest_tls: server`; `hnx status ingest --server-tls-only`): each sender still needs its bearer
token. The agent runner checks the hub's certificate and name, with `--activity-ca-file` for a site's own CA.
Off by default.
