---
group: Added
---
LLM gateway: the fleet stop (ADR-0047 decision 11, the gateway's part), off by default. A root-owned stop file or a stored flag refuses every agent's key with 403 `fleet_stopped` (scope `all`: service keys too); stop and status under a new stop key, start under the admin key; `hnx fleet` covers the gateway, and the `inference` suite gains the `fleet-stop` feature (contract 1.1). The broker has no stop yet.
