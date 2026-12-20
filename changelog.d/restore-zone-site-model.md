---
group: Added
---
ADR-0042 decision 3, network half: a zone with `purpose: restore` has no route and no egress; `hnx site validate` refuses a rule that opens it, the renderers write exactly one flow each way to the backup host, and the router answers the zone no DNS.
