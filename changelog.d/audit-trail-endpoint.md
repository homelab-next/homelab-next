---
group: Fixed
---
module `audit-trail`: the receiver and `tools/migrate/agent_audit_backfill.py` open the object store from `HNX_ENDPOINT_OBJECT_STORE` as their units and documentation say. They passed the store factory neither a resolver nor a domain, so it refused every start (`AdapterConfigError`) while the install reported success. The install now waits for `/healthz` to answer after it starts the unit.
