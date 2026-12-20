---
group: Added
---
Service schema 2.17 adds a registry row's `recovery` block (one entry per datastore: engine, a closed `method`, `schedule`, `retain`, `rto`, `rpo`) and `start_without` (the edges a row can start without, each with a reason and a closed `degraded` mode). `hnx registry validate` refuses a schedule longer than its `rpo`, an edge the row does not have, and a degraded mode a sign-in or secrets-gated row may not use. Role lint rule RL015 asks a role that runs a known database image for a `<role>_recovery` entry (ADR-0042 step 2, schema half).
