---
group: Added
---
ADR-0008: `docs/modules/data.md` records every dataset whose export is not an open-format dump as an accepted exception (37 `object-tree` datasets), and decision 3 gets a gate: the module schema's dataset takes an optional `staging_proof` (additive) and the loader refuses a public module's dataset without one unless `tools/staging_proof.allow.yml` lists the module with a reason (all 47 existing data-owning modules are listed).
