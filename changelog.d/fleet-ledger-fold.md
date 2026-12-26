---
group: Added
---
The fold of the coordinator's fleet ledger (ADR-0035, now accepted and partly built): `homelabnext.agent.ledger` turns the projects change feed and finished-job events into one all-or-nothing batch of `fleet-ledger` memory updates, with fixed fields only. Nothing calls it yet; the warm and cold tiers, the renderer and the coordinator profiles are not built.
