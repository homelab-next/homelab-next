---
group: Added
---
broker manifest 1.10: an action's optional `risk` block (ADR-0054: `reversibility`, `blast_radius`, `sensitivity`, `reach` 0-3, plus `relaxable` and an exempt `class`, `notify` or `case_open`). `hnx broker validate` refuses a bad block and warns about an action that runs a handler without one; `--risk-policy FILE` checks the manifest against a policy (new optional `require_declarations`), and `--decision-table` refuses a score below the table's. `homelabnext.broker.risk.evaluate_action` judges one manifest action. The example manifests and the workflow table declare their scores. No broker enforces any of it yet, and a broker older than 1.10 cannot load a manifest that has a `risk` block.
