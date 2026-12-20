---
group: Changed
---
Role tests can now re-run with every mapping input sorted alphabetically (the inventory-rendered form): `pytest --hnx-sort-role-inputs tests/roles`, `make test-role-keyorder`, or `HNX_SORT_ROLE_INPUTS=1`. The new CI job `test-role-keyorder` runs it on every pull request; a role whose check reads `mapping.keys()` in iteration order passes under `make test` and fails there (the thermal_guard node-a bug, LL-615, PR #771).
