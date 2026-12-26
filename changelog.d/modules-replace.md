---
group: Added
---
`hnx modules replace FROM TO`, steps 1 to 5 of ADR-0040 decision 5 ([docs](docs/modules/replace.md)): the plan, TO in shadow beside FROM, its conformance report, the migration into the shadow with a round trip, and the comparison read from the base commit. It switches and deletes nothing. No module role has an `import` hook yet, so a migration stops there.
