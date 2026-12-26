---
group: Added
---
`hnx modules replace FROM TO`, steps 1 to 5 of ADR-0040 decision 5 ([docs](docs/modules/replace.md)): the plan, TO in shadow beside FROM, its conformance report, the migration into the shadow with a round trip, and the comparison read from the base commit. It switches and deletes nothing. No module role declares `hnx_instance` yet, so on today's modules it stops before the shadow is installed, and an `inference` provider cannot be replaced.
