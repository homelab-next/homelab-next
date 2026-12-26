---
group: Added
---
`hnx decommission check --module ID --base REV|--ci-base` (ADR-0040 plan step 11): the `contributions` plane. It takes a module's names from its manifest at the base commit and reports what the census (`--running`) and the snapshot's secret names still hold under its id as `REMNANT`. A kind nobody gathered is `SKIP`, and is listed as not proven when the manifest says the module made such objects; `--strict` fails on those. Identifiers with `on_remove: keep` are listed as kept, leftover volumes are `REVIEW`, and `--control` checks that a selected module comes back non-clean. Read-only.
