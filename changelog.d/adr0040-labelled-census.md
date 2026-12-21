---
group: Added
---
The census of labelled kinds (ADR-0040 decision 3, plan step 10), on fakes: the module inventory gains an optional `labelled` (per kind of `sso_clients`, `dns_records`, `firewall_rules` and `secrets`, each object's name and owner label) and those four kinds in `not_gathered`; `hnx modules gather` reads a host answer's `labelled`, and `hnx modules check --running` fails on a labelled object of a module the site does not select and on one with no label, while a selected module's, a reserved or a `builtin` object passes. A kind nobody read is `not_gathered`, never clean. The provider read adapters come in a later step.
