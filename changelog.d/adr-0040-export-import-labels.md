---
group: Added
---
Modules (ADR-0040 steps 7 and 9): records, cases, secrets and projects have an optional `export` and `import_` (contract 1.1, feature `portable`; a provider that claims 1.0 is unchanged). A secrets export is encrypted for a named recipient or refused. `homelabnext.modules.sealed.AgeSealer` does this with `age`. The DNS zone generator now ends host records with `; hnx-module=hnx:site`, and a row's records with its label when it is given `--module-row` (without it they stay unmarked), so the rendered zone files change on the next render; `hnx modules render` also writes `secrets/metadata.json` (names and owners, never values).
