---
summary: 'Module manifest reference: hnx modules replace, steps 1 to 5, the files it keeps, the evidence it reads and where it stops.'
summary_of: outline:sha256:58fef4fc127ffad9
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: replacing one

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0040](../adr/0040-modules-are-replaceable-by-construction.md), decision 5, steps 1 to 5).

`hnx modules replace FROM TO` puts TO in shadow beside FROM and checks it. It switches nothing,
deletes nothing and opens no connection of its own.

```
hnx modules replace FROM TO --base REV --site site.yml                   # the plan
hnx modules replace FROM TO --base REV --overlay DIR --run --record swap.json --inventory hosts.yml
```

With `--run` it keeps the `platform/module_swap` record and, beside it, a state file. The same
command goes on where it stopped. The plan is computed again each time; a record that differs
stops the run. The site must not select TO yet. The state file saves work and is no evidence: steps
6 to 9 must judge the shadow itself.

What vouches for TO is read from a commit: `--base`, and, beside an overlay, the public checkout's
HEAD (a public file that differs from it stops the run).

1. **Plan**: the slot instances FROM serves, the dependants, the datasets, service rows and
   credentials. It stops for a dependant TO (or TO as committed) cannot meet, for an `inference`
   slot (nothing vouches for TO: the role table binds FROM, and no evaluation report field names a
   module's model or endpoint), and for data of FROM's own that no one slot holds, unless
   `--start-empty` leaves it behind.
2. **Shadow**: TO's roles installed with `hnx_instance: <instance>-shadow`, with no consumer and no
   public route (`--place ROLE=HOST` if FROM's hosts do not say where). Each role must declare
   `hnx_instance` in `meta/argument_specs.yml` (entry point `main`); **no module here does yet, so
   this step stops**. External hosts are yours to install by hand. For a `privileged` or
   `authority` slot, a site that gives TO any grant, declared egress or a higher TLP ceiling than
   FROM is refused. The egress rules are written beside the record, [not installed](apply.md).
3. **Conformance**: `--report FILE` from `hnx conform run`, naming TO's target and adapter, with
   every run passing at each contract version a dependant requires. A hand-written report, or a run
   against another file of the same target name, cannot be told apart.
4. **Migrate**: the slot's `export` hook of FROM and `import` hook of TO (`tasks/export.yml` and
   `tasks/import.yml` of the roles under `migration`), once per instance that holds a dataset. Pass
   each tree as `--export MODULE.DATASET=DIR`, then TO's own export of it as `--reexport`
   (`MODULE.DATASET@INSTANCE` when several instances hold it). They must hold the same files. A
   re-export holding the export's own files, or a file older than the import, is refused (fetch
   without keeping file times); this catches mistakes, not forgery. A slot with no hook stops here.
   `--start-empty REASON --decided-by WHO` migrates nothing at all, on record; the plan lists what
   that leaves behind. FROM's data in a slot that does not move stays there, and the plan names it.
   A stop about an export or the round trip says how to begin the data step again.

   A playbook runs again when its text, its roles' files or the inventory (with `group_vars` and
   `host_vars` beside it) change; a changed export then wants new trees.
5. **Compare**: under `examples/compare/` (overlay: `lab/compare/`):
   - `<slot>.json`: `{slot, equivalence, corpus: [{id, input}]}`; equivalence is `exact`, `json` or
     `unordered-json`.
   - `<from>--<to>.<slot>.<instance>.json`: `{slot, instance, from, to, corpus_sha256,
     export_manifest_sha256, answers: {from: {id: answer}, to: {id: answer}}}`. The digest is the
     record's `migration` one (`null` when started empty).

   Both are read from `--base`, so commit them in an earlier change.

To give up, add `--abandon`: TO goes to [`hnx modules remove`](remove.md) (give `--services`).

Steps 6 to 9 (switch, rollback window, decommission, close) are not built.
