---
summary: 'Module manifest reference: hnx modules replace, all nine steps, the files it keeps, the evidence it reads and where it stops.'
summary_of: outline:sha256:4ffb8b26839ad4c4
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: replacing one

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0040](../adr/0040-modules-are-replaceable-by-construction.md), decision 5).

`hnx modules replace FROM TO` puts TO in shadow beside FROM, checks it, and writes the switch. It
commits, pushes and deploys nothing, deletes nothing and opens no connection of its own.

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

   Every tree of this step and of the switch and rollback below (`--export`, `--reexport`,
   `--delta`, `--final`, `--final-reexport`, `--delta-back`, `--final-back`, `--reexport-back`)
   is taken only from a place that may hold it: see
   [Where an export may be kept](tlp.md#where-an-export-may-be-kept).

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

## Steps 6 to 9

Each takes `--run`, the same `--record`, `--services` (the site's registry) and `--ledger DIR`.
**On today's modules they cannot run**: no role has the hooks below, so they are proved on fakes.

| Flag | What it does |
|---|---|
| `--switch` | step 6: stop FROM's writes, carry the rest into TO, write the switch |
| `--undo` | the module the base selects takes writes again: before the merge FROM (the switch is taken back), after it TO (a rollback not merged is taken back) |
| `--rollback` | step 7: write the reverse change, within the window |
| `--decommission` | step 8: `hnx modules remove FROM`, after the window |
| `--close` | step 9: FROM `status: retired`, `replaced_by: TO` |

The window is `rollback_days` of the one cutover ledger row (on the base) with `new: module:TO`
and `module:FROM` in `old`. It counts from the commit on the base that first selects TO (committer
date, first parents), or from the switch's date if that is later, and includes its last day. So
the retiring registry row's `until`, which counts from the switch's date, can be earlier than the
real end. Merge the switch with a merge or squash commit: a fast-forward keeps the day the change
was committed. If that commit cannot be found (a shallow clone), rollback, decommission and close refuse. A run
with no step flag and `--ledger` says until when FROM is kept.

Step 7 of the decision also reduces FROM's outbound credentials to read-only for a `privileged` or
`authority` slot. **That is not built.**

### Role hooks and declarations

| Who | Needs | For |
|---|---|---|
| FROM's export role | `tasks/stop_writes.yml`, `tasks/resume_writes.yml`; `hnx_since` in the `export` entry point | switch, undo |
| TO's export role | `tasks/stop_writes.yml`, `tasks/resume_writes.yml`; `hnx_since` (merge rollback) | rollback |
| TO's import role | `tasks/adopt.yml` | switch |

The hooks run again on a rerun, so each must be safe to repeat. **`stop_writes` reports `changed`
only when it really stopped something**, and `ok` when the writes were already stopped. The command
reads `changed=` from the play recap. If a rerun's stop changed anything, cannot be counted, or the
last stop did not finish, the side may have taken writes: the trees fetched for that phase are
dropped and you fetch them again. A role that always reports `changed` cannot be switched. `adopt` copies the data of
`hnx_shadow_instance` to `hnx_instance`, the name TO serves after the switch, and leaves the
shadow as it was. `hnx_since` is a UTC time: the export holds only what was written since.
A missing hook is found before FROM is touched.

### Switch

1. The registry (committed) holds one `eval` row of the slot with TO's product (`--row` if
   several). Steps 1 to 5 are judged again; if one of their playbooks would run again (a role or
   the inventory changed), the switch stops.
2. FROM is stopped for writes. Fetch its writes since the export's mark (`--delta
   MODULE.DATASET=DIR`, may be empty) and all it holds now (`--final`). The first export plus the
   delta must give exactly `--final`. A delta cannot carry a deletion, so a deletion stops the
   switch.
3. TO's shadow imports the delta. Fetch what it holds (`--final-reexport`): it must equal FROM's.
   TO's role then adopts it.
4. `--evidence FILE` (`hnx conform report --out`) proves the contract versions dependants require.
5. One change with both halves: the site's selection lines and the registry promotion
   (`plan_promote`). It goes to the working tree, or with `--patch FILE` to a patch. Review and
   merge it yourself.

A replacement started empty needs no delta, `--delta` or `adopt`. An interrupted switch goes on
with the same command, or is taken back with `--undo`. FROM stays stopped until then, and every
refusal says which module takes no writes. A half-written change is finished only after FROM is
stopped again and was found still stopped. After `--undo`, discard any patch or unmerged commit of
the switch.
A switch of two slots at once is refused.

### Rollback

The record's `rollback` is believed only when the site or the registry already reads as before
the switch; otherwise the window, the stop and the loss are judged again.

TO's writes since the switch go back into FROM only if the slot registry on the base says
`import_mode: merge` and names a committed `merge_test`. TO is stopped; fetch `--delta-back`,
`--final-back` (all TO holds), and after the import `--reexport-back` (all FROM holds). A deletion
on TO cannot be merged. Otherwise the command says what is lost and prints a word: a named person
approves exactly that with `--accept-loss WORD --decided-by WHO`. A rolled back replacement is
not switched again: start a new record.

### Decommission and close

Both need the switch merged (the base selects TO), not rolled back, and the window over.
`--decommission` runs [`hnx modules remove`](remove.md) with the commit the switch was planned on;
pass its `--running`, `--export`, `--approval` and `--broker-manifest`. `--revoked SECRET` records
a credential you revoked. `--close` runs the decommission audit again from `--running` (and
`--snapshot`): anything still carrying FROM's label, data in a volume included, or anything not
measured refuses, volumes even if FROM's manifest declares none. So does a credential not revoked. It then writes the
manifest change. By hand:
the ledger row's transition to `old-retired`, and removing FROM's retiring registry row.
