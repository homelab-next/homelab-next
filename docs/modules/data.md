---
summary: 'Module manifest reference: the data block and lifecycle safety (export, import, retention), and how config, credentials and identifiers are declared.'
summary_of: outline:sha256:195a17a34f1801db
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Modules: data, lifecycle safety and configuration

> Part of [the module manifest](../modules.md) ([[modules]])
> ([ADR-0027](../adr/0027-feature-and-provider-modules.md), accepted).

## State class

Every manifest says what state the module holds (`state`, ADR-0040 decision 1). `hnx modules check`
refuses a class that disagrees with `data:`. Caches, scratch space, logs and data derived from
elsewhere do not count as state, even on the host, so a module that keeps only those is `none` or `git`.

| `state` | Meaning | `data:` |
|---|---|---|
| `none` | no persistent data anywhere | empty |
| `git` | all it needs is in its directory or the overlay: rendered config, rules, content | empty |
| `platform` | all its data is in platform slots | no `files`, `database` or `state` dataset |
| `private` | it also keeps data on its own host | at least one of those |

A `private` module's host dataset names the entry of the module's registry row `recovery` block
that dumps it (`recovery: db`, ADR-0042 decision 2), and every entry is named by a dataset. A view
that is rebuilt instead declares `recovery: rebuild` with `view_of` and `rebuild_from`. The module
also names `lifecycle.backup` and `lifecycle.restore` playbooks.

The in-tree modules that do not meet the last two rules yet are listed in
`tools/module_state.allow.yml`. An entry that excuses nothing is refused, and the list's size is
held by the allowlist ratchet. The list read is the one of the tree being checked (`--root`), and a
public tree with `private` modules and no list is itself a problem. An overlay module is never excused. An `undeclared:` entry names data
a `private` module keeps that no dataset declares yet, and excuses only the missing dataset.

### Mounts and directories

`hnx modules check` also reads each role of a module, without running it (ADR-0040 decision 1):

- writable binds and named volumes of any container spec, and a container task's `mounts:`;
- `--volume`, `--mount` and `docker run -v` in `command:` and `shell:` lines, argument lists and a
  unit's `Exec*=` lines;
- `ReadWritePaths=`, `StateDirectory=` and `BindPaths=` in unit templates and inline units;
- folders under `/var/lib`, `/var/spool`, `/var/opt`, `/srv`, `/mnt` or `/media` that a `file` task
  makes, or a `git`, `unarchive` or `copy` task fills (a `copy` of one file counts its folder).

Each must lie in a `files`, `database` or `state` dataset or in a `not_state` entry, whatever the
module's `state` class. A dataset covers `<data root>/<dataset id>`, its `prefix`, and each of its
`paths`. Caches, scratch space, logs and derived data go in `not_state`:

```yaml
data:
  - {id: database, kind: database, paths: [pgdata]}   # and the other dataset fields
not_state:
  - {id: cache, path: cache, reason: "shader cache, filled again at start"}
```

A relative path is under the data root; a bare word also matches a named volume. A `not_state`
entry that names nothing is refused.

Not asked about: read-only mounts; folders the role makes inside one, unless it is `/`, a data
area or a data root, or holds one; `/run`, `/dev`, `/proc`, `/sys`, `/tmp` and `/var/tmp`;
`/var/log` and `/var/cache`; the shared run-record and metrics directories; and
`<data root>/export`, the exit copy.

Jinja is reduced only from the role's `defaults`, `vars`, `set_fact`, task `vars` and `loop`.
`<name>_logical_id` with no value is the module's id. A mount that cannot be reduced is a problem.
A folder with an unknown last part is judged by its parent, unless the parent is a data root.

Not seen:

- anything outside the module's `roles/`: its playbooks, and roles it includes (`open_webui`, for
  one);
- anything under a role's `files/`, and scripts a role installs;
- what a program writes by itself, and files (not folders) a role writes;
- folders made or filled any other way (`template`, `get_url`, `synchronize`, `mkdir`, `mv`);
- `docker volume create`, the `docker_volume` module and `--volumes-from`;
- a volume flag held in a variable inside a command line or an argument list;
- an argument list, or a command that is one expression, which cannot be reduced, writes out a list
  and mentions none of `docker`, `podman`, `nerdctl`, `'run'`, `'create'` or a quoted volume flag,
  neither itself nor in what its names are defined as;
- in a template, loop values past the first 64 combinations.

The census `volumes` kind is the check on a running host
([what the census gathers](census.md#what-the-census-gathers)).

What in-tree modules miss today is listed in `tools/module_state.allow.yml` as `mount:` entries.

## `data:` and lifecycle safety

Each owned dataset: `id`, `kind` (`lake-table` needs `table`; `object-prefix`, `records-prefix` and
`files` need `prefix`; `database` and `state` have neither), `via` (the requirement it lives in:
required for `lake-table`, `object-prefix` and `records-prefix`, and naming only a cap, and an
instance, the module requires or prefers; `files`, `database` and `state` live on the module's own
host), `export` and `import` (`{formats: [...], via: role}`), `retention`. Roots: a prefix is relative to the
slot instance it lives in; files and path defaults are relative to the module's data root on its host
(`/var/lib/hnx-modules/<id>/`); contributed files to the module directory.

A dataset may also declare its **TLP label** (ADR-0033 decision 3; [TLP labels](tlp.md#tlp-labels-adr-0033)):
`tlp`, one of `clear`, `green`, `amber`, `amber+strict`, `red` in its canonical spelling, is the
label of any item that arrives without one, taken from the provider's terms (a feed's licence, an
API's redistribution terms), never from the processing stage. A dataset that declares none is
`red` (decision 2), so the lab's own data needs no declaration. `honour_item_labels: true` lets an
item keep a label of its own that is looser than `tlp`; without it a looser item label is raised to
`tlp`, and a stricter one is always kept (`homelabnext.tlp.item_label`; an unreadable item label,
`null` included, is `red`; only an item whose label field is missing takes `tlp`).
`honour_item_labels` needs `tlp` beside it, and a fallback's `data` override never changes either.
Both sit under `data`, so any change to them, tightening included, is human-approve.
`homelabnext.modules.rules.dataset_label` reads the declaration.

- Removal exports first (`export_first`, default true); `false` needs a `discard_reason`. A removal
  deletes only the module's own namespaced data, never another module's (the namespaces cannot
  overlap).
- **Import validation** (follow-up 7, implemented as a library and a suite; no provider proves it
  yet): an export is a tree plus an export manifest (draft schema `platform/export_manifest` 1.0:
  slot, format, every file's path, size and sha256, and the totals; `manifest_sha256` is its digest
  over canonical JSON, what a swap record's `export_manifest_sha256` names). Each slot's `import_`
  MUST refuse, before changing anything:
  - a manifest path that traverses (`..`, absolute, backslash, control character), is not NFC, or
    repeats or crosses a file when compared case-insensitively (so a case-folding target cannot
    merge two entries);
  - a symbolic link or special file anywhere in the tree, the root included;
  - a file with a second hard link (an exporter writes fresh files, not a `cp -al` or
    `rsync --link-dest` tree);
  - an entry on another filesystem or a mount point inside the tree (read from
    `/proc/self/mountinfo`; an unreadable mount table refuses, so the check fails closed);
  - a missing or unlisted file (unlisted empty directories are allowed), a size or sha256 that
    differs, and a tree over its limits or the caller's tighter ones (`Limits.tighten`; the
    library's defaults are a backstop, and a provider sets its own for its slot).

  It never follows a link while reading. `homelabnext.modules.importcheck` implements it through
  one `O_NOFOLLOW` descriptor of the root: `check_tree` names the problems (at most 100) without
  reading content, and every file is opened from its parent's descriptor and re-checked on its
  own, so a file or directory swapped for a link after the check is refused. An importer stages
  before it applies: `copy_tree` streams a verified tree into a new directory, flushed to disk and
  renamed into place only when complete, and `read_tree` does the same in memory for small trees;
  `iter_tree` streams, so applying its files as they come would leave a partial import. The
  manifest is the outgoing provider's own claim: the check proves the tree is safe to read and is
  what the manifest says, not where it came from. The extended conformance suite `migration`
  (`conformance/protocols/migration.py`) states the MUST; five deliberately broken importers, one
  defect each, are each caught by exactly the check that names it. **No provider proves it yet**:
  no slot protocol has `export` and `import_` (below), so the suite runs only the reference
  importer, labelled as each stateful slot (a harness self-check), and the test's
  `MIGRATION_PROOF` table records, per stateful slot, what proves it, so a new stateful slot cannot
  arrive without that decision. The format-specific parse stays the slot's own suite.
- "Start empty" after a swap is a recorded decision with a reason (swap record 1.2).

Slot-level export/import (rule 3): each stateful slot's protocol gains `export(dest, fmt) ->
manifest` and `import_(src, manifest, limits=None)` (the shape of `conformance/protocols/migration.py`) in the slot's export formats with a MUST round-trip check; role interface 1.1
adds `tasks/import.yml`; X-07 becomes slot-keyed ("every selected provider of a stateful slot passes
that slot's round trip").

## Exports that are not an open-format dump (ADR-0008)

ADR-0008 decision 1 asks for an open-format dump. A `database` dataset is dumped by the export timer
(`pg_dump -Fc`, MariaDB `--single-transaction`), and the datasets declaring `json`, `jsonl` or
`zone-file` write those formats. The datasets below declare `object-tree`: a verified copy of the
product's own files, usable to restore the same product but not an open-format dump (STIX, JSON). None
of them is small enough to build here (each needs its own mapping and loss note, decision 4), so each is
an **accepted exception**, not a gap hidden by the import check; the operator may overrule any row.
No module holds STIX as its own state, so no STIX export is owed yet. A dataset leaves this table when
its export declares an open format.

| Module | Dataset | Kind | Reason |
|---|---|---|---|
| alert-intake | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| assemblyline | results | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| audit-trail | spool | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| caddy | acme | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| caldera | operations | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| caldera | adversaries | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| caldera | agents | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| caldera | artifacts | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| cape | results | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| cti-pipeline | store | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| cti-research | records | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| daily-brief | briefs | state | the dated JSON documents copied as they are (schema status/brief); that is their open format |
| dfir-iris | files | files | plain files copied as a tree, already an open layout |
| documents | library | files | plain files copied as a tree, already an open layout |
| garage | store | state | object-store metadata snapshot plus the data tree; the store is the portable layer itself (S3 API), a product dump adds nothing |
| gateway | usage | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| ghidra | results | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| ghidra | projects | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| gitea | instance | state | the forge is exported by its own git repositories; the instance state copy is for restore, repositories are cloneable |
| honeypot | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| intel-ingest | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| lab-checks | results | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| lake-writer | staging | object-prefix | staging objects copied as a tree; transient by design, rebuilt from the sources |
| lake-writer | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| media-automation | config | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| media | config | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| ntfy | auth | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| openproject | attachments | files | plain files copied as a tree, already an open layout |
| prowler | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| raptor | runs | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| retro-hunt | state | state | state tree copied as files (state.json); no neutral dump built |
| risk-score | ledger | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| source-census | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| stratus | results | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| tts | voice | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| vector | staging | object-prefix | staging objects copied as a tree; transient by design, rebuilt from the sources |
| vector | state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| velociraptor | server-state | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |
| vulnerability-intake | spool | state | state tree copied as files (tar or SQLite online backup); no neutral dump built |

## Staging proof (ADR-0008 decision 3)

A module that owns data is stateful. Each of its datasets declares `export` and `import` (the schema
requires both) and a `staging_proof` (`date`, `evidence`): when and where the export and import were
shown on staging. The loader refuses a module of the repository's `modules/` tree's dataset with no `staging_proof` unless the module
is listed in `tools/staging_proof.allow.yml` with a reason. Every module that owned data when the gate
arrived is listed (none records a proof yet); the list only shrinks, and a new module never joins it
(`tools/allowlist_ratchet.py` counts it). Overlay and example modules are not held to it.

## `config:`, credentials and identifiers

- Types: `string`, `integer`, `boolean`, `duration_s`, `path`, `svc`, `secret`, `enum`. Defaults are
  fictional. A key named like a credential (`password`, `token`, `secret`, `key`, `credential`,
  `api_key`, `private_key`) **must** be `type: secret`, whose default is a `secret:<id>/...` name. A
  string default carries no `<scheme>:` reference in any case (`secret:`, `SECRET:`, `vault:`) and no
  address literal: a module that needs addresses requires a part of the site's
  [network scope](network-scope.md#the-network-scope) instead. A path default is relative, without `..`. An enum default is a string, one of its
  `values` (loader).
- `credentials[].holder`: `provider` (only the provider's roles read it), `consumers` (a template:
  the provider issues one credential **per consumer** at bind time, never shared, so a swap revokes
  exactly the outgoing provider's), `granted` (readable only by modules the overlay's
  `grants.secrets` names: the static-hosting deploy token, read only by the publish gate's identity).
- Client environment names are slot-named (`OBJECT_STORE_ENDPOINT`), mapped by the provider.
- `identifiers` (hostname, dns-name, vmid, ...) with `on_remove: release | keep | tombstone`; the
  loader refuses an identifier another selected module or the core holds, so a removal never
  releases a name someone else uses.
