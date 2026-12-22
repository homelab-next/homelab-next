---
summary: 'The read-only backup-recoverability MCP server (hnx backups mcp): verdicts per guest, where recovery points come from, settings and checks.'
summary_of: outline:sha256:60fd08c250a00618
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The backup-recoverability server (`hnx backups mcp`)

`hnx backups mcp --config FILE [--check]` answers "can I restore this guest" without a shell on a
hypervisor. It correlates what the products themselves say: the guests that exist, the enabled
jobs that name them and the recovery points that actually exist, over read-only API tokens.
Streamable HTTP like `hnx cases mcp` ([MCP server](mcp.md); standard library only, the same listener rules). **It is
read-only: every call is a `GET`.**

* `backup_outcomes(hours?)`: per guest one verdict: `protected`, `stale` (newest recovery point
  older than `max_age_hours`), `never` (in an enabled job, no recovery point), `unprotected` (in no
  enabled job: it raises no error and no failed task, so nothing that watches outcomes ever sees
  it), `unknown` (a source it depends on could not be read, so neither absence nor age proves anything),
  `not_measured` (see below), `template` or `ignored`. Also each hypervisor's failed job runs with `later_success`, each backup
  server's failed verify, prune, garbage-collection, sync and backup tasks and its datastore fill,
  `known_offline`, `unreachable_hosts`, `unreachable_backup_servers` and
  `measurement.could_not_measure`. `overall` is `attention`, `incomplete`, `no_data` or `ok`; `attention` never rests on a source
  that could not be measured.
  `hours` (1 to `max_window_hours`) bounds the run and task look-back.
* `list_recovery_points(node, vmid)`: one guest's points across the node's backup storages and the
  backup servers' namespaces for it, newest first, capped.
* `list_targets()`: the configured and known-offline hosts.

**No data is not healthy.** A host that cannot be read is listed as unreachable and under
`measurement.could_not_measure`, never counted in a healthy bucket, and a guest it would have
reported is absent rather than assumed fine. A host named under `known_offline` is never polled and
never a failure; it is shown with its reason.

**Where the recovery points come from.** A read-only Proxmox VE token cannot see backup volumes:
PVE lists one only to a caller holding `Datastore.Allocate` on the storage, or
`Datastore.AllocateSpace` there plus `VM.Backup` on the guest, and otherwise answers an *empty*
list with HTTP 200. Read as "no recovery point" that is a blind measurement presented as a bad
result. So:

* The points come from the **backup servers**. Each `backup_servers` entry may carry
  `namespaces`, a map of Proxmox VE node name to namespace (`{node-a: ns-a}`); the server lists the
  backup groups of every datastore it discovers in every mapped namespace. A group of type `vm` or
  `ct` with a numeric `backup-id` stands for that guest on that node, and its `last-backup` (the
  newest snapshot, counted only when its `files` hold the manifest: a backup still running is not
  yet a recovery point, in this tool or in `list_recovery_points`) is the recovery point; the
  newest per guest wins and each guest row's `copies` lists the newest per datastore. Groups, not
  snapshots: a snapshot listing opens every snapshot of the namespace, which on a slow datastore
  that is being written to takes longer than a caller waits.
* A Proxmox VE storage is a second source. A storage of type `pbs` is skipped (its points are the
  backup server's); for any other the server reads `GET /access/permissions` once per run and
  lists the storage only if the token holds what PVE asks for. Otherwise it goes into
  `could_not_measure` ("the audit token cannot list backup volumes on STORAGE: PVE requires write
  privileges to list them") and its emptiness is counted against no guest.
* Anything unreadable (a namespace, a datastore, a backup server, a storage, the permissions)
  makes the guests whose jobs could write there `unknown`, never `never`; `overall` is then
  `incomplete`, not `attention`, and `measurement.complete` is false. A `pbs` storage on a node no
  `namespaces` entry maps is reported the same way. A fresh recovery point from any readable source
  still proves `protected`.

**Storages that are deliberately not measured.** Some storages should never be listed: a node's
`local` directory that no job targets, or a directory that holds only the backup server's own
configuration backup (it cannot live on the backup server itself). Granting the audit token write
privileges to list them is not acceptable, and a standing `incomplete` for them trains everyone to
skim. Declare them on their node, with the reason:

```yaml
pve_nodes:
  - name: node1
    url: https://node1.example.internal
    token_file: /etc/hnx/node1.token
    unmeasured_storages:
      - {storage: local, reason: no backup job targets it}
      - {storage: dir1, reason: holds only the backup server's own config backup}
```

A declared storage is never listed and never a gap, so it does not make `measurement.complete`
false and `--check` does not exit 100. A guest whose enabled jobs target only declared storages is
`not_measured` (the row carries the `reason`): it is not `protected`, `never`, `stale` or `unknown`
and does not count toward `attention`. A guest with any job on a measured storage is judged on the
measured sources as before. `measurement.declared_unmeasured` lists `{node, storage, reason,
on_node}` so an agent can say it in one line, and `--check` prints `hnx backups mcp: NODE STORAGE
not measured by declaration: REASON` for each. Declaring a `pbs` storage is not honoured: it is
measured through the backup server, so it is reported as a settings error under
`could_not_measure` (declaring it would hide real points). A declared id the node does not have is
one informational line (`on_node: false`), not a gap. A storage id is letters, digits, `.`, `_` and
`-` (up to 64), the reason is non-empty text (up to 200 characters), and an id may be listed once
per node; anything else is a settings error (exit 2).

A job names a guest through `vmid`, `all` less `exclude`, or a `pool`, and only on its `node` if it
has one. Per hypervisor the server reads the guest list, the jobs, the backup storages' contents and
the `vzdump` tasks; per backup server the datastore usage, the tasks and the mapped namespaces'
groups (`list_recovery_points` lists one guest's snapshots).

The settings (YAML) hold `pve_nodes` and `backup_servers` (each `{name, url, token_file, ca_file?,
server_name?, allow_plain_http?}`, a hypervisor also `unmeasured_storages?`, a backup server also `namespaces?`; for a hypervisor `name` is its Proxmox VE node name and the
entry reports the guests on that node), `known_offline` (`{name, reason}`), `max_age_hours` (48),
`job_run_hours` (36), `max_window_hours` (168), `datastore_full_pct` (90), `ignore_vmids`,
the listener keys, `timeout_s` (20), `max_bytes` (4 MiB) and `max_items` (500). A hypervisor token file holds `USER@REALM!TOKENID=SECRET` and a
backup server's `USER@REALM!TOKENID:SECRET`, each read once at start from an owner-only file (mode
`0600`) and sent only in an `Authorization` header, never in a URL, log, error or result. Give each
token an audit-only role. No redirect is followed, no proxy is used, and TLS is verified (system
roots, or `ca_file` plus `server_name`); plain `http://` only on a literal private address with
`allow_plain_http: true`.

`--check` runs one `backup_outcomes` read and prints one `ok` line per host and one per
namespace read (`hnx backups mcp: BACKUP_SERVER datastore/ns ok (N snapshots)`): exit 0 when every
configured host answered and every namespace was read, 100 when one could not be read, 2 for bad settings or a token file that
is missing, readable by others or not the right shape.
