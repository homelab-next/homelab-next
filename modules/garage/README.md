

https://github.com/user-attachments/assets/ef36568f-1321-4bd4-b6be-9b257aeece87

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `garage`: the object-store provider

A provider module ([module manifest](../../docs/modules.md)) that fills the `object-store` slot with
[Garage](https://garagehq.deuxfleurs.fr), a single-node S3-compatible object store. It is the first
of the three modules that carry the lake (`garage`, `iceberg-rest`, `trino`): each fills one slot
with one product, as a provider module must, and the three are placed on one guest by the site.
Nothing in this directory names a real host, address, VM id or secret value.

| | |
|---|---|
| Slot | `object-store` (contract `conformance/protocols/object_store.py`) |
| Adapter | the shared `homelabnext.conform.adapters.s3:make_object_store`, feature `metadata` |
| Product | Garage 2.5.0, `docker.io/dxflrs/garage` pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `base`, 2 vCPU, 2 GB, 300 GB |
| Role | `garage` (role interface v1), a wrapper of the core `compose_app` |
| Requires | `cap:secrets` |
| Egress | none |
| Public route | none |

## Why 2.5.0 when the old lab runs 2.3.0

Both are Garage v2, whose breaking changes against v1 are in the admin API and the configuration
file; the S3 API and the stored objects are the same. The old lake's objects do not move as files
of Garage's own: the loader copies them through the S3 API (key for key, the same bucket name), so
the on-disk format of the old node never meets the new one. This module therefore starts from an
empty data root on the current v2 release the rest of the repository already pins
(`compose/lab-in-a-box`), and the upgrade hook refuses a bump across a major version.

## What the role does

- **One container**, `garage server --single-node --default-bucket`, as `garage_uid:garage_gid`,
  every capability dropped, `no-new-privileges`, a memory limit and a healthcheck (`garage status`).
  With `--default-bucket` the server creates the bucket (`garage_bucket`, default
  `iceberg-warehouse`: the table metadata embeds `s3://iceberg-warehouse/` paths, so the name is
  fixed) and imports the lake key from `GARAGE_DEFAULT_ACCESS_KEY` / `GARAGE_DEFAULT_SECRET_KEY`
  at every start, so there is no layout or key step to run by hand.
- **The S3 API** is published on the guest's own address (`garage_bind`, default the inventory's
  `ansible_host`; all interfaces is refused) at `garage_s3_port` (3900, the registry row's port);
  the admin API is not published (it listens inside the container's network; `garage_admin_port` is gone). Region `garage`
  (`garage_region`): the catalog and the query engine sign with it.
- **Secrets** reach only the compose env_file (`secrets/garage.env`, 0600), through `hnx_secret`
  in `no_log` tasks: `secret:garage/rpc-secret`, `secret:garage/admin-token`,
  `secret:garage/access-key`, `secret:garage/secret-key`. Each is checked for Garage's form before
  the server sees it (a malformed one would stop it at start).
- **No secret is in the rendered configuration** (`garage.toml`).

Data lives under `garage_data_root` (`/var/lib/hnx-modules/garage`, `root:<gid>` 0750): `meta/`
(the metadata database) and `data/` (the blocks), both the container's user's, 0700.

## A changed configuration

`garage.toml` is mounted as one file and Ansible writes a new file over it, so a running container keeps the old one.
By default the role puts a digest of the file in the container's environment, so compose makes a new container for a
changed one. A site where a restart of the store has to be planned sets `garage_recreate_on_config_change: false`: the
digest is left out, the container is not touched, and the run that changes the file says so and succeeds. It says so
once; recreate the container in a planned stop.

## Hooks

| Hook | What it checks or does |
|---|---|
| `main` | validates, renders the configuration, reads the credentials, renders and starts the stack |
| `readiness` | docker_engine ready; every credential resolves in its form |
| `health` | container healthy; `garage status` lists the node healthy; `garage bucket info` shows the lake key with read and write on the bucket; an unsigned S3 request is refused |
| `backup` | names the data root (the VM backup job takes it whole) |
| `export` | `garage meta snapshot` first, waited for as the scheduled copy does (below), then `garage.tar.gz` of the data root in `garage_export_dir` |
| `restore` | stops the server, unpacks `garage_restore_source/garage.tar.gz` over the data root, restarts |
| `upgrade` | validates a tag@digest bump of the same repository and major version and records it |

## The scheduled copy

With `compose_app_export_timer` on (the lab's group variable), a nightly timer (`hnx-export-garage`, 07:30 UTC) runs `/garage meta
snapshot` inside the container (the server's own consistent copy of the metadata database, written to `meta/snapshots/<ts>`; the
server keeps the last two), then writes a gzip tar of **that newest snapshot only** into
`export/db/object-store-meta/object-store-meta.tar.gz` with a sha256 listing and a manifest that names what the dump does not carry.
The live database is not read by the job. The data blocks (immutable files), the node's key and the cluster layout are not in the
scheduled copy: they travel in the guest's image backup. The previous copy is kept once (`.prev`). The service is not stopped.

The command waits 300 s for its answer (Garage's default limit for an internal request, v2.5.0 `src/rpc/rpc_helper.rs`) and then
reports `Error: 1 nodes returned an error`, while the server carries on: a copy of a large database takes longer than that. So the job does not go by the exit code: it takes the snapshot folder that is new, waits (at
most an hour) until `db.sqlite` is there with no `db.sqlite-journal` beside it, checks that it holds tables and is as long as its
header says, and archives that folder. A command that failed but left such a copy is a success, noted in the journal with the
seconds waited. A copy cut off by a restart of the server keeps its journal and is refused, and the previous archive stays. Do not
run `meta snapshot` again to retry: the server refuses a second one while the first runs.

The snapshot is SQLite's `VACUUM INTO`, run by the server: it reads in a transaction of its own, and in WAL mode writers carry on
beside it, but it reads and writes the whole database (disk load, and the write-ahead log grows while it runs). To restore the
metadata from this copy, stop the server and put the archive's `db.sqlite` in place of `meta/db.sqlite` (with no `-wal` or `-shm`
beside it).

## The data check

Garage re-reads its blocks by itself ("scrub", every 25 to 35 days) and counts the ones that no longer match
their name. With `garage_scrub_metrics_dir` set to the host exporter's textfile directory, a timer writes
`garage_scrub_corruptions_detected` (kept by the server across restarts),
`garage_scrub_last_completed_timestamp_seconds` (0: never), `garage_scrub_read_ok` and
`garage_scrub_export_timestamp_seconds`. Alert on a rise of the first, not on its value, on an old second, and on
an old or absent last one (a textfile keeps its values when the timer stops). A failed read writes
`garage_scrub_read_ok 0` and no other value.

The values come from `garage worker get`, which reads them from memory. Do not scrape the admin API's `/metrics`
for this and do not run `garage stats` on a serving node: in v2.5.0 both count every row of every metadata table
(`SELECT COUNT(*)`), which can stall the object store, and `/metrics` does not carry these values at all.

## Network exposure

The S3 API is signed, but the lake key it admits can read and delete the whole lake. Limit inbound
3900 at the **Proxmox VM-level firewall rendered from the overlay's guest file** to the named
consumers (the catalog and the query engine on the same guest, and the lake's writers): a firewall
on the guest does not protect a Docker-published port. Cutover check: from a non-admitted host,
`curl -m5 http://<store host>:3900/` must time out.

## Changing the key pair

The data root is kept: Garage holds several keys at once, so the old and the new pair overlap. The module has
no hook or play that creates, grants or expires a key; those steps are by hand with the server's CLI on the store
guest (`docker compose -f <garage_dir>/docker-compose.yml exec -T garage /garage ...`).

1. **Create** the second key: `key create <name>`. Its output holds the secret: do not let it reach a terminal
   log or a job's output. Put the id and the secret into the secret store under new names.
2. **Grant** it what the old key holds: `bucket info <bucket>` lists each bucket's keys and their letters;
   `bucket allow --read --write --owner <bucket> --key <new id>` (leave out the letters the old key does not have)
   for every such bucket. At every start the server grants all three on `garage_bucket` to its default key; a key
   it creates at start may also create buckets, a key made by hand only after `key allow --create-bucket <new id>`.
3. **Move the callers**, one at a time, and check each. Point its references at the new names and converge it with
   its module's `playbooks/install.yml`: `iceberg_rest_access_key_ref` / `iceberg_rest_signing_ref`,
   `trino_access_key_ref` / `trino_signing_ref`, `lake_writer_s3_id_ref` / `lake_writer_s3_key_ref`,
   `nifi_s3_access_key_ref` / `nifi_s3_signing_ref`, and any other `*_s3_*_ref` that the site pointed at this
   pair (a caller with a key of its own stays as it is). Lakekeeper keeps the pair inside its warehouse, so a converge
   does not change it: call `POST /management/v1/warehouse/<id>/storage-credential` and set
   `lakekeeper_access_key_ref` / `lakekeeper_signing_ref` to the same names ([Lakekeeper](../lakekeeper/README.md)).
4. **Move this module**: set `garage_access_key_ref` / `garage_signing_ref` to the new names and run
   `modules/garage/playbooks/install.yml`. The server accepts an existing key as its default when the secret
   matches. The run rewrites the env_file and runs `docker compose up -d`, which restarts a container whose
   environment changed: plan it, and check that the container is a new one.
5. **Expire** the old key: `key set --expires-in 1s <old id>`. The store then refuses requests signed with it.
   Do not delete it (`key delete`, `key delete-expired`): a deleted key that the running container or an old
   setting still names stops the server from starting. `key set --never-expires <old id>` takes the expiry back.

## Known limits

- The exit copy is a crash-consistent archive of a running store: the metadata is snapshotted first
  and the data blocks are immutable, but a write after the snapshot may or may not be in the
  archive. Freeze the writers first for a copy that must be exact (the lake's cutover does).
- The conformance target needs a key that may create buckets (`createBucket`); run it with a key
  made for the purpose, never by widening the lake key.
- Garage never re-imports a key id that was **deleted**: a server start that still names one as the
  default key fails. Change the pair as in "Changing the key pair".
