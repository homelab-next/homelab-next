

https://github.com/user-attachments/assets/270415c3-fee1-4520-9c70-7f1cbabaa6ed

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `velociraptor`: the endpoint-forensics provider

A provider module ([module manifest](../../docs/modules.md), draft; the SOC bundle of
[ADR-0049](../../docs/adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md), decision 4
and plan step 12) that fills the privileged `endpoint-forensics` slot with
[Velociraptor](https://docs.velociraptor.app). It is a **service, not a machine**: the guests are the
site's guest files, and the site's selection places the module's two host roles on them: `server` on one
guest, `endpoint` on every guest or host the site wants hunted. Nothing here names a real host, address,
VM id or secret value; those live only in the private overlay.

**The server is an authority.** A hunt is not read-only by construction: an artifact can run commands and
write files on every client, so whoever may define artifacts holds, in effect, a root agent on the fleet.
This module's own principal therefore only **collects** (below), the manifest is human-approve, and every
action that changes an endpoint is a `remote-admin` broker action behind approval (ADR-0017), never this
module's.

| | |
|---|---|
| Slot | `endpoint-forensics`, contract 1.0, privileged, stateful, export `object-tree` |
| Adapter | `homelabnext.conform.adapters.endpoint_forensics:make` ([below](#the-contracts-calls)); run against a throw-away server of the real image (0.77.1, 2026-12-29), never a site's |
| Product | Velociraptor 0.77.1, `ghcr.io/velocidex/velociraptor-server` pinned by tag and digest (built 2026-06-22) |
| Host roles | `server`: kind `vm`, baseline `base`, 2 vCPU, 4096 MB, 60 GB. `endpoint`: kind `vm`, baseline `base`, 1 vCPU, 256 MB |
| Roles | `velociraptor_server` (role interface v1, a wrapper of `compose_app`) and `velociraptor_client` |
| Requires | `cap:secrets`; prefers `cap:lake-query` (the lake sender, off by default) |
| Egress | none (the server downloads no tool; the endpoints fetch nothing: the controller fetches the release) |
| Public route | none |

## Ports

| Port | What | Proxied? |
|---|---|---|
| `velociraptor_server_gui_port` (default **8890**) | the GUI and its API, HTTPS with the server's own certificate, its own sign-in (`auth: own`). This is the module's **registry row** (`endpoint-forensics`) | a site may front it with its edge proxy (a `public_hostname` and the grants); the old fleet did, with the upstream's own origin override |
| `velociraptor_server_frontend_port` (default **8000**) | the **clients' port**: mutual-TLS speaking the product's own protocol, dialled by every endpoint | **never**. The clients pin the server's certificate authority and verify the server by name: a proxy in the way breaks every client. It is not a registry row (a provider's row is keyed by its slot, one per slot); the site's firewall file admits the endpoints' zones to it |

Both are published on the guest's own address only (`velociraptor_server_bind`, default the inventory's
`ansible_host`; all interfaces is refused). The API (gRPC) listens on the container's loopback and is
never published: the role and the hunt cycle reach it through `docker compose exec`.

## What the server role does

`roles/velociraptor_server` renders one `compose_app` service:

- **The configuration and its certificate authority persist and are never regenerated (LL-087).** The
  image's stock entrypoint regenerates the server configuration, and the authority in it, on *every*
  start, even with a persistent volume. Every enrolled client pins that authority, so one restart (a
  `docker restart`, a power cycle, a recreate) orphaned the whole old fleet four times (lessons LL-087,
  LL-213, LL-264) while the client list kept showing stale-but-populated rows, so the outage looked
  healthy. Here the container's command runs the stock entrypoint **only when
  `/etc/velociraptor/server.config.yaml` is absent or empty** (the first install); otherwise it starts the
  frontend directly and never touches the file. The configuration lives on the data volume (`etc/`).
  The role also records the **sha256 of the authority** (`state/ca.sha256`) on the first run and, on every
  later run and in `health`, **refuses to go on when the configuration's authority differs**, unless
  `velociraptor_server_accept_new_ca` says it is on purpose (a restore or a migration brings its own, and
  `restore` records the restored one itself). The behaviour was run against the real pinned image: the
  stock entrypoint rotates the authority on restart, the guarded command does not.
- **The first start downloads nothing** (`VELOCIRAPTOR_NO_INITIALIZE`): the module declares no egress, and
  the hunt principal can collect no artifact that needs a tool.
- **The container** runs as `velociraptor_server_uid:velociraptor_server_gid` (61100, an id no host
  account has) with every capability dropped and `no-new-privileges`, a memory limit, bounded logs and a
  healthcheck on both ports. The administrator's first password (`secret:velociraptor/admin-password`)
  reaches only the compose env_file (0600); only the first start reads it.
- **The module's artifact definition** (`Custom.Linux.Persistence.ConfigHunt`, read-only file reads and
  hashes, no command) is mounted read-only into the server's own definitions directory, so the server
  loads it at start and **no principal ever uploads one**. (The old definition read the loaded kernel
  modules by running `lsmod`: that is an EXECVE artifact, so this one reads `/proc/modules`.)

### The hunt principal collects; it does not run, write, define or administer

After the server generated its configuration, the role creates one API account,
`velociraptor_server_hunt_principal` (default `hnx-hunt`), and grants it **exactly** the permissions of
`roles/velociraptor_server/files/baseline-artifacts.yml`: `ANY_QUERY` (the API runs VQL),
`COLLECT_CLIENT`, `READ_RESULTS`, `START_HUNT`. **No `EXECVE`, `FILESYSTEM_WRITE`, `FILESYSTEM_READ`,
`ARTIFACT_WRITER`, `SERVER_ADMIN`, `IMPERSONATION`, `NETWORK` or `COLLECT_SERVER`.** The server reads its
accounts at start, so a new account or a changed policy is followed by one restart (which the start guard
makes safe, with the authority compared before and after). The principal's credential (`hunt.api.config.yaml`,
with a private key) lives on the data volume (`etc/`, 0600 the container's user) and is read only inside
the container; no agent profile, no secret in the store and no script argument ever holds it.

Verified against the real pinned server: as the principal, `execve` returns nothing, `artifact_set` (an artifact
upload) returns nothing, `collect_client` of an EXECVE artifact (`Linux.Sys.BashShell`) and of an IMPERSONATION
artifact (`Generic.Client.VQL`) is refused while a catalogued one (`Linux.Sys.Crontab`) and a hunt over it are
accepted, and the configuration's private keys are not readable from VQL. The `live`-marked test (below) runs
the role against the real image and covers the effective policy, `execve` and `artifact_set` through the
role's own `health`; the `collect_client` refusals were run by hand against a real enrolled client.

**The allow-list** (`baseline-artifacts.yml`, human-approve like every role file) catalogues the artifacts
the baseline hunt collects: `Linux.Sys.Crontab`, `Linux.Sys.SUID`, `Linux.Sys.Users`, `Linux.Sys.Groups` and the module's
`Custom.Linux.Persistence.ConfigHunt`. (The old baseline also collected `Linux.Sys.Services`; on the real
server its definition implies EXECVE, because it runs `systemctl`, so the principal cannot collect it and it
is not carried: the module's own artifact reads and hashes the unit files instead. The running-server check
found this the first time it ran against the real image.) Three layers hold it:

1. the file's own schema, in the script's `catalog-check` and the role's validate step: the principal's
   permissions must be inside the four, and no artifact may declare a permission outside them, so a change
   that adds an EXECVE artifact or widens the principal is refused before it is granted (a test per case);
2. every cycle and `health` compare each listed artifact's definition **on the running server**
   (`required_permissions` and `implied_permissions`) with the principal's rights: an upstream update that
   makes a listed artifact need EXECVE turns the cycle red and starts no hunt;
3. the server itself refuses what the principal does not hold (above).

**Anything that needs more** is not an entry here: it is a `remote-admin` broker action, one per kind of
change: `endpoint.quarantine`, `endpoint.remove-file`, `endpoint.kill-process` (ADR-0049 decision 4), held
by the broker's handler behind approval and never by an agent (ADR-0030, ADR-0045). The old memory
acquisition artifact (it runs a binary) is such an action and is not carried.

## The contract's calls

The [`endpoint-forensics` contract](../../docs/capabilities/endpoint-forensics.md) is answered by the
installed program's `api` subcommand (`clients`, `catalogue`, `hunt-start`, `hunt-state`,
`hunt-results`), as the hunt principal, one JSON document each. The adapter runs it **on the server's
guest** with the rights the hunt cycle already has (`program`: the installed path; `config`: optional). No
port, login or credential is added. The contract holds no way to run a command, quarantine, define an
artifact or administer.

- A hunt started this way is **not** collected into `results/hunts/`: read it through `hunt-results`.
- Results are read per artifact **and source**. Only pages read while `settled` (the hunt stopped or
  archived): no new client gets the hunt then, but one that already has it may still add rows, so
  whoever needs the last of them reads again later.
- A page that reaches the end of a source and holds fewer rows than the server counts for it is an
  error, as for the cycle. That page says in `counted` what was compared: `source` (the server's count
  of this source) or `some` (it only says there are some, as where one query names several sources: a cut
  is not seen). With failed clients the server counts fewer than it holds, so a cut can hide there too.
- One hunt per key: kept in `state/hunt-keys.json` and in the hunt's description on the server. A key
  whose hunt the server no longer lists is an error, never a second hunt.
- At most `velociraptor_server_api_hunts_per_day` (6) new hunts in 24 hours; 0 switches starting through
  the contract off. The cycle's own hunt is not counted. Every try counts: it is written to the record
  before the server is asked. The limit does not hold against someone with root on the server who
  deletes the record or moves the clock.
- `hunt-state` and `hunt-results` answer only for hunts this module started.
- Seen on the real image (0.77.1, 2026-12-28, the `live` test, one client): the `hunts()` columns,
  `artifact_sources`, the five calls, a page of rows and `settled` after a stop. A query error exits 0
  and prints nothing without `-v`; with it, it is logged as `[INFO] <time> <message>`. The contract's
  reads ask for that log and refuse the messages that were seen to be errors; an error worded another
  way would still read as no rows. The cycle reads through the same function.
- Seen on the same image (0.77.1, 2026-12-29, the `live` test): the adapter drove the five calls, with no
  client and with one, and passed the three suite checks that need no seeding hook
  (`the-catalogue-is-stated`, `an-unknown-hunt-is-an-error`, `not-in-the-hunt-is-an-error`).
- The hunt principal can also stop a hunt (its `START_HUNT` allows it); no call of this contract does.
- The new program reaches a server at its next converge.

## The baseline hunt and its results

The server role installs `hnx-velociraptor` (`/usr/local/libexec/homelabnext/hnx-velociraptor`) and a timer
(`hnx-velociraptor-server-cycle.timer`, every `velociraptor_server_schedule`, default 5 minutes). Each run:

1. writes the **status file** (`<data root>/status/fleet.json`): the server answered, clients enrolled,
   clients heard within `velociraptor_server_stale_after_minutes`, the newest client's age, problems;
2. every `velociraptor_server_hunt_interval_hours` (24) starts **one hunt** over the allow-list (the
   principal's `START_HUNT`);
3. `velociraptor_server_collect_after_minutes` (60) after a hunt started, **reads** its results into
   **`<data root>/results/hunts/hunts-<hunt id>.jsonl`**, one file per hunt (renamed into place whole,
   mode 0640, group `velociraptor_server_results_group`; a file is never written through a link); and
4. reads again up to `velociraptor_server_repair_per_cycle` (2, 0 to 10) older hunts of the module that
   the server still lists and whose file is not marked: those with the fewest tries first, then the
   newest. It starts no further one once a third of the unit's 600 s is used. One command in the
   container may take 120 s. Only one run works at a time: a second one says so and exits 0. With 0 the repair is off: an
   older hunt that was not read whole is left as it is, the status says so (`repair.off`) with how many
   (`repair.unread`, in place of `to_read`), and nothing turns red over them.

**Complete or named.** The server answers a source only by its full name (`artifact='Name/Source'`), and
a failed query exits 0 and says so only in its log (`-v`): the cycle reads that log. A hunt is marked
(`state/marks/<hunt id>.json`) when every listed source read without an error and holds at least the rows
the server's flows count. A listed source the hunt does not have is named as missing (unless the
server's row of the hunt names no sources). The server counts a source on its own only when a query names that one
source; otherwise it counts the artifact's sources together, so their sum is compared too (those the
catalogue does not list are read for the count and not written). One source cut short can hide behind
extra rows of another. The mark and the status (`hunt_clients`) also say how many of a hunt's clients
finished, had an error (with their ids) or are unfinished; that alone is no problem, and clients that
finish after the mark are not added. In a hunt with clients that failed or never finished, the server
counts fewer rows than it holds (measured in one: the server counted about a quarter fewer rows than it
held), so a cut reading can hide behind that difference there; in a hunt whose clients all finished the two numbers are equal.

**What turns red.** A hunt given up, after 12 failed tries, that was ever the newest one due to be
read (its mark says `newest` and `alarm`; the repair may be what gives it up): then `service-up` fails
and the unit too, **until a newer hunt is read whole, with every artifact of the catalogue and at least
one row, or an operator accepts it**. That the next hunt is due ends nothing, and neither does a hunt
over something else or one with no rows. With several such hunts there is one line, naming the newest
and how many more. While the newest is being read the status shows it under `reading`, with the try.
Older hunts are reported under `repair` (`to_read`, and `given_up` with what is missing) and by one
line in the unit's log, with exit 0; one that was never the newest is never red.
Lines of a file that are no row are left out of the next one and counted (`bad_lines`).

**A given-up hunt.** Read what it misses in the status and fix the cause. To have it read again, delete
its mark file. To live with the gap:
`hnx-velociraptor --config /etc/homelabnext/velociraptor.json accept H.XXXX --reason "..."` (as root);
the next cycle reports it no more.

**Hunts read by the earlier code** have no mark, so they are all read again: only artifacts without
sources had arrived. On a healthy site `repair.to_read` falls to 0 (thirty hunts take about 75 minutes
at the defaults: the timer runs every 5 minutes and repairs 2, so 15 runs).

**Sending them on.** The module can send the files into the lake ("The hunt results in the lake", below;
off by default). A site that follows the folder itself
(`results/hunts/*.jsonl`) gets a file that was read again **as a whole** (same name, replaced), so it may
see rows twice. One JSON object per line:

```json
{"time": "2026-11-22T03:00:00Z", "hunt_started": "2026-11-22T02:00:00Z", "hunt_id": "H.XXXX", "artifact": "Linux.Sys.Crontab",
 "source": "CronTabs", "category": "cron", "client_id": "C.0123456789abcdef", "hostname": "host-a",
 "row": {"...": "the artifact's own columns"}}
```

Each line holds `time` (the moment of reading) and `hunt_started` (the hunt's creation time on the
server, the same on every reading). A file is never seen half-written, never loses rows, and is not
rewritten when a reading gains nothing (lines written before `hunt_started` get it once).
The module does not delete results (retention is the overlay's). What counts as *new* since the last
hunt is a reader's question (over the lake table, the query below); nothing alerts on it.

## The hunt results in the lake

Off unless `velociraptor_server_lake_enabled: true`. Then a sender of its own appends the hunts' rows to
`endpoint_forensics.hunts` (ADR-0049 decision 4), which this module owns.

**What the table holds, of every hunted machine:** local accounts and groups, SSH public keys, sudo rules,
cron and start-up entries (also the scripts of the `/etc/cron.*` folders, their first 10,000 bytes), SUID
files, with the machine's name. It is labelled `red` and its record sets
400 days of retention.

**What is masked, before a row leaves the server:** what the shared list
(`homelabnext/credential_mask.py`) knows, and passwords on command lines in the common forms (`--password
x`, `PASSWORD=x`, `mysql -px`, `curl -u name:x`, an authorization header and the like). A row in which
something was masked keeps no file hash. **What is not masked:** a secret written as a bare word or in a
form nobody listed, and every name, path, public key and command. Treat the table as `red`.

**To switch it on, a site:**

1. applies the role `hnx_runtime` to the server's guest;
2. makes the table, once, as an administrator of the query engine. This prints the two statements (run
   it in the repository, and feed them to the engine's command line client; `iceberg` is the engine's
   name for the lake catalog):

   ```sh
   python -c 'from homelabnext.lake.ddl import trino_ddl; from homelabnext.lake.tables import load_schemas; print("CREATE SCHEMA IF NOT EXISTS iceberg.endpoint_forensics;"); print(trino_ddl(load_schemas("modules/velociraptor/roles/velociraptor_server/files/schemas")["hunts"], catalog="iceberg", schema_name="endpoint_forensics"))'
   ```

3. makes a lake login `module:velociraptor` (at the engine `module.velociraptor`) with access to the
   engine's catalog and SELECT and INSERT on `endpoint_forensics.hunts`, nothing else (it owns no schema and no
   table, and needs no way to the lake's catalog), and stores its password as the secret
   `velociraptor/lake-password`. On an engine that maps no login names to reader ids
   ([TLP](../../docs/modules/tlp.md)), also set `velociraptor_server_lake_user: module.velociraptor`;
   without it every statement is refused and the sender says `not sent (TrinoError PERMISSION_DENIED)`;
4. adds these rules to the engine's access rules file, before any broader rule that matches the login
   (the first match wins), and deploys the file. Do **not** list this login in `tlp_readers`: a writer
   there gets `SELECT`, `INSERT` and `DELETE` on every table. A file rendered from `tlp_readers` is
   written whole by each render, so add the rules again after one.

   ```json
   {
     "catalogs": [
       {"user": "^module\\.velociraptor$", "catalog": "^iceberg$", "allow": "all"}
     ],
     "schemas": [
       {"user": "^module\\.velociraptor$", "owner": false}
     ],
     "tables": [
       {"user": "^module\\.velociraptor$", "catalog": "^iceberg$", "schema": "^endpoint_forensics$",
        "table": "^hunts$", "privileges": ["SELECT", "INSERT"]},
       {"user": "^module\\.velociraptor$", "privileges": []}
     ]
   }
   ```

5. has the registry row `lake-query` and lets the guest reach it;
6. sets `velociraptor_server_lake_enabled: true`, `velociraptor_server_lake_domain` and a
   `velociraptor_server_results_group` that is **not** root (the sender is a member of it); for a
   private CA `velociraptor_server_lake_ca_ref`;
7. deploys the module.

The settings `velociraptor_server_lake_warehouse`, `velociraptor_server_lake_catalog_id` and
`velociraptor_server_lake_catalog_bearer_ref` are gone: a site that still sets one is not told, the value
is ignored.

**What the sender asks of the engine,** all on that one table: `SHOW COLUMNS` (is it there,
are its columns right), a `SELECT` of the keys it is about to send, `INSERT ... SELECT ... WHERE NOT
EXISTS`, and a `SELECT count(*)` of what it sent. Without the catalog there is no record of a batch:
a row can land twice if the answer to an `INSERT` is lost and the statement commits while the next
run is sending the same row. A reader sees it with `SELECT uid FROM hunts GROUP BY uid HAVING
count(*) > 1`; the query for what changed counts such a row once.

The sender (`hnx-velociraptor-server-lake.timer`, every 15 minutes) runs as its own user
(`hnx-velociraptor-lake`) and sees three directories: the results and the marks, read-only, and its own
`lake/`, where it writes `status.json`. A hunt is sent when the cycle has marked it done (read whole,
given up, or accepted), about an hour after it started. When the lake counts all its rows and no line of
its file was left out, one more row (no artifact, source `hunt-sent`) says that the hunt is there, also
for a hunt with no rows; leave that row out of counts (`artifact <> ''`). A lake that was emptied by hand
is not noticed: the status says the hunts were sent. A newer version that masks differently lets the rows
it changes land a second time.

Switched off again, the sender, its user and its secret file are removed and the status file says
`{"enabled": false}`. The lake keeps what it has.

**What changed since the hunt before** is `queries/new-since-last-hunt.sql`. Put a time where it says
`:since` (three places, for example `TIMESTAMP '2026-01-01 00:00:00 UTC'`) and run it in the query
engine with the schema `endpoint_forensics`, as a reader whose ceiling is `red`. On each machine, it
compares each source in the newest hunt with the last earlier hunt that read that source fully there
(`compared_with` names it):

- `new`: a row of the newest hunt that is not in that earlier one. A changed time of a file is no
  change, and of a loaded kernel module only the name, size and taint are compared;
- `gone`: a row of that earlier hunt that the newest one does not have, only when the newest one read
  the source fully;
- `first-look`: no earlier hunt since `:since` read the source fully on this machine, so nothing is
  compared. One line per machine and source, with the number of rows in `n_rows`. Look at those rows:
  `SELECT path, data FROM hunts WHERE hunt_id = 'H...' AND client_id = 'C...' AND artifact = '...'
  AND source = '...'`. A source with no rows has no line. The same line again after the next hunt
  means that no hunt reads the source fully: then nothing of it is ever compared, and a planted file
  only raises `n_rows`. What is short is in `status/fleet.json` (`missing`);
- `machine-missing`: the machine had rows before and none in the newest hunt; `last_seen` says when it
  last had. The table holds no row for a machine that answered with an error: look at `hunt_clients` in
  `status/fleet.json`;
- `first-hunt`: the newest hunt is the only one that has the machine (new, or installed again). It also
  has a `first-look` line for each source with rows.

Where something in a row was masked, the two are compared by a keyed hash of the unmasked row, whose key
stays in `lake/item.key`: a lost key shows those rows once as new and gone; when a problem line says the
key file is unusable, delete `lake/item.key`, with the same effect. Of a file in a cron folder only the
first 10,000 bytes are read: a script changed only after them is not seen (no size or hash comes with it).

**The same, counted, after each hunt.** When a run has sent a hunt in full, the sender runs that
query itself (the last 14 days) and writes to `status.json`, key `changes`, how many rows of each
change there are by host and kind: no path and no content. Of new accounts, groups and kernel modules it
adds up to two plain names (`names`; a name with anything but letters, digits, `_`, `.` and `-` is left out). With
`velociraptor_server_lake_textfile_dir` set to the node exporter's textfile directory (default empty:
off) they are also the metrics `hnx_velociraptor_hunt_changes{machine,kind,change}`,
`hnx_velociraptor_hunt_note{what}` (one per host and kind with new accounts, groups, scheduled jobs,
keys and the like, and one per machine that did not answer; start files are only counted; an account and its
own group are one note, as in `1 new account on host-1: web`) and
`hnx_velociraptor_hunt_changes_timestamp_seconds` (the start of that hunt: an old value means old
counts). A comparison that fails is named in `changes.error` and leaves the metrics as they were; it
is made again in the next run. `changes.cut` says that there were more than 500 lines.

**A hunt that was given up, or accepted with something missing,** is sent with what was read. A source it
did not read fully shows nothing as `gone` there, and the next hunt is compared with the last one that
did read it. "Fully" is judged for the whole hunt, not for each machine: one whose collection failed can
show rows as `gone` and as `new` again. With nothing read at all, every machine shows as `machine-missing`.
What it misses is in
`status/fleet.json` (`repair.given_up`; `reading` for the newest).

## Capture-health criteria (ADR-0049 decision 8)

`invariants/criteria.yml` contributes four criteria, each running
`hnx scripts run velociraptor/velociraptor-check <name>` (a `kind: check` script that only reads the status
file, or the sender's; the criteria runner installs it with the units). Each has a positive control: a recorded status
file in `fixtures/`, given with `--control`, on which it must fail. A criterion holds one positive
control, so `service-up`'s is the server that is down; its other half, a refused right
(`fixtures/rights-refused.json`), is proven by the test suite only.

| Criterion | Holds while |
|---|---|
| `velociraptor/service-up` | the last cycle reached the server, found no listed artifact needing more than collect rights, and had no other problem |
| `velociraptor/clients-enrolled` | at least `velociraptor_server_min_clients` (1) clients are enrolled |
| `velociraptor/clients-fresh` | the newest client was heard within `velociraptor_server_stale_after_minutes` (15) |
| `velociraptor/results-in-lake` | no hunt has rows missing from the lake for more than 6 hours (read from `lake/status.json`); with the switch off it holds and says that nothing is sent |

Exit 100 ("could not measure", never a pass) when the status file is missing, unreadable or older than three
missed cycles (for the sender: 3 hours, or nothing sent yet), so a dead timer is red. **Placement:** the check reads a file on the server's guest, so the
invariants runner that evaluates these runs there (or reads a copy of `status/fleet.json`: the script takes
the path as its second argument). A client list keeps each client's last-known state, so a rotated authority
still shows populated: `clients-fresh` is the test that notices, and `health` names the cause.

## Hooks

The `health` probe asks from inside the server's container: nothing here proves that the published ports
answer from the network.

| Hook | What it checks or does |
|---|---|
| `readiness` (also the module's preflight) | `docker_engine` readiness, the inputs, the allow-list (permissions inside the four, no artifact needing more) and the administrator's password in its form |
| `health` | every container running and healthy; the authority is the recorded one (LL-087); `etc/` files are regular, 0600 and the container's; the clients' port serves the server's certificate and the GUI port answers 401 with no sign-in (both probed inside the container against its own authority); the principal's effective policy equals the allow-list's, it can read the fleet, it is refused `execve` and `artifact_set`; no listed artifact needs more than the principal holds on this server. It does **not** require an enrolled client (that is the criteria) and mutates nothing |
| `export` | `export/<UTC stamp>/{etc,datastore,listing.jsonl}`: the configuration (with the authority and the principal's credential) and the datastore, each file copied owner-only with its size and sha256 listed, the server **stopped** meanwhile and started again whatever happened; a new directory every run, nothing overwritten, nothing removed |
| `backup` | the export, then `compose_app`'s backup manifest (the data root, export included) |
| `restore` | the source is checked first without writing (a listing naming exactly the files present, each of its size and sha256, no link, no unlisted file), the server stopped, each tree built beside its target and renamed into place; a populated target is **renamed aside** (`<dir>.replaced-<stamp>`), never deleted. The restored authority becomes the recorded one |
| `upgrade` | refuses a target not pinned by tag and digest or from another repository, then records the bump |

The client role has the same hooks: `health`, `readiness`, `upgrade` real; `backup`, `restore` and `export` say
explicitly that the client keeps no data of its own.

## Secrets (names only; values live in the secret store)

| Secret | Holder | What |
|---|---|---|
| `secret:velociraptor/admin-password` | provider | the administrator's GUI password, set on the first start only |
| `secret:velociraptor/client-config` | granted | the client configuration the server generated (`client/client.config.yaml`): the authority, the dial addresses and the nonce, **no private key**. The overlay copies it into the secret store after the server's first run; the endpoint role reads it |
| `secret:velociraptor/lake-password` | provider | the lake login's password, read only where the sender is switched on |

The server's own configuration (with the authority's private key) and the hunt principal's credential are
**not** in the secret store: they are generated on the server, live on its data volume (0600) and travel only
in the module's export and the backup. That is deliberate (LL-087): a secret store that could regenerate them
would be a second place to rotate the authority from.

## What the endpoint role does

`roles/velociraptor_client`: installs the **pinned release binary** (v0.77.1, sha256 pinned in the role; a
release without a pin is refused), the client configuration, a systemd unit, and waits for the client to
enrol.

- **The binary** is fetched by the **controller** (`get_url` with the sha256 checksum; the endpoints fetch
  nothing, which is why the module declares no egress) and copied to the host when the host's sha256 differs
  from the pin; a lab with no route to the release site gives its own copy
  (`velociraptor_client_binary_src`), still held to the pinned sha256. After the copy the installed file's
  sha256 is checked again.
- **The configuration is refused unless it is the real thing**: empty, text that is not YAML, no server
  URLs, a URL that is not `https`/`wss`, no authority certificate (a body of 200 or more base64 characters),
  no nonce, a placeholder (`REPLACE`, `CHANGEME`, `TODO`, `<`, `>`, `...`) or any `PRIVATE KEY` in it (the
  server's own configuration and the principal's credential carry one; a client's never does) all fail
  before a byte is installed. It is written 0600 root.
- **Enrolment is checked**: the role waits for the client's identity file (`client_id: C.…`) and fails when
  the unit runs but never enrolled (the usual shape of a wrong authority or address).
- The release must equal the server image's release; `velociraptor_client_version` and the server image are
  bumped together (the upgrade playbook does both).

## Client migration (from the old fleet's server)

The old server keeps serving the old fleet until a site decides otherwise; **never restart, recreate or
reconfigure it** (its certificate authority rotates on restart: lessons LL-087, LL-213), and never reuse its
configuration. The old and new authorities are **different**, so a client cannot simply be repointed: it
needs the new server's authority and address. The order, one endpoint at a time:

1. **New server first.** Install this module's `server` role. Wait for `health` to pass and the criteria
   `velociraptor/service-up` to hold. Copy `client/client.config.yaml` from the server's data root into the
   secret store, under the name in the secrets table above.
2. **Run both.** The old client keeps running, untouched. The new one runs beside it: the old unit is
   `velociraptor-client.service` with `/etc/velociraptor/client.config.yaml` and `/usr/local/bin/velociraptor`;
   the new role installs to the same paths by default, so on a host that still runs the old client set
   `velociraptor_client_install_path` and `velociraptor_client_config_dir` to a **second pair** of paths (for
   example `/usr/local/bin/velociraptor-hnx` and `/etc/velociraptor-hnx`), give the unit its own name
   (`velociraptor_client_service`) and, **essential**, give the client its own identity file
   (`velociraptor_client_writeback`, for example `/etc/velociraptor-hnx.writeback.yaml`): both configurations
   name the same default identity file, and two clients on one identity file would share a client id and keys
   across two authorities. Set all four in the site's group variables before the first run (the defaults
   would overwrite the old binary, configuration and unit).
3. **Enrol with the second config and verify.** The role waits for the new client's identity (written
   locally before the client reaches any server, so on its own it proves nothing) and, with
   `velociraptor_client_server_host` set to the server's inventory name, for the **server's own sighting**
   of that client id (`hnx-velociraptor client-seen`, delegated to the server). The client configuration the
   server role writes dials the **published** frontend port (`velociraptor_server_frontend_port`, e.g. 8001
   beside an old server on 8000), the same authority and nonce. Set `velociraptor_server_health_min_clients`
   once the fleet is enrolled, so the server's health counts enrolled, fresh clients. Then, on the new
   server, `velociraptor/clients-enrolled` counts it and `velociraptor/clients-fresh` holds, and the next hunt
   returns that host's rows in `results/hunts/`. Compare against the old server's view of the same host.
4. **Then remove the old.** Only after the new client has been fresh across at least one hunt: stop and
   disable the old unit on that host, and remove it from the old server's fleet by hand when the whole fleet
   has moved. The old server is retired last, by the operator, never by a role here.

A host with no route to the new server's address, or no egress to the release site (a contained detonation
host), uses `velociraptor_client_binary_src` with the pinned binary and gets its dial address from the
client configuration like any other.

## Upgrade

Bump the server image (tag and digest together, at least 14 days old; `tools/pin_freshness.py` watches it as
`role:velociraptor_server/velociraptor_server_image`) **and** the client release together
(`velociraptor_client_version`, with its sha256 added to the role's `velociraptor_client_checksums`), update
`product.version` and the lab registry's `version`, and run `playbooks/upgrade.yml`. The state is exported
first; the start guard keeps the configuration, so the new image cannot rotate the authority.

## What the overlay must add

- The selection: `endpoint-forensics` placed `server` on a guest (kind vm, baseline `base`) and `endpoint`
  on each guest to hunt; the guest files (the guest's firewall admits the endpoints' zones to the clients' port
  and the operators to the GUI port).
- Group variables: `velociraptor_server_frontend_hostname` (**required**: the name or address the clients
  dial, baked into the client configuration at the first start, so choose it first), the results group the
  log pipeline's agent runs as, and for the endpoints a per-host `velociraptor_client_logical_id`.
- The registry row (`endpoint-forensics`) exactly as bound, and the two secrets above in the store.
- The invariants runner placed on the server's guest, or a copy of the status file given to it.
- For the rows in the lake: the list under "The hunt results in the lake". Anywhere else: a consumer of
  `results/hunts/*.jsonl` (none ships).
- `grants`: none for this module's own egress (none declared). The GUI's edge route, if the site wants one, needs
  `grants.public_routes` like any row.
- Nothing for conformance: the module's own [target](conformance/target.yml) runs on a stand-in. A site's
  own target that gave the earlier probe `ca_file` and `server_name` must be removed.

## Tests

`tests/modules/test_endpoint_forensics_*.py` and `tests/roles/test_endpoint_forensics_*.py` (the slot's name, not
the product's), including the proof that the hunt principal is refused an EXECVE artifact and an artifact
upload. The tests marked `live` need Docker and the real pinned image and never run in the default CI job.
