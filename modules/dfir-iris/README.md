

https://github.com/user-attachments/assets/74ef2974-06fc-4dda-95f0-19fdf1b8b8be

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `dfir-iris`: the case-management provider

A provider module (id `dfir-iris`, the product's, as `keycloak` and `ntfy` are: `case-management` is
the slot and the instance) ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that
fills the `case-management` slot with [DFIR-IRIS](https://docs.dfir-iris.org), the incident case
store: alerts, cases, notes, IOCs, assets, tasks and evidence behind a web interface and a REST API.
It is a **service, not a machine**: the guest it runs on is the site's guest file, and the site's
selection places the module's one host role (`server`) on it. Nothing in this directory names a real
host, address, name, VM id or secret value; those live only in the private overlay.

| | |
|---|---|
| Slot | `case-management`, provisional (no contract yet), stateful, migration format `object-tree` |
| Adapter | `homelabnext.conform.adapters.case_management:make` (a read-only probe: the API refuses a caller with no key, answers the key, reports its version) |
| Product | DFIR-IRIS 2.4.29 (`ghcr.io/dfir-iris/iriswebapp_{app,db,nginx}`, one release), RabbitMQ 3.13.7; all pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `base`, footprint 4 vCPU, 7168 MB, 30 GB |
| Role | `dfir_iris` (role interface v1), a wrapper of the core `compose_app` |
| Requires | `cap:secrets` (the nine secrets, read by name at deploy time) |
| Egress | none |
| Public route | none: HTTPS on the guest's own address, a certificate from the lab's internal CA |

The stage-6 `cases` slot keeps the alert-to-case lifecycle contract
(`conformance/protocols/cases.py`); this module does not claim it. The product's API can be mapped to
that contract later by an adapter and a conformance run; until then `case-management` is the
product's own case store, with the same health and the same export and restore as every other
stateful module.

## What runs

Five containers in the module's slice (`hnx-dfir_iris-server.slice`), none as root, every capability
dropped, `no-new-privileges`:

| Service | Image | Port | Notes |
|---|---|---|---|
| `nginx` | the product's TLS front | 8443, published on the guest's own address | certificate from `secret:dfir-iris/tls-cert` / `tls-key`; the only published port |
| `app` | the app image | 8000 (internal) | gunicorn; creates the schema and the first administrator on an empty database |
| `worker` | the same image | none | celery; modules and pipelines. **Not** given `IRIS_WORKER` (see below) |
| `db` | the product's PostgreSQL 12 image | none | `pgdata/` under the data root, `postgres` (uid 70) |
| `broker` | RabbitMQ | none | the worker's queue; `broker/` under the data root |

The data root is `/var/lib/hnx-modules/dfir-iris/`: `pgdata/`, `broker/`, `files/` (the product's
datastore: uploaded evidence; its report templates; downloads), `tls/` (the certificate files, the
CA) and `export/` (root's) with `export/db/` (the database's).

Measured against the real 2.4.29 images (a fresh instance, the cases of an earlier one restored):
the app runs as an arbitrary user with `cap_drop: ALL`; resident memory is about 200 MB for the app,
60 MB for the database, 130 MB for the broker, 15 MB for the front, and the worker one process per
CPU at about 150 MB each (16 CPUs reached a 1 GB cap, so the default cap is 2g; a 4-vCPU guest
runs four). The 7168 MB footprint is the cap sum with room, not the idle use (about 2 GB).

## What the overlay adds

- the guest and the module's `server` placement (see "Placement" below);
- the instance (`case-management` or the site's name) and the registry row as the module declares
  it, with at most `standing`, `backup_job` and `scope`;
- `dfir_iris_logical_id` (the row's id) and `dfir_iris_hostname` (the internal name the certificate is
  issued for) as group variables; `dfir_iris_admin_user` and `dfir_iris_admin_email` if the defaults
  do not suit;
- firewall rules: 8443 from the named consumers and the analysts' addresses only; 22 from the
  control host; nothing outbound is needed (`egress: none`);
- the nine secrets in the secret store, each named by the module (the first column is the name after the module's own prefix):

| Secret | Form | Notes |
|---|---|---|
| `db-password` | 24 to 128 of `A-Z a-z 0-9 . _ ~ -` | the database role |
| `db-admin-password` | the same | the administrator role the product's set-up creates |
| `session-key` | 16 to 256 printable, no space or quote | **after a migration the source's value** |
| `password-salt` | the same | **after a migration the source's value** (password hashes) |
| `admin-password` | 16 to 128 of `A-Z a-z 0-9 . _ ~ -`, with a lower, an upper, a digit and one of `. _ ~ -` | the first administrator (login `administrator`) |
| `api-key` | 32 to 128 of `A-Z a-z 0-9 . _ ~ -` | **the credential consumers hold**; the role sets the administrator's key to it; granted to each consumer by name (the overlay's grant), never copied |
| `tls-cert`, `tls-key`, `ca` | PEM | certificate chain for `dfir_iris_hostname`, its key, the lab CA |

All nine differ; an unset reference stops the run, naming it, before anything is written (and the
role's `readiness` hook, which the module's preflight runs, says the same).

## Install, converge, health

`ansible-playbook -i <inventory with --selection> modules/dfir-iris/playbooks/install.yml`, or the
apply path. `main` validates the inputs and every credential, renders and starts the five
containers, restarts the front only when a certificate file changed, and waits (up to
`dfir_iris_ready_timeout`, 600 s: the first start creates the schema) for the API to answer its
ping with the key. A second run changes nothing.

**Health** (`tasks_from: health`, read-only): every container running and healthy; the database
answers; then, over HTTPS **verified against `secret:dfir-iris/ca` for the service's name** (curl's
`--resolve` points the name at the guest's address, so the certificate is judged for the name):
`/api/ping` with no key is **refused** (401 or 403, so an open API is a failure), `/api/ping` with
the key answers `pong` (so a key the product does not know is a failure), and `/api/versions`
reports the pinned release (so a container still on an older image is a failure). The key reaches curl
on its standard input as a config line, never in an argument, and the calls run under `no_log`.

**Readiness** (`tasks_from: readiness`, the module's preflight): the container engine, `curl`, and
every credential resolving in its form.

## Fresh first: the first administrator and the API key

On an **empty** database the product creates one administrator (`dfir_iris_admin_user`) with the
password in the secret `admin-password` and ignores that password afterwards: rotating it is done in
the product, and then the secret is updated to match.

**The API key is the secret's, set by the role.** The product would generate a random key for the
first administrator (and a restored database keeps whatever key it held), and the consumers hold the
secret `api-key`. So once the app is up, `main` and `restore` run one `UPDATE` on the product's
`user.api_key` column (by `psql` in the database's container, the statement on its standard input,
under `no_log`: the key is in no argument and in no container's environment) that sets the
administrator's key to the secret's value, changing the row only when it differs. Rotating the key is
therefore rotating the secret and running `main` again. Health proves the key is accepted; a database
with no user of that login changes nothing and health says so.

**The password never reaches the app's log.** The product prints the first administrator's password
into the app container's log when it creates the account. So the first start is given only a
throwaway password (derived from the secrets, stable, useless once replaced); once the app answers and
the API key is the secret's, `main` sets the real password through the API (`/manage/users/update`,
the body on curl's standard input), renders the project again with **no** administrator password in
the app's environment, force-recreates the app container (the old container's log, with the throwaway,
goes with it) and writes `<data root>/bootstrapped`. From then on the app is never given a password
and a re-run changes nothing. Checked against the real images: no password line in the new log, and
the real password verifies against the stored hash.

## Backup, export, restore

**Export** (`tasks_from: export`; also what `remove`, `upgrade` and `backup` do first) writes
`<data root>/export/`, 0700 (it holds password hashes and API keys):

- `db/iris.dump`: `pg_dump -Fc --no-owner --no-acl`, written in the database's container as its own
  user;
- `files.tar`: the datastore, the templates and the downloads;
- `version.txt`: the product version the dump was taken from (the pinned image's tag);
- `listing.jsonl`: key, size and sha256 of the three (an empty dump is refused).

A snapshot: every run writes a new one. The database is dumped first, then the files, so a file a row
names is in the tar. **For a cutover copy, freeze first** (`docker compose stop nginx worker app`),
export, and start again.

**Backup** (`tasks_from: backup`) runs the export, then the core `compose_app` backup, which names
the data root; the VM's backup job takes the data root whole.

**Restore** (`tasks_from: restore`, `-e dfir_iris_restore_source=<export dir>`): the source is checked
first and nothing is written unless `listing.jsonl` names exactly the three files with the sizes and
sha256 they have, **and `version.txt` is not newer than the pinned image** (a database a newer product has
migrated cannot be opened by an older one; upgrade the pin first). Over a database that already has the
product's schema, a **safety export** (`pre-restore-*` beside the source in `export/`, overwritten by the next restore's) is
taken first. Then, with the front, worker and app stopped, the dump is staged as the
database's user, hashed again, and restored with `pg_restore --clean --if-exists
--single-transaction --exit-on-error`; the files directory is emptied (a delta replaces, it does not
add) and the archive unpacked into it, owned by the app's user; the app is started (it migrates the
schema to the running image) and health is proved. Run again with a newer export for a final delta.

**The restored database brings its own accounts and passwords.** After a restore the secrets
`session-key` and `password-salt` must be the *source instance's*, or the users' passwords do not
match and stored module settings do not decrypt; the administrator's API key is set to the secret
`api-key` (above) and the other users' keys are the source's.

**Restore drill.** Export, restore into a second deployment (or the same one), `health`. The role's
tests run the hooks against a fake docker; against the real 2.4.29 images the same `pg_dump` and
`pg_restore` commands were run by hand (dump, restore over the running database with the app stopped,
start, health green), because an unprivileged workstation cannot own the database's directories.
Run the drill on the real guest before relying on it.

## Carrying in the cases of an earlier instance (optional)

Fresh is the default; the lab's decision (D-3) is a fresh instance. The cases of an earlier instance
*can* come across, and this was proved possible, not done: the archived dump of the old lab's
instance (2.4.27, PostgreSQL 12, custom format, 82 tables) was
restored into this module's 2.4.29 database with `pg_restore --clean --if-exists --no-owner --no-acl
--single-transaction --exit-on-error` and the app started on it: the product ran its migrations
forward and answered healthy. To do it for real:

1. Put the dump at `<dir>/db/iris.dump`, make an empty archive (`tar -cf <dir>/files.tar -T /dev/null`;
   only the database was archived), write the source's product version into `<dir>/version.txt`
   (`v2.4.27` for the archived dump) and the listing for the three files
   (`sha256sum`, `stat -c %s`, one JSON object per file with `key`, `size`, `sha256`).
2. Set the secrets `session-key` and `password-salt` to the old instance's values (its `.env`:
   `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT`). The administrator's password is the restored
   one; the API key becomes the secret `api-key`.
3. Run the restore on a deployed module; run `health`.

The restore drops and recreates every object in `iris_db`; it is not additive.

## Read-only accounts for consumers that only read (optional)

A consumer that only reads (an agent's case-reading server, a dashboard) should not hold the
administrator's key. `dfir_iris_readers` is a list of `{name, key_ref}` (default empty). For each entry,
`main` (and `restore`, which runs it again over the restored database) does, through the product's own
administration API with the administrator's key and then the database for the key:

1. creates the account `name` when it is missing: a **key-only (service) account**, with no password
   stored, so only its key opens it. A login the product already holds that is not an active service
   account is **refused**, not taken over;
2. ensures the group `hnx-readers` exists with **one permission bit, `alerts_read`** (the product's
   `0x4`), and puts it back to that when a site widened it;
3. makes that group the account's **only** group (it is in no administrators' group, whatever it was in
   before);
4. gives the group **read-only access (`0x2`) to every case**;
5. assigns it **every customer, read-only** (`0x2`, one statement in the database). The product shows an
   account that is no administrator only its customers' alerts, and answers one without a customer an
   empty list with status 200, which reads like "nothing is waiting". The product's own call for this is
   not used, because it always stores full access. A customer added later is assigned by the next run;
6. sets the account's `user.api_key` to the secret's value with the same single `UPDATE` as the
   administrator's (`psql` in the database's container, the statement on its standard input, `no_log`,
   changing the row only when it differs).

**Why that one bit.** `standard_user` (`0x1`) is what the product asks for to create, close, reopen and
delete a case, so a reader has it not; the alert-write, alert-delete, customer-write, template-write,
dashboard-write and administrator bits are all absent. What a reader can do is what its two grants say:
list and read alerts, and read a case's indicators, assets, timeline and notes (the cases it can see, by
the read-only access of 4). Cases are listed to it by that access too.

**New cases.** The product can follow new cases: the case-access call is made with `auto_follow_cases`,
so a case created later is visible to the group at the same level, and the call also gives it every case
that exists now. Because that grant is a call and not a stored setting the role can read back, **the role
re-applies it on every run** (quietly, not counted as a change); a case created in the window between two
runs is covered by the auto-follow, and any case that somehow is not is covered at the next run.

**Check mode** reads only (the lookups and a `SELECT` of the customers' and the key's condition) and
reports the group, the account, the membership, the customers and the key it would change; nothing is
written.

**Health** asserts, per reader, that its key answers `/api/versions` with 200 and that a write made with
it is **refused**: `POST /alerts/add` with an empty object, which the product refuses on the permission
(403) before it reads the body, so nothing is ever created. Only 403 passes (a 400 would mean the account
may write). It also fails a reader that lacks a customer, or holds one at another level, and a reader that is
told of fewer alerts than the administrator (whose key is asked first).

Each reader's key is an extra secret of the site's choosing (`key_ref`): 32 to 128 of
`A-Z a-z 0-9 . _ ~ -`, different from this module's nine and from every other reader's, granted to its
one consumer by name. The module's manifest lists only the nine (and the enrichment key) because the
readers are the site's; an unset or malformed one stops the run, naming it, before anything is written.

## Accounts that close alerts (optional)

The status hub's one button on an alert ([closing one alert](../../docs/broker.md#closing-one-alert),
ADR-0072 decision 13) needs an account of its own. `dfir_iris_closers` is a list of
`{name, key_ref, customers}` (default empty):

```yaml
dfir_iris_closers:
  - name: hub-closer                        # a login of its own: not a reader's, not the administrator's
    key_ref: secret:dfir-iris/closer-key    # 32 to 128 of A-Z a-z 0-9 . _ ~ -, used by no other account
    customers: [2]                          # customer numbers (not names), at least one
```

`main` (and `restore`) makes each one a key-only account whose only group is `hnx-closers`:

- **rights:** `alerts_read` (`0x4`) and `alerts_write` (`0x8`) and no other
  ([the product's `Permissions`](https://github.com/dfir-iris/iris-web/blob/v2.4.29/source/app/models/authorization.py#L31-L37));
- **no access to any case:** the group holds no case and follows no new one;
- **customers:** exactly the listed ones; one it holds beyond them is taken away. Each is stored at the
  level `deny_all` (`0x1`), because the product reads that level as the account's access to the
  customer's cases. The product's own call and its user page store full access: do not set them there.

Before it changes any account or group it refuses a customer number the product does not have, and a login that
is a person's, switched off, or in other groups but not in `hnx-closers`. A later run puts back and
reports a changed group, membership, customer or case access. Check mode says what would change.
**Health** fails when one of these differs, when the key is not accepted, when an empty alert is not
answered `400` (it may not write) or a delete is not refused (`403`).

**What the two rights still allow** with such a key (the product, not this role, decides it): read,
edit, close and reopen the alerts of those customers; merge one into a case of the same customer,
which writes into that case and returns its description; escalate one into a new case, which the
account then has full access to until the next run takes it away. It cannot delete an alert.

**To switch one off:** remove its entry and run `main`, then deactivate the account in the product
(the product then refuses its key) and drop the secret. Removing the entry alone leaves the account
and its key working: the role never deletes an account.

## Enrichment from the threat-intel platform (optional)

The image bundles the product's MISP module (`iris-misp-module`). With `dfir_iris_intel_enabled: true`
the role wires it after the app answers with the administrator's key, through the product's own
administration API (never the database): it finds the module (registering `iris_misp_module` when
the product does not list it), writes each setting that differs, then enables it. A second run
changes nothing.

| Variable | Meaning |
|---|---|
| `dfir_iris_intel_url` | the platform's HTTPS base URL, an internal DNS name (an IP address, plain HTTP or an empty value is refused) |
| `dfir_iris_intel_key_ref` | the secret named `dfir-iris/threat-intel-key` by default: the API key (40 letters and digits) of a **dedicated** platform account with the least role that can search attributes. Never the platform administrator's, and distinct from every credential of this module |
| `dfir_iris_intel_ca_ref` | the CA the platform's certificate is checked against (default: the lab CA, `dfir_iris_ca_ref`); written to `trust/threat-intel-ca.pem` and mounted read-only at `/etc/hnx-trust` in the app and the worker, the two processes that call the platform; the front's key is never in that directory |
| `dfir_iris_intel_name` | the instance's name in the settings and in the enrichment (default `threat-intel`) |
| `dfir_iris_intel_on_create` / `_on_update` | enrich an IOC when it is created (default on) / updated (default off); the manual "Get MISP insight" action is always on |

The product stores a module's settings in its database as JSON, so the key is in the database (and in
every export of it) in clear, like any module setting of the product; it is in no environment, compose
file or argument (curl reads it on standard input, the tasks are `no_log`, and the probe hides the
module list, which holds it once set). Rotating the key is changing the secret and running `main`
again. `health` then also checks that the module is listed, configured and enabled (the product's
own module list disables a module it finds unconfigured, so listing is not strictly read-only).
Whether the platform accepts the key is shown by a real enrichment: add an IOC to a case and read the
"MISP" insight on it.

The module prefers the `threat-intel` capability: a site that selects a provider for it reaches it
with no extra grant line; a site with none keeps the option off.

## Upgrade

`playbooks/upgrade.yml -e dfir_iris_target_image=<repository:vX.Y.Z@sha256:...>` (or
`dfir_iris_target_nginx_image`, `dfir_iris_target_db_image`, `dfir_iris_target_broker_image`: one per
run). The role refuses a target that is not pinned by tag and digest, is another repository, is
**older** than the running image (a newer IRIS migrates the database forward as it starts and an
older one cannot open it) or, for the broker, is another minor line (3.12 to 3.13 is allowed); records it;
exports; then converges with the new pin (set the image in the overlay). Bump the three product images together
and `product.version` and the registry's `version` with them.

## Upgrading the broker

The broker is RabbitMQ 3.13.7, the last 3.13 patch. DFIR-IRIS 2.4.29's release ships a 3.x broker, and 3.13 is the last 3.x.
Community support for 3.13 ended on 2024-09-30. It is accepted until 2027-03-31 (`end-of-life.yml` in
`modules/core-recovery/data`): the product names no 4.x broker, and the broker publishes no port, so only its
compose network reaches it. The maker's path is 3.12 to 3.13 only.

The role steps a running broker when the image tag or the hostname changes. It reads both from the
rendered compose file. It runs only with `dfir_iris_start` true and not in check mode.

1. It fetches the new image, so a failing pull stops the run with everything still running.
2. It stops the services that put work into the broker, starts the broker and the services that empty it
   if they are stopped, and waits for the broker to have started up.
3. It waits, for a few minutes at most, until the durable queues hold no messages.
4. It stops the consumers, reads the queues once more and stops the broker.
5. It copies `broker/` to `export/broker-before-<new tag>/broker-<old tag>.tar`, compares the copy with
   the folder and lists its sha256 in `listing.jsonl`. No copy is ever overwritten.
6. The converge starts everything on the new image.

Here nginx is what puts work in: it is the only way into the product. The app stays up beside the worker
until the queues are empty, because the worker takes nothing before the app answers.

The broker now has a fixed hostname (`broker`). RabbitMQ names its node and data folder after it.
Before, every new container started an empty broker. The fixed name is a new node name, so **the first
start after this change is an empty broker once more, one last time**. The role first waits for the old
node's queues to drain. From then on a new container keeps its data. The role never deletes the old data
folder.

An empty queue does not mean the worker is idle, so the role also waits until the worker reports no task in
hand, and refuses, naming the tasks, if one does not end (look at the worker's log, or restart the worker).

**If the queues do not drain** (a consumer is down, say), the role gives up after 60 tries five seconds apart. It
starts the services again (on a stack found stopped, it stops again what it started), names each queue with its count
and leaves the compose file and the broker's data unchanged. Check the service that reads the queue
(`sudo docker compose ps`, `logs <service>`), then run again. A queue that nothing reads never drains. Look at it, and
empty it only if you can lose its messages. That needs a running broker; on a stopped stack start it first:

    sudo docker compose up -d --no-deps --no-recreate broker
    sudo docker compose exec broker rabbitmqctl purge_queue <name>

**If a run was interrupted**, a later refusal leaves the services stopped. Start them on the old image with
`sudo docker compose up -d --no-recreate`.

**If it is forced** (the broker recreated without this step), module and pipeline tasks still waiting for the worker are
gone, and what they should have done must be started again in the product.

**Limits.**
- A run with `dfir_iris_start: false` renders the new pin without this step. The next started run then
  recreates the broker without a drain. Upgrade with the service started.
- If the run fails after the step (the new broker does not become healthy, say), services stay stopped.
  Fix the cause and run again.

**Removed module.** `playbooks/remove.yml` deletes env files. If one that the compose file lists is missing and no
container is left, the step is skipped; with containers left, the run is refused.

**Removed containers.** After `docker compose down` the step still runs. Before the fixed hostname, though,
the `broker` it creates is a new, empty node: what the removed one held is only in the old folder and the copy.

**Old data.** The role keeps the old node's folders, `broker/mnesia/rabbit@<old container id>*`, for good. An emptied
one is small (about 250 KB in a trial). But every container ever created left one, and one with messages in it is as
large as they are: `sudo du -sh <dfir_iris_data_root>/broker/mnesia/*`. When health passes and you no
longer want to go back, you may delete them and the copies. Never delete
`rabbit@broker*`.

**Staying on 3.12.** Set `dfir_iris_broker_image` to the 3.12 pin before the first run. The step then does
nothing but the hostname change, which still needs the drain and the copy.

**Going back.** The maker does not support downgrades, and the role refuses an older pin. The way back is
the old pin plus the copy. In `dfir_iris_dir`: `sudo docker compose down`; move `dfir_iris_data_root/broker`
aside; make it again (mode 0700, owner `dfir_iris_broker_uid`) and unpack the copy into it with `tar -xpf`; move
`docker-compose.yml` aside; set the old pin and run the module. A copy made before the fixed hostname holds
a node the new container will not open, so the broker starts empty. It was drained, so no message is lost.

**Next step, 4.x.** It needs a product release that supports RabbitMQ 4. Run `rabbitmqctl enable_feature_flag
all` first, on 3.13. Never enable `khepri_db` on 3.13: such a node cannot be upgraded to 4.x.

## Remove

`playbooks/remove.yml`: export first, stop and remove the containers, delete the env_files. The data
root (with the export) is kept for the operator to archive or delete.

## Notes that cost time elsewhere

- **The worker must not be given `IRIS_WORKER`.** With it set the product skips its start-up and does
  not load the session key and salt, which the worker's module hooks decrypt stored settings with.
  The official compose leaves it unset.
- **PostgreSQL 12** is the product's own image (end of life upstream); it is not reachable from
  anywhere but the project's network. A major bump is a dump and a restore, not an image bump.
- The front is the product's nginx and speaks HTTPS only; there is no plain-http mode.
- Variable names for secrets end in `_login_ref`, `_access_ref`, `_session_key_ref`, `_salt_ref`
  (the role linter refuses a secret-looking variable name carrying a literal default).

## Placement (proposed; the overlay's to decide)

A **dedicated small guest**, `cases-host`, VMID 138 (its address the VMID on the lab VLAN, the cutover
plan's convention; confirm 138 is free), 4 vCPU, 8 GB, 60 GB on `vmdata`, in the PBS namespace the
other node-a guests use. Why: evidence uploaded by analysts and an API key for agents are a different
trust and backup profile from the agents' own guest; the module's footprint (4 vCPU, 7168 MB cap
sum, about 2 GB used) does not fit beside OpenProject on `projects-host` (4 vCPU, 8 GB, which
OpenProject's own footprint nearly fills); and a restore of either does not touch the other. If a
guest is to be saved, `agents-host` (8 vCPU, 32 GB) has the room and is where the consumers
(triage agents) run, at the price of the evidence and the case database sharing a guest with the
agents. Firewall: 8443 from `agents-host` and the analysts' addresses; no outbound.

## Time to stop

`db` and `broker` have 120 s to stop (`stop_grace_period`); the runtime's own 10 s can kill a service that is still
writing out. A platform installed before this has containers that are still killed after 10 s, and the converge that
recreates them (once) stops them with that old value. Before that one converge, on the guest, in `dfir_iris_dir`:
`sudo docker compose stop --timeout 120`. The converge starts the services again.
