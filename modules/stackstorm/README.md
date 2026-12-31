

https://github.com/user-attachments/assets/d8003cb6-7dfd-430f-939d-29687b7c31de

<!-- SPDX-License-Identifier: Apache-2.0 -->
# The automation provider (StackStorm 3.9)

Fills the provisional `automation` slot: **when a workflow pack runs**. An event from the bus or a
timer is matched by a rule, which starts one run of a pinned [workflow pack](../../docs/workflows.md).
Everything a run changes goes through the [broker](../../docs/broker.md); StackStorm holds no
credential for any target. The pack is the one homelab-next renders
([`workflows/stackstorm/`](../../workflows/stackstorm), [docs/stackstorm.md](../../docs/stackstorm.md));
this module **deploys** it, it does not define it.

| | |
|---|---|
| Product | StackStorm 3.9.0, the official container images (`st2api`, `st2auth`, `st2stream`, `st2scheduler`, `st2workflowengine`, `st2actionrunner`, `st2rulesengine`, `st2timersengine`, `st2garbagecollector`, `st2notifier`, `st2web`), MongoDB 7.0.50, RabbitMQ 3.13.7, Redis 7.2.17 |
| Why containers | StackStorm 3.9 packages target Ubuntu 22.04 and Rocky 9; the lab's base is Debian 13 |
| Runs as | `compose_app`, every container in the module's role slice (`cgroup_parent`), no capability but `st2web`'s four (nginx starts as root), `no-new-privileges`, every image pinned by tag **and** digest |
| Row | `automation` (`impl: stackstorm`), http, port 9101, `auth: own`, an example `public_hostname` (no route unless the site grants `grants.public_routes`) |
| Status | the hub's existing `poll-stackstorm` reader (`status_sources` on the row; fixture `tests/status/fixtures/stackstorm-executions.json`), and `stackstorm-shadow` (built-in `automation-shadow`, schema 2.14): the shadow evidence per rule over 7 days, for promotion reviews |
| Shadow first | every rule ships **disabled** and every pack rule is in **shadow mode** (it records the broker request it would make and sends nothing) |

## What runs where

```
 bus (events) --durable consumers--> hnx-st2-bridge (systemd) --POST /api/v1/webhooks/homelabnext--> st2web :9101
                                                                                                        |
 st2web (nginx: UI, /api/ -> st2api, /auth/ -> st2auth) --> st2api --> RabbitMQ --> rules engine / timers engine
                                                                          |-> scheduler -> workflow engine -> action runner
 action runner --pack virtualenv (CPython 3.11)--> admit / step --shadow: record only; live: local socket, one ssh login per call (stdio relay)--> broker
 MongoDB (state), Redis (locks only, no persistence)
```

* **`st2web` is the front, and the only published service.** StackStorm's API has no `/api` prefix of
  its own (`/v1/...`); the bridge, the status hub's reader and the registry row all use
  `/api/v1/...`, which is what the web container's nginx maps. The web UI comes with it: it is
  reachable on the guest's address by the zones the site's firewall admits and nowhere else (no edge
  site, no public hostname, no forward-auth in front: StackStorm's own sign-in and API keys are the
  login); the sign-in service is the same port's `/auth/` path. The role's own checks and the event
  bridge reach it on the guest's own address, from the guest itself, so no key leaves the host (the
  bridge's plaintext opt-in is for exactly that).
* **The front resolves its upstreams once, when it starts.** A service behind it that is recreated
  (a new pack release, a changed configuration, an image bump) has a new address, and the front
  answers 503 for it until it is restarted; the role restarts it whenever it recreated anything on
  a running stack, and a first install recreates nothing.
* **Redis holds coordination locks only** (no persistence, no password, no published port).
  MongoDB and RabbitMQ are reached only inside the compose network, with a password each.
* **The pack is mounted read-only** from an immutable release directory of the rendered tree
  (`<data root>/pack-releases/<digest of every file>`); the only edit the role makes is each rule's
  `enabled:` line. A new release is a changed compose spec, which compose recreates by itself.

## Python 3.11 (why the pack's virtualenv is not st2's)

`homelabnext` requires Python 3.11 (`tomllib`, `datetime.UTC`, possessive regex quantifiers); the
st2 3.9 images carry 3.10, whose import fails on all three. So:

1. **once per version** a one-shot run of a pinned image (`uv`) downloads a relocatable CPython
   3.11 into `<data root>/python`, built beside the final directory and renamed into place only when
   the download ran (needs egress, and its checksum is `uv`'s own);
2. `st2.user.conf` sets `[actionrunner] python_binary` to it, so st2's own tool
   (`st2-pack-setup-virtualenv`) builds the pack's virtualenv on 3.11;
3. pip is installed **by hash** (`constraints/bootstrap.txt`), then `files/runtime-compat.txt`: the
   compiled packages the python runner imports (`orjson`, `cryptography`, `pymongo`, `greenlet`,
   ...), the **same versions the st2 images ship**, for 3.11, hash-pinned (st2's virtualenv `.pth`
   exposes st2's own packages to the pack, but its compiled ones are 3.10 builds, and the python
   runner's wrapper dies on `import orjson` without these), then `homelabnext[core]` and its whole
   dependency tree **by hash** (`constraints/ci.txt` of the same commit) with `--ignore-installed`.
4. The health hook proves the result: `import homelabnext.workflows.st2_runtime` and st2's own
   `base_action` in one interpreter that reports 3.11.

**Refreshing the runner's compiled packages** (when the st2 images move): list the versions in the
new image (`pip list --format=freeze` in `st2actionrunner`, the packages with `.so` files:
`find site-packages -name '*.so'`), take each one's `cp311`/`abi3`/pure `x86_64` manylinux wheel
hashes from the package index's JSON API, and regenerate `roles/stackstorm/files/runtime-compat.txt`.

## What the overlay adds

1. **Selection** (`lab/modules.yml`): slot `automation`, provider `stackstorm`, instance
   `automation`, placement `server -> <the guest>`; the guest (VMID = last octet, 133 for the
   cutover) carries the `base` baseline, **docker_engine applied first**, and the `hnx_runtime` role
   when the bridge is on (`stackstorm_hnx_cli`).
2. **Registry row** (`lab/services.yml`) exactly as bound: `host` = the guest, `version: 3.9.0`; the
   overlay copy may add `standing`, `backup_job`, `scope` only. The example `public_hostname` is replaced by the site's; no route without the grant
   (the manifest has none; adding one is refused).
3. **Grants**: `egress.stackstorm.server: [internet]` (the interpreter's download and the package
   index, once per version; a run of the pack reaches nothing but the broker's socket).
4. **group_vars** (every variable is in `roles/stackstorm/defaults/main.yml` with its reason):
   `stackstorm_logical_id: automation`; `stackstorm_network_subnet` (a free private /16 to /29);
   `stackstorm_pack_src` (the checkout's `workflows/stackstorm/`, **the same commit** as the wheel);
   `stackstorm_hnx_wheel`, `stackstorm_hnx_wheel_sha256`, `stackstorm_hnx_constraints`
   (`constraints/ci.txt`), `stackstorm_hnx_bootstrap` (`constraints/bootstrap.txt`);
   `stackstorm_events_endpoint` (`tls://...`), `stackstorm_events_ca_file`,
   `stackstorm_events_api_prefix` (the bridge account's import prefix, `JS.HNX.API` in the lab);
   or, while the bus listens on loopback on its own host (role `events_bus` has no TLS listener),
   the **bus forward**: `stackstorm_events_forward_enabled: true`, `stackstorm_events_endpoint`
   `nats://<loopback>:<a free local port>` (the forward's end on this guest), `stackstorm_events_forward_host`,
   `stackstorm_events_forward_host_key` (the bus host's public key line, pinned),
   `stackstorm_events_forward_remote` (`<the bus's loopback address>:<port>`, as the bus host sees it)
   and the key's secret (`stackstorm_events_forward_key_ref`); the bus host gets the matching login
   in `events_bus_forward_logins` (its public key and this guest's address as `from`) and admits
   SSH from this guest;
   `stackstorm_broker_host`, `stackstorm_broker_host_key` (the broker host's public key line,
   pinned), `stackstorm_broker_ssh_user`; `stackstorm_enabled_rules` (empty: all off);
   `stackstorm_operator_users` as wanted. The memory budget below is the default; the budget
   follows the footprint the module play runs under (`hnx_module_footprint`, which includes a site's
   per-placement raise), so raise `stackstorm_mem_limit` with the raise and nothing else.
5. **Firewall**: the guest's own nftables and the per-VM `.fw` (three applies, README of the
   overlay's deploy flow): **9101/tcp** from the status hub and the operator's tooling only; the
   guest's egress for the interpreter and index (the grant above); SSH from the guest to the broker
   host's port. Nothing else on the guest listens.

   **The front is plain HTTP and is never on a LAN address.** `/auth/tokens` takes the admin password and
   returns tokens in the clear, so `stackstorm_bind` defaults to loopback and `validate` refuses a
   plain LAN address (`hnx_edge_bind_problem`): the edge, which serves the TLS, forwards to it, on the
   loopback when it runs on this guest or on an address listed in `stackstorm_edge_link_addresses` (an
   overlay address of this guest). The site's own row adds the edge route (a `public_hostname`, `grants.public_routes`,
   `auth: own`); the status hub and the operator use `https://<public hostname>`. The module
   still cannot check a firewall rule, so the guest admits the edge only.

   On the **broker host**: a **dedicated account** for the link (`stackstorm_broker_ssh_user`), used for
   nothing else and mapped to `profile:workflow-agents` (the binding's `actor`) in the broker's manifest.
   Declare it in the broker role's `broker_remote_peers` (`user`, `from: [<this guest's address>/32]`,
   the public key): the role builds the account with a forced `socat` stdio relay to the broker's
   socket and `DisableForwarding yes`, so the login can do nothing else (docs/broker.md, "Remote
   agents"). No `permitopen` line is written and no `-L` forward is used: sshd cannot limit a forward
   to one socket path. On the **guest** the link is a local socket (`<stackstorm_broker_socket_dir>/broker.sock`)
   owned by a **system group of its own** (`hnx-st2-clients`, numbered by the guest, never a fixed
   number): the action runner gets that group by number (`group_add`), and **any local process in it
   reaches the broker as the pack's actor**, so no other service, user or container may be put in it
   (the role refuses a group that has st2's own number). On the **bus**: the bridge's user (a pull durable per `bridge.json` subject,
   `max_deliver: 100`, `ack_wait: 30`; docs/stackstorm.md).
6. **Secrets** (OpenBao KV v2, field `value`; the role refuses a missing one by name, before any
   file is written; every secret is a different value):

   | Secret | How to make it |
   |---|---|
   | `stackstorm/admin-password` | 16-128 of `A-Za-z0-9._~-`: `openssl rand -base64 24 \| tr '+/' '._' \| tr -d '='` |
   | `stackstorm/mongo-root-password`, `stackstorm/mongo-password`, `stackstorm/rabbitmq-password`, `stackstorm/redis-password` | 24-128 of the same set (they go into URLs and `st2.user.conf`): `openssl rand -hex 24`. The redis one is seeded create-only by `hnx secrets seed` (rule `stackstorm/redis-password`, kind hex) |
   | `stackstorm/datastore-key` | the JSON `st2-generate-symmetric-crypto-key --key-path <file>` writes (run it from any `st2api` container); store the file's content |
   | `stackstorm/kv-key` | 32-128 of the same set: `openssl rand -hex 32` (the runtime names its own state entries with it; it is also the one datastore key `stanley` may view) |
   | `stackstorm/webhook-key`, `stackstorm/status-token` | 32-128 of the same set: `openssl rand -hex 32`. **You choose these; the role registers them** (by StackStorm's hash, for `st2bridge` and `st2status`), so there is no `st2 apikey create` step |
   | `stackstorm/events-password` | the bridge's bus user's password |
   | `stackstorm/broker-ssh-key` | an OpenSSH private key (`ssh-keygen -t ed25519`), its public half on the broker host as above |

## Memory budget

One guest also runs other services (133 runs the metrics provider). StackStorm's own production
minimum is 16 GB and 4 cores for a busy install; this budget is for a handful of rules and a few
runs a day, and is all variables:

| Service | Limit | Service | Limit |
|---|---|---|---|
| st2api | 512m | st2rulesengine | 256m |
| st2auth | 192m | st2timersengine | 192m |
| st2stream | 192m | st2garbagecollector | 192m |
| st2scheduler | 256m | st2notifier | 192m |
| st2workflowengine | 384m | MongoDB | 1024m (cache 0.25 GB) |
| st2actionrunner | 768m | RabbitMQ / Redis | 512m / 128m |
| st2web | 128m | | |

Sum 4.9 GB; the module's footprint (`module.yml`) is **4 CPUs, 6 GB, 30 GB disk**, and the role
refuses limits that add up to more than `stackstorm_footprint_memory_mb` (the placed footprint's
memory, so a selection's raise raises it; explicitly set, the variable wins). Garbage collection keeps
executions for 30 days (`stackstorm_retention_days`, 7 or more).

## Rules, shadow mode and going live

`stackstorm_enabled_rules` is empty: **every rule is disabled** (`enabled: false` in the staged
release; the rendered tree ships them enabled, the site decides). Turning one on is a one-line
overlay change (`[on_proposal_validate]`), re-run `install.yml`: the rule runs in the mode the
binding pins, which is `shadow` for all three. The role's shadow gate reads what the runtime
obeys, **every `pinned/*.json`**: a pin that is not `shadow` is refused unless
`stackstorm_allow_live_rules` is set **and** its rule (`on_<pin name>`) is in
`stackstorm_enabled_rules`; `provenance.json` is checked too, but it is not what decides. A shadow run does everything up to the broker, records the request
it would have made (`result: shadow`, its `request_id` and `request_digest`) and sends nothing:
compare it with the timer it replaces (docs/stackstorm.md, "Shadow, then live"). Going live is a
**binding change in git** with a `promotion` entry (a shadow window of at least 7 days and parity
evidence), then a re-render, a new pinned pack and this setting.

**Tables.** A bound pack's `lookup` step reads a table the binding declares (`tables`): a file inside the
action runner (docs/stackstorm.md, "Tables"). `stackstorm_table_mounts` puts each table's host directory there,
read-only, at `/opt/hnx-tables/<name>`, and gives the runner the directory's group by number (`group_add`), e.g.
`[{name: lab-checks, path: /var/lib/hnx-modules/lab-checks/results, group: hnx-lab-results}]` with lab-checks'
`lab_checks_results_group: hnx-lab-results`. A directory, not a file (a writer that replaces its file would leave a
file mount on the old copy). The role refuses a relative path, one outside `stackstorm_table_roots` (default
`/var/lib/hnx-modules`, three parts or more), this module's own data root or anything nested with it, a name or
directory twice; readiness refuses a missing directory (the engine would create it empty, as root) and a group that
does not exist on the guest (deploy the module that writes the table first). Empty (the default): nothing is mounted.

The RBAC the role applies (`[rbac] enable`): `st2admin` is `system_admin`. **`stanley`**, the user a
rule runs executions as (no password, no token anyone holds), is **not**: it holds the custom role
`hnx_runner`, one grant, `key_value_pair_view` on `st2kv.system:homelabnext.kv_key`. Why that
one: StackStorm's config loader checks `key_value_pair_view` for the run's user before it decrypts
a datastore reference in a pack config (`st2common` `KeyValueLookup._get_kv`, 3.9.0), and the pack
config's `kv_key` is such a reference. Everything else a run needs is not the datastore: the
runtime keeps its dedupe, coalesce and submitted-request state in a locked file on a volume only
the action runner mounts (`<data root>/state`, `/opt/hnx-state`), because datastore grants
name one key's uid and the runtime's names are HMACs nobody can list in advance, so reaching them
through the datastore API (`action_service.get_value`/`set_value`) needs `system_admin` (the
`admin` role grants the same on keys, so it is no narrower there). `st2status` can list executions
and view the actions of `stackstorm_status_packs`, never start one; `st2bridge` can only post the
pack's webhook; `stackstorm_operator_users` read the pack and its rules. A pack action still runs
as `stanley` with the broker socket and the pack config (`docs/stackstorm.md`, "Who may write the
datastore"), so no command-running action may be executable by anyone who signs in.

## The event bridge and the broker socket

Both are systemd services on the guest, off with `stackstorm_bridge_enabled: false` /
`stackstorm_broker_tunnel_enabled: false`.

* `hnx-st2-bridge` runs `hnx workflows st2 bridge` (docs/stackstorm.md) as its own user against the
  rendered `bridge.json` (the role refuses a `bridge.json` whose key name differs from
  `stackstorm_webhook_key_ref`): durable consumers, ack after a 2xx, poison to the dead-letter
  stream, posting to the web front on the guest's own address. Its secrets are in an owner-only environment file
  under the names the bridge resolves.
* `hnx-st2-broker.socket` is the broker link: a local socket (`<socket dir>/broker.sock`, mode 0660,
  group the system group above, at most `stackstorm_broker_max_connections` connections) with
  `Accept=yes`. Each connection starts `hnx-st2-broker@.service`, one `ssh -T` login as
  `stackstorm_broker_ssh_user` whose stdin and stdout are the connection: the broker host's key forces
  the stdio relay (the broker's own remote-agent path), so the broker sees the relay's user on its
  host and maps it to the pack's actor. A call is one login (the pack's A02 rule makes two per
  firing). The host key is **pinned** (never trust on first use); the socket's directory is created
  by `tmpfiles.d` so a restart does not invalidate the container's mount. The socket inside the
  action runner is `/run/hnx-broker/broker.sock`, the path the rendered config names (the role
  refuses a pack whose config names another). An older `hnx-st2-broker-tunnel.service` (`ssh -L`)
  is stopped and removed on the next run.

## Failed runs to the audit trail

StackStorm forgets an execution after its retention, and why a run went wrong often stands nowhere
else. `stackstorm_failed_runs_enabled: true` (off by default) installs `hnx-st2-failed-runs.timer`,
which copies such runs to the audit trail (module `audit-trail`, lake table `soc.agent_audit`). It
needs `stackstorm_failed_runs_ingest_url` and `..._ingest_ref`.

* One row per run (a top-level execution with its children) that failed, timed out, was abandoned,
  or had a step refused, denied or errored, or an event refused as invalid. Successful runs make none.
  A step `dropped` by the pack's own declaration is not a refusal. A reason that is the design (the
  approved-run rule's `not-st2-submitted`) is named in `stackstorm_failed_runs_ignore_reasons`.
* The row: `uid` `st2:<execution id>`, `source_app` `stackstorm`, `actor_type` `rule` or `user`,
  `tool_name` the action, `action_outcome` the state or refusal. `raw_data.stackstorm` has the start,
  end, failed step, reason (screened for secrets, then cut to 500 characters), the parameters' names
  and a hash of them. Output is not copied beyond the error text.
* It reads with the status key (list and view only). The first pass reads `stackstorm_failed_runs_days`
  back. A resend is the same row. A run that stays unfinished for over 7 days can be missed.
* It fails (and its last-run record says so) when StackStorm cannot be read or the receiver refuses an
  event, and after more than 3 passes without reaching the receiver. "0 failed or refused" is success.
* An install restarts what the feed reads, so it ends with one more pass when the last one failed (or
  the unit changed), and fails when that pass fails too.
* See what it did: `journalctl -u hnx-st2-failed-runs`. Query:
  `SELECT time, tool_name, action_outcome, raw_data FROM soc.agent_audit WHERE source_app = 'stackstorm'`.

A rule the rendered pack no longer has is deleted from StackStorm by `install.yml`, right after the
registration (`st2-register-content` never removes one): only this pack's rules, each named in the log;
a rendered pack without any rule deletes nothing and fails; `--check` only names them. StackStorm removes
the rule's trigger, and with it its timer, when no other rule uses it. Retired actions stay registered.

## Health, backup, restore, upgrade

* **Health** (read-only but for one no-op execution): every container healthy (the rules engine and
  the timers engine included); the registered pack is the rendered version with exactly the rendered
  rules, enabled only as named, every pack in shadow mode; the pack's runtime imports on 3.11; a
  `core.noop` execution goes API -> scheduler -> action runner to `succeeded` (the equivalent of a
  one-shot local command run, without exposing a shell action); the status key lists executions
  and is refused starting one; the bridge's key is refused reading; the bridge runs, the broker link's
  socket is active, and one read-only `actions` round trip through it, from inside the action runner,
  returns a list that holds every action a live pin calls. MongoDB must run the pin's line with a
  featureCompatibilityVersion of the same line.
* **Backup / export** (both start the database if it is stopped): `mongodump` of the `st2` database inside its container (password via a 0600
  config in the container, never an argument), renamed into `export/mongo/st2.archive.gz` when
  complete, with `listing.jsonl` (size, sha256). The previous archive is kept as
  `st2.archive.gz.prev` (one generation; the VM backup is the history) and an empty new one is refused
  before it replaces anything. `mongodump` is consistent per collection only (no `--oplog`: that needs
  a replica set); with the rules disabled nothing writes across collections, so the skew is harmless.
  The pack is git's, the secrets the secret store's, the runtime the wheel's and the runtime's own
  dedupe state is a disposable file under `state/` (not in the dump), so none of them is in it.
* **Nightly copy** (`compose_app_export_timer`): the same `mongodump`, run by the dump timer into
  `export/nightly/st2.archive.gz` and archived as `export/db/st2-database/st2-database.tar.gz` (the
  previous one is kept). It never touches `export/mongo/`. To restore from it, unpack the archive and
  give `mongorestore` the `st2.archive.gz` inside.
* **Restore** (`restore` hook, `stackstorm_restore_source`): the listing is checked first and nothing
  is written until it passes; with the st2 services stopped the archive is staged, hashed again and
  restored with `--drop` for the `st2` database only. **The services start only after a restore that
  succeeded**; if `mongorestore` fails the st2 services stay stopped (MongoDB is up) and the run fails
  naming the archive, so the rules engine never runs on a half-restored database. Health runs after a
  good restore. The dedupe and coalesce windows live in the state file, not the database, so they
  survive a restore as they are.
* **Upgrade**: `upgrade.yml` exports first. The st2 services move **together** (a patch of the
  same minor line, one digest per service: `stackstorm_target_release_tag` +
  `stackstorm_target_release_digests`); a minor or major bump reads StackStorm's release notes first
  (the pack's `stackstorm_version` is `>=3.8.0`). MongoDB, RabbitMQ and Redis move one at a time within
  their `major.minor` (a data format change is a dump and a restore); RabbitMQ alone may also go 3.12 to
  3.13 ("Upgrading the broker") and MongoDB alone to a newer line ("Moving MongoDB from 4.4").
  StackStorm 3.9 supports MongoDB 4.x to 7.x; MongoDB 7.0's support ends on 2027-08-31.
* **Remove**: exports first, stops the bridge and the forward, removes their units, key and secrets
  file and brings the containers down; the data root is kept.

## The notifier and finished actions

`st2notifier` handles every finished execution: after-run policies, notices and, with
`stackstorm_action_trigger_enabled` (default off), the trigger `core.st2.generic.actiontrigger`. With it off, a rule
on finished actions never fires.

An earlier release ran no notifier, so its queue may hold a long backlog, which must not be acted on late. **Install
the broker upgrade and the notifier in one run**: the new broker starts empty and nothing is purged. A broker that
already has its fixed hostname is asked first, and the run is refused while the queue holds messages that nothing reads.
The message names the commands to purge it. The role never empties a queue.

* The check asks on a broker that has data unless a started run has written `<data root>/notifier-started` and the
  compose file still names `st2notifier` (or there is no compose file left: the marker is proof the notifier ran here).
  The upgrade playbook asks before its export. Check mode does not ask.
* `stackstorm_start: false` is refused too, because the next boot or `docker compose up` would start the notifier. The
  broker must be running to be asked.
* If the broker's data is there but no compose file can ask it, the run is refused: move
  `rabbitmq/mnesia/rabbit@rabbitmq` aside (the broker starts empty) or put the compose file back.

**Health reads the queues.** It is red when a durable queue holds messages and nothing reads it, or when the broker gives
no readable list. A service that just started gets a minute to attach. Nothing in this stack reads
`st2.resultstracker.work`. StackStorm's own runners do not write to it; only a runner of your own that polls for its
result could, and health then turns red.

## Upgrading the broker

The broker is RabbitMQ 3.13.7, the last 3.13 patch. 3.13 is the newest line StackStorm 3.9 is tested with.
Community support for 3.13 ended on 2024-09-30. It is accepted until 2027-03-31 (`modules/dfir-iris/README.md`
says why). The maker's path is 3.12 to 3.13 only.

The role steps a running broker when the image tag or the hostname changes. It reads both from the
rendered compose file. It runs only with `stackstorm_start` true and not in check mode.

1. It fetches the new image, so a failing pull stops the run with everything still running.
2. It stops the services that put work into the broker, starts the broker and the services that empty it
   if they are stopped, and waits for the broker to have started up.
3. It waits, for a few minutes at most, until the durable queues hold no messages. `st2.resultstracker.work` is
   not counted, because nothing in this stack reads it. `st2.notifiers.execution.work` is not counted when the earlier
   run had no `st2notifier`. Messages in a queue that is not counted are left behind: the new broker starts without
   them. They stay in the old node's folder and in the copy, which the role never deletes.
4. It stops the consumers, reads the queues once more and stops the broker.
5. It copies `rabbitmq/` to `export/broker-before-<new tag>/rabbitmq-<old tag>.tar`, compares the copy with
   the folder and lists its sha256 in `listing.jsonl`. No copy is ever overwritten.
6. The converge starts everything on the new image.

The broker now has a fixed hostname (`rabbitmq`). RabbitMQ names its node and data folder after it.
Before, every new container started an empty broker. The fixed name is a new node name, so **the first
start after this change is an empty broker once more, one last time**. The role first waits for the old
node's queues to drain. From then on a new container keeps its data. The role never deletes the old data
folder.

**If the queues do not drain** (a consumer is down, say), the role gives up after 24 tries five seconds apart. It
starts the services again (on a stack found stopped, it stops again what it started), names each queue with its count
and leaves the compose file and the broker's data unchanged. Check the service that reads the queue
(`sudo docker compose ps`, `logs <service>`), then run again. A queue that nothing reads never drains. Look at it, and
empty it only if you can lose its messages. That needs a running broker; on a stopped stack start it first:

    sudo docker compose up -d --no-deps --no-recreate rabbitmq
    sudo docker compose exec rabbitmq rabbitmqctl purge_queue <name>

**If a run was interrupted**, a later refusal leaves the services stopped. Start them on the old image with
`sudo docker compose up -d --no-recreate`.

**Running actions are cut off.** The queues do not show them: `st2actionrunner` takes a message off its queue at once,
and a stop, at this upgrade as at every restart, ends a running action as `abandoned`. Before the upgrade, look with
`st2 execution list --status running` and let them finish. Start a cut-off one again with `st2 execution re-run <id>`.

**If it is forced** (the broker recreated without this step), messages still waiting are gone: runs and workflows can stay
unfinished and must be started again.

**Limits.**
- A run with `stackstorm_start: false` renders the new pin without this step. The next started run then
  recreates the broker without a drain. Upgrade with the service started.
- If the run fails after the step (the new broker does not become healthy, say), services stay stopped.
  Fix the cause and run again.

**Removed module.** `playbooks/remove.yml` deletes env files. If one that the compose file lists is missing and no
container is left, the step is skipped; with containers left, the run is refused.

**Removed containers.** After `docker compose down` the step still runs. Before the fixed hostname, though,
the `rabbitmq` it creates is a new, empty node: what the removed one held is only in the old folder and the copy.
With the fixed hostname, the notifier check ("The notifier and finished actions") may come first and needs the broker:
`sudo docker compose up -d --no-deps --no-recreate rabbitmq`.

**Old data.** The role keeps the old node's folders, `rabbitmq/mnesia/rabbit@<old container id>*`, for good. An emptied
one is small (about 250 KB in a trial). But every container ever created left one, and one with messages in it is as
large as they are: `sudo du -sh <stackstorm_data_root>/rabbitmq/mnesia/*`. When health passes and you no
longer want to go back, you may delete them and the copies. Never delete
`rabbit@rabbitmq*`.

**Staying on 3.12.** Set `stackstorm_rabbitmq_image` to the 3.12 pin before the first run. The step then does
nothing but the hostname change, which still needs the drain and the copy.

**Going back.** The maker does not support downgrades, and the role refuses an older pin. The way back is
the old pin plus the copy. In `stackstorm_dir`: `sudo docker compose down`; move `stackstorm_data_root/rabbitmq`
aside; make it again (mode 0700, owner `stackstorm_rabbitmq_uid`) and unpack the copy into it with `tar -xpf`; move
`docker-compose.yml` aside; set the old pin and run the module. A copy made before the fixed hostname holds
a node the new container will not open, so the broker starts empty. It was drained, so no message that a service reads is lost.

**Next step, 4.x.** It needs a product release that supports RabbitMQ 4. Run `rabbitmqctl enable_feature_flag
all` first, on 3.13. Never enable `khepri_db` on 3.13: such a node cannot be upgraded to 4.x.

## Moving MongoDB from 4.4

A new install is on 7.0. A site installed on 4.4 is moved by one command, with `stackstorm_mongo_image`
on the 7.0 pin (the default):

```
ANSIBLE_ROLES_PATH=modules/stackstorm/roles:ansible/roles \
ansible-playbook -i <inventory> modules/stackstorm/playbooks/upgrade.yml \
  -e stackstorm_target_service=mongo -e stackstorm_target_image=<the 7.0 pin>
```

(run it in the repository's folder; from elsewhere give all three paths in full, otherwise the role
`stackstorm` is not found. Add `-e stackstorm_mongo_image=<the 7.0 pin>` while the site's own variables
still hold the 4.4 pin, and `-e hnx_module_slice=...` as the refusal says, when the containers run in a slice). Until it has
run, a normal install **stops** before it writes anything. A site that wants to wait keeps the 4.4 pin in
its own variables.

**By hand, before:** check the pin in your variables if you override it; free disk space (at least 2.5
times `<data root>/mongo`); on x86_64 a processor with AVX (`grep -w avx /proc/cpuinfo`; a generic
virtual processor type may lack it, and MongoDB 5.0 and newer then die at start). The run checks both
and pulls every image before it stops anything.

**What it does:** exports the database; stops the st2 services and MongoDB; copies the stopped folder to
`<data root>/export/mongo-before-7.0/` (`mongo.tar`, compared with the folder, its sha256 and image in
`listing.jsonl`, and the compose file it belongs to); then runs 5.0, 6.0 and 7.0 in turn, raising the
featureCompatibilityVersion after each. The raise to 7.0 comes last, after the install and health
passed. 5.0 and 6.0 are out of support and are only passed through, with the st2 services stopped.
**The service is down from the stop to the end.** How long depends mostly on the size of the data.
It ends with a fresh export: `export/mongo/st2.archive.gz` is then from 7.0. Every start of the playbook
also exports first, and only one older archive is kept (`.prev`), so do not count on `.prev` being the one
from 4.4. MongoDB does not support restoring an export or nightly copy from before the move into 7.0. The
way back is the cold copy.

**If it breaks:** a copy is made as `mongo-before-7.0.partial` and renamed only when it is complete; a
failed one is removed, and one left by a run that was cut off must be looked at and removed by hand
before a run goes on. When no newer MongoDB was started, the old stack is started again. After that the
st2 services stay stopped and the message says which line the data is on, or which line the compose file
now names. Fix the cause and run the same command again: it goes on from what MongoDB itself reports (a
later run adds `mongo-before-7.0.2/`, and so on). The playbook exports first, which starts the database on
the line the compose file names: if that binary cannot start at all, the run fails there, and the way out
is to go back. The health hook fails while a move is half finished.

**A site whose broker is still on 3.12** moves both in this one run: the broker's step ("Upgrading the
broker") comes after the data has reached 7.0 and before the last raise. If a queue does not drain there,
start the services on the old broker (`sudo docker compose up -d --no-recreate`), let it drain and run the
same command again. To keep the two apart, pin MongoDB 4.4 in your variables, run `install.yml` (the broker
moves), then take the pin out and run this.

**Going back** (the only way: an older MongoDB does not open newer data, and a 4.4 dump restored into
7.0 is not supported by MongoDB). Stop the stack (`docker compose stop` in `stackstorm_dir`), move
`<data root>/mongo` aside, choose the copy by its `listing.jsonl` (the newest `mongo-before-7.0*` folder
whose image is a 4.4 one), unpack it (`tar -C <data root> --numeric-owner -xpf <that folder>/mongo.tar`),
put the `docker-compose.yml` beside it back into `stackstorm_dir`, set `stackstorm_mongo_image` to the
image in its `listing.jsonl` and run `install.yml`.
What was written after the upgrade is not in the copy. The copies take room in the data root and in its
backups; delete them by hand once you are satisfied.

A rebuilt guest with a data folder and no compose file needs `stackstorm_mongo_data_line` (e.g. `"4.4"`).

## Moving invariant R-09 out of experimental

`docs/checklist.md` R-09 ("StackStorm is the when-engine for pinned packs") left the experimental
set on 2026-12-19: the `stackstorm` entry of `tools/experimental.yml` is gone, `R-09` runs in
`make invariants` (whose R-09 runs `workflows st2 check`), and the two st2 test files run in
the blocking test job. There is no conformance suite for the automation slot yet
(`conformance/` has none), so the module declares no `conformance/target.yml`.

## Defects found while deploying the rendered pack

The first real run of the rendered pack on StackStorm 3.9.0 found four defects in the renderer, fixed
in the same change as this module (each would have stopped the pack registering or running):
`pack.yaml` had no `email`; a `nexists`/`exists` rule criterion had no `pattern`; the config's secret
key carried `| decrypt_kv` (StackStorm refuses it on a `secret: true` value); and the pack's actions
could not import on the images' Python 3.10 (above).

## Time to stop

`mongo` and `rabbitmq` have 120 s to stop (`stop_grace_period`); the runtime's own 10 s can kill a service that is
still writing out. A platform installed before this has containers that are still killed after 10 s, and the
converge that recreates them (once) stops them with that old value. Before that one converge, on the guest, in
`stackstorm_dir`: `sudo docker compose stop --timeout 120`. The converge starts the services again.
