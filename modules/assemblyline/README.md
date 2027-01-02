

https://github.com/user-attachments/assets/aa49621b-81b3-488b-b434-311b7c3dab0e

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `assemblyline`: file triage for the lab's self-audit on a contained guest

A feature module ([module manifest](../../docs/modules.md)) that runs
[AssemblyLine 4](https://github.com/CybercentreCanada/assemblyline) (CCCS, MIT licence) as the **file
triage** front of the lab's self-audit platform: it ingests files the lab's own defences collected,
runs its analysis services on them, and calls a separate CAPEv2 guest (module `cape`) as its
dynamic-analysis backend. It is **not a slot provider**: `docs/modules/slots.md` lists no file-analysis
slot, so the module has no slot, no conformance target and no registry row. It packages the tool;
which files are submitted, and when, is the operator's.

**Scope:** lab-owned files and lab-internal self-validation of the lab's own defences. Use outside
the lab needs explicit permission. AssemblyLine is MIT licensed (its
[repository](https://github.com/CybercentreCanada/assemblyline/blob/master/LICENCE.md) and its
[compose appliance](https://github.com/CybercentreCanada/assemblyline-docker-compose/blob/master/LICENSE));
the analysis services it installs carry their own licences, which are the site's to review.

| | |
|---|---|
| Kind | feature, no slot, no registry row, no public route, no SSO, no reverse proxy |
| Product release | 4.8.0.stable4 (`assemblyline_release`); every image pinned by tag and digest |
| Host role | `server`: kind `vm`, **exposure `isolated`**, baseline `base`, footprint 4 vCPU, 16 GB, 100 GB |
| Role | `assemblyline` (role interface v1), a wrapper of the core `compose_app` |
| Requires | `cap:secrets` (every credential, read by name at deploy time) |
| Egress | install and upgrade only, optional (see Egress) |

## Architecture

The module follows upstream's documented **Docker Compose appliance**
([`assemblyline-docker-compose`](https://github.com/CybercentreCanada/assemblyline-docker-compose),
profile `minimal`), not its Kubernetes route, as one compose_app project of 18 containers:

| Group | Containers |
|---|---|
| Stores | `elasticsearch` (datastore), `minio` (filestore), `redis` (broker) |
| Front | `nginx` (TLS, the one published port), `frontend`, `ui` (UI and API), `socketio` |
| Core | `dispatcher`, `ingester`, `plumber`, `service_server` (rust image); `alerter`, `expiry`, `heartbeat`, `statistics`, `workflow` (core image) |
| Service control | `scaler` (starts the analysis services' containers), `updater` (installs and updates services) |

Upstream's minimum for the appliance is **4 CPUs and 8 GB of RAM**; the manifest asks for 4 vCPU,
16 GB and 100 GB (the extra memory is headroom for the analysis service containers the scaler starts,
which run beside the compose project, and the disk is this module's own choice: upstream states none).

* **Bind.** The UI and API are one TLS front on `assemblyline_bind` (the guest's own address, never all
  interfaces) and `assemblyline_port` (443). The datastore, filestore, broker and service API publish
  nothing. A self-signed certificate is created for `assemblyline_domain` when `config/nginx.crt` is
  absent; a site brings its own by placing it there first.
* **Ingestion** is AssemblyLine's own API and UI (its ingest and submit endpoints, its Python client);
  the module adds no ingestion path.
* **Credentials** (`cap:secrets`, read by name, never printed): the administrator
  (`assemblyline_admin_login_ref`, used to create the first account on an empty datastore and by the
  health sign-in; with `assemblyline_admin_set_from_store: true` an apply also sets the existing
  account to it, the value on stdin), the datastore superuser, the filestore root and the service-API key. They are
  written only to per-container env files (0600), never into the compose file or the configuration.
* **Accounts that only hand in files** (`assemblyline_handin_accounts`, `{account: secret:<name>}`; none by default): for a
  program that submits, for example, what lands in a folder. The account has the roles `apikey_access` and
  `submission_create`, its one key (`folder:<value>`) has `submission_create` alone, and nobody knows its password. It
  cannot read a result, a file or a service's settings; it can see the names of the installed services. An apply repairs
  the roles and the key; an account that an administrator switched off stays off, and an account the module did not make is
  refused. An account taken out of the list stays until an administrator removes it.
* **Services.** `assemblyline_services` is a list of `{name, image}`; the default is a small static
  set that needs no external account (Extract, Characterize, PE, ELF, Oletools, PDFId, FrankenStrings,
  YARA, Safelist, Badlist). The updater installs them on its first start from upstream's `stable`
  channel.
* **Results.** `hnx-al-export results` (a timer, every 15 minutes, reporting its runs through the shared last-run writer) writes one JSON per completed
  submission to `<data root>/results/<sid>.json`: `sid`, `sha256` (and `files`), `max_score`, `verdict`,
  `services_run`, `started_utc`, `ended_utc`, and `sandbox` where the CAPE service is on (below). The verdict bands are this lab's mapping of the score
  (`assemblyline_verdict_*`: 100 suspicious, 500 highly suspicious, 1000 malicious). The lab's lake
  and vault take these files from there; **the files themselves never leave the guest** unless the
  handoff below is turned on.
* **Triage log** (off unless `assemblyline_triage_log_path` is set). The results timer also appends one line per
  submission first seen running and one when it is finished:
  `{"hnx_triage": {sha12, sid, score, verdict, submitted_utc, completed_utc, running, account}}`. `account` is the
  submitter if `assemblyline_triage_log_accounts` names it, else `other`. Submissions from accounts named in
  `assemblyline_triage_log_skip_accounts` get no line in the triage log, though their results summaries are still
  written. A finished line may also carry `sandbox` (below). A submission with a field of the wrong form
  gets no line and is counted in the run's summary; no file name, address or other text of the appliance is written.
  At most 50 lines a run; the rest wait for the next. File mode 0640, rotated by logrotate (7 files; the guest needs
  the `logrotate` package). The state (`<data root>/triage-log-state.json`) may be lost: lines of the look-back window
  then repeat.
  The state holds at most 2000 running submissions (`TRIAGE_MAX_RUNNING_KEPT`; a finished one leaves that list). At
  that hard limit the oldest is forgotten, and the next query that returns it (still running, submitted in the last
  day) writes a second `running` line for it. While more than 2000 are running at once these repeats go on, run after
  run; submissions that never finish also fill the list, and are forgotten first when they are the oldest.
* **What the sandbox did** (`sandbox`, in new summaries and finished lines; absent when the CAPE service is not
  installed or is disabled, `null` when it cannot be told). A finished submission may hold files that never ran, and its
  score then says nothing about what they do. The block counts the files of the submission: `ran` (the result lists
  processes; a clean or an empty result alone is no proof); `not_run` (sent, but did not run); `no_program` (the part of `not_run` with no program to open it); `opened` (the part of `not_run`
  that the sandbox opened without recording what it did: the result says it did not execute, and the CAPE report's
  analysis log (the supplementary file `<task>_report.json`, `debug.log`, read up to 32 MB) has the whole line
  `hnx-open: window=yes from=Ns`; left out when there is none. The log comes from the guest that ran the file, so a
  sample can write that line: it never counts a file as run and never changes a score); `not_taken` (a kind the sandbox does
  not take; images, plain text, metadata, empty files and mail wrappers are not counted); `not_sent` (a kind it takes,
  but not sent: files that come out of a run, or a submission without the sandbox). `missing` lists what was not there:
  `word`, `excel`, `powerpoint`, `onenote`, `pdf-reader`, `other`. No text of the appliance is in it. A summary that
  already exists does not get the block. The first run after this change writes the finished submissions of the
  look-back window to the triage log once more, now with it (at most 50 lines a run); a reader takes the last line of
  a `sid`. Update the hub first: an older one drops lines that carry the block.
* **Remove.** The final results pass and the exit copy (`export/<stamp>/results/` with a
  `listing.jsonl` of key, size and sha256) are written first (`export_first`), then the containers are
  removed and the generated env files and the handoff key deleted. The data root and the secret
  store's values are kept.

## Pipeline: static (ghidra) and dynamic (cape) stages

AssemblyLine is the front of a holistic pipeline; two sibling modules are its stages. Each interface is
deliberately narrow and off by default.

### Dynamic stage: the CAPE backend (module `cape`)

`assemblyline_cape_backend` is empty by default: the CAPE service is **not installed** (it is not in the
auto-install list) and, if a copy exists, it is set **disabled**. Set it to point the stage at the
cape guest's REST API:

```yaml
assemblyline_cape_backend:
  url: http://cape.example.org        # the cape guest's REST API (APIv2), inside the contained zone; add :<port> when it is not port 80
  api_token_secret_name: secret:cape/api-token   # the secret store name of the API token
  windows_x64_images: [cape-win1]   # the 64-bit Windows analysis machines (each name also a tag of that machine in CAPE)
```

The service runs as many copies as machines are listed: a further copy would only wait for a machine until the
service's time limit gives its file up, while a file in the queue waits as long as it takes.
Without `windows_x64_images` the service accepts no machine (its allowed list is empty) and every
file comes back with "Requested Image Does Not Exist". A machine is picked when its **name** holds one of
the names (a tag does not count), and the service asks CAPE for that name as a tag; the cape module names and tags its
machine with `cape_analysis_domain`, so a new machine name must be set here too.
The service keeps an earlier CAPE report for the same file (submission parameter `ignore_cape_cache` of the service).

Then the module adds CAPE to the auto-install list (and queues it, when the appliance already has services), waits for the updater to install it, writes
`remote_host_details.hosts` (`ip`, `port`, `token`, `internet_connected: false`,
`inetsim_connected: false`) into the service's configuration in the datastore, and enables it. The
token is read by name and reaches the `ui` container only as an env file value (the configuration
script reads it there); it is never printed.

What the **cape guest must provide** (upstream's CAPE service documentation): CAPEv2's REST API (APIv2)
reachable from this guest, with `token_auth_enabled = yes` and the rate limits disabled in `api.conf`
(the service makes more than five requests a minute), and the analysis VM images the site wants listed
in the service's own settings. The calls the service makes are `GET /apiv2/cuckoo/status/`,
`/machines/list/`, `/tasks/search/sha256/<sha256>/`, `POST /tasks/create/file/`, polling
`/tasks/view/<id>/`, `GET /tasks/get/report/<id>/lite/zip/` and deleting the task.

**`https://` is refused.** The upstream CAPE service builds its URL as `http://<ip>:<port>/apiv2` and has
no TLS or CA setting, so a `verify_tls` or `ca` option cannot be honoured; the path between the two
guests is a contained-zone link the site secures (its firewall allows this guest to the cape guest's API
port and nothing else). A TLS-terminating proxy in front of the cape API is a site choice that does not
change this interface.

### Static stage: the ghidra handoff (module `ghidra`)

`assemblyline_ghidra_handoff` is empty by default (off). Set it to push selected files to the ghidra
guest's inbox:

```yaml
assemblyline_ghidra_handoff:
  host: ghidra.example.org
  user: inbox
  inbox_path: /            # relative to the key's forced directory (module ghidra's delivery account: rrsync -wo <inbox>)
  ssh_key_secret_name: secret:assemblyline/ghidra-handoff-key   # a dedicated key
  host_key: "ghidra.example.org ssh-ed25519 AAAA..."            # the guest's pinned host key
```

Contract (the ghidra side is built to match it):

* **Files** are named by their sha256 (`<sha256>`), and each has a sidecar `<sha256>.json`:
  `{"sid": ..., "sha256": ..., "submitted_utc": ..., "source": "assemblyline"}`.
* **Transport** is `rsync` over `ssh` with the dedicated key read by name from the secret store (written
  0600 on this guest, never printed) to `user@host:inbox_path`. The sidecar is pushed first and the file
  second (the file's arrival starts its analysis), both group-readable. The host key is pinned (no trust on first
  use). A file already sent is recorded (`handoff/sent.json`) and not sent again.
* **Which files go** is `assemblyline_ghidra_handoff_file_types` (AssemblyLine file types; default the
  Windows PE/DLL and Linux program and library types) and `assemblyline_ghidra_handoff_min_score` (default 500, so only
  files of a highly suspicious or worse submission; a conservative default), at most
  `assemblyline_ghidra_handoff_max_file_mb` (64) each. A timer runs it every 15 minutes.
* **Results come back** through the ghidra guest's own results directory. **Reading them back into
  AssemblyLine is deferred**; until then they sit beside the lab's other results.

## What the site must provide

* The guest (kind `vm`, marked `isolated: true`), its address, and `docker_engine` applied first.
* The secret store values: `assemblyline/admin-password`, `elastic-password`, `filestore-password` and
  `service-api-key` (16 or more of letters, digits and `. _ ~ -`, all different); for the backend the
  CAPE API token; for the handoff an OpenSSH private key.
* Docker address pools wide enough for the networks the scaler creates (upstream's
  [setup requirements](https://cybercentrecanada.github.io/assemblyline4_docs/installation/appliance/docker/)
  set `default-address-pools` in `/etc/docker/daemon.json`; this module does not edit the daemon).
* The network rules inside the contained zone: from this guest to the cape guest's API port and the
  ghidra guest's ssh port, and from whatever submits files to this guest's front. Nothing else.
* A signature and service **update-feed choice** (below), and the lab's decision about which analysis
  services beyond the default set to install.

## Egress

Install and upgrade only, declared optional: the pinned images (large), the updater's installation of the
configured services from Docker Hub's `stable` channel, and `rsync` and `openssh-client` when the handoff
is on. **At run time the appliance opens nothing by default** except the configured CAPE backend and
handoff target, which the site's contained-zone rules allow. Upstream's sample configuration also lists a
MalwareBazaar file source and several services pull signature feeds (Yara, Suricata and others); this
module enables **none** of them. Whether any signature or service update feed is allowed, from where and
how often, is a site choice, made by granting the internet egress for the window and adding the service.

The platform's generated egress policy does **not** filter containers on a compose bridge network (`hnx
modules check` warns that internet egress for this role "is NOT enforced", docs/modules/apply.md). So the
containment of this guest, including the analysis services' containers the scaler starts, rests on the
site's network rules for the contained zone, not on the module's egress declaration.

### Updates through a proxy

A guest with no internet can take its images, the YARA rules and the services' version names through a forward proxy
(module `update-relay`) while the site holds an update window open. The engine's own proxy is the engine's setting; for the
updater and the services' update containers set `assemblyline_update_proxy` to the proxy's `http://<address>:<port>`. The names they need beyond the
image registries are `hub.docker.com` (version names) and `github.com` (YARA rules). Without the rules the YARA service reports an
error on every submission. The Badlist service also asks several public feeds; a proxy that refuses them costs only those lists. One
service tries to send telemetry to its vendor: leave that name refused.

While the window is closed a restart is slow: the scaler asks the registry for every service image it already has, and each try
waits for its timeout. Submissions queue and complete once the services are up (about 10 minutes with the ten default services).

Docker makes one network per analysis service. Set `docker_engine_address_pools` (role `docker_engine`) so they never take a range
the site uses.

## Elasticsearch 8.10, accepted until 2027-03-31

Elasticsearch 8.10 is past its end of support (2025-04-15). It is kept because upstream pins it: read
2026-12-27, the latest stable release, [4.8.0.stable4](https://github.com/CybercentreCanada/assemblyline/releases/tag/v4.8.0.stable4),
and the compose appliance it is run with
([`common/elasticsearch.yaml`](https://github.com/CybercentreCanada/assemblyline-docker-compose/blob/master/common/elasticsearch.yaml),
`.env`) use `elasticsearch:8.10.2`. The datastore publishes no port and asks for a password: it answers
only inside its compose network, which the service registration containers also join. The end-of-life
check warns until that day and fails after it
([table](../core-recovery/data/end-of-life.yml)); read upstream again before then.

## Deviations from upstream's compose, on purpose

* One project network instead of an `internal` core network plus an external one (compose_app declares one).
  Containment is the isolated guest and the site's rules, not the network split.
* `scaler` and `updater` run from the pinned core image (no local build) as root with the docker socket,
  because starting and updating service containers needs it (it is root-equivalent on the guest, which is
  why the guest is isolated); upstream also sets `privileged`, which this module does **not**
  (`PYTHONUSERBASE` replaces the one symlink its build adds). The compose_app flags
  (`compose_app_allow_root`, `compose_app_allow_docker_socket`) are set by the role and nowhere else.
* The scaler's service-configuration volume is a local docker volume bound to the data root, created by the
  role, because compose_app declares no named volumes.
* Metrics, kibana, the archive and the optional MCP front (upstream's `full`, `archive` and `mcp` profiles)
  are off; nothing is logged beyond the containers' own logs.

## What is deferred

First run on a contained guest: 2026-12-17 (18 containers healthy under `cap_drop: ALL`, the ten default services
installed, a harmless test PDF scored by PDFId with the guest closed again). Still open:

* The CAPE half of the configuration script (`files/hnx-al-configure.py`) is not exercised.
* Individual **service images float** on upstream's `stable` channel (the updater installs by channel); only
  the core and store images are pinned by digest. Pinning each service is deferred.
* **Backup of the datastore.** Only the results summaries are exported and restorable; a consistent
  datastore and filestore backup (an Elasticsearch snapshot and a bucket copy) and a restore hook are
  deferred, so the data root is named for the guest's backup but a live copy of it is not a claimed recovery.
* Reading the ghidra results back into AssemblyLine, a lake table for the results summaries, and the
  `cape` module's own side (the VM images and routing) are other work.
* Metrics and kibana; per-service tuning (`min_instances`, classification, safelists); users beyond the first.
* The footprint's disk is a choice, not upstream's number; size it from the volume of files expected.

## Time to stop

`elasticsearch` has 120 s and `redis` 60 s to stop (`stop_grace_period`); the runtime's own 10 s can kill a service
that is still writing out. A platform installed before this has containers that are still killed after 10 s, and the
converge that recreates them (once) stops them with that old value. Before that one converge, on the guest, in
`assemblyline_dir`: `sudo docker compose stop --timeout 120`. The converge starts the services again.
