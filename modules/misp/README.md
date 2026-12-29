

https://github.com/user-attachments/assets/2d4a39f2-ec61-4fc2-bdf2-40872171e5f1

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `misp`: the threat-intel provider

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that fills
the `threat-intel` slot with [MISP](https://www.misp-project.org), a threat-intelligence platform:
events, attributes, objects, galaxies and feeds, read back by programs through its REST API. It is
a **service, not a machine**: the guest is the site's guest file and the site's selection places the
module's one host role (`server`) on it. Nothing here names a real host, address, account or
domain; those live in the private overlay.

| | |
|---|---|
| Slot | `threat-intel` 1.0 ([contract](../../docs/capabilities/threat-intel.md)), read-only, stateful; the instance moves as an object-tree, indicators export as STIX 2.1 |
| Product | MISP v2.5.54 with its modules service v3.1.10, MariaDB 10.11.19, Valkey 7.2.14: five images (the web server is its own, at the application's version), each pinned by tag **and** digest (`role:misp/misp_*_image` in `tools/pin_freshness.py`) |
| Host role | `server`: kind `vm`, baseline `base`, footprint 4 vCPU, 28 GiB, 120 GB |
| Role | `misp` (role interface v1), a wrapper of the core `compose_app` |
| Secrets | `secret:misp/{admin-password, admin-api-key, mysql-password, mysql-root-password, redis-password, encryption-key, gpg-passphrase}`; every consumer's key is a reference the site names (below) |
| Egress | the internet: the feeds' own sites. **Every feed is untrusted input** |
| Public route | **none** in the row. The platform serves HTTPS on its own port with a certificate from the lab's internal CA (`misp_tls_cert_ref`, `misp_tls_key_ref`, the default for any site; a self-signed one the role makes is the fallback); a site that fronts it adds the route and the grant itself |

The modules service, database and cache pins are the versions of the instance this module carries
over, on purpose: a database dump loads into the same engine. The application is newer (a security
release): it migrates the dump's schema forward when it first starts, and never backwards (the
upgrade hook refuses an older target).

## What the role does

`roles/misp` renders one `compose_app` project of five services, wired as upstream's `docker-compose.yml` wires them
(misp-docker commit `eb289ffa3b14d3a4d523ce5c79205b504cea7703`, which built the pinned v2.5.54 images):

- `misp-nginx`, the web server, published on `misp_bind:misp_port` (the guest's own address, never
  all interfaces) and nowhere else. It runs as uid 101 with no capability, serves the static files
  from its own image and passes PHP to the application over FastCGI. The image is upstream's own build,
  also beside an own `misp-core` image (except in an own pair, see "A version without upstream
  images"): `docker run --rm --entrypoint nginx <pin> -v` says which nginx
  it brings;
- `misp-core`, the application (PHP-FPM on port 9002 and the supervisor that runs its background
  workers), as uid 33, group 0 (no published port);
- `misp-modules`, the enrichment and import/export modules service (no published port);
- `db`, MariaDB with the buffer pool (`misp_innodb_buffer_pool_size`) and packet size a 40 million
  row attribute table needs (no published port);
- `redis`, the Valkey cache with a password, no snapshots (no published port).

Before a start the role does what upstream's `misp-core-init` does: in a throwaway container of the
application's image, without a network, it gives `configs/`, `logs/`, `files/` and `gnupg/` to
`33:0` (every file, where upstream looks only at the top directory; the application and its web server
are stopped first if anything has to change). Only the owner changes, not the modes. `ssl/` is `root:101` mode 0750, the key `root:101` mode 0640: never
readable by everyone, and not by the application at all.

Every container drops all capabilities but the few its entrypoint needs, runs `no-new-privileges`,
carries a memory limit and joins the role's slice (`cgroup_parent`), whose **CPU quota and memory
limit are the module's footprint**. That slice is the control for LL-504 (a runaway query on the
attribute table pinned the database at 100 % of a core for hours and starved the whole guest):
whatever the database or a consumer does, the project cannot take more than the footprint. Data
lives under `misp_data_root` (`/var/lib/hnx-modules/misp`): `mysql/`, `cache/`, `configs/`,
`logs/`, `files/` (attachments, taxonomies, galaxies), `gnupg/`, `ssl/` and `export/`.

**Secrets** reach the containers only through compose_app's 0600 env files; the compose file and
`docker inspect` hold none. Each is read by `lookup('hnx_secret', ...)` under `no_log`, and a
reference with no value is **named** and refused before anything is rendered.

The database may take 600 s to stop (`stop_grace_period`). A platform installed before this still has a
container that is killed after 10 s, and the converge that recreates it stops it with that old value. Before
that one converge, on the guest, in `misp_dir`: `docker compose stop misp-core`, then
`docker compose stop --timeout 600 db`.

### The workers (LL-386)

The image ships every job-processing program (default, prio, email, cache, update) with
`autostart=false`, so that the cache's permissions can be fixed first, and nothing in the image
ever starts them. With only the scheduler running, feed jobs queue forever at "Starting..." while
every container reports healthy: nine days of silently stale feeds on the old instance. The role
starts `misp-workers:*` after every start (main, the end of an export, the end of an import) and
**health fails unless at least five workers are `RUNNING`**.

### The first start (found against the real image)

Four things the image does that a role has to know, each met by running the pinned images:

- **Ready late.** PHP-FPM listens only after the entrypoint has set up the schema and the settings,
  and prints `MISP | Starting PHP FPM` just before; the first account can still be a moment away. The
  role waits for the heartbeat through the web server, for the database to hold its first account and
  for that line **of this start** (logs since the container's own start time, so an earlier start's
  line is never counted), before it touches an API key.
- **The first account has a public default password.** The application makes it with a password
  anyone can look up, and keeps it until something sets another. The role does, after the start; on
  a first install (a database with no users table) it renders the web server **with no published
  port** until the account takes the secret's password, then publishes it (only the web server's
  container is made anew). A marker in the data root (`admin-password.pending`) keeps the port held
  when such a run stops half way. The guest itself and the project's other containers can reach the
  web server's own address in that time.
- **A start can leave the chain broken.** Against the real v2.5.44 image a first start left PHP with
  a stale table list (every API call an internal error), and a web server that outlives the
  application's container can keep its old address (502). The role asks the API with the
  administrator's key and **restarts once** what is at fault (the application for a 500, the web
  server for a 502); a start that is already good is left alone, and one that still does not answer
  fails the run. A dry run restarts nothing.
- **The application's directories belong to its user.** The role creates them and gives them to
  `33:0` (above) without changing their modes; holding them to root would lock the application out of
  its own configuration.

The supervisor's control socket needs the credentials the image's entrypoint sets for it; an exec
does not inherit them, so the role passes the image's own fixed defaults (local to the container,
not a secret of the lab's).

### The administrator's password and key

The image's entrypoint passes `ADMIN_PASSWORD` and `ADMIN_KEY` as command arguments at every start,
and a host that logs commands keeps them. So **neither is in the container's environment**; the role
sets both after the start:

- the password (`secret:misp/admin-password`): the role asks whether the account's stored hash is
  that password's and only when it is not runs `cake user change_pw`; the address and the password
  go to a PHP wrapper on standard input;
- the key: below.

A restart of the container leaves both as they are. A run of the role (and an import) puts the
secret's value back when someone changed the password or the key by hand. Rotating either is
changing the secret and running again; the old password or key is then refused.

The cache password, the encryption key, the GnuPG passphrase and the database password also reach the
application's start. The upstream image passes them as command arguments at every start; the module's
own image ("Own image with a newer PHP") does not. The cache and database health checks and the cache
server's start take their passwords from the environment or standard input.

Values: the administrator's API key is 40 of `A-Z a-z 0-9` (as the application makes it). Each password, the GnuPG passphrase and the encryption key are 16 to 128 of `A-Z a-z 0-9 . _ ~ -`; the administrator's password, the cache password, the GnuPG passphrase and the encryption key may not begin with `-`, and the encryption key should be at least 32 (the application's own rule, which its start does not check).

### API keys (consumers)

The application keeps only a hash of an API key, so a key can never be read back; the role
therefore **sets** keys from secrets and **asks the API** whether each is already accepted:

- the administrator's key is `secret:misp/admin-api-key` (40 alphanumeric characters);
- every other reader is an entry of `misp_consumers`, a mapping of `email` (an existing account:
  in the imported database, or created in the UI) and `key_ref` (a `secret:` reference the site
  names, 40 alphanumeric characters, distinct from every other credential):

  ```yaml
  misp_consumers:
    - email: enrich@example.internal
      key_ref: secret:<ns>/misp-enrich-key
  ```

For each account the role calls `/users/view/me` with the key from **inside the web server's
container against its own loopback**; only when that is not accepted does it run
`cake user change_authkey`, with the address and key in the environment of that one command (a PHP wrapper builds the
console's arguments from the environment, so the key is in no process's argv). Every API call
reads the key from curl's config on standard input (`curl -K -`), never from its arguments. A
second run is `changed=0`. Nothing about a key crosses the network and no certificate has to be
trusted. Rotating a key is changing the secret and running again.

### Warning lists

The application ships its warning lists (known public resolvers, popular domains and so on) and has
all of them switched off. `misp_warninglists_enabled` is a list of exact list names. When it is not
empty, the role makes those lists on and **every other list off**, also one a person switched on in
the UI. When it is empty (the default) the role does not touch the lists, so emptying it switches
nothing off. A name the platform does not have fails the run.

```yaml
misp_warninglists_enabled:
  - <exact name from the platform's Warninglists page>
```

A list that is on also shows a warning on matching values in the platform's own pages. The
[retro job](../../docs/retro.md) does not search a value on a list of the category `false_positive`.

## The `threat-intel` contract

The adapter (`homelabnext.conform.adapters.threat_intel:make`) looks up an indicator, lists what
changed since a mark and exports STIX 2.1. It only reads. It was built from the product's public API
documentation and run against a real MISP 2.5.54 (2026-12-29: the images above, throwaway
containers on a network without a way out); its tests use a stand-in made to behave as that one did:

    hnx conform run threat-intel --strict --target modules/misp/conformance/target.yml

What the account that reads needs, as the real instance showed:

- **A role with `perm_sync`.** Without it the search returns no soft-deleted attribute and says
  nothing of it, so the adapter refuses to walk for such an account. Make a role of permission
  "read only" with "sync actions" on: it cannot add an event, an attribute or a sighting.
- **The organisation that owns the events**, when a source is declared looser than `red`. Under the
  default `Plugin.Sightings_policy` an account of another organisation is shown the records without
  their sightings. It also sees only what an event's distribution lets it see.
- No `restsearch_limit_result` below 1001 on the role: the walk refuses it.

An address of mail is stored in lower case and looked up without regard to case. A domain with a
sharp s, a final sigma or a zero-width joiner is refused by `lookup`: ask in its `xn--` form.

What a mark cannot cover: a record that arrives with an old time (feeds and synchronisation keep the
source's), a tag or sighting added without changing the attribute, and a record removed for good.
The indicator job walks from the start again every `misp_indicators_full_walk_days` days, which finds
the first two; removal is not seen. An attribute changed to a type this adapter does not read keeps
its last row. More than `misp_indicators_max_second` records with one time fail the walk until the
number is raised.

## Indicators in the lake

Off by default (`misp_indicators_enabled: true` turns it on). An hourly timer appends each new
state of each indicator to `threat_intel.indicators`, a table this module owns. A row is never
updated: **of the rows of an `indicator_id`, the one with the highest `seq` is its state**,
`deleted` rows included. `changed_at` is the platform's time and does not order rows. The job reads
the latest row before it writes, so a state read twice is stored once and a state that returns is a
new row. The mark is saved after the commit, so a failed run reads the same page again.

Each run stores the changes first and gives the pages left to the walk from the start, so a long
walk does not hold new indicators back.

It needs the role `hnx_runtime` on the guest, and these from the site:

- `misp_indicators_intel_url` (https), `misp_indicators_lake_domain`,
  `misp_indicators_lake_warehouse`, and `misp_indicators_ca_ref` / `misp_indicators_lake_ca_ref`
  for a private CA;
- the key of an account of its own, a "read only" role with `perm_sync` (above), as the secret
  `misp/indicator-key`;
- as the secret `misp/lake-password`, a lake login that may create, read and insert in the namespace
  `threat_intel` and nothing else;
- network access from the guest to the platform, the lake query service and the catalog.

Every row is labelled `red` unless the site declares another `misp_indicators_declared_tlp`. A
looser tag on a record counts only with `misp_indicators_honour_item_labels: true`, a person's
decision. A record with a sighting is always `red`.

A refused mark stops the job (exit 1): run the script once with `--from-start`.

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (also the module's preflight) | the container engine, `zstd`, `openssl`, the settings, and every credential in its form: each password and the encryption key 16 to 128 of `A-Z a-z 0-9 . _ ~ -`, each API key exactly 40 of `A-Z a-z 0-9`, all distinct; a reference with no value is **named** |
| `health` | every container running and healthy; the published port accepts a connection; the sign-in page answers 200; a call with **no key** and a call with a **key that is no account's** are refused (401/403: the platform is private); every account's own key is accepted and the version the API reports **is the pinned one**; at least five workers RUNNING; the database holds at least `misp_expected_min_counts`. Read-only |
| `export` | the application and its web server **stopped** for the dump (the counts are then the dump's own), `mariadb-dump --single-transaction` of every table but `audit_logs`, compressed with zstd into `export/.new/`; the dump must decompress whole and end with the dump's completion line; `manifest.json` (format `misp-export-1`, version, tables, counts, the dump's size and sha256) and `listing.jsonl`; renamed to `export/latest` only when whole (the previous copy is kept on failure); the application is started again, and its workers, whatever happened |
| `backup` | the backup manifest naming the data root (and so the last export) |
| `restore` | see "Importing the old instance" |
| `feeds_resync` | queues `fetchFromAllFeeds` and `cacheFeeds/all` through the API as the administrator; the platform's workers do the fetching |
| `upgrade` | refuses a target not pinned by tag and digest, of another repository, or **older than the running version** (for the application, its web server and the modules service; the application from v2.5.53 on, the web server at its version), then records the bump; the playbook exports first, unless the application on disk already is the target (the same command again, or a new image of the web server or the modules service only: neither touches the database) |

`export` stops the application for the length of the dump (minutes for a database of this size) and
reports `changed` on every run.

### Why the audit log is excluded

`audit_logs` is the platform's record of its own changes: 25.7 GB, 92.7 million rows on the old
instance, own-system telemetry rather than intelligence (decision D-12 of the decommission plan).
The dump excludes the table entirely (`--ignore-table`); on an import the freshly built, empty
table stays. The manifest says so (`excluded_tables`).

## Who changed what: the audit-log export

Off by default (`misp_audit_export_enabled: true` turns it on). A systemd timer (every ten minutes,
`misp_audit_export_oncalendar`) runs `hnx-misp-audit-export`, which reads the platform's `audit_logs`
table **read-only** (a SELECT in a read-only, time-bounded session, as the database container's own
account: nothing secret is on the host or a command line) and appends each new row as one JSON line to
`misp_audit_export_output` (`/var/log/hnx-misp-audit/audit.json`, mode 0640, group
`misp_audit_export_group`: set it to the SIEM agent's group, and point the agent's file collector at it).

- **Lines** are flat: `hnx_source: misp-audit`, `misp_id`, `misp_created` (RFC 3339 UTC), `misp_user_id`,
  `misp_org_id`, `misp_authkey_id`, `misp_ip`, `misp_request_type`, `misp_request_id`, `misp_action`,
  `misp_model`, `misp_model_id`, `misp_model_title`, `misp_event_id`, `misp_change_present`. The `change`
  column (it can hold an API key change) is **never selected**, only whether it is present.
- **Bulk noise.** Over 99 % of the rows are feed imports. Pairs in `misp_audit_export_bulk`
  (`ACTION:MODEL`, or `ACTION:MODEL:UID,UID` for those users only) are not written row by row: one
  summary line per run, action, model and user carries `misp_summary: true`, `misp_count`, `misp_first_id`
  and `misp_last_id`. The default list is the three imports (`add` of attributes, galaxy clusters and
  their relations) and `soft_delete:Attribute:0`, the deletion by user 0, the platform's own system
  user; a person's deletion has a real user id and is always written whole.
- **First run** starts at the table's current end (`misp_audit_export_backfill: true` starts at its first
  row). The state (the last id, root-only) is replaced atomically **after** the lines are fsynced, so a
  crash can repeat lines, never lose them; a consumer keys on `misp_id`.
- **Bounded.** `misp_audit_export_batch_rows` rows per query, `misp_audit_export_max_rows` per run; when
  more remain the run says so and the next one continues. A row is carried as hex, one per line, because
  the client's batch mode escapes JSON twice, `--raw` breaks on newlines in a field and `JSON_ARRAYAGG` is
  cut at 1 MiB.
- **A reset table** (its highest id is below the state, or a different row sits at the state's id, as
  after an import, which leaves an empty one) fails the run once, loudly, and restarts from the first
  row: lines may repeat, none are skipped. A table reset and refilled past the old id between two runs
  looks like a continuation and is not caught.
- **Rotation** is by rename (weekly, or at `misp_audit_export_logrotate_max_size`, eight kept); the
  exporter reopens the file on every run, so a tailing agent follows the rename and never re-reads.
- **Metrics** (`hnx_misp_audit_export_{last_success_timestamp_seconds,last_id,ids_remaining,rows_last_run}`)
  go to `misp_audit_export_textfile_dir` (empty: none); the run is also in the shared last-run record.

## Own image with a newer PHP

The upstream image is built once per release and keeps the Debian packages of that day: its PHP
(8.4.28 in v2.5.54) is older than the fix for CVE-2026-109618. `image/Dockerfile` builds the same
upstream image (same reference and digest) with every installed Debian package upgraded and its start
scripts patched so that no password or key is a command argument (below; both as root, the image still
runs as uid 33). The application and its own libraries, user, entrypoint, command and ports are the
upstream's. The web server's image has no PHP and is used as upstream ships it. Using the own image is
optional; with the upstream pin those values are still passed as arguments.

**Build** (a checkout of this repository, on a machine with the network and the containerd image store):

```bash
docker build --no-cache --provenance=false --sbom=false -t localhost/hnx-misp-core:v2.5.54-php8.4.29-r1 modules/misp/image
docker run --rm --network none --entrypoint php localhost/hnx-misp-core:v2.5.54-php8.4.29-r1 -v
docker image inspect --format '{{.Id}}' localhost/hnx-misp-core:v2.5.54-php8.4.29-r1      # sha256:<digest>, the pin
docker save -o hnx-misp-core-v2.5.54-php8.4.29-r1.tar localhost/hnx-misp-core:v2.5.54-php8.4.29-r1
sha256sum hnx-misp-core-v2.5.54-php8.4.29-r1.tar
```

The build stops if the archive still offers an installed package something after the upgrade, or if
PHP or Brotli end up below the `ARG` versions in the Dockerfile. `--no-cache` matters: a
cached layer keeps the packages of the earlier build. The tag names the PHP that `php -v` prints, and
ends in `-r<N>`: count `N` up with every change to `image/`, so one tag never names two contents.
A rebuild does not give the same digest; the pin is the one you built and saved. Save a rebuild under
a new archive name (add the date) and keep the old archive: going back needs it.

Nothing rebuilds this image by itself. When a scan reports a fixed Debian package in it, build it
again; for a fix that must be there, raise its `ARG` first.

**Pin** (copy the archive to the guest first):

```yaml
misp_core_image: localhost/hnx-misp-core:v2.5.54-php8.4.29-r1@sha256:<digest>
misp_core_image_archive: /var/lib/hnx-images/hnx-misp-core-v2.5.54-php8.4.29-r1.tar
misp_core_image_archive_sha256: <sha256>
```

The role takes the `<version>-php<php version>[-r<N>]` tag only from `misp_core_build_repositories`. It loads the
archive when the daemon lacks the digest, after checking the sha256.

### A version without upstream images

Upstream does not publish container images of every release. `image/docker-bake.hcl` builds the two
images of such a version (v2.5.57 as committed) on the layout this role runs:

- **the application**: upstream's own recipe (misp-docker at the commit that built the pinned images)
  given the newer tag, then the package upgrade and the patches above. The build stops when the
  checkout is not the commit named beside the tag;
- **the web server** (`image/Dockerfile.web`): the static files of that application image, the start
  scripts and configuration of upstream's pinned web server image, on nginx 1.31.11 (upstream's
  v2.5.54 image brings 1.31.10, which six published nginx advisories concern).

```bash
docker buildx create --name misp-build --driver docker-container
(cd modules/misp/image && docker buildx bake --builder misp-build --no-cache --provenance=false --sbom=false \
  --set core.output=type=docker,dest=<directory>/core.tar --set web.output=type=docker,dest=<directory>/web.tar)
docker buildx rm misp-build
```

The builder needs about 6 GB while it works and is removed with everything it fetched. Fixed are the
recipe's commit, the base images and the application's commit. The Debian packages, PHP extensions and
libraries and Python packages are what upstream's version ranges give on the day of the build, as in
upstream's own images: a rebuild is another image, and the digest you pin is the one you tried. Pin both, each
with its archive; the digest is the one `docker load` and `docker image inspect --format '{{.Id}}'` show:

```yaml
misp_core_image: localhost/hnx-misp-core:v2.5.57-php8.4.29-r1@sha256:<digest>
misp_core_image_archive: /var/lib/hnx-images/hnx-misp-core-v2.5.57-php8.4.29-r1.tar
misp_core_image_archive_sha256: <sha256>
misp_nginx_image: localhost/hnx-misp-nginx:v2.5.57-nginx1.31.11-r1@sha256:<digest>
misp_nginx_image_archive: /var/lib/hnx-images/hnx-misp-nginx-v2.5.57-nginx1.31.11-r1.tar
misp_nginx_image_archive_sha256: <sha256>
```

The role takes a `<version>-nginx<nginx version>[-r<N>]` tag only from `misp_nginx_build_repositories`, and
only with an application of the same version. To move to another version change `MISP_TAG` and
`MISP_COMMIT` together, and read upstream's changes to its recipe and to `requirements.txt` first.
When upstream publishes images of that version or a later one, pin those again.

**What the patch changes** (`image/keep_secrets_off_argv.py`): the start passes the cache password, the
encryption key, the GnuPG passphrase, a proxy password and the like to the settings console on
standard input (`image/set_setting.php`), gives the database client its password in `MYSQL_PWD`, writes
the two passwords into their config files with a `sed` script read from standard input, and stops
when no cache password is given instead of using the upstream's published default. Each patch names
the upstream text and how often it must be there: after an upstream change the build fails and names
what moved.

**Roll out:** converge the module as usual (or run the upgrade playbook with the reference as its
target). Before it writes the new pin the role compares `php -v` in the application's container with
`php -v` of the pinned image and refuses an older one, also with `misp_start=false`, since a later
start uses what was written. This refuses a converge on the upstream pin when PHP was upgraded by
hand inside the container, since recreating it would undo that. A first install has no container and
nothing to compare. A stopped container is judged by the PHP of the image it was created
from, unless `docker diff` shows PHP's files changed inside it (an upgrade by hand). Then, and for a
container whose PHP cannot be read (restarting), nothing is guessed: the role refuses the upstream
pin and says which state it is in (`-e misp_allow_older_php=true` goes on). It lets the lab's own image replace it and says the PHP could not be read, so a PHP upgraded
inside that container beyond the image's would be lost.

**Go back:** pin the previous reference and converge. If its PHP is older (the upstream image), the
role refuses; `-e misp_allow_older_php=true` for that one run accepts it, and brings the old PHP's
holes back with it.

## Upgrading to v2.5.54 from the one-container layout (v2.5.44)

Upstream split the application from its web server in v2.5.53. An existing install upgrades in place:

```bash
ANSIBLE_ROLES_PATH=modules/misp/roles:ansible/roles \
ansible-playbook -i <inventory> modules/misp/playbooks/upgrade.yml \
  -e misp_target_core_image=<the role's default misp_core_image, or the lab's own> \
  -e misp_target_nginx_image=<the role's default misp_nginx_image, or the own pair's; the same version> \
  -e misp_target_modules_image=<the role's default misp_modules_image, or the current pin>
```

Run it in the repository's folder; from elsewhere give the paths in full, otherwise the role `misp` is not found.
Give only the targets: the current pins come from the inventory, and a pin given with `-e` as well is
refused. A run that does not go through the rendered `modules.yml` also needs
`-e hnx_module_slice=<the role's slice>` when the containers run in one (it stops and says so). `--check`
shows which files would change; it pulls no image, takes no export, stops nothing, and leaves the owner
step out (looking at the owners needs the new image).

**Before it:** free disk for two more compressed dumps, the images, and the migration's own working
space in the database. A site with its own image builds and copies the new one first, sets
`misp_core_image_archive` and `misp_core_image_archive_sha256` to it, and gives its reference as the
core target; with an own pair the same for the web server (`misp_nginx_image_archive`,
`misp_nginx_image_archive_sha256`). An own image that the guest lacks and no archive brings stops the
run before anything is recorded or stopped.

It pulls the target images (nothing is stopped if that fails), exports the database from the running
old version, keeps that copy as `export/pre-upgrade-2.5.44-<time>/`, stops the application, gives its
files (written as `www-data` and root) to `33:0`, keeps the certificate pair in `ssl/`, makes it
readable to the web server's group and starts the new project; the application migrates the schema.

**Right after it,** move the site's own pins (`misp_core_image`, `misp_nginx_image` with an own pair,
and the archive settings) to what was upgraded to, before any later converge: the role refuses a version older than v2.5.53.

**Downtime.** The application is away while the dump is written, and again from the ownership step
until it has started. v2.5.44 and v2.5.54 share one database schema version (159): the big tables
(attributes, objects, correlations) are not rewritten. Ten small migrations run from a list of their
own (v2.5.57 adds one, which moves old STIX galaxies into the present ones). They rebuild small tables (`tags`, `taxii_servers`, `roles` and the like), merge tags whose names
differ only in upper and lower case, and turn the allowedlist, the old templates and the event
discussions into their successors, whose old tables are dropped. On a test instance with a few events
the whole playbook took about four minutes: away for some ten seconds for the dump, and for two and a
half minutes for the new start, most of it the application's own update of galaxies and warninglists.
The dump of a large database takes as long as it takes: the last run of the `export` hook shows it.
`up` gives the application four hours to become healthy (more when `misp_ready_timeout` is larger),
for a later version that does migrate large tables.

**If it fails,** run the same command again. Once the compose file names the target image (or a newer
version) the playbook takes **no** export (a half-migrated database must not replace the way back),
names the newest pre-upgrade copy, or says that there is none, and converges; an application that is
still migrating is left running. It stops instead when the container is older than the compose file
(written and never started) and there is no pre-upgrade copy of the container's version. Watch it with
`docker compose -f <misp_dir>/docker-compose.yml logs -f misp-core`.

**Disk, and who deletes.** The pre-upgrade copy shares its blocks with `export/latest` until the next
export, then holds one compressed dump of its own. No run of the role removes it: the operator does,
once the new version has been accepted.

**The way back.** The migrated schema cannot go back. The old version does start on the migrated
database and its `health` passes, but its searches fail (the `allowedlist` table is gone), so that is
no way back. It is a fresh install of the old version from the export the upgrade took, and everything
written since is lost:

1. keep `export/pre-upgrade-2.5.44-<time>/` (dump, `manifest.json`, `listing.jsonl`) and the data root;
2. `docker compose -f <misp_dir>/docker-compose.yml down`, then move the data root aside (keep it);
3. with this repository at the last commit before the split (module version 2.5.44) and the old pin,
   install into an empty data root, with the **same encryption key** secret;
4. run its `restore` hook with that dump, its sha256 and the manifest's counts. Attachments:
   `(cd <old data root> && tar -cf <file> files/[0-9]*)` as `misp_restore_files_tar`.

The audit log is not in the export (it stays in the data root moved aside), and the GnuPG key is new
unless `gnupg/` is copied over.

## Importing the old instance

The source is a zstd `mysqldump` of the `misp` database without `audit_logs` (the form `export`
writes, and the form the old lab's archive holds), plus, optionally, the old instance's `files`
tarball for the attachments. The platform is **imported into**, never merged: the hook refuses a
database that already holds events, attributes or objects.

1. **Secrets first.** Set every secret the manifest lists (the `misp` namespace) in the secret store. Carry over, from the
   old instance, the **encryption key** (`Security.encryption_key` in its `config.php`, the
   `ENCRYPTION_KEY` of its `.env`: stored credentials cannot be read without it), the **administrator's
   API key** (so no consumer changes), and the administrator's email and the organisation name
   (`misp_admin_email`, `misp_admin_org`, which must be the dump's own). Everything else may be new.
2. **Deploy empty.** Run the install playbook (or the apply path) with `misp_expected_min_counts`
   unset. The first start builds the schema and starts the workers; `health` passes.
3. **Stage the dump** on the guest, state its sha256 and the **source's counts** (take them on the
   old instance beforehand, read-only, e.g. `SELECT COUNT(*) FROM events` for each):

   ```yaml
   misp_restore_dump: /var/lib/hnx-modules/misp/import/misp-excl-audit_logs.sql.zst
   misp_restore_sha256: <sha256 of that file>
   misp_restore_counts: {events: <n>, attributes: <n>, objects: <n>, galaxy_clusters: <n>, feeds: <n>, users: <n>}
   # optional, the attachments (only the numeric event directories are extracted):
   misp_restore_files_tar: /var/lib/hnx-modules/misp/import/files-configs.tar
   misp_restore_files_sha256: <sha256 of that file>
   ```

4. **Run the `restore` hook** (`tasks_from: restore`). It checks, **before writing anything**, that
   the dump is the pinned file (a regular file, not a link, the stated sha256), that it decompresses
   whole and ends with the dump's completion line, and that the stated counts are present for
   events, attributes, objects, galaxy clusters and feeds with events and attributes above zero (an
   import that expects nothing proves nothing). It then refuses a database that holds data,
   **stops the application**, loads the dump (hours: asynchronous, `misp_import_timeout`), and reads
   the counts **before the application starts again**; every one must **equal** the source's. A
   mismatch fails the run with the application still stopped: a platform started on half a database
   would begin fetching feeds into it. Only then are the attachments extracted (a listed, checked
   subset: no link, no device, no `..`, regular files and directories under `files/<digits>/`; never
   configuration), the application started, the workers started and every account's key set. A dump of
   an older version is migrated on that start: the load removes the fresh database's own record of
   the migrations done (`schema_migrations`), which would say that nothing is left to do.
5. **Set `misp_expected_min_counts`** to the source's counts, so `health` and `export` hold the
   database to them from now on, and run `health`.
6. **Resync the feeds** (`tasks_from: feeds_resync`): the dump holds the feed definitions; the jobs
   fetch what has changed since. Feeds that roll (an abuse feed ages entries out upstream) are why
   the import, not a fresh fetch, is the way to keep their history. Watch the newest event's age
   afterwards (a feed that fetches nothing is a different fault from a worker that does not run).
7. **Compare what the dump does not carry**: server settings changed in the old instance's UI
   live in its `config.php` (not imported, by design: the new platform is configured from the
   role). Diff the old `configs/config.php` against the new one and carry deliberate settings over
   by hand; do not copy the file (it holds the old database password and salts).

### What the dump does not carry, and the cost of that

The old instance's Redis state (queued jobs, sessions: nothing to keep), its `audit_logs`, its
GnuPG key ring (a new key is made from `misp-gpg-passphrase`) and its TLS certificate (a rebuild
makes a new self-signed one unless the internal-CA pair below is given). A user's sessions end; an API key does not, because auth keys are rows.

## Consumers to repoint

After the import and a green `health`, point every program that talked to the old instance at the
new platform's address and keep its key. The key does not change (step 1), so this is the **URL
alone**:

| Consumer | What to change |
|---|---|
| The CTI pipeline's **enrichment** (the `cti-agent` enrich stage) | its MISP base URL setting; its key is the same. Verify with one enrichment run that returns a match for an indicator the dump holds |
| The **Cortex ingest** that pushes MISP indicators to the graph store (the `misp-cortex-ingest` job) | its MISP base URL; its state (watermarks) is the job's, not the platform's, so a cold start walks the whole attribute table: **keep the job's keyset checkpointing** and run it only against the capped slice (LL-504: deep `OFFSET` paging of an unbounded attribute table pins the database for hours) |
| The platform's other readers (the incident-response platform's MISP module, dashboards) | the same URL |

**TLS.** Give the platform a certificate from the lab's internal CA: `misp_tls_cert_ref` and
`misp_tls_key_ref` (secrets `secret:misp/tls-cert`, `secret:misp/tls-key`, PEM) are written to
`ssl/cert.pem` and `ssl/key.pem` and the web server is restarted when they change (their content,
group or mode), so consumers
trust the CA and never a pinned self-signed certificate, which no dump carries and which is new
after every rebuild. Without the pair the role keeps the one in `ssl/` or makes one (consumers that
verify TLS must then pin it from `ssl/`, or go through the lab's edge proxy, which terminates TLS
itself). Then stop the old instance (the decommission plan's retire step: a clean shutdown
and a seven-day soak, never a delete).

A site that renews the pair itself, not through the two references, writes `ssl/cert.pem` as
`root:101` mode 0644 and `ssl/key.pem` as `root:101` mode 0640 (never world-readable), then restarts
`misp-nginx` (`docker compose -f <misp_dir>/docker-compose.yml restart misp-nginx`), not `misp-core`.

## Overlay needs

- a guest (the slot's `server` role placed on it) with `docker_engine`, `zstd` and `openssl`;
- the selection `slots.threat-intel: [{provider: misp, instance: <id>, placement: {server: <host>}}]`
  with an egress grant `egress.misp.server: [internet]`;
- the lab registry row as bound (`registry/services.yml`, renamed to the instance);
- group variables: `misp_logical_id`, `misp_admin_email`, `misp_admin_org`, optionally
  `misp_base_url`, `misp_consumers`, `misp_expected_min_counts`;
- every secret the manifest lists, and each consumer's key, in the secret store;
- the guest's firewall: the platform's port from the consumers only.

## Backup and restore

The data root is the backup target (`backup` writes the manifest). The database files are written
while the service runs, so a backup of the guest is crash-consistent (the engine recovers from
that); the consistent copy is `export/latest`, refreshed by `export`, which the upgrade and remove
playbooks do first. A restore from your own export is the import above with `misp_restore_dump`
pointing at `export/latest/dump.sql.zst`, its sha256 from `listing.jsonl` and the counts from
`manifest.json`.
