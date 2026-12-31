

https://github.com/user-attachments/assets/b1cb8cf2-b2d0-4aee-97c6-cb7bb0653844

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `intelowl`: the enrichment provider

A provider module (id `intelowl`, the product's, as `keycloak` and `ntfy` are: `enrichment` is the slot
and the instance) that fills the `enrichment` slot with [IntelOwl](https://github.com/intelowlproject/IntelOwl),
an observable-enrichment aggregator: one API in front of many analyzers (DNS, reputation lists,
threat-intelligence feeds). It is a **service, not a machine**: the guest it runs on is the site's guest
file, and the site's selection places the module's one host role (`server`) on it. Nothing in this
directory names a real host, address, public name, VM id or secret value; those live only in the private
overlay.

| | |
|---|---|
| Slots | `enrichment` (provisional: the probe) and `ioc-enrichment` 1.0 ([contract](../../docs/capabilities/ioc-enrichment.md): one observable analysed at its TLP label; export `jsonl`), one service and one registry row, stateful |
| Adapter | `homelabnext.conform.adapters.enrichment:make` (a read-only probe: the front's liveness, an anonymous API call refused) |
| Product | IntelOwl 6.8.0 (the application image and its web front, one release), PostgreSQL 17.10, Redis 7.2.17, all pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `base`, footprint 2 vCPU, 6144 MB, 30 GB |
| Role | `intelowl` (role interface v1), a wrapper of the core `compose_app` |
| Requires | `cap:secrets` (the credentials, read by name at deploy time) |
| Egress | the internet, from the `server` role (the analyzers query public services); the site grants it |
| Public route | none by default; the consumers reach the API over the lab's network |

## What runs

Seven containers in the module's slice (`hnx-intelowl-server.slice`): `uwsgi` (the web worker), `daphne`
(websockets), `beat` (the scheduler), `worker` (the task worker) all of one image; `nginx` (the product's
front, the only published port: the guest's own address on `intelowl_port`, 8080); `postgres` and `redis`
(no published port). Every container drops all capabilities and adds only what it needs (the application
starts as root, hands its log directory to its service user and drops to it; the front
binds port 80 and drops to its own user), with `no-new-privileges`.

Data root (`intelowl_data_root`): `pgdata/`, `logs/`, `static/`, `files/` (analyzer downloads, recreated),
`export/` (the exit copy). `files/` belongs to the image's service user (uid 33): analyzers download
their lists into it, and a root-owned directory there makes each such download fail. The compose project (`intelowl_dir`) holds `config/` (the server's settings and
the front's configuration, rendered from templates and mounted read-only) and `secrets/` (0600 env files).

First boot on an empty data root is handled: the application's entrypoint hands its log directory to its
service user BEFORE its management commands create the log files as root, so on a fresh install the
server cannot open them and exits (found live: the dependent containers then refuse to start). `main`
creates the files once before the first start.

## The `ioc-enrichment` contract

The adapter (`homelabnext.conform.adapters.ioc_enrichment:make`) analyses one observable and exports
finished jobs as JSON lines. It was run against a real IntelOwl v6.7.0 (2026-12-29: the upstream
images above, throwaway containers on a network without a way out) and its tests use a stand-in made
to behave as that one did:

    hnx conform run ioc-enrichment --strict --target modules/intelowl/conformance/target.yml

Nothing uses it until a site configures it; the consumers that call the product themselves are not
covered by its checks. A site names, per kind of observable, the analyzers to ask (`analyzers`; the
lists in `intelowl_required_analyzers` are what health verifies) and its own `submitter_ceiling`.
Until the ceiling is declared every job is `red`, so only an analyzer whose `maximum_tlp` is `RED`
is asked.

What the real instance showed. No shipped analyzer of observables looks only at the value on that
machine. With no way out, an analyzer that asks a service either fails (`Rdap`) or reports
`SUCCESS` all the same (`PhishingArmy` with no list downloaded, the hash lookup `Cymru`): **an `ok`
report does not show that anything was looked at.** A job whose analyzers all failed is `failed`,
which `analyse` raises and the export leaves out. The kind of a result is what the product keeps the
job under (`büch.example.test` sent as a domain comes back `generic`). An export holds the jobs the
token's account can see. An address that is not public is refused; the documentation ranges are
such, and a value of kind `ip` that is no address is HTTP 500.

Check before naming analyzers:

1. **the `maximum_tlp` of every analyzer named.** It is the platform's setting that carries the
   declaration (ADR-0033 decision 13), and a shipped configuration may say `RED` for an analyzer
   that queries a public service: lower those before naming them;
2. **switch pivots off, or check each one.** Without a playbook the product still starts the
   follow-up jobs its pivot settings match to the analyzers that ran. Such a job carries the first
   job's TLP and runs a playbook with its own analyzers and connectors, each held only by its own
   `maximum_tlp`; nothing here checks what they send. A result names them in `pivots`.

The export holds the finished observable jobs the token's account can see, not file jobs, reads
each one and takes 1,000 jobs at most (more is refused, none read); the product flushes old jobs (`intelowl_old_jobs_retention_days`). The database export
and restore of the module are unchanged and remain the whole copy.

## Own image with a fixed Brotli

The upstream image keeps the Debian packages of the day it was built, and unpacks Brotli-packed answers
from foreign sites with a Brotli older than the fixes for CVE-2026-111497. `image/Dockerfile` builds the
same upstream image (same reference and digest) with every installed Debian package upgraded, and
`pip`, `brotli`, `certifi`, `PyJWT`, `GitPython`, `pillow`, `Authlib` and the new `joserfc` it needs (exact
versions, wheels by sha256; some pass the upstream's `==` pins). The application, user, entrypoint,
command and ports are the upstream's. The four application containers share it; the front, database and
broker are unchanged. With the upstream pin the role works as before.

**Build** (a checkout of this repository, on an x86_64 machine with the network and the containerd
image store):

```bash
docker build --no-cache --provenance=false --sbom=false -t localhost/hnx-intelowl:v6.8.0-brotli1.2.1 modules/intelowl/image
docker run --rm --network none --entrypoint python3 localhost/hnx-intelowl:v6.8.0-brotli1.2.1 -c 'import brotli, certifi, jwt, git, PIL.Image, authlib; print(brotli.__version__)'
docker image inspect --format '{{.Id}}' localhost/hnx-intelowl:v6.8.0-brotli1.2.1      # sha256:<digest>, the pin
docker save -o hnx-intelowl-v6.8.0-brotli1.2.1.tar localhost/hnx-intelowl:v6.8.0-brotli1.2.1
sha256sum hnx-intelowl-v6.8.0-brotli1.2.1.tar
```

The build stops if a package is held or left behind, Debian's `brotli` or a named Python package misses
its version, a Python distribution other than those named changes or appears, or `pip check` reports a
new conflict. `--no-cache` matters: a cached layer keeps the earlier packages. Nothing rebuilds the
image by itself. A rebuild has another digest under the same tag: save it under a new archive name (add
the date) and keep the old one.

**Pin** (copy the archive to the guest first):

```yaml
intelowl_image: localhost/hnx-intelowl:v6.8.0-brotli1.2.1@sha256:<digest>
intelowl_image_archive: /var/lib/hnx-images/hnx-intelowl-v6.8.0-brotli1.2.1.tar
intelowl_image_archive_sha256: <sha256>
```

The role takes the `<version>-brotli<brotli version>` tag only from `intelowl_build_repositories`, with
the front at the same `<version>`. It loads the archive when the daemon lacks the digest, after checking
the sha256.

**Roll out:** converge the module as usual, or run the upgrade playbook with the reference as
`intelowl_target_image` and the front's pin as `intelowl_target_nginx_image`. **Go back:** pin the
previous reference and converge. The role does not compare Brotli versions, so going back to the
upstream image brings the hole back without a warning.

## Secrets (by reference; the overlay's secret store holds the values)

| Reference | Used for |
|---|---|
| `secret:intelowl/django-secret` | the application's signing secret; after a migration the SOURCE's own value (its sessions still open) |
| `secret:intelowl/db-password` | the database role's password (only in the containers' env files) |
| `secret:intelowl/admin-password` | the first administrator, read only when `intelowl_admin_bootstrap` (a fresh database) |
| `secret:intelowl/api-token` | the pipeline account's API token (40 letters and digits), **granted** to the consumers: the CTI pipeline's enrichment stage (`cti-agent`) and the agents' enrichment tool read the same reference; the role writes it into the token table of the account `intelowl_api_user`, so no hand-minting and no value in a consumer's file |
| `secret:intelowl/otx-key` | OPTIONAL free-tier OTX key for its two analyzers; read only when `intelowl_otx_key_ref` is set (default empty: the module is keyless) |

The API authenticates with the web framework's token (`Authorization: Token <40 chars>`, one per account,
no expiry). The source's runbook called the pipeline token a "durin" token; the live API does not accept
durin tokens (they are the expiring client tokens of the sign-in flow, one of which lapsed on 2026-08-10
unnoticed), so the role seeds the framework's. To keep the consumers' files unchanged at the cutover, copy
the value the consumers already hold (the source's `authtoken_token` row for the `admin` account) into
the secret store under this reference, by name, never printed.

## The analyzer-name trap (LL-162) and what health verifies

An **unknown analyzer name makes the application answer 400 to the whole submit**; a known analyzer that
does not support the observable's type is dropped silently, and a **disabled** one is dropped silently
too. The CTI pipeline and the agents' tool each carry a list of names per observable class; one bare name
(`MalwareBazaar`, registered as `MalwareBazaar_Get_Observable`) killed every hash enrichment for eleven days.
`intelowl_required_analyzers` (observable class to names, the keyless set both consumers use) is therefore
checked against the RUNNING instance:

- `validate` (every hook): the classes are the product's, every list is non-empty and holds
  registered-name-shaped strings;
- `health`: asks the instance's own model (one `manage.py shell` call) and fails on a name it does not have
  (the 400 case), on a disabled one, and on an observable class that no listed analyzer can run; then reads
  each name through the API with the API token (a 404 is an unknown name, a 401 a bad token).

Do NOT read `disabled` from the API in 6.7.0: its serializer writes `disabled OR health_check_status`, which
is true for every analyzer that is healthy. Health reads the model's flag. A consumer must keep its own
list equal to this one; the consumers' lists are the source of truth for what they ask, this module's is
the contract that an instance can answer it.

Verified live against the real archive (below): `MalwareBazaar` in the list fails health naming it; a
class with no capable analyzer fails naming the class; a request for the bare name is a 400.

## Keyless by default

The default analyzer lists name only keyless analyzers. The archive's database also carries the
operator's free-tier keys that the old instance stored with its plugin configuration (abuse.ch,
Shodan, OTX: 324 non-empty values). A restore CLEARS them (`intelowl_restore_keep_keys: false`, the
default); the analyzers that need a key of their own then fail on that one call and nothing else
(`reported_with_fails`), never a 400. Set `intelowl_otx_key_ref` for OTX (a vault reference the source
already had by name). The abuse.ch analyzers (`ThreatFox`, `MalwareBazaar_Get_Observable`, `Feodo_Tracker`)
want a free `service_api_key`: either restore with `intelowl_restore_keep_keys: true`, or add the key by
hand in the application; this module does not read one by default.

## Migrating in (the old lab's instance)

The source is the archived `pg_dump` custom-format dump
(`tank/archive-oldlab/app/intelowl-core/intelowl/intel_owl_db.pgdump`, PostgreSQL 16.15, 3 MB; the
application tree is archived beside it as `opt-intelowl.tar` and is NOT needed: the images are pinned
here). Its sha256 and the source's counts are what a restore must be given; both are checked, and a source
that is not this product's database (its table of contents lacks the four tables) or is empty is an ERROR,
never a pass:

```
sha256   344083fd70b8e75b525a6cdfa7adc34c9ba6b58b26b44638a08837d87ac78434
counts   jobs 3105, analyzer_configs 219, playbooks 16, users 6    (read from the archive, 2026-11-21)
```

1. `main` with `intelowl_admin_bootstrap: false` (an empty, migrated database; the API token is not seeded
   yet: no account);
2. copy the dump onto the guest (an absolute canonical path), then the `restore` hook with
   `intelowl_restore_dump`, `intelowl_restore_sha256` and `intelowl_restore_expected_counts` as above. It
   first exports a target that already holds accounts or jobs (`export/db/pre-restore-<UTC timestamp>.dump` and its
   sha256, kept; none for an empty target) and stops if that export cannot be taken; then it
   stages the dump as the database's user, hashes it again, restores with `pg_restore --clean --if-exists
   --single-transaction --exit-on-error` with the application stopped, counts the four tables and requires
   them to EQUAL the source's before anything starts (otherwise the application is left stopped), starts
   everything (the first start migrates the restored schema to the running image: "No migrations to apply"
   at the same release), clears the stored keys (this site keeps them: its overlay sets `intelowl_restore_keep_keys: true`; the module default stays clear), seeds the API token and runs `health`;
3. `main` again: `changed=0`. The jobs older than `intelowl_old_jobs_retention_days` (14) are flushed by
   the scheduler after the first start, so the job count falls later; the counts are proved BEFORE the
   scheduler runs.

Rehearsed end to end on a workstation against the real archive with real containers: fresh install in
about 90 s, restore counts equal, health green, a second `main` `changed=0`, a real submit
(`Classic_DNS` on an IP: `reported_without_fails`) and the unknown-name 400 reproduced.

## What the overlay adds

The slot instance and selection (`slots.enrichment: [{provider: intelowl, instance: <row>, placement:
{server: <host>}}]`); the registry row bound exactly as `registry/services.yml` (host, `version: 6.8.0`);
the guest (`baseline: [base]`, 2 vCPU, 6 GB, 30 GB); **grants** `egress.intelowl.server: [internet]`; group
variables `intelowl_logical_id`; the five secrets above in the secret store; the firewall (the port to the
consumers' guests only); consumers' grants to read `secret:intelowl/api-token`. A route to the web UI is
optional (`intelowl_web_domain`, a `public_hostname` and its grant).

## Hooks

`main` (render, start, seed), `readiness` (engine + credentials), `health`, `backup` / `export` (a verified
`pg_dump` and a sha256 listing into `export/`), `restore`, `upgrade` (a pinned bump: the application and its
front together with the same tag, never older than the running one, the database a minor bump only; it
exports first and the application migrates on first start).

## Design notes

- The containers hold no secret in their environment: the database password and the application secret are
  in 0600 env files (`compose_app_secret_env`); the admin password and the API token reach a container only
  through the environment of one command, never an argument.
- Redis holds queued tasks only and persists nothing.
- The product's `docker/` tree (a compose file, env files and an `initialize.sh` that wants `sudo` and a
  git checkout, run on the old guest) is replaced by this role; no repository clone happens on the guest.

## Where it listens: loopback behind the edge

The front is plain HTTP and carries the API token (a superuser's, non-expiring) and the admin sign-in, so
`intelowl_bind` defaults to loopback and `validate` refuses a plain LAN address
(`hnx_edge_bind_problem`; an overlay address of this guest may be listed in `intelowl_edge_link_addresses`).
The caddy edge serves the TLS and forwards to it; the site's own row adds the edge route (a `public_hostname`,
`grants.public_routes`, `auth: own`) and consumers use `https://<public hostname>`; set `intelowl_web_domain` to it.

## Time to stop

`postgres` has 120 s to stop (`stop_grace_period`); the runtime's own 10 s can kill a service that is still writing
out. A platform installed before this has containers that are still killed after 10 s, and the converge that
recreates them (once) stops them with that old value. Before that one converge, on the guest, in `intelowl_dir`:
`sudo docker compose stop --timeout 120`. The converge starts the services again.
