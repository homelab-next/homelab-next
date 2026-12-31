

https://github.com/user-attachments/assets/f07fc97b-6482-4714-8d10-292a0ca836b0

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `research`: web research

A provider module ([module manifest](../../docs/modules.md), draft) that fills the `research` slot
with [Local Deep Research](https://github.com/LearningCircuit/local-deep-research) (LDR): a research
question is searched, the pages are read and summarised in rounds, and a cited report comes back; the
report, its sources and the account's document library are kept in the account's own encrypted
database. The lab's research and rotation jobs call it as an API. It is a **service, not a machine**:
the guest is the site's guest file and the site's selection places the module's one host role
(`server`) on it. Nothing here names a real host, address, VM id or domain; those live in the private
overlay.

| | |
|---|---|
| Slot | `research` (provisional: no contract or suite yet), stateful (`object-tree` export) |
| Product | Local Deep Research `1.10.7`, `docker.io/localdeepresearch/local-deep-research` pinned by tag and digest (the multi-arch index digest) |
| Host role | `server`: kind `vm`, baseline `base`, footprint 2 vCPU, 4 GB, 20 GB |
| Role | `research` (role interface v1), a wrapper of the core `compose_app` |
| Needs | the `inference` slot (the lab's gateway, the only source of models), the `web-search` slot (the lab's metasearch service), `secrets` |
| Secrets | `secret:research/username`, `secret:research/password` (the account) and `secret:gateway/key-research` (this service's own gateway key, the gateway spec's `keys:` entry for it) |
| Egress | the internet: the pages a research cites, the engines the site leaves on as tools (`research_agent_engines`), and the embedding model and language data the product downloads on first use |
| Public route | **none**. The row declares no `public_hostname` |

## How it is wired

- **Model: the gateway, by registry id.** `research_gateway_id` names the lab's gateway row; the role
  refuses a row that is not capability `inference` or whose product is not in `research_gateway_impls`
  (required, no default: an engine behind the gateway answers as `inference` too, and this service
  may reach the gateway only). The container gets `LDR_LLM_PROVIDER=openai_endpoint`, the row's URL
  plus `/v1` as its endpoint and the model role `research_gateway_model` (default `main-reasoner`).
  The gateway key is read by name and written only to the compose project's 0600 `secrets/app.env`.
  The product locks a setting that is set by environment (the web UI cannot change it): the model is
  the site's variable, not a UI choice.
- **Search: the metasearch service, by registry id.** `research_search_id` names the web-search row
  (capability `web-search`); its URL is the product's SearXNG instance URL. It is also the product's
  **primary** engine (`LDR_SEARCH_TOOL`, the search row's `impl`, which must be the product's own
  engine key: `searxng` for the metasearch module). Every other engine is off as an agent tool and in
  the automatic choice, except the ones `research_agent_engines` names (next section).
- **Nothing is an address.** Both URLs come from the registry (`lookup('hnx_registry', id, field='url')`),
  so moving the gateway or the search service is a registry change.

## What a run may reach

`LDR_POLICY_EGRESS_SCOPE=adaptive`, set by environment, so neither the web UI nor a request changes
it. The scope follows the run's primary engine, and the metasearch service counts as a **public**
engine although it has a private address. A web run therefore

| | |
|---|---|
| may read | public pages, and the account's collections marked public |
| is refused | every private address, given as a number or as a name (`scope_mismatch_public_only`), private collections and the search over the whole library |
| still reaches | the gateway and the metasearch service on their private addresses: the scope judges the pages and engines the agent picks, not these two set addresses |

So public material belongs in a collection marked public and everything else in a private one.

**Not `strict`.** Under it a run is refused every public page (`strict_public_host`) and every
collection, the public ones too, so its reports rest on search snippets alone; and its policy allows
private addresses, where only the product's separate address check still refuses them.

**More engines as tools.** `research_agent_engines` (default empty) names the product's own engines
that stay on beside the metasearch service, for example `[arxiv, github, pubmed]`. Each asks its site
directly from the service's guest, not through the metasearch service. Only engines that work without
a key can be named (`research_keyless_engines` in the role's `vars/main.yml`); GitHub works at its
lower limit for callers without a key. All others are switched off by environment, but four: `nasa_ads`,
`serper`, `scaleserp` and `paperless` have no such switch in the pinned release and stay out only
because they need a key and the account holds none, so store no key for them. A new release may bring
engines this list does not know: compare it with the product's `engine_registry.py` at a bump.

**Seconds between two searches.** `research_search_delay_s` (default 5, 0 to 60, 0 for none) is the
least time between two searches at the metasearch service. Without it one run sends its searches in a
burst (its steps work in parallel); the web engines behind the metasearch service answer a burst with a
refusal, and then **every** caller of that service gets no results for a while. The product keeps the
distance itself, with one clock for all runs and parallel steps of the container.

The waits add up: `n` searches take at least `(n - 1) x delay`, so 140 searches take about 12 minutes
at 5 seconds. The product gives a parallel step 30 minutes, waiting included, and drops its result after
that; a caller may have a limit of its own. Raise the delay only as far as the shorter of the two allows
for the number of searches your runs make. The delay does not cover the engines that
`research_agent_engines` names: they are not asked through the metasearch service.

## The account

The product has local accounts, and an account's database is **encrypted with the account's
password**. So the password is not a setting you can rotate in the secret store: a changed password
opens nothing. The role signs in as one account, whose name and password it reads by name
(`research_username_ref`, `research_passphrase_ref`):

- **A fresh install**: set `research_allow_registrations: true` for the first run. The role signs in;
  when that fails it creates the account from the two secrets, then signs in. Set the variable back to
  `false` and run again (the second run changes nothing but the closed sign-up). With sign-up closed
  (the default) nobody can create an account.
- **Migrated data** (the common case): the account is already in the data directory. Leave sign-up
  closed and point the two references at the secrets that hold the account's real name and password
  (a site whose jobs already hold them under another namespace sets `research_username_ref` and
  `research_passphrase_ref` to those references instead of storing them twice; when they belong to
  another module, the overlay carries that module's `grants.secrets` entry). A password that is not the
  one the database was made with is refused by the health hook with status 401, never "healthy".

**The sign-in rate limit.** The product allows `5 per 15 minutes` per address by default and counts
every wrong password toward an account lockout too. `research_login_rate_limit` (flask-limiter
syntax, e.g. `30 per 15 minutes`) sets it (`LDR_SECURITY_RATE_LIMIT_LOGIN`; the product reads it at
start). Callers sign in once per run, not per request; the role's account step and the health hook
sign in once each.

## Own image with a fixed Brotli

The upstream image keeps the packages of the day it was built, and unpacks Brotli-packed answers from
foreign sites with a Brotli older than the fixes for CVE-2026-111497. `image/Dockerfile` builds the same
upstream image (same reference and digest) with every installed Debian package upgraded, and, in the
application's virtual environment, `brotli`, `certifi`, `nltk` and `pillow` (exact versions, wheels by
sha256). `pyarrow` stays: the application declares `~=23.0`, and never reads the files the flaw is in.
`unstructured` stays: the fixed release for this Python (0.27.39) needs spaCy and a language model, and the
application never calls the part with the flaw (reading from a URL). The application, user, entrypoint,
command and ports are the upstream's.
Using it is optional: with the upstream pin the role works as before.

**Build** (a checkout of this repository, on an x86_64 machine with the network and the containerd
image store):

```bash
docker build --no-cache --provenance=false --sbom=false -t localhost/hnx-research:1.10.7-brotli1.2.1 modules/research/image
docker run --rm --network none --entrypoint /install/.venv/bin/python localhost/hnx-research:1.10.7-brotli1.2.1 -c 'import brotli; print(brotli.__version__)'
docker image inspect --format '{{.Id}}' localhost/hnx-research:1.10.7-brotli1.2.1      # sha256:<digest>, the pin
docker save -o hnx-research-1.10.7-brotli1.2.1.tar localhost/hnx-research:1.10.7-brotli1.2.1
sha256sum hnx-research-1.10.7-brotli1.2.1.tar
```

The build stops if a package is held or left behind, Debian's `brotli` or a named Python package misses
its version, another Python distribution changes, or `pip check` reports a new conflict. `--no-cache`
matters: a cached layer keeps the earlier packages. Nothing rebuilds the image by itself. A rebuild has
another digest under the same tag: save it under a new archive name (add the date) and keep the old one.

**Pin** (copy the archive to the guest first):

```yaml
research_image: localhost/hnx-research:1.10.7-brotli1.2.1@sha256:<digest>
research_image_archive: /var/lib/hnx-images/hnx-research-1.10.7-brotli1.2.1.tar
research_image_archive_sha256: <sha256>
```

The role takes the `<version>-brotli<brotli version>` tag only from `research_build_repositories`. It
loads the archive when the daemon lacks the digest, after checking the sha256.

**Roll out:** converge the module as usual, or run the upgrade playbook with the reference as its
target. **Go back:** pin the previous reference and converge. The role does not compare Brotli
versions, so going back to the upstream image brings the hole back without a warning.

## Hooks

- **readiness**: the container engine is ready, the inputs are valid, the gateway and the search
  service accept connections, and the three secrets resolve in their forms (a missing reference is
  named, never a value).
- **health** (read-only, safe to poll): the container is healthy and `/api/v1/health` (the product's
  unauthenticated readiness path) answers `{"status": "ok"}`. It does **not** sign in: every sign-in
  counts toward the product's login limit (`5 per 15 minutes` per address by default) and a wrong
  password toward the account's lockout, so a poller would lock the jobs' account out. The sign-in
  proof is made at deploy time by the role's account step (main fails if the account cannot sign in:
  401 with sign-up closed, or any 429, 503 or 400), and on demand with `research_health_signin: true`
  (once, by an operator, never from a timer): the CSRF token (`/auth/csrf-token`), the form
  (`/auth/login`, a 302) and a session the product reports as signed in (`/auth/check`). A refusal
  says which: 401 a wrong name or password, 429 a locked account or the rate limit, 503 a database
  the product could not open.
- **backup**: writes the backup manifest naming the data root.
- **export**: the `state/` directory (the data and the caches) as one archive, `<data root>/export/research.tar.gz` (object-tree).
  The accounts' databases are encrypted, but the archive also holds the instance's session key, so the
  export directory is root's alone. It is taken while the service runs (crash-consistent); stop the
  container first for a copy that must not depend on recovery.
- **restore**: copies a tree (`research_restore_source`, an unpacked export) back into `state/`. It
  **refuses a running container** (stop it first: the product keeps its databases open), and
  **refuses a data directory that already holds files** unless `research_restore_force: true` (default
  false), in which case the current state is exported first. The product's entrypoint fixes the
  ownership at the next start.
- **upgrade**: refuses a target that is not pinned by tag **and** digest, is another repository or is
  an **older** version (the product migrates the databases forward on first start; they cannot go
  back), records the bump, **stops the container**, exports the data directory from the stopped
  service, then the playbook converges on the new pin (which starts it again).
- **remove**: takes the container down **first**, then exports the data directory (so the last
  archive is of a stopped service and consistent). The data root and the compose project stay for
  the operator.

## Data

Everything is under `research_data_root` (default `/var/lib/hnx-modules/research`):

| Directory | Holds | Size on the old instance |
|---|---|---|
| `state/data/` | the product's `/data`: `encrypted_databases/` (one `ldr_user_<id>.db` and its `.salt` per account, plus `backups/`), `ldr_auth.db` (the account registry), `.secret_key` (the instance's session key, 0600), `journal_data/`, `cache/rag_indices/`, `library/`, `research_outputs/`, `logs/`, `models/` | about 3.4 GB (3.2 GB of it the encrypted databases) |
| `state/hf-cache/`, `state/nltk-data/` | the embedding model (`all-MiniLM-L6-v2`) and language data, downloaded once, so a recreated container does not fetch them again | about 90 MB and 17 MB (they are re-downloaded when absent; the first embedding needs the internet) |
| `export/` | the exit copy (`research.tar.gz`) | |

The container starts as root only for the product's entrypoint (it fixes the ownership of `/data` to
the product's own account, uid 1000, group 999, then drops to it), so it runs with every capability
dropped but `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID` and `SETGID`, and `no-new-privileges`.

### Moving an existing instance

1. Stop the old service so the databases are closed (they are opened while it runs).
2. Copy its data volume's tree into `<data root>/state/data/` on the new guest, keeping modes (`rsync -a`);
   the ownership is fixed at the container's first start. The embedding caches need not be copied.
3. Put the account's real name and password where `research_username_ref` and `research_passphrase_ref`
   read them, leave `research_allow_registrations: false`, run the install twice (the second
   `changed=0`), then the `health` hook: it must sign in as the account.

## Using it in a site

The overlay carries every real value ([selection](../../docs/modules/selection.md),
[registry rows](../../docs/modules/registry-rows.md), [apply path](../../docs/modules/apply.md)):

1. **A guest file** (`lab/guests/<name>.yml`): a VM, baseline `base`, resources covering the
   footprint (and the docker engine). Its `firewall_rules` admit the registry port (8087) **only from
   the named callers' addresses** (the job worker that signs in, and the operator) and SSH from the
   deploy host. The guest file's rules render to the hypervisor's per-VM firewall, which filters
   before the guest; that is the control, because the service is plain HTTP and its sign-in is rate
   limited, not a perimeter. An nftables rule inside the guest does not see the port (Docker publishes
   it through its own chains). The guest also needs a route to the gateway and the search service
   (their own firewall files admit this guest).
2. **The selection** (`lab/modules.yml`): `hosts.<name>: {guest: guest:<name>}`,
   `slots.research: [{provider: research, instance: <instance>, placement: {server: <name>}}]`, the
   egress grant `grants.egress.research: {server: [internet]}`, and a `web-search` provider or
   incumbent for the search service.
3. **The registry row** (`lab/services.yml`): `registry/services.yml`'s `research` row renamed to the
   instance (a name of its own: an instance named like the module id is refused as a core service name), `host` the guest's name, `version: "1.10.7"`, plus at most the lab's own `standing`,
   `backup_job` and `scope`. `hnx modules check` compares them field by field.
4. **The secrets**, by name: `research/username`, `research/password` (or the references the site
   points the two variables at) and `gateway/key-research` (the gateway spec's `keys:` entry for this
   caller, scoped to the model role and with its label and limits).
5. **The role's variables** (the overlay's `group_vars/mod_research_server.yml`), no lab default:
   `research_logical_id` (the instance's registry id), `research_gateway_id`, `research_gateway_impls`
   (the product the gateway row names) and `research_search_id` (the search row). Optional, with their
   defaults: `research_gateway_model: main-reasoner`, `research_port: 8087`, `research_allow_registrations: false`,
   `research_login_rate_limit: "5 per 15 minutes"`, `research_mem_limit: 3g`, `research_agent_engines: []`,
   `research_search_delay_s: 5`,
   `research_username_ref`, `research_passphrase_ref`, `research_gateway_key_ref`. `research_bind`
   defaults to the inventory's `ansible_host` (the guest's IPv4 address); a hostname is refused.
6. **Apply**: `docker_engine` on the module group (`mod_research_server`), then the rendered
   `modules.yml` twice (the second `changed=0`), then the `health` hook.
7. **Prove it once against the real service**: a research on a small question from an admitted caller
   returns a report whose model calls reached the gateway (CI runs the hooks against a stand-in; only
   the lab proves the gateway key, the search service and the models).

## Known limits

- **Plain HTTP inside the lab.** No TLS; the per-VM firewall and the account's sign-in are the access
  control. Do not admit a network, only addresses.
- **A research can finish "completed" with an error inside** when the model endpoint fails; the health
  hook proves the service and the account, not the gateway's models. Read a first report.
- **Settings set by environment are locked in the product's web UI** (the model, its endpoint and key,
  the search instance, the egress scope, the engine switches, the rate limit, sign-up). Change them
  through the variables.
- **The container's network is Docker's default bridge**, so `egress: internet` is a declaration the
  site grants, not a rule the module enforces.
- **The image's version feed is GitHub releases**; a bump is a tag and its digest together, with
  `product.version`, and the upgrade refuses an older version.
