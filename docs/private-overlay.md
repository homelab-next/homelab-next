---
summary: 'The public repo and the private overlay: where data lives, how hnx finds it, encryption, bootstrap, reviews, the pinned commit, deploys and SSH certificates.'
summary_of: outline:sha256:276a49ec863ce175
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The public repository and the private overlay

homelab-next is public: code, schemas, fictional examples and CI. A real lab is not: its site,
guests, registry, registers, strategy and deploy live in a **private overlay**, a second repository
the operator owns. Credentials live in neither: git holds their *names*, OpenBao holds their
values, and the keys that open everything stay offline. The public contracts and the overlay
together are **Veritas**, the single source of truth
([ADR-0028](adr/0028-veritas-single-source-of-truth.md)). This page is the whole guide: the layout,
how hnx reads the private data, how a new server is bootstrapped, how a deploy runs without the
workstation, how each key is rotated, and what an attacker gets from each piece (including what
the deploy still holds as standing credentials). The decision is
[ADR-0021](adr/0021-public-and-private-repositories.md) (extending
[ADR-0011](adr/0011-public-private-split-and-licensing.md)); the skeleton to copy is
[`examples/private-overlay/`](../examples/private-overlay/README.md); the first deploy is the
runbook RB 3, [First deploy from the private repository](../examples/registers/runbooks/01a15f29-ff7e-764c-a17e-d2d50c304e9b.md)
(uid `01a15f29-ff7e-764c-a17e-d2d50c304e9b`; the number is computed, ADR-0019).

## The two repositories

```text
homelab-next/  (PUBLIC)                       lab-private/  (PRIVATE, the operator's)
├── homelabnext/  schemas/  profiles/         ├── .hnx-private-overlay.yml   marker, vault globs, sealed paths
├── ansible/roles/  ansible/plugins/          ├── .sops.yaml                 sealed paths, age recipients
├── tools/  (leak_scan, private_leak_check)   ├── .github/CODEOWNERS         owner review on .github/ etc.
├── examples/                fictional lab    ├── .github/workflows/
│   └── private-overlay/     this skeleton    │   ├── checks.yml             every PR, no secrets
│                                             │   └── deploy.yml             main only, Environment
├── docs/                                     ├── ansible.cfg                roles from ./hnx
└── .github/workflows/  (CI only; never a     ├── ansible/inventory/production/  (+ vault.yml)
    deploy, never a secret, never a           ├── ansible/known_hosts  ansible/playbooks/site.yml
    self-hosted runner)                       ├── bin/vault-pass-client.py
                                              ├── runner/job-started.sh      self-hosted runner hook
                                              ├── lab/   services.yml site.yml guests/ registers/
                                              │          strategy/ customizations/ sealed/
                 ┌──────────── pinned ──────► └── locks/hnx-ref  locks/deploy.txt (hash-locked)
                 │  checks and deploy check out homelab-next at HNX_REF (locks/hnx-ref: a full
                 │  commit SHA, refused unless it is on homelab-next's main) into ./hnx
```

Nothing flows the other way: the public repository never references the private one, and the
reverse guard (below) fails its CI if any part of an overlay is committed to it.

## What lives where

| What | Where | Form |
|---|---|---|
| Code, schemas, roles, the `hnx_secret` lookup, tools | public | plain text, Apache-2.0 |
| A complete fictional lab, the overlay skeleton | public `examples/` | plain text, documentation values only |
| Real site, registry, guests, registers, strategy, customizations, the MCP catalog (`lab/mcp/`) and its render specs, the module selection with the site's network scope (`lab/modules.yml`, [modules](modules/network-scope.md#the-network-scope)) | private `lab/` | plain text under the repository's access control |
| Real data that would hurt if the private repository leaked (WAN addresses, peer details) | private `lab/sealed/` | SOPS + age, one file at a time |
| The homelab-next commit the checks and the deploy run (`HNX_REF`) | private `locks/hnx-ref` | one full commit SHA on homelab-next's `main`, moved by a reviewed pull request ([the pinned commit](#the-pinned-homelab-next-commit)) |
| Inventory variables that must stay confidential and no role takes as a reference | private `ansible/inventory/*/group_vars/*/vault.yml` | ansible-vault |
| Credentials (passwords, tokens, API keys, enrollment secrets), and the vault password | OpenBao | referenced in git as `secret:<name>`; the deploy reads them by name through its AppRole |
| The deploy's own credentials (the AppRole `secret_id`, age identity, SSH key) | the private repository's protected Actions Environment `production` | Actions secrets (Tailscale needs none: workload identity federation) |
| OpenBao unseal keys and root-token recovery, the operator's age identity | offline: a password manager, plus paper in a safe place | never in any repository or Actions secret |
| Hosts' public SSH keys | private `ansible/known_hosts` | plain text (public keys are not secrets) |

## How hnx finds the private data

hnx needs no special mode for an overlay; it uses the lookups it already has.

* **Paths.** Every command that reads lab data takes the file or directory as an argument:
  `hnx registry validate lab/services.yml`, `hnx site validate lab/site.yml`,
  `hnx guests validate lab/guests --site lab/site.yml`.
* **Default example data.** A few commands fall back to the example tree through
  [`homelabnext/paths.py`](../homelabnext/paths.py) (for instance the swap rehearsal reads
  `services.yml`). `HNX_EXAMPLES_DIR=lab` points that lookup at the overlay. `HNX_DATA_DIR` also
  works when the overlay is laid out as `<root>/examples`: a kind whose directory is missing under
  it (`schemas`, `profiles`) falls through to the pinned package, so never put a `schemas/` or
  `profiles/` directory in the overlay: it would shadow the pinned ones wholesale.
* **Customizations.** `HNX_CUSTOMIZATIONS_DIR=lab/customizations` adds the overlay's records to the
  shipped profiles ([customization.md](customization.md)).
* **The MCP catalog.** The real catalog is `lab/mcp/<id>.yml`, beside `lab/services.yml`
  ([MCP catalog](mcp-catalog.md)). With `HNX_EXAMPLES_DIR=lab` the agent compiler, lint and
  keyring derive their MCP classes from it; `hnx mcp catalog check --catalog lab/mcp --registry
  lab/services.yml` checks it, `hnx docs systems ... lab/services.yml` finds it beside the
  registry, and the overlay's render specs (`lab/mcp/clients/*.yml`) write its runtimes' client
  configs. Its records hold `secret:` names only; `hnx mcp catalog import` turns an existing
  lab's client configs into draft records without copying a credential.
* **Credentials.** A registry service or a role names a credential as `secret:<name>`. On the
  Ansible controller the `hnx_secret` lookup resolves it:
  * **from OpenBao** when `BAO_ADDR` is set (the deploy): KV v2 `<BAO_KV_MOUNT>/data/<name>`
    (mount `secret`), field `BAO_FIELD` (`value`), over `https://` only, verified against
    `BAO_CACERT`, redirects refused. It logs in with the AppRole (`BAO_ROLE_ID`, `BAO_SECRET_ID`)
    once per lookup, reads, and revokes that token (`auth/token/revoke-self`) at once; a revoke
    that fails is a warning and the token lapses at the role's short TTL. `BAO_TOKEN` is used as
    given instead and left alone. In this mode nothing else is consulted, so a stray
    `HNX_SECRET_*` variable cannot shadow a value;
  * **from the environment or a directory** otherwise (lab-in-a-box, the conformance lab):
    `HNX_SECRET_<NAME>` (`homelabnext.registry.model.secret_env_name`), else
    `<hnx_secrets_dir>/<name>` (a root-only directory outside the repository). That mapping folds
    every non-alphanumeric to `_`, so `secret:a/b`, `secret:a-b` and `secret:a.b` share one
    variable: two of them in one lookup or one controller process are refused (and
    `hnx registry validate` refuses two in one registry), rather than one silently getting the
    other's value. Give secrets names that stay distinct after the mapping.
* **Who holds a credential.** A registry row may list what it uses (service schema 2.23,
  ADR-0045): `credentials: {holds: [...], verifies: [...]}`, `secret:` references only. `holds` is
  what the service presents, signs or decrypts with; `verifies` is what it checks callers against.
  `front_door.secret` and `status_sources[].auth.secret` count as held by their row without being
  repeated. For a reference some row lists, `hnx registry validate` refuses two holders, one row
  that both holds and verifies it, two verifiers, and a gateway's admin key held by any row. A
  signer holding a key that one checker verifies is fine.
* **Sealed files.** The site, registry, guest and customization readers decrypt a SOPS-encrypted
  file transparently (`homelabnext/sops.py`): a file with a top-level `sops` metadata mapping is
  passed to the `sops` binary (`$HNX_SOPS`, else `sops` on `PATH`; no shell, stdin closed, a
  30 s timeout) and the plaintext stays in memory. sops finds its key the usual way
  (`SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`). Without the binary, or when decryption fails, hnx stops
  with a message that names the file; it never reads ciphertext as data. sops is optional and not
  a Python dependency.

## Encrypting a file: ansible-vault or SOPS + age

Prefer neither: a credential belongs in OpenBao, referenced by name. Encrypt a file in git only
for data that is not a credential but must not be readable by everyone with repository access,
or for inventory variables no role accepts as a reference yet.

| | ansible-vault | SOPS + age |
|---|---|---|
| What is encrypted | the whole file (or one inline `!vault` value) | each value; keys and structure stay readable |
| Diffs and review | an opaque blob: every change rewrites the file | the changed key shows as changed; reviewable |
| Recipients | one shared password per vault id | any number of age recipients per rule (operator, deploy, a second admin); add or remove one without a shared secret |
| Who can decrypt | anyone with the password | anyone with one of the identities |
| Rotation | `ansible-vault rekey` with old and new password; every holder needs the new one | `sops updatekeys` after changing recipients; `sops rotate -i` renews the data key; a removed identity cannot open new versions |
| Read by | Ansible natively | hnx readers (`homelabnext/sops.py`), `sops` itself; Ansible through `community.sops` if wanted |
| Key material | a password (Environment secret, or OpenBao by name) | an age identity (offline for the operator; Environment secret for the deploy) |
| Fits | `group_vars/*/vault.yml` next to a plain `main.yml` | `lab/sealed/*.sops.yaml`, or a whole `lab/site.yml` if you choose |

Both are checked in CI by `tools/private_leak_check.py private .`, and neither check trusts the
overlay's own configuration to say what must be sealed:

* **SOPS.** Every file under `lab/sealed/` (pinned in the tool, so one commit cannot drop it), under
  the marker's `sealed_paths`, or covered by a root `.sops.yaml` rule must be SOPS-encrypted
  *throughout*: real metadata (a well-formed `mac`, at least one recipient, no unknown key), every
  value and comment a well-formed `ENC[AES256_GCM,data:…,iv:…,tag:…,type:…]` token, no key set
  twice in one mapping, except keys ending in the `unencrypted_suffix`. That suffix is the SOPS
  default `_unencrypted` or the one the marker pins (`unencrypted_suffix: _plain`); a file that
  names any other one is sealed only in part. A file sealed only in part (`encrypted_regex`,
  `unencrypted_regex`, `encrypted_suffix`, the comment regexes, `mac_only_encrypted`) fails. A
  token is masked from the secret scan only in a SOPS file and only as a whole value or comment:
  its `data:` is any base64, so anywhere else it is scanned as text. A
  `.sops.yaml` that narrows the pinned paths (no rule covers `lab/sealed/`, a rule there that
  encrypts only in part, a nested `.sops.yaml` that shadows the root one, or no `.sops.yaml` while
  sealed files exist) is itself a finding. A `README.md` is the one plain file name.
* **ansible-vault.** A `vault.yml` (or a file the marker's `ansible_vault_files` globs name) must be
  the envelope and nothing else: the `ANSIBLE_VAULT` header line (format 1.1, or 1.2 with a
  vault id label, AES256), then
  hex lines only, whose payload is the salt, HMAC and ciphertext. Plain text after a valid header
  fails, and a header no longer hides the rest of any other file from the secret scan.
* **Unscanned files.** A file the check cannot read as text (binary, larger than 5 MB, unreadable)
  is a finding unless the marker's `allow_unscanned` globs name it; a sealed or vault file is
  never let through. UTF-16 without a byte-order mark is decoded and scanned.

## Bootstrapping a new server

Order matters: each step needs the one before it, and nothing secret is ever written into git.

1. **Create the private repository** from the skeleton: copy `examples/private-overlay/`, delete
   `fictional: true` from `.hnx-private-overlay.yml`, replace the placeholder in
   `locks/hnx-ref` with the homelab-next commit you reviewed (a full SHA on its `main`,
   [the pinned commit](#the-pinned-homelab-next-commit)), protect `main` (pull requests, the
   `checks` job required: the last job of `checks.yml`, which needs every other one).
2. **Keys offline first.** Generate the operator's age identity on the workstation
   (`age-keygen`); store it in the password manager and print a paper copy. Put its public
   recipient in `.sops.yaml`. Choose the ansible-vault password the same way.
3. **OpenBao.** Install it in server mode (raft storage, TLS from the internal CA): the
   [`openbao` role](../ansible/roles/openbao/README.md) and `ansible/playbooks/openbao.yml` on the
   `cap_secrets` host, whose README has the commands for this step. Initialise it:
   the unseal key shares and the initial root token go to the password manager and to paper,
   split as you decided, never into a repository, a chat or an Actions secret. Unseal, create the
   KV v2 mount (`secret/`), write the lab's credentials under the names the registry and roles use
   (`secret:<name>` maps to `secret/data/<name>`) with `hnx secrets seed`
   ([Seeding the credentials](#seeding-the-credentials)). Keep the root token until the deploy's
   AppRole (step 4) and the role's snapshot principal and restore policy exist; revoke it then, in
   the order the [role's README](../ansible/roles/openbao/README.md#the-operators-procedure-first-start)
   gives (seed, AppRole, snapshot principal, restore policy, revoke). The snapshot principal's
   `secret_id` is issued by OpenBao itself, so `seed` lists `openbao/snapshot-secret-id` as an
   external value still missing until that step stores it.
4. **An identity for the deploy.** Create an AppRole for the deploy with a policy that can read
   only the paths the deploy needs (and the vault password at `secret/data/ansible/vault-password`
   if you keep it there; and the snapshot principal's `secret_id`, which the `openbao` role reads
   by name on the deploy's behalf), for example:

   ```sh
   bao policy write hnx-deploy - <<'EOF'
   path "secret/data/ansible/vault-password"     { capabilities = ["read"] }
   path "secret/data/openbao/snapshot-secret-id" { capabilities = ["read"] }
   # ...one line per name the deploy reads (hnx secrets plan lists them)
   EOF
   bao write auth/approle/role/hnx-deploy token_policies=hnx-deploy \
     token_ttl=5m token_max_ttl=15m token_type=service \
     secret_id_ttl=720h secret_id_num_uses=0 \
     token_bound_cidrs=<the deploy's source range> secret_id_bound_cidrs=<the same>
   bao read -field=role_id auth/approle/role/hnx-deploy/role-id          # variable BAO_ROLE_ID
   bao write -f -field=secret_id auth/approle/role/hnx-deploy/secret-id  # secret BAO_SECRET_ID
   ```

   Every lookup and the vault password client log in, read and revoke their own token, so a
   token lives for one lookup (every reference that lookup names; give the AppRole no
   `token_num_uses`, or a lookup naming several would run out); the `secret_id` is reusable within its TTL (a use count would run out
   mid-deploy), so keep that TTL short and rotate it (below). Bound the CIDRs to the tailnet range
   the deploy node gets, or the runner VM's subnet. Generate a second age identity for the deploy
   and add its recipient to `.sops.yaml` (`sops updatekeys` on existing files).

   The snapshot principal's `secret_id` (the role's README, step 3) also expires after 30 days, and
   backups fail the day it does. Declare it in `lab/secrets.yml`, so that `hnx secrets plan` knows
   how it is made and ADR-0045's rotate-by audit sees it, and put it in the deploy's owner map (the
   spec's `also:`, the deploy's own names: the deploy reads it):

   ```yaml
   also: [ansible/vault-password, openbao/snapshot-secret-id]
   rules:
     - match: "openbao/snapshot-secret-id"
       kind: external
       how: >-
         bao write -f -field=secret_id auth/approle/role/hnx-snapshot/secret-id
         | bao kv put -mount=secret openbao/snapshot-secret-id value=-
         (then destroy the old secret_id's accessor)
       max_age: 21d   # below the 30-day secret_id_ttl (nothing warns by age yet)
   ```
5. **A path into the lab.** Either
   * **Tailscale** (no inbound exposure): declare the deploy's access in `lab/site.yml`
     (`tailnet.deploy`, [below](#tailscale-the-deploy-tag-least-access)), including an exception
     for the OpenBao port, render the tailnet policy and push it (its `tests` must pass), and
     create a **federated identity** (workload identity federation) with the `auth_keys` scope and
     tag `tag:ci-deploy`, issuer `https://token.actions.githubusercontent.com`, subject
     `repo:<owner>/<repo>:environment:production`: only a job of this repository running in the
     `production` Environment (which only `main` reaches) can mint a node, and no Tailscale secret
     is stored anywhere; or
   * **a self-hosted runner inside the lab**: **ephemeral, just-in-time, one job per fresh VM**,
     with the job-started hook, as [the self-hosted runner](#the-self-hosted-runner) describes. A
     persistent runner is not an option: see that section for why.
6. **The Environment.** In the private repository's settings create the Environment
   `production`: deployment branches `main` only (plus required reviewers where your plan has
   them, see [GitHub plans](#github-plans)).
   * **Secrets:** `BAO_SECRET_ID` (the AppRole's), `SOPS_AGE_KEY` (the deploy identity),
     `DEPLOY_SSH_KEY` (until the deploy signs its own certificate,
     [SSH certificates](#ssh-certificates-one-login-through-the-identity-provider));
     `ANSIBLE_VAULT_PASSWORD` only if the vault password is not in OpenBao. No
     role credential is an Actions secret (they are read from OpenBao by name) and Tailscale
     needs no secret.
   * **Variables** (Environment variables, so only the deploy job sees them): `SOPS_VERSION`,
     `SOPS_SHA256`, `HNX_DEPLOY_PATH` (`tailscale` or
     `self-hosted`), `BAO_ADDR` (`https://...`), `BAO_ROLE_ID`, `BAO_CACERT_PEM` (the internal
     CA's certificate, PEM), `HNX_VAULT_PASSWORD_REF` (`secret:ansible/vault-password`), and for
     Tailscale `TS_OAUTH_CLIENT_ID` and `TS_AUDIENCE` (the federated identity's client id and
     audience). `HNX_REF` is not a variable: it is the tracked file `locks/hnx-ref` (step 1).
   * **Branch protection on `main`** (a ruleset or classic protection; both exist for private
     repositories on Pro): pull requests required, the `checks` job required, **one approving
     review and "Require review from Code Owners"** (the skeleton's `.github/CODEOWNERS` owns
     every path: its first rule is `*`), and no force pushes. See [writers and reviews](#writers-and-reviews).
7. **Host keys.** Record each host's public SSH key in `ansible/known_hosts` after checking its
   fingerprint out of band (or one `@cert-authority` line for an SSH host CA).
8. **First deploy.** Merge to `main` (that runs `checks.yml` only), then start the deploy by hand:
   `gh workflow run deploy.yml --ref main` (or *Run workflow* in the Actions tab), and watch the
   run. The runbook walks through each check.

### Seeding the credentials

`hnx secrets` creates every credential the lab names, so step 3 is not a hand-typed list. Point it
at the overlay and at the roles you deploy (not at `examples/`, whose fictional modules name
secrets your lab does not have):

```sh
# every secret:<name> they name, and how each gets its value
hnx secrets plan lab ansible ../homelab-next/ansible/roles --spec lab/secrets.yml

# as the operator, while the root (or an admin) token is still valid
export BAO_ADDR="https://<openbao>:8200" BAO_CACERT=ca.pem BAO_TOKEN=...
hnx secrets seed lab ansible ../homelab-next/ansible/roles --spec lab/secrets.yml --dry-run
hnx secrets seed lab ansible ../homelab-next/ansible/roles --spec lab/secrets.yml --ask \
  --from-file mcp/ssh-key=keys/mcp-ssh
```

`lab/secrets.yml` (start from `examples/private-overlay/lab/secrets.yml`) says how each name gets
its value, by the first rule whose glob matches the name. `also:` adds names no file holds (the
deploy's vault password is a workflow variable).

| Kind | Value |
|---|---|
| `password` | letters, digits, `-` and `_` (20 to 128 characters) |
| `token` | URL-safe base64 of N random bytes, with an optional fixed `prefix` (some client keys start with `sk-`) |
| `hex` | N random bytes as hex |
| `external` | issued elsewhere (a Tailscale auth key, an API key, a database URL, a private key): never generated. `--ask` prompts for each one that is missing, `--from-file NAME=FILE` reads one from a file (multi-line values); otherwise it is listed with its `how` |
| `unclassified` | no rule matches: listed by `plan`, never generated. A value made up for a key another system issues would only fail later, and a later run could not replace it. Add a rule |

A rule may be marked `broad: true` (the credential can act as an administrator, or on more than one
service) or `fresh: true` (never a value from before this store), as the gateway's admin key is
(ADR-0045 decision 5). `seed` then takes no supplied value for it: `--from-file` for its name, and
`--ask` for a missing one, stop the run with exit 2 before anything is written. A generated rule
draws the value; an `external` one marked so is written to OpenBao by hand. A rules file without the
marked rule gives no such protection, and because the first matching rule wins, `seed` stops (exit
2) when an unmarked rule comes before a marked one for the same name.

#### Owners, ages and standing exceptions

`plan` can also say whose each secret is (ADR-0045 decisions 2 and 3):

```sh
hnx secrets plan lab ansible ../homelab-next/ansible/roles ../homelab-next/modules \
  --spec lab/secrets.yml --registry lab/services.yml --profiles 'build/profiles/*.json' --strict
```

`--registry` adds each IdP client secret the realm generator computes and `--profiles` (compiled
agent profiles, repeatable) each gateway key the gateway renderer derives, and either one, or
`--strict`, adds an owner column:

| Owner | Where it is declared |
|---|---|
| `service:<row>` | the row's `credentials.holds` and its IdP client; its `front_door.secret` and `status_sources[].auth.secret`, unless the row lists that name under `verifies` (it only checks it) or another row under `holds` |
| `profile:<id>` | a compiled agent profile: its gateway key |
| `site` | named in a site file (the router's keys) |
| `deploy` | the spec's `also:`; a gateway's admin key, which no service holds |
| `module:<id>` | `secret:<id>/...` of a module whose `module.yml` is among the files, when nothing above names it |

Only what `plan` is given counts: without `--registry` no name is a service's. No row may hold a
gateway's admin key; `registry validate` refuses it for a name listed under `credentials`, and only
`plan --strict` finds it where a `front_door` or status source alone names it.

A spec may also say how old a value may get and which broad credentials are accepted:

* `max_age: <n>d` or `<n>h` on a rule; at most 90d on a `token` or `hex` rule unless it says
  `local_only: true` with a `why`.
* `exceptions:` for credentials marked `broad`: `{match, why, permanent: true}` (every rule it
  covers then needs a `max_age` of at most 90d), or `{match, why, expires: YYYY-MM-DD,
  replaced_by}`, at most 180 days after the first commit, in any file of the history, with a
  transitional exception that may cover one of the same names (read from git, so the checkout needs
  its whole history; an uncommitted one counts from today). Respelling, moving or rewording it does
  not restart the days, and neither does a new date: past 180 days it is made permanent or what
  replaces it is finished. A `match` of `*` alone is refused. What can still get around this is a
  rewritten history, or an exception kept only outside YAML and JSON files: the review of the
  change is the control.
* `drill:` the generated, not broad, secrets made for a drill that `hnx secrets drill` rotates, and
  `drill_rows:` the registry rows that are the drill's own.

**Names that are only mentioned.** A lesson may name a credential that no longer exists, and a
design one that nothing reads yet. Say so instead of giving it a rule or an owner:

```yaml
mentioned:
  - {match: "example/old-token", why: "replaced by example/token; a note still names it"}
```

`plan` lists these apart with their reason, `--strict` counts them neither as unclassified nor as
unowned, and `seed` (also with `--ask`), `rotate` and `audit` leave them alone: `--from-file` and
`rotate` refuse them, and `audit` reports a stored one as stale. The key cannot set a credential
aside. `plan --strict` refuses an entry, and no command honours it for that name, when the name has
a rule, an owner (`also`, `drill`, a row's `holds` or `verifies`, a profile, a site, a module), a
standing exception, a `vaultwarden.include` glob of its own (not only `*`), or a file that reads
it. Also refused: an entry that matches no name any more, a `match` of `*` alone and an empty
`why`. Only `plan --strict` and `audit` see registry, profile, site and module owners: `seed` does
not.

A file counts as reading a name when it is under `roles`, `defaults`, `vars`, `tasks`,
`handlers`, `templates`, `playbooks`, `group_vars` or `host_vars`, is a `.j2`, is a play or a
gateway spec, or the name's line holds `hnx_secret` or a `..._ref:` setting. That is read from
paths and shapes: a program that takes the name some other way is not seen, so the review of the
entry is the control.

An exception past its `expires` covers nothing under `--strict` and fails `audit`. A spec that git
ignores is refused when it has a transitional one. An older `hnx` refuses a spec that uses these
keys.

**What a site does.** Nothing has to change: without the new options and keys `plan`, `seed` and
`registry validate` read a lab as before. To pass `plan --strict`:

1. Add a rule for each `unclassified` name that something reads; list the rest under `mentioned`.
2. Give each `unowned` name an owner: `credentials.holds` on its service's row (the `edge_tls`
   files and `metrics.auth` secrets are not counted by themselves), or `also:` for the deploy's.
3. For two owners, keep one, and list a checker under `verifies`.
4. Give each `broad` rule an exception (the template now has them for the admin keys).
5. Add `fetch-depth: 0` to the checkout of a job that runs `plan` on a spec with a transitional
   exception. The template's `checks.yml` runs `plan lab --strict`.
6. These names exist only as defaults in code, so no scan of your files sees them unless you write
   them down (in `also:` or your own settings): `blue/lake-password`, `exercise/lake-password`,
   `honeytokens/lake-password`, `openproject/api-token`, `openproject/webhook-secret`,
   `status/ingest/cloud-token`, and, without a gateway spec that names them,
   `llm-gateway/admin-key` and `llm-gateway/key-telemetry-reader`.

How `seed` writes:

* **Never over an existing value.** It writes only where OpenBao has none, and each write is a
  check-and-set at version 0, so an existing credential is never overwritten, not even by a second
  run at the same moment. The mount must be KV version 2: version 1 ignores check-and-set, so
  `seed` refuses it before writing anything.
* **Only what is new.** A secret whose current version is deleted is reported, not replaced. Run
  `seed` again after adding a role, and only the new names are created.
* **It asks first.** It says how many secrets it will write and asks (`--yes` off a terminal).
* **Exit codes.** It exits 0 once every name has a value, 3 while some still need one (an external
  not given, an unclassified name), 1 on an error (OpenBao or `bw` unreachable or refusing, a
  mount that is not KV version 2), and 2 on a usage or configuration error (a bad argument or
  spec, `BAO_ADDR` / `BAO_TOKEN` unset).
* **Values stay out of sight.** They exist only in memory and in the HTTPS request; the output
  names secrets and outcomes, never a value.
* **Seeding only stores the value.** Where a service must also know it (the SIEM's enrolment
  password, the directory's bind account, the UPS monitor's password), the role sets it from the
  same name, or you set it in that service's console from the value in OpenBao.

**Vaultwarden.** With `--vaultwarden`, each secret the spec's `vaultwarden.include` covers is also
stored as a login item named `secret:<name>`, in the spec's folder (created if missing). That
includes secrets that already existed, which are read from OpenBao. First point the Bitwarden CLI
at the server and unlock it:

```sh
bw config server "https://<vaultwarden>" && bw login
export BW_SESSION="$(bw unlock --raw)"
hnx secrets seed lab ansible ../homelab-next/ansible/roles --spec lab/secrets.yml --vaultwarden
```

The item reaches `bw` on its standard input, never on a command line, and `bw` runs with only the
environment it needs (never `BAO_TOKEN`). An item that already exists is left as it is, and a
`--dry-run` creates nothing there either.

* **OpenBao stays the source of truth.** The deploy never reads Vaultwarden. A value changed in
  OpenBao by hand is not updated there (delete the item and seed again); `rotate --copy` updates it.
* **Break-glass material is not seeded.** OpenBao's unseal keys and root-token recovery, and the
  operator's age identity, go into Vaultwarden by hand. They also need a copy off the lab (paper,
  or a password manager the lab does not host): a Vaultwarden on the lab is down exactly when you
  need them. The Bitwarden apps' offline copy of the vault helps, but it does not replace that.

#### Rotating and auditing

As the operator (`BAO_ADDR`, `BAO_TOKEN`), with what the commands below read. The token needs
`read` on `<mount>/config` besides the name's data and metadata: `rotate` asks how many versions
the mount keeps.

```sh
F=(lab ansible ../homelab-next/ansible/roles ../homelab-next/modules)
R=(--registry lab/services.yml --profiles 'build/profiles/*.json')   # leave --profiles out where none are compiled
```

1. `hnx secrets rotate NAME "${F[@]}" --spec lab/secrets.yml "${R[@]}"` says what would happen and who to
   redeploy. Add `--run` to do it. An `external` name needs `--ask`, or `--from-file FILE` (mode
   0600, or `-` for a pipe; a trailing newline is removed and said). Only the value changes: the
   version's other fields are carried over. `--copy` updates the password vault's copy too. A mount
   or a secret that keeps one version (`max_versions`) is refused.
2. Deploy the holder and the verifiers. The old version stays readable until step 3.
3. `hnx secrets rotate NAME "${F[@]}" --spec ... "${R[@]}" --finish --copy --run` tries the current and every
   older value at each verifier and destroys the older versions that every one of them refuses
   while it accepts the current one. It exits 1 when a probe fails and 100 when something could not
   be checked. `--force --reason TEXT` destroys anyway and records why (kept in the metadata);
   with more than one older version, name each with `--version N`.

To go back before step 3: `hnx secrets rotate NAME ... --back --copy --run` writes the newest
version that is neither current nor left by an earlier way back as a new one (or `--version N`),
and records the date its value is from, which the audit keeps using. Typed a second time it says
"already back" and changes nothing. Deploy, then step 3 with `--finish --copy`, so the password vault does not keep
the value that is destroyed. (`bao kv rollback` works too, but the audit then takes the old value
for a new one.) A run that stopped half-way leaves nothing to repair: `rotate` refuses while an
older version is readable, and `--finish` takes it from there.

**Who verifies.** Step 3 needs a probe for every verifier: those the registry lists
(`credentials.verifies`), those an earlier rotation recorded and those the spec's probes name.
A probe is `GET url` with the value as a bearer token (2xx for the current value, 401 or 403 for
an old one):

```yaml
probes:   # the gateway's row lists secret:llm-gateway/admin-key under credentials.verifies
  - {match: "llm-gateway/admin-key", verifier: "service:llm-gateway", url: "https://llm-gateway.example.com/v1/models"}
  - {match: "llm-gateway/key-*", verifier: "service:llm-gateway", url: "https://llm-gateway.example.com/v1/models"}  # ca_file: too
unverified:
  - {match: "example/signing-salt", why: "only the service itself reads it"}
```

An empty registry entry is not "nobody": for a name no service checks callers on, say so under
`unverified`, and `--finish --version N` destroys the version you name.

**Audit.** `hnx secrets audit --metadata "${F[@]}" --spec lab/secrets.yml "${R[@]}"`
needs `list` and `read` on the mount's `metadata/` only. It reports names past their rotate-by date
(`max_age`, else 90 days for a `token` or `hex` and 365 for the rest), unfinished rotations (an
older version is not destroyed), stale and unowned names, names the files hold that the store does
not, deleted versions, times in the future and expired exceptions. It exits 1 on a finding and 100
when something could not be read, or the mount lists nothing. `hnx secrets audit --values` reads
**every** value to find one value under two names; it runs at a terminal only, asks first, and
prints names.

##### The rotation drill

`hnx secrets drill` proves that a rotation and the way back work, on a secret made for nothing
else. The first one to set up is a gateway client key: the lab's gateway already tells an accepted
key from a refused one, so nothing new has to verify it.

**What a site adds.** In `lab/secrets.yml`:

```yaml
drill: [llm-gateway/key-svc-drill-gateway]
drill_rows: [drill-gateway]          # the drill's own rows: a real row listed here is taken at your word
probes:
  - {match: llm-gateway/key-svc-drill-gateway, verifier: "service:llm-gateway", url: "https://llm-gateway.example.com/v1/models"}  # ca_file: too
```

In `lab/services.yml`, the row that owns the key, and the name under the gateway's row:

```yaml
services:
  llm-gateway:
    # ...what is there, and:
    credentials: {verifies: ["secret:llm-gateway/key-svc-drill-gateway"]}
  drill-gateway:
    capability: drill-client
    impl: drill-client
    host: infer-core
    protocol: http
    port: 4999
    health: {kind: http, path: /healthz, expect_status: 200}
    upstreams: [llm-gateway]
    owner: ml-team
    version: "1.0.0"
    tls: none
    tags: [compute]
    credentials: {holds: ["secret:llm-gateway/key-svc-drill-gateway"]}
```

In the gateway spec, under `keys:` (give it a role nothing is billed for):

```yaml
  - {name: drill-gateway, key: "secret:llm-gateway/key-svc-drill-gateway", owner: drill-gateway, roles: [mdl:main-reasoner-a], data_tier: local-only}
```

**`drill_rows:` is taken at your word.** A real service's row added to it is accepted, and nothing
can tell: the review of that change is the control. `drill run` and `drill verify` print the rows
they treat as the drill's own; read the line.

**The scan** (`--site`) reads every file under those paths, whatever its name, comment lines too,
follows links, and refuses when something cannot be read. It skips `.git`, `__pycache__`,
`node_modules`, `.terraform` and `.venv`. No scan can see a name that is put together from a
variable or encoded, or a use that is in a file outside `--site`.

A drill name is under `drill/`, or is the key of a row in `drill_rows` named `drill` or `drill-...`
in the form above. A generated name that is not broad. Refused: a name another registry row uses, a
name any other file of the site refers to, and a name that exists and that no drill created (name
another, or delete that one with all its versions in the store if nothing needs it).

**The token** needs, on the mount: `create`, `read`, `update` on `data/<name>` and
`metadata/<name>`, `update` on `destroy/<name>`, `read` on `config`; the audit needs `list` and
`read` on `metadata/`. `BAO_ADDR` and `BAO_KV_MOUNT` are spelled the same for the drill and for the
audit: the record names the store by them, and a pass of another store does not count.

**The record** is a JSON file the site keeps, `lab/drill-record.json` here, committed with the
overlay (ignore `lab/drill-record.json.lock`). It holds no value.

```sh
F=(lab ansible ../homelab-next/ansible/roles ../homelab-next/modules)
D=(--spec lab/secrets.yml --registry lab/services.yml --record lab/drill-record.json --site "${F[@]}")

hnx secrets drill run "${D[@]}"      # first time: creates the key and says so (exit 100)
# render and deploy the gateway
hnx secrets drill run "${D[@]}"      # rotates it
# deploy
hnx secrets drill verify "${D[@]}"   # new key served, old one refused; writes the way back
# deploy
hnx secrets drill verify "${D[@]}"   # the way back proved; finishes and rotates again
# deploy
hnx secrets drill verify "${D[@]}"   # finishes and records a pass (exit 0)

hnx secrets audit --metadata "${F[@]}" --spec lab/secrets.yml --registry lab/services.yml \
  --drills lab/drill-record.json
```

The last command is what F-06 runs, with `--drills` (add `--profiles 'build/profiles/*.json'` where
profiles are compiled; a pattern that matches nothing is refused). A timer, if wanted, is the site's own.

**Exit 100** means a deploy is next, or something could not be asked: the line says which.
**Exit 1** means something failed, and the record says so. Read the line: a verifier that was not
deployed yet (deploy, then the same command again), or one that still takes the old key, or the
store answering an error (repair it, then `drill run`). **"No drill in progress"**: nothing was
started, the drill ended, or somebody else wrote the name since: `drill run`.

A drill that stopped half-way is cleared by the next `drill run`: it destroys the older versions
of its own name, only once every verifier accepts the current value, and says what it found. Until
then deploy the current value. F-06 is green only with a pass of every listed name in this store,
at most 90 days old, with no failure written after it, no drill begun more than a day ago and not
ended, and no name in the record that is no longer listed.

### Tailscale: the deploy tag, least access

`hnx guests render ... --target tailscale-acl` generates the tailnet policy from the site model
(one `tag:zone-<zone>` per zone, admins on SSH, the site's zone-to-zone allows) and, since site
1.2, the deploy tag from the site's own declaration
([network model](network-model.md#deploy-access-12)); nothing is added by hand:

```yaml
# lab/site.yml
tailnet:
  deploy:
    owners: [autogroup:admin]   # tagOwners of tag:ci-deploy
    zones: [mgmt, data]         # the zones the deploy configures
    exceptions:                 # the deploy reads its credentials from OpenBao
      - {zones: [mgmt], ports: [8200], reason: "OpenBao API for the deploy AppRole"}
```

renders `tag:ci-deploy` in `tagOwners`, one rule `tag:ci-deploy -> tag:zone-mgmt:22,
tag:zone-data:22` (TCP) and a `tests` block that Tailscale runs whenever the policy changes: the
tag reaches those zones on 22, is refused on other ports and on every other tag, and no zone tag
reaches it. A `*` or `any` destination is refused, and a port other than 22 needs an
`exceptions` entry with its reason. Render and push:

```sh
hnx guests render lab/guests --site lab/site.yml --target tailscale-acl --out build/tailnet
# then apply build/tailnet/tailscale-policy.hujson with Tailscale's own tooling
```

SSH (22) to the zones the deploy configures, and the OpenBao port as a declared exception,
nothing else: no subnet routes, no exit node, no access from any zone tag back to
`tag:ci-deploy`.

**Joining without a stored secret.** The pinned `tailscale/github-action` (v4.4.0) supports
**workload identity federation**: with `oauth-client-id` and `audience` (no `oauth-secret`) and
the job's `id-token` permission set to `write`, it exchanges the job's GitHub OIDC token for a
pre-authorized, **ephemeral** node tagged `tag:ci-deploy`, which disappears when the job ends.
The federated identity in the Tailscale admin console trusts issuer
`https://token.actions.githubusercontent.com` and subject
`repo:<owner>/<repo>:environment:production` only, so a workflow on another branch, a pull
request or another repository cannot mint a node, and there is no Tailscale secret in the
Environment to steal. The template uses this. If you cannot use federation, the fallback is an
OAuth client (`oauth-secret`) with only the `auth_keys` scope and only `tag:ci-deploy`, held as an
Environment secret; treat it as standing access (anyone holding it can mint `tag:ci-deploy` nodes
until it is rotated) and rotate it on a schedule.

## The self-hosted runner

**Labels do not restrict which workflow a runner accepts.** Any workflow in the repository, on any
branch or pull request, can say `runs-on: [self-hosted, hnx-deploy]`: a pull request that edits
`checks.yml` that way runs its code on the management-zone VM, without the Environment but with
the VM's network position, and on a **persistent** runner it can leave code behind (in the work
directory, the tool cache, the runner user's home or crontab) for the next deploy to run with the
Environment's secrets. So for the self-hosted path all three of these are required, not optional:

1. **Ephemeral, just-in-time runners on a fresh VM per job.** A provisioner *outside* the runner
   VM (the hypervisor host, or a small management VM) holds a fine-grained token for the one
   private repository with "Administration: read and write", and for each deploy clones a fresh VM
   from a template, hands it a JIT configuration, and destroys the VM when the job ends:

   ```sh
   # on the provisioner, per deploy (the token never reaches the runner VM)
   jit=$(gh api -X POST repos/<owner>/<repo>/actions/runners/generate-jitconfig \
     -f name="hnx-deploy-$(date -u +%Y%m%dT%H%M%S)" -F runner_group_id=1 \
     -f 'labels[]=self-hosted' -f 'labels[]=linux' -f 'labels[]=hnx-deploy' \
     -f work_folder=_work --jq .encoded_jit_config)
   # start a fresh VM from the runner template and pass it "$jit"; inside it, as the runner user:
   ./run.sh --jitconfig "$jit"     # one job, then the runner deregisters and the VM is destroyed
   ```

   A JIT runner takes exactly one job and is never re-registered; the fresh VM means nothing a
   job wrote survives it. `./config.sh --ephemeral` on a long-lived VM is not enough: the runner
   deregisters, but the VM, its disk and the runner user's files stay.
2. **The job-started hook**, [`runner/job-started.sh`](../examples/private-overlay/runner/job-started.sh)
   in the skeleton, baked into the runner template: it exits non-zero (the runner fails the job
   before its first step) unless `GITHUB_EVENT_NAME` is `workflow_dispatch`, `GITHUB_REF` is
   `refs/heads/main`, `GITHUB_RUN_ATTEMPT` is `1` and `GITHUB_WORKFLOW_REF` is exactly
   `<owner>/<repo>/.github/workflows/deploy.yml@refs/heads/main` of the repository named by
   `HNX_DEPLOY_REPOSITORY`. Install it root-owned, outside the runner's directory, and set the
   variables in the root-owned service environment (a systemd drop-in), never in the runner's
   `.env`, which the runner user can write:

   ```sh
   install -o root -g root -m 0755 runner/job-started.sh /usr/local/libexec/hnx-deploy/job-started.sh
   # /etc/systemd/system/hnx-runner.service.d/hook.conf
   [Service]
   Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/libexec/hnx-deploy/job-started.sh
   Environment=HNX_DEPLOY_REPOSITORY=<owner>/<repo>
   ```

3. **No other workflow names the runner.** `tests/overlay/` lints every workflow and fails one
   other than `deploy.yml` that names `hnx-deploy` or `self-hosted` anywhere in a job (its
   `runs-on`, a matrix, an expression). In the private repository CODEOWNERS review on
   `.github/` is what keeps a pull request from adding one; the hook is what holds when review
   does not.

The runner VM runs as an unprivileged user, is registered to the private repository only and
never to a public one, and has no route to anything but what the deploy configures.

## Writers and reviews

GitHub's write permission is broader than "may open a pull request": a writer can **dispatch**
`deploy.yml` on `main`, and the required `checks` job runs the workflow **from the pull request
itself**, so a pull request can rewrite `checks.yml` to pass. What actually gates a deploy is:

* **Branch protection on `main`** with a required approving review and **"Require review from
  Code Owners"** (the skeleton's `.github/CODEOWNERS` owns every path by default, its first rule
  `*`, so a path added later is covered too; its other lines say why the paths that matter most
  do: the workflows, the deploy's tools, the inventory and `ansible/known_hosts` that pick the
  targets, `lab/customizations/`, whose hooks add tasks, and what the lab trusts under `lab/`), so
  nothing reaches `main`, and so nothing a dispatch runs, without the owner's approval.
  `lab/site.yml` is there because it carries claims the checks trust rather than prove: above
  all `delegated_prefixes6` (site 1.5), the global IPv6 prefixes a model runtime's lab-only rule
  counts as the lab's ([network model](network-model.md#delegated-ipv6-prefixes-15)). Without the
  Code Owners rule that entry is an ordinary, unreviewed edit. Both are available for
  private repositories on Pro.
* **The Environment's deployment-branch policy** (`main` only), so a workflow on any other ref
  gets no secret and, through federation, no tailnet node.
* **The job-started hook** on the self-hosted path.
* **A first attempt of main's head.** `deploy.yml`'s first step refuses a run whose
  `GITHUB_RUN_ATTEMPT` is not 1 or whose `GITHUB_SHA` is not the current head of `main`, and the
  hook refuses a run whose attempt is not 1. A re-run keeps the original run's ref and commit, so the
  ref-name gates above would pass it: without this, anyone who can re-run workflows could redeploy a
  superseded `main` and undo a reviewed change. Runs made before this check existed can still be
  re-run until they leave GitHub's re-run window (30 days).

Today the operator is the **sole writer** of the private repository. GitHub does not let an author
approve their own pull request, so with a single writer the review rule is satisfied by merging
as an administrator (the rule then binds everyone else): it protects against an added
collaborator, not against the owner's own account. Add a second writer only with the review rule
and CODEOWNERS on, and turn administrator bypass off once there is a second reviewer. Anyone with
write access can still start a deploy of what is on `main`; keep the writer list to people you
would trust to do that.

## What a change to the lab claims

`lab/site.yml`, `lab/modules.yml` and a few other files decide what the lab trusts and what a
guest may reach. `hnx site review-tier --ci-base` (the `site-review-tier` job of `checks.yml`, run
by the pinned `hnx` with no secret and the base read through git) compares them with the pull
request's base and rates each change **human-approve** or **owner**. The default is human-approve:
a change is owner only where the check knows why it widens nothing.

These fields are judged by their own rules; a narrowing of one is owner:

| Field | Human-approve when | Why |
|---|---|---|
| `delegated_prefixes6` | a prefix is added or changed | a declared prefix is the lab's to a model runtime's lab-only rule |
| `zones` | a zone is added | a new range every `zone:` allow and the lab-only rule count as the lab |
| `zones[].subnet`, `zones[].subnet6` | a range is changed or added | what a `zone:` allow renders to, and the lab to the lab-only rule |
| `zones[].egress` | `internet` turns to anything but `deny`, `one_way` turns off, any other key changes | opens a zone outward |
| `firewall.zone_to_zone` | an `allow` is added or changed, a `deny` is removed or changed | lets one zone reach another (one rule per zone pair, so order is free) |
| `firewall.service_exceptions` | the same, or the list is reordered | lets a zone reach a service; first match wins, in document order |
| `tailnet` | anything changes | what the CI deploy's tailnet key reaches |
| `scope.trusted` (selection) | an address is added | the lab itself: never an outsider, and the lab to the egress generator |
| `scope.target` (selection) | an address is added | what assessment tooling may touch |
| `scope.exclude` (selection) | an address is removed, or a part declared where it was absent | the carve-outs every reader honours (absent fails closed; `[]` excludes nothing) |
| `grants` (selection) | any grant is added | what a selected module may do beyond its own slot |
| `lab_table_namespaces` (selection) | a namespace is added, or the list removed | a table in a listed namespace is the lab's own and is never judged; without the list no unbound table is (declaring the list, removing a namespace or rewording a `why` is owner) |

These are owner, because they widen no reach:

| Field | Why |
|---|---|
| `site_version` | the schema version the file is written to |
| `site` (`id`, `timezone`) | names, not reach (`site.domain` is human: the lab's DNS answers it for every client and DHCP pushes it as the search domain) |
| `edge` | the uplink chain's devices and their power: a description, not a rule |
| `power` | the UPSes and a device's default power |
| `zones[].tags` | labels no rule reads (a zone's `purpose` is human: `management` opens SSH to the router from the zone) |
| `zones[].dhcp.lease_hours` | a lease time |
| `hosts.<host>.capacity` (selection) | the resources a host offers: a limit, not reach |

Every other changed key is human-approve, with its path: among them a zone's `vlan_id`, `gateway`,
`dns` and `dhcp.range`, the `router`, the `switches` and their ports, the site's `dns` and
`dhcp_reservations`, the `adapters` (which adapter renders the firewall, and which interface is the
WAN), and in the selection the `profile`, the `hosts` (their `addresses`, which the egress
generator never counts as the internet, and `isolated`), the `slots`, `features`, `core` and
`providers` and their placements.

Every change to these files is human-approve as a whole: the registry `lab/services.yml` (the
hosts, addresses, ports and zones every `svc:` allow and route renders to), anything under
`lab/guests/` (a guest's zone, addresses and `outbound_allow`), the overlay's own modules
under `lab/modules/` and `lab/modules.lock` (which `hnx modules review-tier` does not read: its
roots are the repository's `modules/` and `examples/modules/`), and the model role table
`lab/model_roles.json` with the swap records under `lab/swaps/` (a binding's `leaves_lab` and a
role's `fallback` decide which modules need `grants.cloud_models`, and no pin shows them; the
overlay's swap gate is `hnx modules swap-gate --overlay .`, which `checks.yml`'s `swap-gate` job runs on every pull request; see [modules.md](modules.md)), and what
vouches for a model a swap rebinds to (`lab/model-serving/model_store.json`,
`lab/model_roles.eval.json`, `lab/model-evals/` and `lab/golden-suites/`, as the module tier rates the repository's).
The `CODEOWNERS` template names all of them. In the registry the review also names, field by
field, the changes that move which row every consumer of a capability reaches
([ADR-0039](adr/0039-one-primary-per-capability.md) decision 8): a row added or removed (a new row
is a primary unless it says otherwise), and a row's `standing`, `capability` or `replica_of`
added, removed or changed (deleting `standing` promotes the row). The date a non-primary row's
standing runs to is checked by `hnx registry standing lab/services.yml --overdue` (checklist
X-12), which fails once a row is past its `until`.

A file new at the head or removed from it, one that does not read at either end (not YAML, an
alias or a duplicate key, a symbolic link, not a regular file, over the size cap), a sealed one (a
top-level `sops` key: its values cannot be judged), one with a mapping key that is not text, and a
judged field whose shape cannot be compared are human-approve (fail closed). The module loader
checks the selection as a whole (`module-loader`), and each selected module's own manifest has its
own tiers (`hnx modules review-tier`).

Each job that checks out the pinned `hnx` into `hnx/` first fails if the overlay itself carries an
`hnx/`, so a pull request cannot put its own files where the pinned checker is installed from.

**What enforces the approval is not this check.** Like `hnx modules review-tier`, it fails only
when a human-approve change has **no valid `CODEOWNERS` owner as of the base**; the approval itself
is the pull request's Code Owners review, which binds only where `main`'s branch rules require it
([Writers and reviews](#writers-and-reviews)). With a single writer and no such rule, a
human-approve change is merely visible, in the job log and the step summary; the check reads no
approval and authenticates no reviewer.

## GitHub plans

What a private repository's Environments can do depends on the account's plan. As of this
writing (verify on GitHub's "Deployments and environments" docs page before relying on it):

| Plan | Environments on a private repository | Secrets, variables, deployment-branch policy | Required reviewers, wait timer |
|---|---|---|---|
| Free | no | (repository secrets only) | no |
| Pro, Team | yes | yes | no |
| Enterprise | yes | yes | yes |

The template therefore assumes Pro or Team: the deploy runs on `workflow_dispatch` only, and the
manual dispatch from `main` is the approval step. Merges and pull requests run `checks.yml` only.

* **Starting a deploy:** `gh workflow run deploy.yml --ref main`, then `gh run watch`.
* **Creating the Environment through the API on Pro or Team:** omit `reviewers` (and
  `wait_timer`), which those plans reject for a private repository, and set the branch policy:

  ```bash
  gh api -X PUT repos/<owner>/<repo>/environments/production \
    -F 'deployment_branch_policy[protected_branches]=false' \
    -F 'deployment_branch_policy[custom_branch_policies]=true'
  gh api -X POST repos/<owner>/<repo>/environments/production/deployment-branch-policies \
    -f name=main -f type=branch
  ```

* **On Enterprise, or for a public repository** (where reviewers are available): add required
  reviewers to `production` first (`reviewers` in the same API call, or the Environment's
  settings page), then add `push: {branches: [main]}` back to `on:` in `deploy.yml`. Never add
  the push trigger without reviewers: every merge would deploy unreviewed. Keep the
  `github.ref == 'refs/heads/main'` guard either way.

## The deploy workflow, step by step

[`examples/private-overlay/.github/workflows/deploy.yml`](../examples/private-overlay/.github/workflows/deploy.yml):

1. **Trigger**: `workflow_dispatch` only, so a deploy happens when the operator starts it
   (`gh workflow run deploy.yml --ref main`); the job also checks `github.ref ==
   'refs/heads/main'`. No `push` by default, no `pull_request`, never `pull_request_target`.
2. **Permissions**: `{}` at the top; for the job `contents: read`, and `id-token` set to `write`
   for the OIDC token the Tailscale action exchanges. The token cannot write to the repository.
3. **Environment `production`**: its deployment-branch policy releases its secrets only to a run
   from `main` (and, on a plan with required reviewers, only after a reviewer approves).
4. **Pins**: refuses to start unless the sops version and checksum are set, and `BAO_ADDR` is
   `https://` with a `BAO_ROLE_ID`. Actions are pinned to full commit SHAs
   (`tailscale/github-action` v4.4.0 included).
5. **Checkouts**: the private repository, then `HNX_REF` is read from `locks/hnx-ref` (one full
   commit SHA, else the run stops), then homelab-next at that commit into `./hnx` with its full
   history, both with `persist-credentials: false`; the next step refuses the commit unless it
   is on homelab-next's `main` ([the pinned commit](#the-pinned-homelab-next-commit)), before
   anything from `./hnx` is installed or run.
6. **Tools**: pip from `hnx/constraints/bootstrap.txt` (`--require-hashes`), hnx's dependencies
   under `hnx/constraints/ci.txt`, hnx itself without dependencies, the deploy's own tools from
   `locks/deploy.txt` with hashes; sops downloaded and checked against `SOPS_SHA256`.
7. **Checks before anything is decrypted**: `python hnx/tools/private_leak_check.py private .`,
   then the OpenBao CA from `BAO_CACERT_PEM` is written to the runner's temporary directory.
8. **Validation** of the lab data, with `SOPS_AGE_KEY` set for that step (and the deploy step,
   which decrypts the sealed lab files again; no other step has it), then the **module
   loader** (`hnx modules check --root hnx --overlay . --deploy`, [modules](modules/loader-deploy.md#the-loader-at-deploy-time)):
   a problem stops the run before anything reaches a host. It always runs: a lab with none of
   `lab/modules.yml`, `lab/modules/` and `lab/modules.lock` is checked as an empty selection,
   which `hnx` decides, not the workflow.
9. **Network**: on the Tailscale path the job joins the tailnet as `tag:ci-deploy` by workload
   identity federation (the `id-token` write permission, no stored secret); on the self-hosted path the
   ephemeral runner is already inside and its job-started hook has accepted the job.
10. **Deploy**: the SSH key goes into `ssh-agent` from the environment (never a file); the vault
    password reaches `bin/vault-pass-client.py` from OpenBao by `HNX_VAULT_PASSWORD_REF` (or as
    `HNX_VAULT_PASSWORD` from the optional secret); role credentials are read from OpenBao by the
    `hnx_secret` lookup (`BAO_ADDR`, `BAO_ROLE_ID`, `BAO_SECRET_ID`, `BAO_CACERT`), each lookup
    with a token minted for it (every reference it names) and revoked after it; and `ansible-playbook
    ansible/playbooks/site.yml` runs with `host_key_checking` on and diffs off (a diff can print a
    templated secret). The census of what runs follows, always
    (`hnx/ansible/playbooks/module_census.yml`, read-only on every host, into a fresh directory of
    the runner's, with every input that names a command or a data source (`systemctl`, the `hnx`
    command the broker host runs as root, the notify pairs directory) pinned on the command line so
    the overlay's `group_vars` and `host_vars` cannot replace it; the overlay's own `site.yml`,
    which runs first, can still change what the hosts answer). On the host that runs the broker, set `module_census_broker_socket` (its socket,
    under `/run/`) in the overlay's `host_vars` and list root (`{uid: 0}`) in that broker's
    manifest `operators` (broker manifest 1.8), and the census also asks the broker, as root, which
    agents it serves; without the socket `agents` is noted as not gathered, and without the
    operator entry the broker refuses and the census fails. On a host with installed MCP client
    configurations, list them in `module_census_mcp_configs` (each `{path, client}`, the file named
    as its client's configuration) in its `host_vars`, and the census reads what each client
    registers: the file is parsed on the host and only server names leave it, never the file's
    text, which can hold secrets. The list is trusted input (it names files the census reads), so
    it is reviewed like the rest of the overlay; with none listed anywhere, `mcp_servers` is noted
    as not gathered. On the host that runs the lake catalog, set `module_census_catalog_url` (the
    catalog over plain `http` on a loopback IP literal, as that host reaches it) and
    `module_census_catalog_warehouse` in its `host_vars`, and, when the catalog wants a token,
    `module_census_catalog_token_file`, a plain file name in `/etc/homelabnext` on that host, root's
    alone (mode 0600): the census lists the warehouse's tables there with GET requests only and
    returns names only, so the token never reaches the runner; without the URL `tables` is noted as
    not gathered.
11. **What runs**: `hnx modules gather` builds the inventory from that census and `hnx modules
    check --deploy --running` compares it with what the lab declares (with an empty selection, any
    running unit of a module is a mismatch); a mismatch fails the run after the deploy has applied
    (a verification, not a gate).

Every secret is referenced only in the `env:` or `with:` of the step that needs it, never inside a
`run:` script as an expression (that is how a value ends up in a shell command line), and nothing
turns on `set -x` or step debug logging. `tests/overlay/` lints the templates by the same rules as
this repository's own workflows, and runs `actionlint` and zizmor (`zizmor --offline`; checked
with 1.31.1) over them when those tools are installed (the tests skip otherwise). CI's
`external-tools` job installs both at pinned versions with verified checksums and requires them
(`HNX_REQUIRE_TOOLS`: a missing one fails the tests there), so the templates are linted on every
push.

`checks.yml` runs on every pull request with no secret and no Environment: its jobs are the pin
(`hnx-pin`: reads `locks/hnx-ref` and refuses a commit not on homelab-next's `main`; every other
job needs it and checks out only the commit it hands on), the private leak check
(`private-leak-check`), the module loader (`module-loader`: `hnx modules check --root hnx
--overlay . --deploy`, with the pinned `hnx`, the overlay read as data), the specs the operator
applies by hand (`lab-specs`: `hnx ssh-ca check lab/ssh-ca.yml` and `hnx secrets plan lab --spec
lab/secrets.yml` over the whole history, each when the file exists; the plan reads names only and reaches no store), the
site review tier (`site-review-tier`), the swap gate (`swap-gate`), the binding check
(`registry-bindings`: `hnx registry bindings lab/services.yml`, with `lab/model_roles.json` and
the selection's `requires` when present and the evaluation report's canary bindings as the base
has them; ADR-0039 decision 3), and a last job, `checks`,
that needs all of them and fails unless each succeeded: it is the one check branch protection
requires, so no job can be left out of it. A pull request's code never sees a credential, and a
module or spec problem shows on the pull request, not only at the deploy or when it is applied.

## The pinned homelab-next commit

`HNX_REF`, the homelab-next commit the checks and the deploy check out into `./hnx` and run with
the deploy's credentials and root on every host, lives in one place: the tracked file
`locks/hnx-ref` of the private repository (ADR-0021 decision 7, ADR-0028). It holds one full
commit SHA (lines starting with `#` are comments), and CODEOWNERS owns `locks/`, so it changes
only through a reviewed pull request, and `git log locks/hnx-ref` is the record of what was run
when. It is not an Actions variable: a variable changes outside review, outside git, and outside
anything a pull request shows.

Both workflows read it the same way and refuse, before anything from `./hnx` is installed or run:

* a missing file, a link, anything but one full lowercase SHA, or the template's all-zero
  placeholder;
* a commit that is **not on homelab-next's `main`**: they check out the pin with full history,
  fetch `main` from homelab-next into a ref of their own and run `git merge-base --is-ancestor
  HNX_REF <that ref>`. GitHub serves any commit of a repository's fork network (an unmerged pull
  request, a fork's branch) under the parent's name, so a full SHA alone proves nothing was
  reviewed; ancestry proves it was merged. A shallow checkout is refused too, since its ancestry
  cannot be walked.

Ancestry proves *merged to `main`*, not *reviewed by the operator*: admin bypass is on in
homelab-next and agents act with the operator's token, so a commit on `main` may not have had an
owner's review. Read what a new pin brings before you merge it; homelab-next's own branch
protection (or a signed release tag, if that is wanted later) is what would close that gap.

To move it: pick a commit on homelab-next's `main` (a release, or a `main` commit you have read),
open a pull request in the private repository that changes only `locks/hnx-ref` (and whatever
that release's notes say the overlay must change with it), let `checks` run against the new pin,
and merge it. The next dispatched deploy runs that commit.

**A site may follow `main` instead.** The reference deployment dropped the pin (operator,
2026-12-21): it has no `locks/hnx-ref`, and its checks and deploys run the newest commit of
homelab-next's `main` whose CI run is green, proved on `main` in the same way. That gives up what
the pin gives: no overlay change records or reviews the move, so whatever lands green on `main`
runs with the deploy's credentials. The template in `examples/private-overlay/` keeps the pin,
which remains the default.

## The pins of your own compose specs

The public repository lints its own images. Your overlay's compose specs are yours to check, so
that a restore can start the code that wrote the data
([ADR-0042](adr/0042-restores-are-tested-and-the-lab-can-cold-start.md) decision 10). Add one step
to the overlay's `checks.yml`, after the step that installs `hnx`:

```yaml
- run: hnx pins check --root .
```

It reads every YAML file under the folder (and JSON files named like a compose file), but no dot folder and no git checkout inside it (so not
the `./hnx` checkout). A compose spec is a `services` mapping whose entries have an `image`: a
`compose_app_spec` or a compose file. Each needs a tag that is not `latest` and a `sha256` digest.
Templates (`*.j2`) are not read, and a pin written as a template cannot be judged, so it is a
finding; so is a spec or a service written as a template, and a linked folder that leads out of
what is read. A `build` service is not judged when its image is
under `localhost/` or its `pull_policy` is `build` or `never` (compose pulls first otherwise). Exit 0 is clean, 1 a
finding, 2 a file or folder it could not read, 100 no image judged (a wrong folder, or no spec at
all).

To excuse a finding for a time, list it in `pin-check.allow.yml` at the root:

```yaml
allow:
  - path: ansible/group_vars/all/feeds.yml
    service: feeds          # optional
    reason: the vendor deletes old digests of this feed
    expires: 2027-03-31
```

Every entry needs a reason and a day. It excuses nothing after its day, and an entry that excuses
nothing is itself a finding.

## The leak checks, both directions

| Where | Command | Fails on |
|---|---|---|
| private overlay CI | `python hnx/tools/private_leak_check.py private .` | a credential value in plain text (the `secret` patterns of `tools/leak_scan.py`, after masking well-formed ciphertext only); a sealed file (under `lab/sealed/`, the marker's `sealed_paths` or a `.sops.yaml` rule) not encrypted throughout; a `.sops.yaml` that narrows the sealed paths; a vault file that is not header plus hex; a file it could not scan and no `allow_unscanned` glob names; a committed decryption key (an age identity file, a vault password file) |
| public repository, `make check` and CI | `python tools/private_leak_check.py public .` | an overlay marker outside the fictional skeleton (or a skeleton marker that stops saying `fictional: true`); a file under `lab/` or `ansible/inventory/production/` (pinned in the tool, so neither editing nor deleting the skeleton marker switches them off) or under a further path the skeleton's `private_paths` adds; a skeleton marker whose `private_paths` drops a pinned path; a `.sops.yaml`; any SOPS-encrypted file, whatever its name or extension; a key file; a site's network scope in public git: in any file, an address-like token outside the documentation ranges under a `scope` key (at any depth; judged both on a parse of any file that is JSON, TOML or YAML and on the raw text, so Markdown prose and fences count too; an accidental commit is the threat model, deliberate obfuscation is review's), and at the few paths where a scope block may sit (the example site profiles, the generated selection examples and negatives) an entry that is not a documentation network, a block out of the selection's shape, or a file too large, too deep or malformed to parse ([modules](modules/network-scope.md#the-network-scope) lists what it does not cover) |
| public repository | `tools/leak_scan.py` (F-18, F-05) | private addresses, names, e-mails, keys and tokens, including an age identity |

Real addresses and host names are allowed in the private check (that is what the overlay is for);
two of the public scanner's `secret` patterns flag *names* (`vault`-prefixed variable names, the
vault envelope) and are left out there, because a vaulted variable and its name are the normal
shape of a private inventory.

## SSH certificates (one login through the identity provider)

The identity provider (Keycloak) has no LDAP outpost, so SSH sign-on does not go through sssd
(`sssd_ldap` and the `central-auth` control are superseded for SSH). Instead OpenBao is the SSH
user CA: a person logs in to OpenBao with OIDC against the identity provider and gets a
certificate for their own public key valid for hours; the deploy job gets one for a key it
generates per job, valid no longer than the deploy job may run (an hour). Hosts trust the CA's
public key and map each local account to the principals it accepts. Nothing a host trusts is a
standing private key.

**The OpenBao side** is `lab/ssh-ca.yml` (start from `examples/private-overlay/lab/ssh-ca.yml`):
one entry per signing role, `for: deploy` or `for: human`, its principals, TTLs (capped: deploy 1 h,
person 24 h), certificate extensions (a deploy role carries no forwarding and no user rc; the
template gives it none at all, add `permit-pty` only if a play needs a terminal), optional
`source_addresses` (the certificate's `source-address` critical option) and, for a person's
role, the identity provider's groups that may use it. A deploy role's `ttl` must cover the
deploy job's `timeout-minutes` (the template: 1 h for 60 minutes): a connection opened after the
certificate expires fails. `hnx ssh-ca check lab/ssh-ca.yml` validates it (`checks.yml`'s
`lab-specs` job runs it on every pull request); `hnx ssh-ca render lab/ssh-ca.yml --format sh`
prints the writes: an ACL policy per role that may only `update` `ssh/sign/<role>`, the SSH
role (user certificates only, no host certificates, no client-chosen key ids, key id `<role>-<token display name>` so the audit log names the
holder), and an OIDC login role bound to the groups claim whose token lives 10 minutes (it only
signs a key). Once, as an admin:

```sh
bao secrets enable ssh
bao write ssh/config/ca generate_signing_key=true key_type=ssh-ed25519
bao read -field=public_key ssh/config/ca      # -> ssh_hardening_trusted_user_ca_keys
bao auth enable oidc
bao write auth/oidc/config oidc_discovery_url=https://<idp>/realms/<realm> \
  oidc_client_id=hnx-secrets default_role=hnx-admin   # and the client's secret, see below
hnx ssh-ca render lab/ssh-ca.yml --format sh > ssh-ca.sh && BAO_CLI=bao sh ssh-ca.sh
```

The OIDC configuration also needs the identity provider client's secret (`oidc_client_secret`):
type it from the password manager, never from a file in either repository. Then add the policy
`hnx-ssh-hnx-deploy` to the deploy AppRole's `token_policies`. The identity
provider's client must put the groups in the ID token under the `groups_claim` (a group-membership
mapper) and allow the redirect URIs of `oidc.redirect_uris`. Re-rendering and running the writes
again converges (they overwrite the roles; the CA key is never rewritten).

**A broker handler's certificate** (`for: broker`, ADR-0045 decision 8): one entry per handler,
with `handler` (the manifest's action), one account in `principals`, `ttl` of at most 15 minutes and
at most the handler's `timeout_s`, and `source_addresses`. `check` and `render` then need
`--manifest lab/broker/manifest.yml` (add it to `checks.yml`'s line). The host side is
`scoped_sudo`; [who can get into a machine](who-can-get-in.md) has the whole picture. A role that
leaves the spec stays in OpenBao until it is deleted there (`bao delete ssh/roles/<name>`).

**The status hub's pull** (`for: pull`, ADR-0049 decision 7): certificates of at most 15 minutes with no
extension, bound to `source_addresses` (the hub's), for principals no other role may sign: one for each
purpose. `render` also writes the hub's AppRole (`auth/approle/role/hnx-ssh-<role>`): its token has this
role's sign policy, no `default` policy, and one use. Read its `role-id` and issue one `secret_id`. Every
principal of such a role is named `hnx-pull-...`, and `ssh_hardening` refuses that name on an account
without a forced command. Switch the hub first, see one good pull, then set
`criteria_runner_reader_principal` on each producer: that removes its standing key. The steps are in
[status, "Pulled status files"](status.md#pulled-status-files).

**The host side** is the `ssh_hardening` role: `ssh_hardening_trusted_user_ca_keys` (the CA's
public key line; never a private key, every line parsed by `ssh-keygen -l` before it replaces the
live file) and `ssh_hardening_authorized_principals` (local account to principals, for example
`{ansible: [hnx-deploy], admin: [hnx-admin]}`; an account not listed accepts no certificate, and
its principals file is removed when it leaves the list). `ssh_hardening_forced_commands` (account to
command) writes that account's principals as `restrict,command="..."`, so their certificate runs that one
command; the kept account cannot have one, and such a principal is listed for no account without one.
`ssh_hardening_revoked_keys` revokes a
key or certificate outright. The role checks through `sshd -T` that the effective configuration
reads its CA, principals and revocation files, so an earlier drop-in cannot quietly point sshd
elsewhere. The lockout guard still requires an unrevoked authorized key for the account ansible
connects as: a CA that parses may still be the wrong CA, which no host can tell. Set
`ssh_hardening_keep_user_cert_only: true` (the account then needs only an unrevoked CA and a
principal listed for it) only after a deploy has succeeded with a certificate.

**A person signing in:**

```sh
export BAO_ADDR=https://<openbao>:8200 BAO_CACERT=ca.pem
bao login -method=oidc role=hnx-admin          # opens the identity provider's login page
bao write -field=signed_key ssh/sign/hnx-admin \
  public_key=@"$KEY.pub" valid_principals=hnx-admin > "$KEY-cert.pub"   # KEY: your private key's path
ssh admin@<host>                                # ssh offers the certificate beside the key
```

`ssh-keygen -L -f "$KEY-cert.pub"` shows its principals and expiry; sign again when it
expires.

**The deploy job** keeps its AppRole read and drops the static key. In `deploy.yml`'s deploy step
(with the `bao` CLI installed pinned by digest, as sops is), instead of loading `DEPLOY_SSH_KEY`:

```sh
ssh-keygen -q -t ed25519 -N '' -f "$RUNNER_TEMP/deploy"        # a key pair for this job only
token="$(printf '%s' "$BAO_SECRET_ID" |
  bao write -field=token auth/approle/login role_id="$BAO_ROLE_ID" secret_id=-)"
BAO_TOKEN="$token" bao write -field=signed_key ssh/sign/hnx-deploy \
  public_key=@"$RUNNER_TEMP/deploy.pub" valid_principals=hnx-deploy > "$RUNNER_TEMP/deploy-cert.pub"
BAO_TOKEN="$token" bao token revoke -self
ssh-add "$RUNNER_TEMP/deploy"                                   # loads deploy-cert.pub with it
```

The private key never leaves the runner and the certificate is dead within the role's `ttl`
(size it to the longest deploy run: a new SSH connection after it expires fails; with
`source_addresses`, the range the deploy connects from, the tailnet range or the runner subnet). The
order to switch: certificates live on every host (CA and principals deployed, the deploy user
still holding its key), one deploy run with the certificate path, then
`ssh_hardening_keep_user_cert_only: true`, then remove the deploy user's `authorized_keys` entry
and the `DEPLOY_SSH_KEY` secret. The skeleton's `deploy.yml` still loads `DEPLOY_SSH_KEY` until
your lab has made that switch.

## Rotation

Rotate on a schedule, and at once when a holder leaves or a key may have leaked.

* **ansible-vault password.** `ansible-vault rekey --vault-id default@prompt
  --new-vault-id default@prompt ansible/inventory/*/group_vars/*/vault.yml`, commit, then update
  the Environment secret `ANSIBLE_VAULT_PASSWORD` (or the OpenBao entry) and the password manager.
  Treat everything the old password protected as exposed if the old password leaked: rotate those
  values too, rekeying alone does not unpublish old commits.
* **age identities.** Generate the new identity, add its recipient to `.sops.yaml`, run
  `sops updatekeys -y` on every sealed file, then remove the old recipient and run `sops updatekeys`
  and `sops rotate -i` (a new data key). Replace `SOPS_AGE_KEY` in the Environment (deploy key) or
  the password-manager entry (operator key). Old commits stay readable with the old identity:
  if it leaked, change the sealed values themselves.
* **Tailscale.** With workload identity federation there is no secret to rotate; review the
  federated identity's trusted subject (`repo:<owner>/<repo>:environment:production`) when the
  repository moves or is renamed. On the OAuth-client fallback, rotate the client secret in the
  admin console and update `TS_OAUTH_SECRET`. Ephemeral nodes need no rotation; remove stale
  `tag:ci-deploy` nodes if any remain.
* **Actions secrets.** Replace the value in the Environment; there is no history to scrub, but
  any log that ever printed a value must be deleted and the value rotated.
* **OpenBao AppRole.** Issue a new `secret_id`, update `BAO_SECRET_ID` in the Environment, destroy
  the old `secret_id` accessor (`bao write auth/approle/role/hnx-deploy/secret-id-accessor/destroy
  secret_id_accessor=<old>`). Rotate the role's policy reach down if it grew.
* **The self-hosted runner's provisioner token.** Rotate the fine-grained token that generates JIT
  configurations; it never reaches a runner VM.
* **OpenBao unseal keys.** `bao operator rotate-keys` (OpenBao 2.4 or later) with a quorum of the
  old shares, logged in with a token whose policy grants `read` and `update` on
  `sys/rotate/root/*` (the authenticated endpoints; `delete` too, to cancel a rotation or remove a
  backup); replace the password-manager and paper copies; destroy the old paper. Since OpenBao 2.5
  a listener refuses the unauthenticated `sys/rekey/*` endpoints that the deprecated
  `bao operator rekey` uses (`disable_unauthed_rekey_endpoints` defaults to `true`); leave it so.
* **The deploy SSH key.** Add the new public key to the deploy user first, swap
  `DEPLOY_SSH_KEY`, run a deploy, then remove the old public key.
  With [SSH certificates](#ssh-certificates-one-login-through-the-identity-provider) there is no
  key to rotate: each job signs its own.
* **The SSH user CA.** Generate a second CA key (a second SSH mount), list both public keys in
  `ssh_hardening_trusted_user_ca_keys` and deploy, switch the signing roles to the new mount, then
  drop the old key from the list. A leaked certificate goes into `ssh_hardening_revoked_keys`;
  short TTLs are the rest of the answer.

## Threat model

What an attacker gets from each piece, and what still stands in the way. The honest summary: the
deploy still holds **standing** credentials (the deploy SSH key, the deploy age identity, the
AppRole `secret_id`, the vault password if kept as a secret), so anything that can read the
Environment's secrets during a deploy can keep using those until they are rotated. The table says
where that is true.

| An attacker obtains | They get | They do not get |
|---|---|---|
| the public repository | the code, schemas, fictional examples, the CI | any real address, host, credential, ciphertext or key (leak scan, reverse guard) |
| a leaked clone of the private repository | the lab's layout, addresses, inventory, procedures; secret *names* | credential values (OpenBao), sealed values (no age identity in git), vaulted values (no password in git), a deploy (needs a GitHub account with write access) |
| a collaborator account with write access | everything a clone gives, **and the deploy**: a writer can dispatch `deploy.yml` on `main`, and a pull request runs its own `checks.yml`, so a required check alone proves nothing | a change to what `main` deploys without the owner's approval, **only while** branch protection requires an approving Code Owners review ([writers and reviews](#writers-and-reviews)); today the operator is the sole writer, so this row is about the next writer |
| an Actions log | what the workflow printed: step names, check results | secrets (masked, never echoed, never expanded in a command line, no debug logging, diffs off, schema errors that never quote a value) |
| the GitHub-hosted runner during a deploy | for the job's lifetime: an ephemeral tailnet node limited to SSH on the deploy zones (and the OpenBao port); the OpenBao tokens of the reads in flight (each revoked after its read, else gone at its TTL). **Standing, until rotated:** `DEPLOY_SSH_KEY` (a static key: SSH to every deploy host from anywhere that reaches them; retirable once [SSH certificates](#ssh-certificates-one-login-through-the-identity-provider) are live, after which the job holds only a certificate valid for minutes), `SOPS_AGE_KEY` (every sealed file, including old commits), `BAO_SECRET_ID` (new tokens from the deploy's source range, within its TTL; bound it with `secret_id_bound_cidrs`), `ANSIBLE_VAULT_PASSWORD` if kept as a secret | a Tailscale credential (workload identity federation stores none; the OIDC token is valid for minutes and only for this repository's `production` Environment); the unseal keys and the operator's age identity (offline) |
| the self-hosted runner VM | the same as the hosted runner, plus a host inside the management zone while the job runs | anything that outlives the job: the runner is JIT and the VM is destroyed after one job; jobs other than the manual `deploy.yml` from `main` (the job-started hook refuses them) |
| the workstation | the operator's sessions | nothing a deploy needs: deploys run from Actions, and the offline keys are not files on it |

**What would shrink the standing set** (the target; the template is the interim):

* **SSH certificates instead of `DEPLOY_SSH_KEY`.** OpenBao's SSH secrets engine as the user CA:
  the deploy asks it, with its AppRole token, for a certificate valid for minutes for a key pair
  it generates in the job; hosts trust the CA through `TrustedUserCAKeys` and accept the
  `hnx-deploy` principal for the deploy user only. The role definitions (`hnx ssh-ca`) and the
  host side (`ssh_hardening`) exist; [SSH certificates](#ssh-certificates-one-login-through-the-identity-provider)
  has the switch-over order. Until a lab has switched, keep the deploy user's `authorized_keys`
  entry restricted (`from=` the deploy's source range) and rotate the key on a schedule.
* **The vault password in OpenBao** (`HNX_VAULT_PASSWORD_REF`) rather than as a secret, so it is
  read once per deploy through a revoked token instead of sitting in the Environment.
* **A short `secret_id` TTL**, bound to the deploy's source range, re-issued as part of the
  rotation routine.
## What not to do

* **Never put a key next to its ciphertext**: no age identity, vault password file or unseal key
  in either repository, not even in an ignored file next to the checkout by habit.
* **Never attach a self-hosted runner to a public repository**: any fork's pull request could run
  code on a machine inside the lab.
* **Never run a persistent self-hosted deploy runner**, and never one without the job-started
  hook: labels do not stop another workflow from landing on it, and a persistent runner keeps what
  that workflow left behind for the next deploy ([the self-hosted runner](#the-self-hosted-runner)).
* **Never use `pull_request_target`** in either repository, and never run the deploy on a pull
  request: it would hand the Environment's secrets to code someone else wrote.
* **Never echo a secret**, never expand `${{ secrets.* }}` inside a `run:` script, never turn on
  `set -x` or step debug logging in the deploy, never enable Ansible diffs there.
* **Never `sops -d` into a file inside the working tree**; the skeleton's `.gitignore` catches
  `*.dec.*`, but a decrypted copy is a plaintext leak waiting for `git add -A`.
* **Never copy private data into the public repository**, even "temporarily" on a branch: the
  history is public the moment it is pushed (ADR-0011).
* **Never store unseal keys in OpenBao, an Actions secret or a repository**: they are what
  recovers OpenBao when everything else is gone.

## Variables at a glance

| Variable | Read by | Meaning |
|---|---|---|
| `HNX_EXAMPLES_DIR`, `HNX_DATA_DIR` | `homelabnext/paths.py` | where default example data (the real lab, here) is found |
| `HNX_CUSTOMIZATIONS_DIR` | `hnx custom` | the overlay's customization records |
| `HNX_SECRET_<NAME>` | the `hnx_secret` lookup (when `BAO_ADDR` is unset), registry delivery | one credential, by its `secret:<name>` |
| `BAO_ADDR`, `BAO_CACERT`, `BAO_TOKEN` or `BAO_ROLE_ID` + `BAO_SECRET_ID`, `BAO_KV_MOUNT`, `BAO_FIELD` | the `hnx_secret` lookup | when `BAO_ADDR` is set, every `secret:<name>` from OpenBao KV v2 by name, one revoked token per lookup |
| `BAO_CACERT_PEM`, `TS_OAUTH_CLIENT_ID`, `TS_AUDIENCE` | `deploy.yml` (Environment variables) | the OpenBao CA certificate; the Tailscale federated identity |
| `ACTIONS_RUNNER_HOOK_JOB_STARTED`, `HNX_DEPLOY_REPOSITORY` | the self-hosted runner service | the job-started hook and the one repository whose `deploy.yml` it accepts |
| `HNX_SOPS` | `homelabnext/sops.py` | the sops binary (default: `sops` on `PATH`) |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | sops | the age identity that decrypts |
| `HNX_VAULT_PASSWORD` | `bin/vault-pass-client.py` | the ansible-vault password (from the Environment) |
| `HNX_VAULT_PASSWORD_REF`, `BAO_ADDR`, `BAO_CACERT`, `BAO_TOKEN` or `BAO_ROLE_ID` + `BAO_SECRET_ID`, `BAO_KV_MOUNT`, `BAO_FIELD` | `bin/vault-pass-client.py` | the password from OpenBao by name instead (no redirects followed; a token it minted is revoked after the read) |
