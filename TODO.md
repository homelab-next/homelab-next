# Operator to-do: standing up the lab

The steps only the operator can take to stand up a lab from this repository and its private
overlay, in order. Agents add items here and never tick them; the operator ticks or deletes them.
Nothing here names a real host, address or account: those live in the private overlay. The full
procedure is [docs/private-overlay.md](docs/private-overlay.md), "Bootstrapping a new server".

## 1. Repository settings (GitHub settings no test can check)

- [x] **Require `lab-ok` on `main`.** It is the one stable check over the real lab-in-a-box stack
  that CI runs on every pull request. Until it is required, a pull request can merge with the
  real stack failing.
  Checked 2026-12-23: the ruleset on `main` requires it.
- [x] **Require `real-tools` on `main`.** It runs the `nft -c`, `dnsmasq --test` and root-only
  user-switching tests with the tools installed and required (`HNX_REQUIRE_TOOLS`); it feeds no
  aggregate check, so until it is required a red run does not block a merge.
  Checked 2026-12-23: the ruleset on `main` requires it.
- [x] **Never require the `experimental` job.** It runs the tests of components listed in
  `tools/experimental.yml` and is allowed to fail. Before any experimental component is enabled
  anywhere, return it to the blocking set: delete its `tools/experimental.yml` entry and restore
  its gates and invariants in one change.
- [x] **Create the `experimental-growth` label** (Issues, Labels). CI's precheck job (the experimental
  ratchet) lets `tools/experimental.yml` grow only on a pull request carrying it (CONTRIBUTING.md, "Experimental
  and frozen components"); until it exists, no change can add to the list. Apply it yourself only:
  anyone with triage or write access can label a pull request, so the label is only as strong as
  that access. It approves only the head it is applied to: apply it on the final diff, and remove
  and re-apply it after any later push.
  Checked 2026-12-23: the label exists.
- [ ] **In the private overlay, require the `checks` job on `main`**, with pull requests and Code
  Owners review. It is the last job of `checks.yml` and needs every other one, `swap-gate`
  included, so it is the one check to require.
- [x] **In the private overlay, merge the first `lab/model_roles.json` by an owner override.**
  `swap-gate` has no base table to hold the first one against, so it exits 2 and `checks` fails.
  Every later change is gated normally ([docs/modules/swap-flow.md](docs/modules/swap-flow.md),
  "The overlay's gate").
- **Overtaken 2026-12-22: the deploy seat is now the only way to deploy.**
  Was: **In the private overlay, move `HNX_REF` into the tracked file `locks/hnx-ref`** and take up
  the template's new `checks.yml` and `deploy.yml`, in one pull request you review and merge: the
  file holds one full homelab-next commit SHA on its `main` (the value of today's `HNX_REF`
  variable, if that commit is on `main`), and both workflows refuse any other. Then delete the
  `HNX_REF` variable (repository and `production` Environment), so nothing outside review can
  change what runs. Branch protection needs no change: the required `checks` job already needs
  the new `hnx-pin` and `lab-specs` jobs ([docs/private-overlay.md](docs/private-overlay.md), "The pinned homelab-next commit").
  In the same pull request, change the overlay's own `CLAUDE.md` ("Validate lab data") to read
  the pin from `locks/hnx-ref` instead of `gh variable get HNX_REF`, so agents stop reading the
  variable you delete.
- [ ] **Give agents their own GitHub identity** (ADR-0046, accepted 2026-12-22, decisions 1, 2
  and 8; the GitHub App build is planned for January;
  [ADR-0046](docs/adr/0046-repository-governance-agents-are-not-the-operator.md)). Until then
  agents act with your token, so GitHub cannot tell them from you:
  - create the GitHub App with decision 1's permissions and install it on homelab-next and the
    overlay only;
  - put the App's private key with the token mint;
  - remove every route that acts as your account from agent environments: tokens, `gh` logins,
    SSH and deploy keys, and hosted-session GitHub connectors and MCP servers authorised as you;
  - check whether your plan offers organisation required-workflow rules (decision 2), and record
    the answer on the ADR;
  - once the leak-watch template has merged (implementation step 8), create the overlay's
    `leak-watch` Environment and age identity and seal the deny-list to it.
  Do not apply the rulesets yet: that is a later item (implementation step 7), because applied
  early the required checks never report.

## 2. Secrets and the deploy path (before the first deploy)

- [ ] **Put your age public key in the overlay's `.sops.yaml`**, replacing the placeholders, and
  the deploy identity's public key (below). Public keys only; the deploy identity's private key
  goes only into the `production` Environment secret `SOPS_AGE_KEY`.
- [x] **Initialise and unseal the secrets store for the first time, and create its KV version 2
  mount (`secret/`).** `hnx secrets seed` refuses a version 1 mount.
- [ ] **Seed the secrets store and revoke the root token**: `hnx secrets plan`, then `hnx secrets
  seed` with the overlay's `lab/secrets.yml` (docs/private-overlay.md, "Seeding the
  credentials"). Keep the break-glass material (unseal shares, the root-token recovery path, your
  age identity) off the lab, by hand.
- [ ] **Create the deploy identity**:
  - an AppRole that can read only the deploy's paths, with short TTLs, bound to the deploy's
    addresses;
  - a second age identity for the deploy, its recipient added to `.sops.yaml` (`sops
    updatekeys`).
- **Overtaken 2026-12-22: the deploy seat is now the only way to deploy.**
  Was: **Give the deploy a path into the lab** (`HNX_DEPLOY_PATH` is `tailscale` or `self-hosted`):
  the VPN with a federated identity (tag `tag:ci-deploy`, subject the `production` Environment), or
  an ephemeral just-in-time self-hosted runner. Never a persistent runner.
- **Overtaken 2026-12-22: the deploy seat is now the only way to deploy.**
  Was: **Create the overlay's `production` Environment**, with deployment branch `main` only.
  - Secrets: `BAO_SECRET_ID`, `SOPS_AGE_KEY`, `DEPLOY_SSH_KEY`; `ANSIBLE_VAULT_PASSWORD` only if the
    vault password is not in the secrets store.
  - Variables: `SOPS_VERSION`, `SOPS_SHA256`, `HNX_DEPLOY_PATH`, `BAO_ADDR`, `BAO_ROLE_ID`,
    `BAO_CACERT_PEM`, `HNX_VAULT_PASSWORD_REF`, and for the VPN path `TS_OAUTH_CLIENT_ID` and
    `TS_AUDIENCE`. Not `HNX_REF`: that is the tracked file `locks/hnx-ref` (section 1).
- **Overtaken 2026-12-22: the deploy seat is now the only way to deploy.**
  Was: **Record host keys** in the overlay's `ansible/known_hosts`, checking each fingerprint out of
  band.
- **Overtaken 2026-12-22: the deploy seat is now the only way to deploy.**
  Was: **Run the first deploy by hand** (`deploy.yml` on `main`, from the overlay's Actions page or
  `gh workflow run deploy.yml --ref main`) and watch it.

## 3. Identity (after the first deploy)

- [x] **Stand up the identity provider and the auth proxy** (ADR-0034):
  1. choose where the identity provider runs and set the overlay's `idp` row to it;
  2. put each OIDC client secret in the secrets store, one entry per service under `idp/clients`
     (the auth proxy's included). Put each app's break-glass local admin under its own name in
     the secrets store, never in the identity provider;
  3. import the generated `idp/realm.json`, which creates every group the overlay's roles name;
  4. **create your own user, enrol its one-time password, and add it to the admin group**
     (`lab-admins` unless you renamed it) **before the auth proxy goes live**: a signed-in user
     in none of a site's groups gets 403, so with nobody in the group every gated site refuses
     everyone;
  5. deploy the auth proxy;
  6. give other users a temporary password and enrol their one-time-password device with them in
     person (first-sign-in enrolment trusts whoever holds the password at that moment).
- [ ] **Verify sign-in live** (none of this has run against a real identity provider yet):
  - a user with no passkey cannot finish a browser sign-in without registering one (unless in the
    exempt group, if one is set), and every password grant is refused (passkeys, not one-time codes:
    [modules/keycloak](modules/keycloak/README.md));
  - a signed-in user outside a site's groups gets 403;
  - a sign-in return link whose query contains `&` comes back intact.

## 4. Lab bring-up

- [ ] **Lake readers and ceilings** (ADR-0033):
  1. declare `tlp_readers` (including `analyzer:novelty`) in the overlay;
  2. render `lake-access.json` (`hnx modules render`) and load it into the query engine, and
     again after every change to `tlp_readers`;
  3. **make the engine authenticate each reader id** (it must never accept a bare user header):
     turn on its password authenticator (over https; people may keep signing in through the IdP
     beside it) with a password file holding one entry per reader login, the reader id with its
     first `:` written as `.` (`analyzer.novelty`, `profile.x`, ...), plus one for the login the
     conformance and swap-rehearsal runs use (`hnx-conform` by default, the rehearsal's `--user`);
     map logins back with a user-mapping **rules file** (the single-pattern setting keeps only the
     first group): first pattern `(profile|module|analyzer|user)\.(.+)`, user `$1:$2`, so each
     session user is the whole reader id again, then pattern `(.*)`, user `$1`, so a login with no
     prefix (`hnx-conform`) stays itself; each `group:` reader is the engine group of that name,
     not a login;
  4. **deny impersonation**: a signed-in reader must not name another user in its user header.
     `lake-access.json` carries the rule (nobody may act as another user); load it as the
     engine's access control and add no other impersonation rule;
  5. **make the catalog authenticate too**: a `lake-catalog` reachable off loopback must require
     its token, and it must not hand storage credentials (or the object store be readable) to
     anyone but the engine, since a reader reading the data files directly skips every row filter;
  6. put each reader's password in the secrets store as `lake-query/readers/<login>` (for the
     novelty analyzer `lake-query/readers/analyzer.novelty`, delivered to `hnx novelty` as
     `HNX_SECRET_LAKE_QUERY_READERS_ANALYZER_NOVELTY`; for the rehearsal's default login
     `lake-query/readers/hnx-conform`, passed as `--credential`); the client refuses a
     non-loopback lake without one;
  7. confirm a reader with no password, or a wrong one, is refused; a signed-in reader that sends
     another reader's id as its user is refused; and a reader below `red` sees only rows at or
     below its ceiling.

  The lake starts fresh, so there is nothing to backfill. `hnx modules tlp-backfill` is only for
  a table created before it had a `tlp` column.
- [ ] **Check lake parity against the lab's own query engine**, once an agent pull request has
  added a `tlp` query to `tests/lake/fixtures/queries.py` and re-recorded the cassette.
- [ ] **Novelty baselines** (ADR-0036):
  - write the first novelty spec in the overlay;
  - schedule `hnx novelty run` (the repository ships no timer for it);
  - set `learn_days` and `min_history_days` per profile;
  - keep lake retention at least `learn_days` for every profiled table;
  - scope the analyzer's catalog credential to the `novelty_finding` table.

  Profiles stay warming, with no findings, until they hold `min_history_days` of data.
- [ ] **Agent memory retraction** (ADR-0037 decision 12; only if agents run with memory):
  create `/etc/homelabnext/memory-operators.yml` (owned by root, mode 0644) listing
  `operators`, the agent runtime's and broker's users, and `deny_file`: an absolute path in a
  directory root owns and the runtime cannot write (create that directory root-owned, mode
  0755; the deny file appears there on the first retraction, root's, mode 0644). Point the
  runtime's `FileBackend(..., deny_path=)` at the same path (`memory.deny_path_from`). Keep the
  memory state file owned by the runtime user, which must not be root; run `hnx agent memory`
  via sudo.
  Checked 2026-12-23: does not apply yet. The shipped agent runtime runs with memory off and no
  operators file is deployed; do this before any agent gets memory.

## 5. Decisions waiting on you (not blocking stand-up)

- [x] **Accept ADR-0036 (novelty baselines).** That ends the draft status of its novelty spec
  schema and of its amendment to ADR-0033 decision 6. Accept, too, the other ADRs whose code has
  shipped but whose **Status** line still reads `proposed`.
  Checked 2026-12-23: ADR-0036 reads `accepted` (2026-12-18). The operator accepted ten more
  records on 2026-12-22 and deferred the rest (the item below). The novelty spec schema is still
  marked draft until it is frozen.
- [x] **Decide the proposed ADRs listed in ADR-0046 decision 10**: accept, reject or leave each,
  the batch 0039 to 0049 as the last group. Accepting one decides it; its implementation follows.
  Checked 2026-12-23: each listed record is accepted, superseded (0022) or deferred by the
  operator (0008, 0031, 0035, 0048; the item below).
- [ ] **Decide the deferred records**: 0059 still reads `proposed`. The operator deferred six records on
  2026-12-22 and on 2026-12-25 said yes to all six; 0008, 0031, 0035, 0048 and 0050 read `accepted`. 0059 names
  its own condition (step 6 of its implementation plan, where a case's details arrive as a message), which is not
  complete.
- [ ] **Confirm or overturn the defaults in pull request #59 (broker-only actors).** The first is
  ADR-0030 decision 1: a site's `--classes` table may not class a packaged capability or tier
  down. The second, that there is no per-record waiver for the tool-class floors, is in #59's
  "Decisions defaulted" table, which lists nine more.
