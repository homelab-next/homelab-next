<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog: module `keycloak`

## 0.1.0 (unreleased)

- `keycloak_client_secret_refs` (client id to `secret:<name>`, default empty) names another secret store entry
  for single clients, so a leaked client secret can be replaced under a new name (README, "Replace one
  client's secret").
- `playbooks/upgrade.yml` failed at its converge step (a recursive template) for either target; fixed.
- The admin API needs the client scope `kc-admin-api` in a token since 26.8.2 (401 without); `admin-cli`
  gets it from the upgrade, a site's own client of that API must be given it.
- Keycloak 26.8.4 (from 26.8.2), pinned by tag and digest: the vendor's security fixes, among them
  CVE-2026-114461 (passwordless WebAuthn, fixed in 26.8.3). The database migrates forward only: go
  back by restoring the export taken before the upgrade with the old image pinned.
- First version (Stage 5, H4): the `idp` provider on Keycloak 26.8.1 with PostgreSQL 17.10, both
  pinned by tag and digest, as `compose_app` containers in the module's slice. HTTPS only on the
  guest's address with a certificate from the lab's internal CA; the database unpublished.
- The `idp_realm` generator's realm imported, then converged through the admin API on every run
  (flows created when missing, never edited in place; users never touched): a password and a
  passkey (WebAuthn, user verification required) on every browser sign-in, every direct grant
  refused, no one-time code, the reserved usernames refused by the user profile.
- Health: OIDC discovery and its issuer, WebAuthn required in the approvers' flow, no OTP, no
  user holding a reserved username, the database reachable, clients and groups as rendered.
- Export (pg_dump plus the realm's partial export, sha256 listing), backup, a checked restore
  (pg_restore in one transaction, the IdP stopped), a documented restore drill.
- An opt-in, narrow passkey exemption: `hnx registry generate --mfa-exempt-group GROUP` (the
  `idp_realm` generator's `mfa_exempt_group`, default none: nothing changes) renders the browser
  flow under the new alias `hnx-browser-mfa-exempt`, the passkey REQUIRED inside a CONDITIONAL
  subflow that a negated `conditional-user-role` test skips only for members of GROUP (which
  carries the realm role of the same name). The password is still required of everyone; the
  direct grant is still refused. Health leaves the group's members out of the passkey check and
  fails if the condition differs from the rendered one. Membership is runtime data.
- The conformance adapter `homelabnext.conform.adapters.keycloak` (a scratch realm,
  client-credentials tokens, RS256 against the JWKS, introspection for revocation).
