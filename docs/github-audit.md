---
summary: "The GitHub audit log into the lake: the endpoint and permission GitHub asks for, the token, the closed list of stored fields, gaps, metrics and roll-out."
summary_of: outline:sha256:0063ef47e92ef077
---
# GitHub audit log into the lake

Module [`github-audit`](../modules/github-audit/README.md) pulls an organization's audit log and the
lake writer commits it to `soc.github_audit`. It is the record of who changed a ruleset, an Actions
variable, a runner, a member or an App, and of pushes and clones.

## What GitHub asks for

Checked against GitHub's documentation on 2026-12-22.

- Endpoint: `GET /orgs/{org}/audit-log` (`include=all`, `order=asc`, `per_page=100`, `phrase=created:>=<time>`,
  cursor pagination by the `Link` header). The organization must be on GitHub Enterprise Cloud.
- Caller: an organization owner. A classic personal access token needs the `read:audit_log` scope and
  nothing else. A fine-grained token needs the organization permission "Administration: read", which
  reads more than the audit log, so the classic token is the narrower of the two.
- Limit: 1,750 requests an hour per user and address.
- Retention: 180 days; git events (push, clone, fetch) 7 days.

## The token

1. Signed in as an organization owner: Settings, Developer settings, Personal access tokens, Tokens (classic),
   Generate new token (classic).
2. Name it, set an expiry, tick `read:audit_log` only, generate, copy it once. With single sign-on, also
   authorize it for the organization.
3. Put it in the secret store under the name `github_audit_login_ref` points to (`secret:github-audit/token`).

The converge reads it from the store into a root-only file (mode 0600); systemd hands it to the run as
a credential. It is never an environment variable or a command-line argument. After a new token is
stored, converge again. A missing token stops the converge; a missing, expired or revoked one fails the
run (`hnx_github_audit_token_refused 1`, a failed unit).

## What is stored

A closed list: an event is never copied whole. The label (`tlp`) is the site's `github_audit_tlp`.

| Column | What |
|---|---|
| `uid` | GitHub's `_document_id`, the key duplicates are dropped on |
| `time` | the event's time (UTC) |
| `action`, `operation_type` | what was done |
| `actor`, `actor_is_bot`, `actor_is_agent` | the login that did it |
| `user`, `permission` | the login acted on, and the permission given |
| `org`, `repo`, `branch` | where |
| `programmatic_access_type` | the kind of credential (never the token or its id) |
| `variable_name` | an Actions variable or secret changed: the name, never the value |
| `ruleset_id`, `ruleset_name`, `ruleset_enforcement`, `ruleset_bypass_changed` | a ruleset change |
| `overridden_codes` | the protections a push or merge went past |
| `runner_name`, `integration` | a runner, or an App |
| `tlp` | the row's label |

Not stored: IP addresses, location, user agent, e-mail addresses, token ids and hashes, commit and pull
request titles, request ids, and every other field. A stored text value that holds an e-mail or an IP
address becomes `[removed]`. The login names are personal data: they are why the rows are labelled.

## The position, gaps and duplicates

- Each run starts `github_audit_overlap_s` (2 hours) before the newest event it has stored, because GitHub
  can list an event after a newer one. An event that appears later than that overlap is missed.
- The position moves only after the object store has taken the rows, so a run that is killed or cut reads
  some events again and skips none. The lake writer drops a repeated `uid`. The host holds no data of its own.
- A cut connection or a server error is tried 4 times. A rate limit ends the run cleanly (exit 0) and the
  next run continues; the run also stops while 100 requests of the hour are left.
- The first run reads `github_audit_lookback_days` (7). A stop longer than 7 days loses git events at GitHub.
- A damaged position file fails the run instead of starting over. Removing it starts again from the lookback.

## Metrics

`hnx_github_audit.prom` in the node exporter's textfile directory: `hnx_github_audit_last_run_timestamp_seconds`,
`..._last_run_ok`, `..._last_success_timestamp_seconds` (the last run that reached the end of the log),
`..._lag_seconds`, `..._token_refused`, `..._rate_limited`, `..._events_total`.
The health hook fails on a failed last run, or none in an hour.
Alert on the age of the last success: it also covers a timer that stopped and a rate limit that never ends.

## Roll-out

1. Deploy the runtime release to the guest, place the module's `server` role, allow it to reach
   `api.github.com` and the object store, and give it its own object store key (put under the staging prefix only).
2. Make the token (above).
3. Add `github_audit` to the lake writer's `lake_writer_tables` (the whole list) and converge the lake writer:
   it creates the empty table.
4. Converge `github-audit` with `github_audit_enabled: true`.
5. Check: `hnx_github_audit_last_run_ok 1`, rows in `soc.github_audit`, and for one fixed past hour the same
   count as GitHub's API gives; stop the timer for 30 minutes, start it, count again.
