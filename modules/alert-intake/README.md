

https://github.com/user-attachments/assets/6fbbb991-b077-4283-84c2-0528d287647c

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `alert-intake`: the SIEM's alerts into the case store

A feature module ([module manifest](../../docs/modules.md), draft; ADR-0049 decision 5 names it
`alert-intake`). It replaces the old SOAR flow (SIEM alert at a level, to the SOAR product, to the case
store and a page). The SIEM's integration posts each alert it raises as one `homelabnext.alert.created`
event; this service validates it, records an **alert** (never a case, unless the site's policy says so)
through the `cases` contract, and pages for a new high-severity one.

| | |
|---|---|
| Needs | `cap:case-management` (provisional), `cap:notify`, `cap:secrets` |
| Host role | `server`: kind `vm`, baseline `base`, 1 vCPU, 512 MB. Place it where the SIEM, the case store and the notifier all answer |
| Role | `alert_intake`: a stdlib script and one systemd service (`PrivateUsers=`: another unit of the same account cannot open its files or environment). No container, no runtime release |
| Config secrets | the webhook token, the case store's key and CA, the notification token, and the events intake token when events are on (names in `module.yml`) |
| Egress | none declared: the case store and the notifier are slots the module requires |

## The webhook

`POST /v1/alerts` on `alert_intake_listen_address:alert_intake_port`, `Authorization: Bearer <token>`,
body one `homelabnext.alert.created` 1.4 event (CloudEvents structured JSON, `schemas/events/alert.created`).
`GET /healthz` answers `{"status":"ok"}` with no credential.

| Answer | Meaning |
|---|---|
| 202 | handled: `{alert, severity_id, count, paged, case, duplicate}` |
| 400 | malformed (the schema's checks, spelled out in the script) |
| 401 | missing or wrong token |
| 403 | the event's `source` is not `alert_intake_allowed_source` (the SIEM's): only the SIEM may raise an alert |
| 409 | this event id was handled with a different body |
| 413 | body over 256 KiB |
| 502 | the case store or the notifier failed: **retry the same event**; progress is kept, so nothing is double-counted or re-paged |

## What it does with an event

1. **Idempotent by event id** (the shared state store, newest 5000; a corrupt file stops the service rather than starting empty): a redelivery is answered from the state and runs nothing.
2. **Dedup key** = `detection`, the sorted `entities` (ADR-0049) and `data.origin.rule` when present; `create_alert(..., dedup_key=)` collapses a
   repeat into the open alert's `count` (the contract's rule, done by the case store). A repeat never pages. When the
   answer to `create_alert` was lost, the same event's retry finds the alert it made itself with a count above 1; that
   is still a NEW alert, unless another event had made it.
3. **Promotion** only if `alert_intake_promote_min` names a severity (default empty: alerts, not cases).
4. **Paging**: a NEW alert (not a repeat) at or above `alert_intake_page_min` (default `high`; the old lab paged only
   its top tier, so a SIEM level mapped below `high` never pages) is sent once to `alert_intake_notify_url`
   (the shared notification sender: bearer token, no redirect, topic `alert_intake_notify_topic`). `info` is recorded as `low`.
5. **Canary**: a detection id under `alert_intake_canary_prefix` (default `det:canary`) is recorded, dismissed with the
   reason `canary` and never pages (ADR-0049's E-01 canary starts here; the daily criterion is the SIEM
   module's to schedule).

## An event for a triage agent

Off by default. With **`alert_intake_event_intake_url`** set (the events intake's POST URL, path `/v1/events`,
[events](../../docs/events.md)) each NEW alert (not a repeat) that is not a canary, whatever its severity, is also
announced as one `homelabnext.ops.alert.firing` event of source `svc:alert-intake`, so that a StackStorm rule can
start a triage agent at once ([docs/stackstorm.md](../../docs/stackstorm.md), D03).

- **No alert text.** `data` is `alert_ref` (`alert:SecurityAlert@<case store alert id>`), `alertname`
  `SecurityAlert`, `instance` (the alert id), `severity` (info and low are `info`, medium and high `warning`,
  critical `critical`) and `active_at` (the SIEM event's time). Never the title, an entity or a rule: whoever
  caused the alert chose those. An alert id outside the schema's character set is not posted, only logged.
- **After the record and the page, and after the answer.** The SIEM gets its 202 first; a slow or dead events
  intake delays and fails nothing. A failed post is one log line (the alert and the status or error class, no
  token, no reply).
- **One attempt, in practice.** The post follows the 202, and `modules/wazuh`'s sender does not deliver an answered
  event again. A failed post therefore starts no agent for that alert; the agent that the next alert starts reads the
  waiting alerts itself, and a site should also run it on a schedule. Should the same SIEM event come again, it is
  posted with the same id; one already accepted (or answered `409`) is not posted twice. Alerts finished before the
  events were switched on are not announced. A restart of the service while a post is
  under way loses that event without a log line.
- **Token and TLS.** `alert_intake_event_intake_auth_ref` (`secret:alert-intake/event-intake-token`) is read only
  when the URL is set and written to the root-only `credentials/logins.env` beside the other tokens. The URL is
  https, or plain http to loopback only (no opt-in for the LAN); `alert_intake_event_intake_ca_ref` names a
  private CA (empty: the system roots). No redirect and no proxy.
- **A second look** (`alert_intake_event_second_look_min`, 0 to 60 minutes, default 0: none). An agent that starts
  within minutes can look before the events behind the alert are readable where it looks. With the setting above 0
  the event is posted **once more** after that time, under an id of its own and with the same `data`, when the alert
  is still new in the case store; when the case store cannot be asked it is posted anyway. Alerts within a minute
  of each other share one second event, which names the first of them still new. Canaries and repeats get none. It
  pages nothing and a failed post is one log line. **What waits is in memory only: a restart loses it**, and the
  agent's own schedule is what remains. Set it above the rule's coalesce window (D03: 10 minutes, so 11 or more),
  or the rule folds the second event into the first one's job.
- **The events intake needs** a publisher entry `{name: alert-intake, token: secret:<the same>, types:
  [homelabnext.ops.alert.firing], sources: [svc:alert-intake]}`.

## Metrics

With **`alert_intake_textfile_dir`** set (the node exporter's text folder; off by default) the service writes
`hnx_alert_intake_entered_timestamp_seconds{alert="<id>"}`: when each alert of severity `high` or above (the SIEM's
level 12 and up) that it made in the case store in the last 30 days entered it, from its own state. Ids and times only;
a repeat and a canary are not listed. The file is written after each event and every 10 minutes
(`hnx_alert_intake_metrics_timestamp_seconds`). The state keeps the newest 5000 events, so after a storm old entries
leave the file early; the metrics server still holds what it has scraped.

## What a person sees on the alert

`alert_details` (one function in the script) is the whole set, in names no case store owns: `time` (UTC), `host`, `user`, `ip`,
`domain`, `process` (the file name only), `rule` and `level` (from the event's `data.origin`), `detection` and `reference`
(`siem:<date>:<alert id>`, to find the record again in the SIEM's archive of that day). No command line, no log text, no secret.
An adapter that has `annotate(alert_id, details)` gets it after the page; it is not part of the `cases` contract. The DFIR-IRIS
adapter writes `alert_context.hnx_*`, the event time and one description line; the first event's details stay, `hnx_last_seen`
follows repeats. Alerts recorded before this gain details only when they repeat, and never get a first time.

## The adapter is the site's

The service names no product. `alert_intake_cases_adapter` (`module:factory`) is the case store's `cases` adapter and
`alert_intake_adapter_file` its one source file on the control host (the module is the file's basename), which the
role copies to the guest beside the contract file (`conformance/protocols/cases.py`, vendored in
`files/cases_contract.txt`; a test keeps it equal to the repo's). The service also imports the shared libraries `homelabnext.notify` and `homelabnext.state` (a fixed set of 12 files the role copies from
`alert_intake_homelabnext_dir`; a test computes the set from the script's real imports). The adapter must use only the standard library
and that contract file; the repository's `homelabnext/conform/adapters/cases_iris.py` is such an adapter (DFIR-IRIS
2.4.29, passing the `cases` suite with `--strict`: `hnx conform run cases --strict --target cases-iris`).
The role writes its settings
(`base_url`, `credential` as a secret reference, `ca_file`, plus `alert_intake_cases_settings`) to `cases.json`
and the key itself to a root-only environment file under the variable the reference names.

## What the overlay adds

- the guest and the `server` placement; the instance; the group variables `alert_intake_logical_id`,
  `alert_intake_listen_address`, `alert_intake_allowed_source`, `alert_intake_cases_adapter`,
  `alert_intake_adapter_file`, `alert_intake_homelabnext_dir`, `alert_intake_cases_url`, `alert_intake_notify_url`,
  `alert_intake_notify_topic` (and `alert_intake_notify_plaintext: true` for a notifier reached over plain http);
- firewall rules: the webhook port from the SIEM only; the case store's port and the notifier's out (and the events intake's, with events on);
- the four secrets in the secret store (webhook token, case store key and CA, notification token); the case store
  key may be the provider's own, by the overlay's grant;
- the SIEM's integration: its URL and token (the SIEM module's README has the contract it posts).

## Install, health, backup

`ansible-playbook -i <inventory with --selection> modules/alert-intake/playbooks/install.yml`, or the apply path.
`health` proves the files, the unit, `/healthz` and that the webhook refuses a call with no token; it does not call
the case store or the notifier. `export` writes `state.json` (the per-event progress) under `export/<stamp>/`;
`restore` replaces the live state from one (the form is checked first). The alerts are the case store's data.

## Where it listens: loopback behind the edge

The webhook is plain HTTP and its bearer token is the only thing authenticating `POST /v1/alerts`, so
`alert_intake_listen_address` is **loopback** (or an address named in `alert_intake_edge_link_addresses`,
an overlay address of this guest): `validate` refuses a plain LAN address and all interfaces
(`hnx_edge_bind_problem`). The caddy edge serves the TLS and forwards to it; the SIEM's integration posts
to `https://<intake public hostname>/v1/alerts` (the SIEM module's `wazuh_alert_forward_url`, which must
be https). The site declares the intake's row in its own lab registry (`public_hostname`, `auth: own`,
`grants.public_routes`).
