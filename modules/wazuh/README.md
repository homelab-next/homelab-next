

https://github.com/user-attachments/assets/29cfc2b3-0069-4c89-940c-ff23c46634d2

<!-- SPDX-License-Identifier: Apache-2.0 -->
# wazuh: the SIEM provider

Fills the `siem-source` and `hot-index` slots (both provisional: neither has a contract yet) with
the Wazuh manager, its indexer and its dashboard, as three `compose_app` containers in the module's
slice on one guest (ADR-0049 decision 2, ADR-0027). The manager receives the agents' events and
runs the rules; the indexer holds the hot index (30 days); the dashboard reads both. Real values
(the guest, names, secrets, rules) are the site's: the overlay's `lab/modules.yml`,
`lab/services.yml`, group variables and secret store. **This page is also the API contract the
agent control, the log pipeline and the alert intake build against.**

## The contract (what other modules rely on)

All ports are published on the guest's own address (`wazuh_bind`, never all interfaces); the
hypervisor's per-VM firewall is the control that decides who reaches them.

| What | Port | Protocol | Who | Notes |
|---|---|---|---|---|
| Agent events | 1514 | tcp | agents, sensors' agents | the registry row `siem-source` (host and port); the siem-agent control resolves the manager by the instance's logical id |
| Agent enrolment | 1515 | tcp (TLS) | agents, once | refused without the **enrolment password** (below); the siem-agent control passes it to `agent-auth` |
| Manager API | 55000 | https | the dashboard, health, census | account `wazuh-wui`, password `secret:wazuh/api-password`; a token from `POST /security/user/authenticate` |
| Indexer API | 9200 | https | the manager, the dashboard, the export; the `hot-index` slot (no row of its own: the module is one instance for both slots) | account `admin`; the certificate is from the module's private CA and names the guest's address |
| Dashboard | 5601 | http | the edge only | no TLS of its own: the edge terminates it and signs people in (below) |
| Syslog input | 5514 | udp | the log pipeline on the guest | only when `wazuh_syslog_allowed_ips` is set; the manager sees the sender as one of those addresses |

**Enrolment endpoint.** An agent enrols with `agent-auth -m <manager host> -p 1515 -P <password>`
(the `wazuh_agent` role does this). The password is the secret `secret:wazuh/enrollment-password`
(the role default `wazuh_agent_enrollment_ref` of the `siem-agent` control points at the same
name in the module's own namespace). A request without it is answered `Invalid password` and no
agent is created. Re-enrolment after the manager lost its keys is a deadlock the old lab recorded
(LL-113): the module's restore brings the keys back (`manager-state.tar`), so restore before
re-enrolling anyone. Agents of this release (4.14.11) and older may connect; a newer agent may not.

**The agent verifies the manager.** The enrolment service presents a certificate the role issues once
(create-only, under `certs/enrollment.pem`) from the stack's private CA, carrying the names in
`wazuh_enrollment_cert_names` (the guest's address by default; add the manager's DNS name when agents
enrol by name; a change reissues it and recreates the manager's container). The siem-agent control and `agent_rehome`
enrol with `WAZUH_REGISTRATION_CA` / `agent-auth -v`, so the shared password is sent only to a manager
whose certificate chains to the CA. The CA is **public** (`certs/root-ca.pem` of the data root); it
reaches the agents as the secret `secret:siem/enrollment-ca` (the control's
`wazuh_agent_enrollment_ca_ref`): store it once, e.g. `bao kv put secret/siem/enrollment-ca value=@root-ca.pem`.
An agent already enrolled keeps its key (the CA matters at enrolment and re-home).

**Secrets (by name; values are the site's, in OpenBao).** `secret:wazuh/enrollment-password`
(consumers: every agent), `secret:wazuh/indexer-admin-password`, `secret:wazuh/dashboard-password`,
`secret:wazuh/api-password`, and, only with the alert integration on,
`secret:wazuh/alert-forwarder-auth` (the whole `Authorization` header value). Forms are enforced
before any container sees them: 16 to 64 of `A-Z a-z 0-9 . _ ~ -`, all different; the API
password also needs a lower, an upper, a digit and one of `. ~ -` (the manager API's policy).

**The streams (for the log pipeline on the same guest).** The manager writes JSON, one object per
line, under the data root (`/var/lib/hnx-modules/wazuh` by default):

| File | Content |
|---|---|
| `manager/logs/alerts/alerts.json` | every alert (level 3 and up): `timestamp`, `rule` {`id`, `level`, `description`, `groups`, `mitre`}, `agent`, `manager`, `id`, `full_log`, `decoder`, `data`, `location` |
| `manager/logs/archives/archives.json` | every event the manager received, decoded or not (`logall_json`); large, rotated daily |

Both are rotated daily by the manager and compressed under `manager/logs/{alerts,archives}/<year>/<month>/`;
the manager keeps `wazuh_logs_keep_days` (14) days of them. The files belong to the manager's service
group, **gid 999** (`wazuh_manager_gid`), mode 0640: a reader joins that group (`group_add: [999]`)
and mounts `manager/logs` read-only. A reader never writes there, and follows the file across the
daily rotation (a tail by inode, not by name). Nothing under `manager/` is a place to put a file: the
product's own init owns it.

**The syslog input.** Set `wazuh_syslog_allowed_ips` and the manager listens for syslog on UDP 5514 of
the guest's address (container port 514). The log pipeline forwards the router's and the appliances'
syslog to it after it has set the labels (ADR-0049 decision 3), so the product's decoders and rules
keep working on them. The allowed addresses are the sender as the manager sees it (the pipeline's
container network); the control that decides who may send is the guest's firewall, which admits no
one else to this port.

### Windows event channels

**This setting reaches EVERY Windows agent of the group `default`, not one machine.**
`wazuh_windows_event_channels` (default none) names event channels that each of them sends in addition to what
its own configuration reads, for example
`["Microsoft-Windows-Windows Defender/Operational"]`, so that Defender's finds reach the manager's stock rules (do
not list a channel the agents read already). The role writes them into the manager's `shared/default/agent.conf`
after its `verify-agent-conf` accepts the file, without a restart of the manager. A changed shared file goes to
EVERY agent of the group, Linux ones too (one `merged.mg` per group), and each of them restarts itself once;
only the Windows agents read the channels. A shared file written by hand (anything beyond the product's empty
form, a comment of your own included) is left alone while this list and the two settings below are empty and
refused otherwise.

### Windows watched folders

**This setting too reaches EVERY Windows agent of the group `default`, not one machine.**
`wazuh_windows_watched_folders` (default none) lists absolute folder paths, for example
`['D:\Shared\Archive']`, that each of them watches in real time. The use: put a few decoy files
there that nobody ever opens. A change to one is a sign that a program encrypts or deletes files, and the agent
reports it at once instead of at the next scan. The rule that reads it is the site's own.

- The role writes the folders into the same `shared/default/agent.conf`, under the same rules as the channels. A
  changed file goes to every agent of the group, and each of them restarts itself once.
- The agent adds these folders to the ones of its own configuration.
- The manager's `verify-agent-conf` finds broken XML but not a wrong word in this part (measured on 4.14.11), so after
  the first rollout look on one agent whether it reports a change in the folder.
- Real-time watching reports the names of changed files in the folder, so name a folder that holds nothing private.
- At most 16 folders, each written like the example (drive letter, then folder names), 200 characters at most,
  printable ASCII. Refused: a bare drive, `*`, `?`, `%VARIABLE%`, `..`, `/`, quotes, `<`, `>`, `&`, a comma, a
  trailing backslash and the same folder twice.

### Windows agent event buffer

**This setting too reaches EVERY Windows agent of the group `default`, not one machine.**
`wazuh_windows_agent_buffer` (default `{}`: nothing is written) sets the agent's event buffer, for example
`{queue_size: 50000, events_per_second: 1000}`. The use: a burst, such as a vulnerability scan of a
workstation, fills the packaged buffer (5000 events, 500 a second); a full buffer drops events and raises the
flooding alerts.

- `queue_size` is 1 to 100000 (product default 5000), `events_per_second` 1 to 1000 (product default 500). A
  key left out is not written, and the agent keeps what it has. The agent raises a rate below its internal
  option `agent.min_eps` (default 50) to that value.
- The role writes a `<client_buffer>` with `<disabled>no</disabled>` into the same `shared/default/agent.conf`,
  under the same rules as the channels. It overrides the agent's own `ossec.conf`, so a buffer somebody
  disabled there is enabled again.
- A changed file goes to every agent of the group, and each of them restarts itself once. An agent with
  `agent.remote_conf=0` in its `local_internal_options.conf` ignores the shared file.
- A higher rate lets every Windows agent send the manager more events at the same moment: size the manager for
  that. The product warns that a disabled buffer can overwhelm the manager and the network.
- The product's pages:
  [client_buffer](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/client-buffer.html),
  [anti-flooding](https://documentation.wazuh.com/4.14/user-manual/agent/agent-management/antiflooding.html),
  [agent.conf](https://documentation.wazuh.com/4.14/user-manual/reference/centralized-configuration.html).

### The alert webhook

Since schema 1.4 the event also carries `data.origin`: the rule number, its level and, for a Windows event, the account, so that a
person can find the record again. It never holds a command line or log text, and routing never reads it. The intake's dedup key holds the rule, so two rules under one detection stay two alerts.

**Target: the alert-intake module** (`POST /v1/alerts` on its port, 8480 by default; its README is the
other half of this contract). Set `wazuh_alert_forward_url` to the intake's **edge URL**,
`https://<intake public hostname>/v1/alerts` (the overlay's value; the role refuses a plain `http://` URL,
and the integration refuses to send the token to one that is not loopback). The intake itself binds loopback
behind the edge, which serves the TLS. The intake authenticates the caller with `Authorization: Bearer <webhook
token>`: this module's `secret:wazuh/alert-forwarder-auth` must hold exactly `Bearer ` followed by the
value of the intake's webhook-token secret (the overlay seeds both from one value). The intake pins the
`source` per sender: `wazuh_alert_source` (default `svc:<instance id>`, `svc:siem`) must equal the
intake's `alert_intake_allowed_source`, or every post is answered 403 (held and retried until the
configuration is fixed; the integration logs it). Answers: 202 handled (the intake dedups on detection, entities and source rule and is idempotent
per event id); 400/409 permanent; 401, 403 or 5xx (502: the case store or notifier failed) are held in the
outbox and the same event id is retried.


**TLS trust.** The certificate is always verified. The manager's own Python has no usable default
trust store, so the entry script `custom-hnx-alert` sets `SSL_CERT_FILE`: to `HNX_ALERT_CA_FILE` when
that is set; else to an `SSL_CERT_FILE` already in its environment; else to the image's OS bundle,
`/etc/pki/tls/cert.pem` (the public authorities). A site whose edge certificate comes from a private CA
sets `wazuh_alert_forward_ca_file` to a PEM bundle's path **inside the manager container**; the role
passes it as `HNX_ALERT_CA_FILE` in the manager's environment (the container is recreated when it
changes). The role does not copy the file: put it where the container sees it, for example under
`manager/integrations/` on the guest (`/var/ossec/integrations/` inside). A wrong path fails closed:
events are held and the log names the failure.

With `wazuh_alert_forward_url` set, the manager's integration `custom-hnx-alert` posts each alert at
or above `wazuh_alert_forward_level` (default 12) to that URL as **one CloudEvents event, type
`homelabnext.alert.created` 1.2** (ADR-0009; `schemas/events/alert.created.schema.json`):

The event id is made from the alert's own `id` (the manager's are `<seconds>.<offset>`). **Every alert is forwarded.** One whose
id is missing, is not 1 to 64 letters, digits or `._-`, or has the form kept for made ids gets an id made from its content: `x-`
and 40 hex digits of the SHA-256 of its canonical JSON, so the same alert is the same event and two alerts are two. Its event
carries `data.alert_id_made: true` and `integrations.log` says so. Text in an alert that is not UTF-8 is written out as
`\udcxx`.

**Recorded without a page.** `wazuh_alert_forward_rule_ids` (default empty) posts the named rules too,
although they are below that level: exact rule numbers, no range, no wildcard. Give such a rule a level
of 8 to 11. The intake then records it as `medium` and, at its default `alert_intake_page_min: high`,
sends no message. A rule somebody wants to hear about goes to level 12, not onto this list; whoever adds
a rule here says who reads the record. A listed rule at or above the forward level is sent twice and
recorded once.

```
POST <wazuh_alert_forward_url>
Content-Type: application/cloudevents+json
Idempotency-Key: evt-<32 hex>
Authorization: <the whole value of the forwarder-auth secret>

{
  "specversion": "1.0",
  "id": "evt-<first 32 hex of sha256 of [type, source, "", alert_id]>",   (homelabnext.events.derive_event_id)
  "source": "svc:<instance id>",                       (wazuh_alert_source)
  "type": "homelabnext.alert.created",
  "time": "2026-11-22T10:00:00Z",
  "severity": "high",                                  (info | low | medium | high | critical)
  "datacontenttype": "application/json",
  "dataschema": "https://schemas.example.internal/homelabnext/events/alert.created/1.4",
  "tlp": "red",                                        (the source's declaration, wazuh_alert_tlp; never taken from the event)
  "data": {
    "alert_id": "1700000000.123456",                   (the manager's alert id)
    "detection": "det:ssh-offbaseline",                (wazuh_detection_ids[rule number], else det:wazuh-rule-<number>)
    "title": "<the rule's description, 200 characters at most>",
    "severity": "high",
    "observed_at": "2026-11-22T10:00:00.000+00:00",
    "entities": [{"kind": "host", "value": "agents-host"}, {"kind": "ip", "value": "<address>"}]
  }
}
```

The level maps to the severity as 15 critical, 12 to 14 high, 8 to 11 medium, 5 to 7 low, below that
info. `entities` come from the agent name (host), the decoded source and destination addresses (ip), the
source and destination users (user), the DNS query (domain), the file's SHA-256 (hash) and the process
image (process), at most 50. The event id is a pure function of the source and the alert id, so a
redelivery is the same event and the forwarder answers *duplicate*. A response of 200, 201, 202 or 204
is delivery; 401, 403, 404, 408, 421, 425, 429, any 5xx and a 3xx (redirects are never followed) keep
the event in the manager's outbox (`manager/logs/hnx-alert-outbox/`, at most 500; flushed oldest first at
the next alert, and when full the oldest by age is evicted); any other 4xx is permanent and dropped. Every
outcome (`sent`, `held`, `dropped`, `evicted`) is one line in `manager/logs/integrations.log` with the
event id and, for a refusal, the HTTP status or error class, never the payload or the credential; a
refused event does not leave the outbox unless that line was written. An evicted alert is still in the
manager's own alert logs (`wazuh_logs_keep_days`). **Only
this module's bus user may publish `alert.>`** (ADR-0049 decision 5): the forwarder authenticates the
caller with the header above, and `alert-intake` also refuses an event whose `source` is not this
instance's. The canary rule's alerts carry `det:` canary ids; the intake closes those itself and
they never page.

### The alert sender

A manager release that starts no integration script (5.0 has neither the daemon nor its directory) leaves the
webhook above with nobody to run it. `wazuh_alert_sender_enabled: true` (default false; it needs
`wazuh_alert_forward_url` and `wazuh_textfile_dir`) installs `hnx-wazuh-alert-sender.service` instead. It follows
`manager/logs/alerts/alerts.json`, one alert a line in the 4.x form, so on such a release something has to write that
stream. The lines go through the same `custom-hnx-alert.py`: the same event, the same event id, the same level and
rule list. Were both on, the intake would record each alert once.

- **Place.** The file (known by a digest of its first line) and the byte after the last line read. A stream that is
  rolled by renaming it to `alerts-<time>.json` in the same directory is followed through every file; names must sort
  by time. The product's own daily rotation (`alerts/<year>/...`) is not followed. A renamed file that ends inside a
  line is not left until nothing changed in it for 10 seconds, so a writer still at work can finish it; then the
  half line counts in `..._unreadable_total` and the next file is read.
- **Nothing lost.** An event is on disk in the outbox before the place moves on, and leaves it when the intake
  answered. At 500 waiting events reading stops until the intake is back; the stream keeps the rest, so nothing is
  evicted. A new alert is tried at once, the waiting ones after 2 to 60 seconds.
- **Nothing twice.** The ids of the last 5000 sent events are kept. If the machine dies between the intake's answer and
  the note of it, the event goes again under the same id and the intake answers *duplicate*.
- **Refused for good** (a 4xx that is not held): the event stays as `outbox/<event id>.refused` and is counted until a
  person deletes it.
- **An alert without a level** is sent as level 12 and counted: nobody knows how serious it is.
- **The first start** begins with the oldest line there is. `wazuh_alert_sender_from_end: true` begins after what the
  stream holds at that moment, for example the alerts of rule tests before a cutover. Later starts never look at it.

It runs as its own user with no way to write anything but its state (`/var/lib/hnx-wazuh-alert-sender`) and its
metrics file, and with no access to the host's logs (the number of the manager's group may be another group's there); the `Authorization` value is a systemd credential from a root-only file. It needs the runtime release at
`/opt/hnx/current` (role `hnx_runtime`) and verifies the intake's certificate against the **host's** trust store
(`wazuh_alert_forward_ca_file` is a path inside the manager's container and does not apply). Switched off again, all of
it goes except the state directory. The role refuses that while the outbox still holds alerts: nothing else would send
or show them.

It writes `siem_alert_sender.prom`: `siem_alert_sender_checked_timestamp_seconds` (when the stream could last be read),
`..._last_sent_timestamp_seconds`, `..._waiting`, `..._oldest_waiting_age_seconds`, `..._refused`, `..._unread_bytes`, and
the totals `..._lines_total`, `..._sent_total`, `..._repeated_total`, `..._unreadable_total`, `..._without_level_total`,
`..._gaps_total`. The liveness timer reads both outboxes, the webhook's and the sender's, so `SiemAlertDeliveryStalled` goes on
working and an alert the webhook left behind at the change stays visible. `SiemAlertSenderStopped`, `SiemAlertSenderRefused`
and `SiemAlertSenderLoss` ([prometheus](../prometheus/README.md)) watch the sender itself.

### The index reader

A version 5 manager writes neither `alerts.json` nor `archives.json`, and the alert sender and the log pipeline read
both. `wazuh_index_reader_enabled: true` (default false) installs `hnx-wazuh-index-reader.service`, which reads events
and findings from the indexer and writes the two files again, in the 4.x form, under `manager/logs`.

It runs under the runtime release at `/opt/hnx/current` (role `hnx_runtime`), as the alert sender does.

It is refused unless `wazuh_manager_image` is version 5 or newer: a 4.x manager writes the files itself. It also
needs `wazuh_network_subnet` and `wazuh_textfile_dir`. **The rest of this module has not been run with a version 5
image.** This reader was: installed by the role beside a version 5.0.0 stack (2026-12-27), with an unchanged second run and
one failed login that came through as an alert after about 70 seconds.

| Setting | Default | What it is |
|---|---|---|
| `wazuh_index_reader_url` | the guest's address and `wazuh_indexer_port` | the indexer as its certificate names it |
| `wazuh_index_reader_limit_mb` | 512 | a file past this size is renamed to `<name>-<UTC time>.json` |
| `wazuh_index_reader_keep` | 8 | renamed files kept per stream; older ones are deleted |
| `wazuh_index_reader_metrics_dir` | `/var/lib/hnx-wazuh-index-reader-metrics` | its metrics file, linked into `wazuh_textfile_dir` |
| `wazuh_index_reader_rules_file` | empty | the site's own rule numbers and levels (below) |

- **Account.** Its own Linux user without a login, and an indexer user of the same name that may only read the two
  streams, the agents' metrics and the monitors' alerts. Its password is made on the guest and kept in a root-only
  file. The administrator's password is used to make the account, on standard input. The product's own mapping gives
  every indexer account its assistant role as well; the module leaves that as it is.
- **Network.** The unit may reach `wazuh_bind` and `wazuh_network_subnet` only. Both are needed: the host rewrites a
  connection to the published port to the container's address. Setting a subnet on an installed stack recreates its
  network.
- **TLS.** The chain and the name are checked against the stack's own CA, without Python's strict RFC 5280 form:
  that CA carries no key usage extension, and it is never made again.
- **Position.** It keeps the indexer's write number (`_seq_no`) per shard, saved after the lines are on disk: a
  crash repeats lines and drops none. Events the indexer deletes before they were read are counted as lost.
- **Full disk.** A write of lines or position that fails takes its page out of the file again; the reader waits,
  longer each time up to five minutes, and reads it again. It counts them in `..._write_errors_total`.
- **Memory.** A page is 2000 events; an answer over 32 MiB is asked for again with half as many.
- **Links.** The role refuses a link where it would change an owner in a folder another account writes in.
- **Delay.** Up to five seconds (the indexer's disk sync) plus the two-second interval. Indices that sync every five
  seconds can lose acknowledged events when the indexer is killed; that is the product's setting, not the reader's.
- **Size.** A stream takes at most (keep + 1) times the limit plus one page of lines. The alert sender follows the
  renamed files. A catch-up larger than keep x limit deletes renamed files the log pipeline may not have read, so before
  switching on with a large backlog raise `wazuh_index_reader_keep`. For the log pipeline set `vector_siem_alerts_file: alerts/alerts*.json` and
  `vector_siem_archives_file: archives/archives*.json` ([vector](../vector/README.md#the-manager-renames-its-files)).
- **Counting rules** are monitors in version 5. Name each monitor with the 4.x number first
  (`900101 many failed logins`) and turn `plugins.alerting.alert_history_enabled` on.
- **Events the ruleset drops or cannot decode** are not indexed, so not written, unless the space's
  `index_unclassified_events` and `index_discarded_events` are on. The role does not set them.
- **Rule numbers.** A finding of a rule tagged `wazuh4.rule.<number>` has that number. The optional file is JSON,
  `{"levels": {"900101": 10}, "numbers": {"a-rule-slug": "900102"}}`: the 4.x level per number, and the number per
  Sigma rule slug. Without it five words stand for sixteen levels, and level 10 comes back as 12.
- **Alerts.** It writes `siem_index_reader_*`; `prometheus_alert_siem_index_reader` turns the six rules on
  ([prometheus](../prometheus/README.md#siem-index-reader-alerts)). The liveness check and the health hook still call
  an `alerts.json` not written for `wazuh_alerts_max_age_seconds` stale.
- **Order at an upgrade.** The reader first, until its first pass is through (`..._complete_pass_timestamp_seconds` above
  0, no `..._alerts_unavailable_total`), then the alert sender with `wazuh_alert_sender_from_end: true`, so that
  what the first pass read is not sent.
- **Switched off**, the reader stops before the stack changes; its unit, programs, password, indexer account and Linux
  user go. The position and the two files stay, and `alerts/` and `archives/` go to the manager's user. Let the alert
  sender finish first. The indexer has to answer, or the run stops at the account.

## Native rules

ADR-0006 decision 4 and ADR-0049 decision 2: a detection is Sigma unless Sigma cannot carry it, and a
native rule states why. The reason is one of `engine-correlation` (frequency, timeframe, same-field or
parent-rule chains), `decoder` (it reads a field only the engine's own decoder produces),
`list-lookup` (an engine-side list) or `stock-override` (it changes the level of, or silences, a rule
the product ships: the riskiest class, human-approve). The public lint
`python -m homelabnext.detections lint --native` enforces the format; the engine run
`python -m homelabnext.detections run --native` sends every fixture through the manager's own rule
tester (`PUT /logtest`) and fails on a missed must-fire or a fired must-not-fire (`docs/detections.md`,
"Native rules").

The role loads a site's native files from `wazuh_native_dir` (a directory on the controller with
`rules/*.xml` and `decoders/*.xml`): each is installed as `hnx-<name>.xml` into the manager's
`etc/rules` or `etc/decoders`. Only `hnx-*.xml` files are ever written or removed; the product's own
files and `local_rules.xml` are not touched. **The native range is 100000 to 119999** (the product's
own range for a site's custom rules); the Sigma bundle's numbers are 900000 and up. A load is safe by construction
(checklist D-03): the manager's configuration test (`wazuh-analysisd -t`) runs in the container before
the restart, the daemons' liveness is checked after it, and a failure of either puts the previous set
back and restarts it. A dry run (`--check --diff`) shows the files that would change, and says in one line what it does not look at. The role restarts the manager's daemons once per run, only when something
changed (the rule set, the integration, the internal options). Things the old lab learned and the role
keeps: a rule change needs a restart (the configuration test alone is not enough); a `<location>` with
regular-expression characters needs `type="pcre2"` (an element without it loads clean and never
matches); a custom field name must be prefixed; the log collector drops lines over 64 KiB; the
configuration must not reset `logall_json`.

## The Sigma lane

The site's Sigma rules (ADR-0006; `docs/detections.md`, "The Sigma lane on the engine") reach the
manager through `wazuh_sigma_roots`: detection roots on the controller, each with `sigma/`, its
fixtures, `engine_fixtures/`, `det_map.yml` and `mappings/wazuh.yml`, whose `logsources:` bindings
name, per Sigma logsource, the engine base its rules chain from and the decoder's field names. On
every run the role, on the controller and with the controller's `hnx` (`wazuh_hnx_cli`), lints each
root, runs its fixtures (the reference evaluator and the compiled form), checks its det map, and
compiles its bundle; any failure, including a rule the bindings cannot carry, stops the deploy before
the manager sees anything. The bundle is installed as `hnx-zz-sigma-<n>.xml`, which sorts after
every native file, so a rule's parent (a native base such as the sensors' HTTP classifier) is
always loaded first, and it goes through the same configuration test, liveness check and rollback.
A rule marked `hnx_source: awaiting-source` is compiled (a port the engine cannot take shows now)
but not shipped. The site's `wazuh_detection_ids` carries the det map's numbers too, so an alert
from a Sigma rule reaches the alert webhook under its `det:` id. After the load,
`python -m homelabnext.detections run --engine` sends each deployed rule's engine fixtures (raw
lines) through `PUT /logtest` and fails on a miss, a false positive, or a deployed rule with none.

`wazuh_json_decoder_excluded` (default false) makes the manager skip the product's generic JSON decoder file
(`0006-json_decoders.xml`). A site whose JSON logs (the Zeek sensors') have their own decoders needs it: otherwise the generic
decoder claims every line that starts with `{`, answers rule 1002, and no rule keyed on the site's decoder fires. The file also
holds the `json` and `json-msgraph` decoders other stock rules rely on, so the site ships identical replacements in its native
decoders (the overlay's `zeek-zjson-*.xml`). The exclusion is rendered only once the manager holds a native decoder that
defines `<decoder name="json">`: on a first install the stack starts without it, the site's decoders are installed once the
manager answers, and the role then renders the exclusion and recreates the manager once (a second run changes nothing). A
site that asks for the exclusion and ships no such decoder is refused.

`wazuh/rule-drift` compares the digest of what the manager has loaded
(`hnx_wazuh_rules.py digest --etc`) with the digest of what the site wants (`--stage`): the health
hook runs both and refuses a difference.

## The manager acts on no host

Active response is off in the manager's configuration (`<active-response><disabled>yes`), the
manager's own host-monitoring modules (file integrity, rootcheck, configuration assessment,
vulnerability detection) are off (the guest has its own agent), and the internal options carry
`logcollector.remote_commands=0` and `wazuh_command.remote_commands=0`. The agent role sets the same
on every agent. A response that changes a host is a `remote-admin` broker action behind approval
(ADR-0017, ADR-0030). A role test asserts these settings.

## TLS

The stack's internal TLS (indexer HTTP and transport, the security plugin's administrator client
certificate, the manager's client certificate for the indexer) comes from a private CA the role
generates once under `certs/` of the data root: create-only, so a re-run (and a restore) never
rotates it; the CA's key stays root's and is mounted into no container. The indexer's certificate
carries `indexer`, `localhost` and the names in `wazuh_indexer_cert_names` (the guest's address by
default), so a consumer of the `hot-index` row verifies it against `certs/root-ca.pem`; it is
reissued, under the same CA, when those names change. The manager's API has the product's own
self-signed certificate (the health hook verifies it against itself).

## Dashboard

Plain http on the guest at `wazuh_dashboard_port` (5601), **reached through the edge only**: the
site publishes it with an edge route (forward-auth through the identity provider) and the guest's
firewall admits the edge host alone on that port. The dashboard signs people in against the indexer's
accounts (`admin`, `kibanaserver`); the product's demo accounts and their published passwords are not
created.

## Data and the hot index

Under the data root: `manager/` (the manager's state, owned by the product's init), `indexer/` (the hot
index), `certs/`, `config/` (what the role renders; the staged native files) and `export/` (0700).
The indexer's heap is `wazuh_indexer_heap` (8g by default, half its container's limit; the product's 1
GiB default starved it on a big host: LL-155) and the guest needs `vm.max_map_count` of 262144 (the
readiness hook refuses to go on without it). The role installs an index-lifecycle policy that deletes
an alerts or archives index after `wazuh_index_retention_days` (30): the lake holds the history, and
an indexer disk that fills is the failure this prevents.

## Health

The health hook proves: the three containers are running and healthy; **every manager daemon is a live
process** (the product's own status command reads pid files and reports a daemon that died hours
ago as running, LL-105: it is never asked); the enrolment service answers a wrong
password with `Invalid password`; the manager's API accepts its account; the indexer refuses a caller
with no account, answers the administrator and is not red; the dashboard serves its sign-in page; and
the loaded rules are the site's. The compose healthchecks are the same real-process checks.

The manager's alert stream is also checked: `alerts/alerts.json` must have been written within
`wazuh_alerts_max_age_seconds` (default 900; the stream advances many times a minute, so quarter of an hour of
silence is an outage), so a manager that is up with nothing running fails health.

## Pid files

The manager's pid files (`/var/ossec/var/run`) are a **tmpfs**: they live in RAM and are empty at every container
start. On a hard reset the container's writable layer kept the old files; the product's start reads a pid file,
finds the recycled pid alive and skips that daemon ("Process N not used by Wazuh, removing..."), so the
container came back with no daemon running and nothing alerted (2026-11-25, 45 minutes blind). Nothing other than
`*.pid` and `*.state` files ever lives there.

## Liveness and the stale-stream alert

A timer (`hnx-wazuh-liveness.timer`, every minute, role task `liveness.yml`) runs `hnx_wazuh_liveness.py`, which
writes `siem_manager.prom` into `wazuh_textfile_dir` (default `/var/lib/homelabnext-textfile`; empty turns the
timer off): `siem_manager_daemon_up{daemon}`, `siem_manager_daemons_running`/`_expected`,
`siem_alerts_file_age_seconds`, `siem_alerts_file_present` and `siem_manager_check_timestamp_seconds`. The host's
node exporter must serve that directory (the overlay's `node_exporter_textfile_dir`); the file is mode 0600 owned by
`wazuh_textfile_owner` (default `root`), so set that to the user the exporter runs as. The monitoring module's
rules page on `SiemManagerDaemonsDown` (a daemon missing for 5 minutes), `SiemAlertStreamStale` (no write for 15
minutes, 5 minutes sustained) and `SiemLivenessCheckStale` (the writer itself stopped).

**Alert delivery.** The same run reads the alert webhook's outbox (`manager/logs/hnx-alert-outbox`) and writes
`siem_alert_outbox_files` (alerts held), `siem_alert_outbox_oldest_age_seconds` (the oldest one's wait; 0 when
none) and `siem_alert_last_delivery_age_seconds` (since the webhook last touched `hnx-alert-outbox.delivered`,
which it does on every delivery; ten years when never; for reading, no rule pages on it). An outbox that cannot be
read exports **none** of the three, never zeros. The monitoring module's `SiemAlertDeliveryStalled` pages on them
([prometheus](../prometheus/README.md#siem-alert-delivery)). The webhook's entry script sets `SSL_CERT_FILE` to
the manager image's OS bundle: the product's own Python has no trust store, so without it every https delivery
fails and is held.

## Software inventory

`wazuh_software_inventory_agents` (default none: off) names SIEM agents whose inventory is made usable outside
the SIEM. A timer (`hnx-wazuh-software.timer`, hourly, role task `software.yml`) runs `hnx_wazuh_software.py`,
which reads the manager's per-agent syscollector database read-only and writes `siem_software.prom` into
`wazuh_textfile_dir`: `siem_software_info{agent,product,version}` (the operating system is one of the products; a program is one only
if its name matches a pattern in `wazuh_software_inventory_products`, shell-style and case-sensitive, default
empty: none),
`siem_browser_extension_info{agent,browser,extension_id,name,version,enabled}` (the manager and the agent
have to be 4.14 or newer for extensions; an extension is written only if its browser's program name (`Google
Chrome`, `Microsoft Edge`, `Mozilla Firefox`, `Brave`, `Chromium`, `Opera`, `Vivaldi`) matches such a pattern,
so Internet Explorer's helper objects never are), `siem_software_left_out{agent}` (the programs and extensions
not written, as one count), `siem_software_inventory_read_timestamp_seconds{agent}` and
`siem_software_inventory_agent_seen_timestamp_seconds{agent}`. No user, profile or path column is read. Name
only agents and programs whose names may be seen by everyone who can query the metrics. A failed read leaves the
previous file in place, so a reader that needs current figures filters on the two timestamps.
The defence graph can read these series ([lake](../../homelabnext/lake/README.md), `software_inventory`).

## Export and restore

`export` writes `export/{manager-state.tar, index/<name>.jsonl, version.txt, listing.jsonl}` (key,
size, sha256): the manager's state (the agents' keys, the rule files, the agent database) and the hot
index in a neutral format through the indexer's API. `restore` (`wazuh_restore_source`) checks the
listing, the sizes and the hashes and refuses a source taken from a newer product than the pinned one
before anything is written; takes a `pre-restore-*` safety export; unpacks the state with the manager
and the dashboard stopped; converges; and loads the index back by document id (a second run changes
nothing). The CA and the certificates are not part of an export. The export directory holds the agents'
keys: 0700.

## Placement and what the overlay adds

One host role, `server`: 8 vCPU, 28 GiB, 300 GB at least (the module's footprint; the lab's guest is
12 vCPU, 32 GiB, 400 GB). The overlay adds: the module row in `lab/modules.yml` (one instance for both slots) and the registry
row as bound in `lab/services.yml`; the guest's firewall (1514/1515 from the agents' subnets, the
dashboard from the edge host only, 5514 from the pipeline's host only, the two APIs from the named
consumers); the guest's sysctl (`vm.max_map_count`); the five secrets; the edge route for the
dashboard; and group variables (`wazuh_logical_id`, `wazuh_syslog_allowed_ips`, `wazuh_native_dir`,
`wazuh_detection_ids`, `wazuh_alert_forward_url`, the images when the pin moves).

## Upgrade, removal

`upgrade` validates a pinned bump of one image (same repository, not older than the running one) and
records it; the playbook exports first, then converges. The three images are one release: set all
three in the overlay. `remove` exports first, stops and removes the containers and deletes the
env_files; the data root and the export stay for the operator.

## Time to stop

`indexer` has 120 s to stop (`stop_grace_period`); the runtime's own 10 s can kill a service that is still writing
out. A platform installed before this has containers that are still killed after 10 s, and the converge that
recreates them (once) stops them with that old value. Before that one converge, on the guest, in `wazuh_dir`: `sudo
docker compose stop --timeout 120`. The converge starts the services again.
