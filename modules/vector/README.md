

https://github.com/user-attachments/assets/f15382c6-4f18-4227-ab95-22a680dcd5d1

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `vector`: the log-pipeline provider

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08; the SOC
bundle of [ADR-0049](../../docs/adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md) step 7) that fills the
`log-pipeline` slot with a [Vector](https://vector.dev) aggregator and a small enrichment sidecar.
It is a **service, not a machine**: the guest it runs on is the site's guest file (the SIEM guest,
beside the manager whose alert files it tails), and the site's selection places the module's one
host role (`aggregator`) on it. Nothing here names a real host, address, VM id or secret value; those
live only in the private overlay.

| | |
|---|---|
| Slot | `log-pipeline` (contract `conformance/protocols/log_pipeline.py`, [log pipeline](../../docs/log-pipeline.md)), stateless |
| Adapter | the module's own `hnx_modules.vector.log_pipeline:make` (`roles/vector/files/hnx_modules/vector/`) |
| Product | Vector 0.46.1 (`docker.io/timberio/vector`, debian build), pinned by tag and digest |
| Host role | `aggregator`: kind `vm`, baseline `base`, footprint 1 vCPU, 1536 MB, 10 GB |
| Role | `vector` (role interface v1), a wrapper of the core `compose_app` with two services |
| Requires | `cap:secrets`, `cap:object-store` (the staging bucket) |
| Egress | none |
| Public route | none |

## What it does

```text
                         the router     --514/udp-->  syslog_udp ----+--> raw_syslog --> manager's syslog input (unchanged)
   senders that can   --6514/tcp+TLS-->  syslog_tls ----+            |
   sensors' Vector   ----6000/tcp------>  sensors   -----+--> stamp --+--> sidecar --> remap --> staging (object store)
   manager alerts.json / archives.json -> file sources --+  (route,    (labels)       (OCSF)     one prefix per table
                                                            peer, raw)                           -> lake writer
```

1. **Receive** (Vector). Syslog on 514/udp (the router sends UDP only, decision D4), syslog over TLS
   on 6514/tcp, the sensors' vector protocol on 6000/tcp (TLS, optionally mutual), and the manager's
   `alerts/alerts.json` and `archives/archives.json` under the manager's `logs` directory (mounted read-only, supplementary group 999, each file recognised by its first line, so a renamed file is the same file), tailed with checkpoints from the start of each file. Every
   listener is published on the guest's own address only; the guest's firewall file admits each
   one's senders and no one else.
2. **Stamp** (Vector, one `remap` per input). Each event becomes an envelope
   `{route, peer, line}` (or `{route, event}` for a sensor event that arrives structured). The route
   is a constant of the configuration; the peer is the socket source's own field; the line is the
   raw text. The stamp reads **no field of the event body** (a test holds every stamp to that).
3. **Label and remap** (the sidecar, `roles/vector/files/hnx_modules/vector/sidecar.py`, `ocsf.py` and `mask.py`).
   - `labels.hnx_runtime`, `labels.hnx_known` and `labels.hnx_tlp` are set by the core library's own rules,
     `homelabnext.logpipeline.enrich` and `enrich_tlp`, from the rendered `runtime-labels.json` and
     `tlp-sources.json` (see below). The role copies the library's files **verbatim**
     (`homelabnext/tlp.py`, `homelabnext/logpipeline/*`) beside the sidecar; a test proves the list is
     the complete import closure, standard library only, and that a layout built from the copies
     labels a corpus exactly as the core does. The rule on the guest is the library's bytes, not a
     port of it.
   - First of all, the sidecar takes the values of a rollout task's `environment:` out of every
     string of the event (`become_env.py`), because sudo's log line and the audit watch hold them:
     `NAME=[hidden]` after the `BECOME-SUCCESS-` marker; a hex run with the marker is written as its
     decoded text, marked `[from hex]` and cleaned the same way (replaced whole only when it does
     not decode); an argument auditd split into `a2[0]`, `a2[1]`, ... is judged joined; and the
     `(command continued)` lines of such a sudo process lose their text. Other continued lines lose
     only the values of secret-looking names. An event that cannot be cleaned is withheld: a row with
     no text of it. The status file counts `hidden` (events something was hidden in; with the
     built-in become plugin no longer putting values on the command line it should fall to about
     zero) and `hide_failed`. Row ids are made from the cleaned event.
   - What this does **not** cover: a continued line that arrives before its marked line, or after a
     restart of the sidecar or 10 minutes, keeps its values that have no secret-looking name, and a
     replay can then add a second row. Without a process id in the line, all continued lines of that
     user on that host are hidden for 10 minutes. Chunks of one argument spread over several
     events, the raw syslog relayed to the manager and Vector's own buffers are not cleaned.
   - Command lines are masked (see "Secrets in command lines"), then the event is archived
     (`raw_archive`) and remapped to its OCSF classes.
   - A stop or restart of the sidecar takes nothing more and finishes what Vector has handed over, for
     5 seconds at most (Vector counts what it wrote to the socket as delivered). What Vector still holds
     in its own write buffer (8 kB) at that moment is lost: measured with Vector 0.46.1, one event per
     restart at 200 events a second, 16 at 3,000. Vector logs it as `Events dropped`, not with the full
     number. If Vector itself is gone or takes nothing, what the sidecar holds is lost after the 5 seconds.
4. **Stage** (Vector). Each row goes to `s3://<bucket>/<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz`
   (gzipped newline-delimited JSON), batched at 32 MiB or 60 s, through a disk buffer that blocks its
   source when full and never drops. The lake writer commits each table to the lake.
5. **Forward** (Vector). The raw syslog goes on, byte for byte, to the manager's syslog input, so the
   router's decoders and rules keep working. The manager sees the aggregator as the sender; the
   original sender is in the CEF record, and in the aggregator's own archive.

## The labels and the observed address

`docs/log-pipeline.md` is the contract. The sidecar adds one thing it needs and the contract
leaves to the collector: *what address did the collector see* for each record. It is per route
(`observe` in the rendered `enrich.json`), and it is never read out of the event body:

| Route kind | `observe` | The observed address |
|---|---|---|
| syslog (UDP, TLS) | `recorded` | the peer of the connection; **when the peer is one of `vector_trusted_recorders`** (the router), the client address the router recorded in the CEF record's `src`, else the peer |
| SIEM streams | `agent` | `agent.ip`, the address the manager recorded for the agent that sent the event (an event with none, the manager's own, has none) |
| sensors | `recorded` | the client the sensor's capture recorded (`src_ip`, `id.orig_h`) |

An address the runtime table does not hold, none, and anything that is not a bare IP address leave the
event **without** `hnx_runtime`; the sidecar counts those per route in its status file
(`counters.<route>.unlabelled`), the metric the contract asks a provider to keep, because an unknown
address and `none` read the same to the detections.

`hnx_tlp` is set from the **route**: each input feeds exactly one dataset, `<module>/<dataset>`, a
constant of the configuration. The defaults (`vector/syslog-udp`, `vector/syslog-tls`,
`vector/sensor-stream`, `vector/siem-alerts`, `vector/siem-archives`) hold no declaration, so every
event is `red`, the safe answer; a site that declares a looser label for a dataset names that
dataset's route in the overlay (for instance the SIEM module's own alert dataset), and a change of
route is a change of declaration (review it as one). A TLP label the event arrived with is replaced.

The tables are rendered by the platform and copied by the role:

```text
hnx guests render <guests> --site <site> --target runtime-labels --out <dir>   # runtime-labels.json
hnx modules render ...                                                          # tlp-sources.json
```

`vector_runtime_labels_src` and `vector_tlp_sources_src` name them (absolute paths on the
controller). The sidecar reloads a changed file without a restart and **keeps the last good table**
when a new one does not read, naming the error in its status; the health hook compares the digests the
sidecar reports with the deployed files, so a stale or refused table fails health instead of
labelling by the older guests, silently.

## Endpoint names

`vector_endpoint_names` maps an address (IPv4 or IPv6) to a host name. A row's `src_endpoint` and
`dst_endpoint` get that `hostname` when the source named none.

- The same address only (an IPv6 address in any spelling): no subnet, no reverse lookup, no guess.
  An address the map does not hold stays unnamed, so list only addresses that stay with their host.
- A name the source gave (a CEF `shost` or `dhost`) is kept.
- Row ids are made from the event, not the row: a replay after the map changed adds no second row,
  and rows already in the lake keep what they had.
- The sidecar reads the map once, at start; the role restarts it when the map changes. A missing or
  broken file costs the names only: it is said once in the sidecar's log and the health hook does not
  fail on it.

## Raw-only sources

`vector_raw_only_sources` is a list of IP addresses (empty by default), for a source whose connections
would flood the typed tables, such as the site's own vulnerability scanner.

- A network monitor record (Zeek `conn`, `http`, `dns`) that a listed address **opened** gets its
  `raw_archive` row only, through the SIEM and through the sensor stream (an IPv6 address in any
  spelling).
- Nothing else changes: records where the address only answers, detections and SIEM rule hits, IDS
  alerts, sensor EVE records and sign-ins are as they were.
- The rows left out are counted per route in the status file (`counters.<route>.raw_only`).
- The list travels in `enrich.json`, so the sidecar reloads a change without a restart. Events
  handled while it was not listed keep their typed rows.
- The typed tables then hold no trace of what a listed address opened: a search or a detection that
  reads only them does not see it, also when somebody else uses that address. Look in `raw_archive`.

## OCSF classes and severity

One event gives its labelled raw row and one row per class it maps to (a Wazuh authentication alert
gives `raw_archive`, `detection_finding` and `authentication`). Row ids (`uid`) are the SHA-256 of the
table, the route and the event: the same event always has the same id, which is the lake's replay key.

The manager writes every alert to both of its streams, so the two routes split the tables: the alert
stream writes `detection_finding` only, the archive stream (a superset of the alerts) writes everything
else. An event below the manager's alert level therefore has a raw row and its activity rows, and no
finding. A line that is not JSON keeps its raw row on either route.

| Table | class_uid | Fed by |
|---|---|---|
| `detection_finding` | 2004 | manager alerts; sensor alerts |
| `authentication` | 3002 | manager archives (sshd, pam and the authentication groups): `activity_id` 1 is a sign-in, 2 the end of a session; `status_id` 1 went well, 2 failed, 0 is not said; a NAS connection-log login (`Users: .., Source IP: .., Action: Login OK/Fail`) forwarded by syslog; a sign-in at the identity provider (below) |
| `vulnerability_finding` | 2002 | the manager's vulnerability detector |
| `compliance_finding` | 2003 | the manager's configuration assessment |
| `file_activity` | 1001 | file integrity events; Sysmon events 11 and 15 (created) and 23 (deleted): the file, its SHA256 when the event has one, the acting program and user (no size) |
| `process_activity` | 1007 | audit and Sysmon process events. Of the audit records only a program start: an `execve`/`execveat` system call, an `EXECVE` part or sudo's `USER_CMD`; logins, credentials, services and the rest are not |
| `network_activity` | 4001 | Zeek `conn.log` records, through the SIEM or the sensor stream (one record is one row, as for `dns.log` below): the source is the side that opened the connection, `bytes_out` what it sent, `direction_id` 1 in, 2 out, 3 between two local networks, `status_id` 1 established, 2 refused or unanswered, `message` the service, state and duration; router CEF records with a source and a destination; sensor flows |
| `dns_activity` | 4003 | Zeek `dns.log` records: through the SIEM (the sensor's agent ships the log; the record is the event's `full_log`, whichever decoder the manager chose) or the sensor stream. One record is one row: its time is Zeek's `ts` and its uid a digest of the record alone, so the archive and alert copies of a record are the same row. Query, type, `rcode_id` (NXDOMAIN is 3), answers (64 at most, each cut to 253 characters), client (`src_endpoint`), resolver (`dst_endpoint`), Zeek's `uid` (`connection_uid`); `activity_id` 6 with a response, 1 without |
| `http_activity` | 4002 | Zeek `http.log` records, through the SIEM or the sensor stream; sensor HTTP records; the edge's access log (Caddy JSON via the host's SIEM agent: client, site, method, URI, status, bytes) |
| `raw_archive` | none | every event, labelled, whole (`route`, `location`, `decoder_name`, `agent_*`, `rule_id`, `full_log`, `raw`) |

**Sign-ins at the identity provider** (modules/keycloak, "Sign-in events"; the line comes through the
SIEM from the guest's journal): one row per sign-in, a person's (`LOGIN`) or a client's own
(`CLIENT_LOGIN`), and per failed one. `auth_protocol` is `sso`, `src_endpoint.ip` the address the
provider saw; the type, client, realm, account id and error are in `message`
(`LOGIN client=app realm=lab account=<id>`). `user_name` is the account's **id**, after a success too, or
`unknown` when the provider knew no such account. Token exchanges, renewals, sign-outs and
administrators' changes make no row and stay in `raw_archive`.

In the provider's lines a **list of what stays** decides (`_SIGN_ON_KEPT` in `mask.py`): the kind of
event, realm, client, ids, address, error, resource, the token and credential kinds, times and counts.
Every other value reads `[REDACTED]` in every row, `raw_archive` included, and its field's name stays:
what was typed as a name (sometimes a password), a mail address, a passkey's label, any field of a
person's profile, a field a later version adds. From where a line cannot be read on (it was cut), the
rest is `[REDACTED]`. The same holds where an alert repeats earlier lines (`previous_output`,
`previous_log`). Another program's line that only contains the provider's logger name keeps all but
`username`, `email`, `*_email` and `*_name`. The manager's own archive has the line as it came; who an
id is, the provider's administration says.

The first five (authentication, detection_finding, dns_activity, network_activity,
vulnerability_finding) are written in exactly the columns of the pinned lake schemas
(`schemas/ocsf/*.v1.json`; a test validates the golden rows against them). `compliance_finding`,
`file_activity`, `http_activity` and `process_activity` are pinned by the lake writer
(`modules/lake-writer/roles/lake_writer/files/schemas/*.v1.json`, one table each); their rows follow the same flat
conventions and are staged under their own table names for the lake writer to take. `raw_archive` is the source census's table; its
columns are the module's contract.

## Secrets in command lines

No row holds a secret the pipeline can recognise, `raw_archive` included (`full_log` and `raw`).
Every row is made from the event after masking; a recognised secret reads `[REDACTED]`.

- **Where:** auditd `EXECVE` arguments (split `aN[0]` form and `aN_len` included), `PROCTITLE`,
  `USER_CMD`; every text field of a Windows event (event data, message and JSON `full_log`); a file
  integrity `diff` (and its log line); sudo's `COMMAND=`; a rule description that quotes one of these.
- **What, by name** (one or two dashes, `=`, `:` or the next argument; JSON fields too): a name that
  is or ends in `password`, `passwd`, `pass`, `passphrase`, `token`, `secret`, `api-key`, `apikey`,
  `access-key` or `secret-key`, and `--key` unless its value looks like a path or a sort key. A
  variable whose name says so (`DB_PASSWORD=x`, `$env:API_TOKEN='x'`). A name that goes on with
  `_file`, `_path`, `_dir`, `_url`, `_uri`, `_name`, `_id`, `_type`, `_length` or the like is kept.
- **What, by shape:** a URL password (up to the last `@`; a token of 16 characters or a known prefix
  in the user's place), the `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`,
  `Private-Token` and `Cookie` headers, JSON web tokens, AWS key ids.
- **What, by program:** an attached `-pVALUE` **only** for `mysql`, `mariadb` and their tools,
  `mycli`, `7z`, `rar`, `unrar` and `sshpass`, found behind `sudo`, `env`, `nohup`, `timeout`, `nice`,
  a path or `sh -c`. For every other program `-p...` is kept (`nmap -p22,80`, `cp -pr`): this masks
  less than the earlier `process_activity` redaction did. Also `docker`/`podman`/`nerdctl`/`helm
  login -p`, `redis-cli -a`, `net user NAME SECRET`, `curl -u`, `openssl -passin pass:`,
  `htpasswd -b`, `useradd -p`, `smbclient -U user%secret`, `ConvertTo-SecureString`, and a CakePHP
  console's `User change_authkey`, `change_pw`, `authkey` and `create`, `Password`, `Authkey` and
  `Admin setSetting NAME SECRET` (a name that ends in one of the words above, in `key` or in `salt`).
  Sudo writes such a command without quotes, so there everything behind the secret's place is masked;
  only behind a shell (`sh -c`, `su`, `ssh`) it is read as a shell's text, so that what follows stays.
  Program and option names stay.
- **What, in a Windows event only:** `/password:VALUE` and its short forms (`cmdkey /pass:`), `Pwd=VALUE`
  of a connection string, a scheduled task's arguments read as those of its program, a field that is
  itself named `password`, and the old and new value of a registry entry named so (`DefaultPassword`).
  Also `schtasks /rp`, `psexec -p`, `sqlcmd -P`, `plink -pw`, `winrs -p:`, `net use SHARE SECRET` and
  `reg add ... /v DefaultPassword /d SECRET`. The rules above always apply; these only add to them.
  Each field is read as the program saw it and as the manager wrote it, the message line by line, and
  once more with every `&` as a separator; every reading looks at the unchanged text, and what any of them finds is masked.
- **Read as:** a text of several lines line by line and then whole; a diff line behind its `<`, `>`,
  `+` or `-`; `&` as a command separator only between blanks.
- **Kept by name:** a value that only switches (`yes`, `no`, `true`, `false`, `none`, `ask`,
  `always`, `never`, `0`, `1`; behind a Windows program's own option also `*`), an `--ask-...` flag,
  `--secret id=...` or `type=...`, and Windows' `PublicKeyToken`, `TokenType` and `PasswordLastSet`.
- **Replay:** an argument auditd wrote in hex is written in hex again, so the record still parses.
  Row ids are made from the event as it came, so a replay adds no second row.
- **Failure:** if masking fails, the event is kept without its command text (a Windows event without
  its event data), the sidecar counts `mask_failed` for the route and logs the error's type. A broken
  (unparsed) line that holds a command, an identity provider's event or a piece of a JSON record is
  kept without its text.
- **Not masked:** a secret typed as a bare word; `-p SECRET` as two arguments except where listed;
  an attached `-p` of a client not listed, or of a listed one run through `ssh`, `xargs` or another
  wrapper not listed; terminal keystroke records; and text in other logs (shell history, cron,
  container output). In a Windows event also: what follows a `;` in a value without quotes, a script's
  `$name = 'SECRET'`, a task whose arguments stand before its program, and in a text of more than 16 KB
  (as written in the event, `&amp;` for `&`; a message counts as a whole) what only the rules for Windows
  programs know and a command behind an `&` without spaces: a sender can pad a command to get there. Treat the tables as TLP red.

**Severity** is OCSF's `severity_id` (1 informational, 2 low, 3 medium, 4 high, 5 critical), derived from
the severity the **source** grades, through a documented band table, never a rule level copied across
(the old pipeline wrote the manager's 0-15 `rule_level` into the column, so a level 12 read as "severity
12" next to a sensor's 3):

| Source | Mapping |
|---|---|
| Manager `rule.level` | 0-3 informational, 4-6 low, 7-11 medium, **12-14 high**, 15 critical (level 12 is the manager's own "high importance" line, so the paging line `severity_id >= 4` is the old level >= 12 set) |
| Sensor alert | the signature's own `signature_severity` grade when it has one (informational 2, minor 3, major 4, critical 5), else the numeric `alert.severity` (1 high, 2 medium, 3 low) |
| CEF (router) | the header's 0-10: 0 informational, 1-3 low, 4-6 medium, 7-8 high, 9-10 critical |
| No grade of its own (flows, DNS, HTTP, access logs) | informational; an authentication failure is low |

An event cannot bring its own severity: a `severity_id` in the event is ignored (a test holds it).
A network scanner's record (`ov_finding`, the vulnerability-scanner module's export through the SIEM
agent) becomes one `vulnerability_finding` row per CVE when its score is above 0: product `greenbone`,
`severity_id` from the score (9 critical, 7 high, 4 medium, below that low). A finding that names no CVE
is no row, as in the vulnerability feed's receiver; the sidecar counts it
(`counters.<route>.vulnerability_without_cve`).

`detection_id` is `det:siem-unmapped` unless `vector_detection_ids` maps the rule id to a logical id,
and the rule number stays in `finding_uid`: a detection id is never an engine rule number.

## Staging contract (for the lake writer and the source census)

- Bucket `vector_s3_bucket`, prefix `vector_s3_prefix` (default `lake-writer/staging/`); key
  `<prefix><table>/dt=%Y-%m-%d/hour=%H/<id>.ndjson.gz`. `dt` and `hour` are the **write** time (UTC),
  not the event's; the row's `time` is the event's.
- A line is one JSON object: the row. Each row has `labels` (`hnx_tlp`, `hnx_known`, and
  `hnx_runtime` when set).
  The lake writer turns it into the lake row with `homelabnext.lake.rows.row_from_event` (the row's
  `tlp` is `labels.hnx_tlp`, never an event field) and refuses a row without a canonical label.
- Delivery is **at least once**: a replayed line is the same `uid`, and the lake's content key makes it
  a no-op. Staged objects are the lake writer's to delete after its commit; the module keeps none of
  its own bookkeeping in the bucket. The dataset's retention (14 days) is the ceiling.
- The lake writer is the **only** writer of each table (the one-writer rule, LL-067): this module never
  writes the lake, only stages.

## Role and hooks

- **Images** are pinned by tag and digest: the aggregator (`role:vector/vector_image`) and the
  interpreter the sidecar runs on (`role:vector/vector_sidecar_image`, the repository's own python pin),
  both watched by `tools/pin_freshness.py`.
- **Containers** run as `vector_uid:vector_gid` (61005), every capability dropped, `no-new-privileges`,
  read-only root. The listeners are on unprivileged ports inside (host 514 is published to 5514). The
  sidecar has no network port: two unix sockets in `<data root>/run` join the containers.
- **Backpressure, not loss.** Vector's disk buffers block their source when full. The sidecar reads no
  more input while it cannot hand rows to Vector, so the pressure lands in Vector's buffer. A crash can
  lose the few lines in flight between the two processes' sockets; `vector_buffer_max_bytes` bounds the
  disk the buffers take (a full disk stopped the old pipeline, LL-585: the guest's disk criterion is the
  other half).
- **The configuration is validated by Vector** (`vector validate` in the pinned image, no network,
  dummy secrets) before it replaces the one in use. A startup-only health check failure of the staging
  sink is logged and not fatal (LL-258); the role's health hook judges the running pipeline.
- **`main`** validates, refuses a malformed credential or table (object-store key forms, PEM forms,
  table schemas), builds the compose project, copies the code, the label rules, the tables and the
  certificate, validates and installs the configuration, and starts both containers; the changed ones are
  restarted. A second run is `changed=0`.
- **`readiness`**: the container engine, every credential in its form, both tables, the object store
  answering, the manager's stream directory present.
- **`health`**: both containers healthy; the TCP listeners answer and the UDP one is bound; the
  sidecar's status is fresh, listening, free of table errors, and names exactly the deployed tables.
- **`export` / `restore` / `backup`**: the file checkpoints (where Vector has read in each stream) as an
  object-tree with a sha256 listing; restore checks sizes and hashes and refuses a tampered export. The
  disk buffers are not exported. A lost checkpoint replays the stream and the lake's content key absorbs
  it.
- **`upgrade`**: a bump of the aggregator image, refused unless pinned by tag and digest in the same
  repository; the checkpoints are exported first.
- **Secrets** (by reference, all in the module's own namespace): `s3-access-key`, `s3-secret-key` (the staging
  bucket's key pair, in the 0600 env_file only), `tls-cert`, `tls-key` (the listener certificate, files
  the container reads; the key is 0640 `root:<gid>`, never in the compose file).

## The manager renames its files

A file is read only while its name matches. A manager that starts a new file by renaming the full one
(`alerts.json` becomes `alerts.<time>.json`) loses lines when Vector is stopped at that moment: what was
written to the old file after the stop is never read. Set a pattern, then the renamed file is read to its end:

```yaml
vector_siem_alerts_file: alerts/alerts*.json
vector_siem_archives_file: archives/archives*.json
```

`*` is allowed in the file name only, and not as its first character. Checked with Vector 0.46.1, stopped, with
two lines written and the file renamed before the next start: without the pattern both lines were missing, with
it none, and nothing was read twice.

## Stale socket

The aggregator's listener for the sidecar's rows is a unix socket (`out.sock`) in the run directory, which is
persistent storage shared by both containers. After a hard reset or a kill the file is left behind, the product
does not unlink it before binding, and it panics with "Address already in use" on every start: on 2026-11-25 the
aggregator restarted over 200 times in 19 hours while the sidecar waited for it and the lake received nothing
(LL-603). The aggregator's entrypoint is therefore a one-line wrapper that removes exactly that one path
(`<run dir>/out.sock`, nothing else, `rm -f --`) and then `exec`s the product, so every start of the container, by
the engine's restart policy after a reset included, begins without the leftover. The sidecar already unlinks its
own `in.sock` before it binds.

## Liveness and the stalled-pipeline alert

A timer (`hnx-vector-liveness.timer`, every minute, role task `liveness.yml`) runs `liveness.py`, which
writes `vector_pipeline.prom` into `vector_textfile_dir` (default `/var/lib/homelabnext-textfile`; empty turns the
timer off): `vector_pipeline_container_running`, `_container_healthy` and `_container_restarts` per service
(`vector`, `sidecar`), `vector_pipeline_status_present`, `_status_age_seconds`, `_status_listening`,
`_status_errors`, `vector_pipeline_rows_total{route}` (rows the sidecar sent on, per route) and
`vector_pipeline_check_timestamp_seconds`. The host's node exporter must serve that directory (the overlay's
`node_exporter_textfile_dir`); the file is mode 0600 owned by `vector_textfile_owner` (default `root`), so set
that to the user the exporter runs as. The monitoring module's rules page on `LogPipelineContainerDown` (5 minutes),
`LogPipelineCrashLooping` (3 restarts in 15 minutes), `LogPipelineContainerUnhealthy` (10 minutes),
`LogPipelineStatusStale` (no status refresh for 5 minutes, 5 minutes sustained), `LogPipelineArchiveIntakeStalled`
(no row of the SIEM archive route, the stream that never rests, in 15 minutes) and `LogPipelineLivenessCheckStale`
(the writer itself stopped). The archive rule matches a route named `<module>/siem-archives` (the default).
What these watch is the pipeline up to the aggregator; the write to the object store and the lake writer's own
tables are watched by their modules and by the source census.

## What the overlay adds

- `lab/modules.yml`: `log-pipeline: [{provider: vector, instance: log-pipeline, placement: {aggregator: <host>}}]`.
- `lab/services.yml`: the row exactly as bound (`host` the guest, `version` 0.46.1), `impl: vector-aggregator`.
- Group variables: `vector_s3_region`, `vector_siem_logs_dir` (the manager's `logs` directory on the
  same guest), `vector_siem_syslog_host`/`port` (the manager's syslog input: **not** 514, which the
  listener holds), `vector_runtime_labels_src`, `vector_tlp_sources_src`, `vector_trusted_recorders`
  (the router's address), **`vector_siem_syslog_allowed_senders`** (required: the addresses or CIDRs of the
  peers whose raw syslog is relayed to the manager, normally the router and the UniFi gear plus the guests with
  the log-forward control; the manager credits every relayed line to the aggregator, so a line from any other
  peer is dropped before the relay and an empty list is refused), `vector_detection_ids`, `vector_endpoint_names` (optional), and the SIEM routes
  (`vector_route_siem_alerts`/`archives`, the SIEM module's own datasets, to give them their declaration).
- The guest's firewall file: 514/udp from the router and the other UniFi gear, 6514/tcp from the guests
  that can use TLS, 6000/tcp from the sensor hosts, and the object store reachable on its port.
- The four secrets, seeded create-only; the certificate from the lab CA.
- The SIEM manager's syslog `<remote>` input on `vector_siem_syslog_port`, allowing the aggregator.

## Limits

- **Router syslog is UDP** (the router sends nothing else): a datagram's source can be spoofed on a
  shared segment. The controls are the allowed-source firewall rule and the labels by observed source
  (`docs/log-pipeline.md`, "Limits"); where a sender can use TCP+TLS it should.
- **The vector protocol carries no peer address** (checked on 0.46.1: a forged `host` or `source_ip` in
  a sensor's event arrives as written). A sensor event's identity is therefore the route, the firewall
  rule on 6000 and, with `vector_sensor_ca_ref`, the client certificate; its observed address is the
  client its capture recorded. A compromised sensor can label by what it records.
- **A trusted recorder is trusted.** `vector_trusted_recorders` names the services whose CEF `src` is
  taken as the client; list only the router.
- **The manager attributes forwarded syslog to the aggregator**, not to the router; its allowed-ip list
  must name the aggregator's address.
- **At-least-once, bounded in-flight loss** (above). The raw forward to the manager is best effort (UDP
  or TCP with no retry beyond the sink's).

## Conformance

```text
PYTHONPATH=modules/vector/roles/vector/files hnx conform run log-pipeline --target modules/vector/conformance/target.yml
```

The adapter drives the sidecar's own labelling path (`observed_for`, then `label_event`, which composes
`enrich` and `enrich_tlp`); a test plants four defects in the sidecar and requires the suite to fail on
each. The end-to-end evasion fixtures (`tests/logpipeline/evasion`) are run through the sidecar's
envelope path and then the detection rules. The sidecar's remaining duties (the observed-address policy,
the remap, the tables) are proved by `tests/modules/test_vector_pipeline.py` with goldens in
`tests/modules/golden/log-pipeline/`; the role by `tests/roles/test_vector_role.py`.

The pipeline was also rehearsed once against the real images: the validated configuration, the sidecar
and Vector together over their unix sockets, a manager alert line and a router CEF datagram in, the
labelled rows out.
