---
summary: 'The status hub, read-only but for a few writes: sources, collector, mTLS edge, Approvals, messages, registers, phone app, send an agent, memory page.'
summary_of: outline:sha256:85773e8fa69b143a
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Status hub: one read-only place for activity and status

The status hub (`homelabnext.status`, `hnx status`, [ADR-0013](adr/0013-status-hub.md)) is the
primary UI: a main page and a left-side menu of views over every registered source of status. It
**observes and never acts**: anything that changes something is a link to the broker or the
approval path. Its writes are a closed list ([ADR-0065](adr/0065-the-hub-gains-four-guarded-writes.md),
[the door](#the-closed-list-of-writes-and-their-door)): the broker [Approvals page](#the-approvals-page-broker-stage-2b),
which relays a person's approve or deny to the broker, and each person's own
[message settings](#messages-by-category). It does not need agents, the broker or an agent dashboard; each of those is an
optional source or an optional menu entry.

Stage 1 is everything that can be proven without a server: the registry format, the menu, the
observation and event shapes, the collector framework with built-in collectors for what this
repository already has, the state service, the views and the page. Stage 2 adds the product
collectors (section 7): Prometheus, Uptime Kuma, StackStorm, NiFi, the LLM orchestrator and
Agentmetry, each a source kind or a built-in mapping; Prometheus and Uptime Kuma also run in the
lab-in-a-box, where the nightly smoke polls them through the real collectors.

## 1. Register a source (the menu)

A service declares what it can tell the hub (`schemas/platform/service.json` 2.1):

```yaml
services:
  metrics:
    # ...
    status_sources:
      - id: metrics-alerts           # unique; graph node status:metrics-alerts
        kind: poll-http-json         # or poll-file, push-event, agent-activity, a product kind (section 7)
        target: {path: /api/v1/alerts}   # service defaults to this one; never an address
        interval_s: 60
        timeout_s: 10                # < interval_s
        # stale_after_s: 180         # default 3 x interval_s, >= interval_s
        # on_error: unknown          # or fail: a failed poll IS the reading (liveness probes)
        mapping:
          items: $.data.alerts[*]
          item: labels.alertname
          state: state
          states: {firing: fail, pending: warn, inactive: ok}
          summary: annotations.summary
        what: Every alert rule the metrics service evaluates; firing is fail, pending is warn.
```

`hnx registry validate` refuses a raw address anywhere in a source, a target that is not a
registered http(s) service, `timeout_s >= interval_s`, `stale_after_s < interval_s`, a duplicate
id, a polled kind without a mapping, and a target the kind cannot use. `hnx status sources` lists
the menu; [`docs/status/sources.md`](status/sources.md) ([[status/sources|status sources]]) is
generated from it (`hnx status catalog generate`, checked by `hnx status catalog check` in
`make gates`).

| Kind | Reads | Target |
|---|---|---|
| `poll-http-json` | `GET` the service's capability alias + `path`, 2xx JSON | `service` (default: the declaring one), `path` |
| `poll-file` | a JSON or YAML file, a records directory or a last-run record directory, under the status root (`--root`) | `file` (relative, no `..`) |
| `push-event` (stage 2, library only: no consumer is wired, see [Developer follow-ups](#developer-follow-ups)) | `homelabnext.status.observed` events the source publishes itself: the envelope `source` must be `svc:<the declaring service>` and the module the one the source reports; an `observed_at` in the future is clamped to now (kept as the source's `clock_skew_s`), `expires_at` is capped at now + `stale_after_s`, and an event older than the stored reading is ignored (the source still counts as heard from) | none: silence for `stale_after_s` reads stale |
| `agent-activity` | drains agent activity into the activity store and reports stuck and errored sessions (section 6) | `file` for `agent-spool` and `agentmetry-jsonl`, none for `agent-push` |
| `poll-prometheus` | a Prometheus instant query, or its firing alerts (section 7) | `service`, `path` (`.../api/v1/query` or `.../api/v1/alerts`) |
| `poll-uptime-kuma` | an Uptime Kuma public status page and its heartbeats, no login (section 7) | `service`, `path` `.../api/status-page/<slug>` |
| `poll-stackstorm` | StackStorm executions: failures in a window, the running count (section 7) | `service`, `path` `.../executions` |
| `poll-nifi` | NiFi controller status and bulletin board (section 7) | `service`, `path` `.../flow/status` |
| `poll-nut` | UPSes from a Network UPS Tools data server (upsd) over its TCP protocol, not HTTP (section 8) | `service` (a `tcp` service) |

Every HTTP kind (`poll-http-json` and the product kinds) takes an optional **`auth`**: the
credential by secret-store name, `{secret: "secret:<name>", header: St2-Api-Key}` (no `header`:
`Authorization: Bearer <value>`). `hnx status collect` reads the value at run time from
`HNX_SECRET_<NAME>` or the file `<name>` under `--secrets-dir`, the same lookup as the agents
configuration (a nested name is a subdirectory; a name that resolves outside the directory
(absolute, `..`, or a symlink pointing out) is not read). A reference that does not resolve is that source's error: it is never polled
without its credential, and the value never appears in an error, the state file or the page.
The HTTP kinds ignore `HTTP_PROXY`/`HTTPS_PROXY` and connect to each registry service directly
(a proxy from the environment would receive that credential); a redirect is followed only within
the same origin.

### Mappings

Declarative selectors are a small JSONPath-like path: optional `$`, keys joined by `.`, `[*]`
(or `*`) for every element or value, `[N]` for one element; `@key` is an item's key in a
mapping. `items` selects the items (absent: the whole payload is one item named after the
source); `item`, `state` and `summary` are relative to each item. The raw state (lower-cased text;
`true`/`false` for booleans) is looked up in `states`; a value that is already a state word passes
through; **anything else is `unknown`, never `ok`**.

Built-in mappers for sources this repository has:

| `builtin` | Payload | Items |
|---|---|---|
| `invariants-results` | the invariants runner's results document | one per criterion: pass ok, fail fail, error and skip unknown; link `inv:<id>` |
| `records-lanes` | a records root (`homelabnext.records`) | `inbox`, `approved-not-completed`: live-work counts with the oldest age, warn past `warn_after_s` |
| `broker-pending` | broker requests awaiting approval (a list or `{"requests": [...]}`) read from the file; a library caller may instead pass a `PendingApprovals` store in process (`CollectContext(broker=...)`), which `hnx status collect` never does | `pending-approvals`: a live-work count with the oldest age |
| `orchestrator-queue` | the LLM orchestrator's `GET /admin/queue-summary` (`poll-http-json`, section 7) | `queued`, `running` (live work), `history` |
| `agentmetry-audit` | Agentmetry's `GET /api/v1/audit/status` (`poll-http-json`, section 7) | `audit-trail`: warn when off, empty, or silent past `warn_after_s` |
| `prometheus-alerts` | Prometheus `GET /api/v1/alerts` (`poll-prometheus` only, section 7) | one per firing alert, by severity |
| `case-alerts` | the record `hnx cases alerts-record` writes (`poll-file`; [Close one alert](#close-one-alert)) | one per open alert, `<alert id>`: critical and high fail, medium warn, low and informational ok; a record past `valid_until` is an error, never a calm list |
| `job-last-run` | a directory of last-run records (`poll-file`, below), or one record, or a list of them | one per job and host, `<job id>@<host>`: fail when the run failed, warn when the next one is overdue |
| `table-snapshot-age` | a lake catalog's REST `LoadTableResult` for one table (`poll-http-json`; registry 2.12) | one item (`mapping.item`): the age of the newest snapshot against `warn_after_s` and `fail_after_s`; no snapshot is warn |
| `backup-snapshot-age` | a backup server datastore's snapshot list, `GET /api2/json/admin/datastore/<store>/snapshots` (`poll-http-json`; registry 2.12) | one per backup group, `<type>/<id>`: the newest snapshot's age against the same limits; a failed verification is fail; an empty datastore is fail. With `mapping.expected` (2.18, the groups the guest records declare) a declared group with no snapshot is fail, and an undeclared group is shown as a leftover with no backup policy, not red |
| `drill-records` | the role `restore_drill` records file (`drills.json`; [ADR-0042](adr/0042-restores-are-tested-and-the-lab-can-cold-start.md); `poll-file`) | one per guest (`<guest id>`) and per exported application (`export:<app>`): the age of the last verified drill against two limits (warn/fail, default 30 d / 90 d). A record whose `last_failure` is newer than `last_verified`, or one that never verified and carries a failure, is fail; a record that never verified and has no failure is unknown, so an empty file does not read green. A service drill is `service:<row>`; a row with a `recovery` block that never had one is warn, and a time in the future is fail |

### Scheduled jobs: last-run records (`job-last-run`, registry 2.6)

Every role timer reports its runs the same way ([role interface section 8](role-interface.md#every-role-timer-reports-its-runs)):
its service runs the shared writer of role `last_run` on start (`ExecStartPre=-`) and on stop
(`ExecStopPost=-`, which systemd runs after a success, a failure, a timeout or a kill alike), and
the writer leaves one JSON record per job on the host, `/var/lib/homelabnext/last-run/<job>.json`
(the job id with `:` and `/` percent-encoded, `timer%3Alynis%2Fscan.json`, so two ids never share a file)
(mode 0640, directory 0750, group `<role>_last_run_group`;
[`schemas/status/last_run.schema.json`](../schemas/status/last_run.schema.json)): the job id
(`timer:lynis/scan`), unit, host, the `on_calendar` and `randomized_delay_s` the host actually
runs, `started_at`, `finished_at`, `running`, and systemd's own `result` (`SERVICE_RESULT`),
`exit_code` and `exit_status`.

```yaml
- id: job-runs
  kind: poll-file
  target: {file: examples/status/last-run}   # <file>/<host>/*.json, or <file>/*.json
  interval_s: 300
  timeout_s: 10
  mapping: {builtin: job-last-run, module: jobs}   # warn_after_s: for a calendar not read exactly
  what: The last run of each role timer on each host whose last-run records reach the hub.
```

The directory is read at its top level and one level down (one subdirectory per host), at most
4096 records of 64 KiB each; a file that is not JSON is an `unknown` item `unreadable/<file>`, a
record the schema refuses an `unknown` item `invalid/<job>`, never dropped and never `ok`. A
record under `<file>/<host>/` belongs to that host: one that names another host is `invalid` (a
host cannot write a newer, passing record over another host's failure). A record that starts more
than 300 s in the future is `unknown` and never counts as the newest. The same job and host twice:
the newest start wins. Each record is one item `<job>@<host>`:

| Record | State | Summary |
|---|---|---|
| `result` is not `success` | fail | `failed: exit-code (exit status 2); started ..., took 3m` |
| the next run is overdue | warn | `overdue since <due>: ...` |
| `running` | ok (warn once overdue) | `running since ...` |
| otherwise | ok | `success; started ..., took 2m; next due by <due>` |

**Overdue** is judged from the record's own schedule, so a host whose `<role>_schedule` differs
from the role default is judged by what it runs: the next calendar time after the run's start,
plus the timer's randomized delay, plus this run's duration (a run as slow as the last one is not
late). A calendar [`cadence`](#directory-pages-links-schedule-agent-roster) does not read exactly
(no `UTC` token, a shorthand) is late `warn_after_s` after the start, or not judged at all without
it (the summary says so). The item's `value` is the run's age in seconds at the poll, so
`observed_at - value` is the start: the Schedule page dates the run with it.

**Getting the records to the hub** is the one part not done here: the hub reads them under its
status root, so each host's directory has to be copied there as `<file>/<host>/` by something
that can read it, an account in `<role>_last_run_group` (a pull by the hub over SSH, a shared
mount). Until a host's records arrive its timers read `not reported`; once they stop arriving the
items go `stale` after the source's `stale_after_s`, like any other reading.

## 2. Collect

`hnx status collect [--all | --source ID ...]` runs one pass over the due sources (or every, or the named ones) and writes the state file
(`--state`, default `build/status/state.json`, a `homelabnext.state.StateStore`). Each source runs
in its own thread under its own `timeout_s`: a pass takes at most the longest timeout, and a hung
or raising source is an error for itself only. A source whose previous poll is still running is
not started again (no thread pile-up). `--notify-topic T` pages transitions through the
registry's `notify` service, at the channel's TLP ceiling (the `tlp_ceiling` of the registry's
`notify` row, service schema 2.8, else `--notify-ceiling LABEL`, one of them required with
`--notify-topic`, and a flag that disagrees with the row refused; `red` for a channel only the
operators read; a
message labelled above it, or claiming no label while the ceiling is below `red`, is replaced by a
content-free "withheld" notice: [modules](modules/egress.md#egress-points-adr-0033-decision-13)); with
`--notify-pairs-dir DIR` (or `HNX_NOTIFY_PAIRS_DIR`) the notifier
also writes the pairs it holds to `DIR/status/pairs.json` for the module census
([modules](modules/loader-deploy.md#the-loader-at-deploy-time), "Notify pairs"; the census reads
`/var/lib/homelabnext/notify-pairs`, and counts a status record for 900 s after the pass that
wrote it).

The hub keeps the latest observation per `(source, module, item)` and a bounded history of state
transitions. An item a successful poll no longer lists is removed (a resolved alert disappears
rather than going stale). **Staleness is computed at read time** from `expires_at`
(`observed_at + stale_after_s`): a reading past it is `stale` whatever it said, and a source with
no successful read inside its window is `stale` itself (`unknown` if it has never been read).

Notifications use the shared state-diffed `Notifier` (checklist O-08): one key per item and per
source, `fail` and `stale` page, everything else reports ok, so each transition into or out of a
paging state sends exactly one message. A stale source pages once under its own key and its
items are held (no flood, no false recovery); a paged item that disappears sends its recovery.

Library use, offline (what the tests do):

```python
hub = StatusHub(specs, StateStore(path, clock=clock), clock=clock)
ctx = CollectContext(clock=clock, http=fake_http, endpoint=lambda svc: base_url, root=checkout)
for result in Scheduler().run(due(specs, hub.last_attempts(), clock()), ctx):
    hub.record(result)
hub.ingest_event(body)  # a pushed homelabnext.status.observed event
hub.notify(notifier)  # state-diffed, transitions only
hub.publish(publisher, observations, "svc:metrics")  # onto the bus (homelabnext.events)
```

### Running the collector on the hub's host (role `status_hub`)

`hnx status serve` only reads `state.json`; something has to write it. With `status_hub_collect: true`
the role installs `hnx-hub-collect.timer` (a calendar, `*-*-* *:*:00 UTC`, never a monotonic timer) that
starts `hnx-hub-collect.service`, a hardened oneshot running `hnx status collect` as the hub's user
against the registry copy, with `--root` (the directory poll-file producers deliver into,
`status_hub_root_dir`) and `--secrets-dir` (`status_hub_issued_dir`). Each source runs when its own
`interval_s` is due, so a source that stops being collected reads `stale` at the page within its
`stale_after_s` (decision 5): the collector going quiet turns every tile stale, not green.

Credentials are the registry's `secret:` references: list them in `status_hub_secret_refs` (they
become `HNX_SECRET_*` in root-only environment files, one for each unit) or let the helper below write
them as files. The collector gets its sources' logins, without the front door's secret, the form-token key
and the senders' tokens; the push ingest gets its senders' tokens alone. Both units have their own process
view (`PrivatePIDs=yes`), so they need systemd 257 or later; the role refuses an older one.
The collector verifies https sources against one bundle, `tls/ca-bundle.crt` (the client CA plus
`status_hub_extra_ca_refs`, for a product that signs its own certificate), through `SSL_CERT_FILE`;
this needs the hub's TLS settings. `status_hub_views_file` replaces the built-in two-entry menu with
the lab's own views (checked with `hnx status views check`), `status_hub_registers_dir` is passed to
`hnx status serve --registers`, `status_hub_guests_src` and `status_hub_site_src` (the lab's guest
directory and site model on the controller) are delivered beside the registry and passed to `--guests` and
`--guests-site` for the map pages, and `status_hub_notify_topic` (with `status_hub_notify_ceiling`) pages
`fail`/`stale` transitions through the registry's `notify` service.

#### Login-issued tokens

Some products issue a bearer token only for a login that expires in hours (a form post of a user name
and password). `status_hub_logins` lists them, each `{name, service, path, username, password_ref}`;
a root-run timer (`hnx-hub-login-token.timer`, every 4 hours by default) runs the helper, which posts
the form to the registry row's url + `path` over verified https (no redirect, no proxy from the
environment, a password file only root reads) and writes the answer to `<status_hub_issued_dir>/hub-login/<name>`
by rename, as a file only the hub's user reads (mode 0600, created that way), so a failed login leaves the previous token in place. A source's `auth` then reads that file
by the login's name in the one store area `hub-login` (the login `flow-reader` is
`{secret: "secret:hub-login/flow-reader"}`), so its reference has the area-and-name shape of any
other store reference. The login account should be read-only where the product
allows; where it has a single user (the product's own limit) the credential is the administrator's,
held in a root-only file on the hub's host and never in the unit's environment.

#### Pulled status files

A `poll-file` source reads a file under the status root, so something has to put it there. For a file
produced on another host (the invariants runner's results document, ADR-0049 decision 7 "The results
transport") the hub **pulls**: `status_hub_pulls` lists `{name, host, user, host_key, dest}`, and a
root-run timer (`hnx-hub-pull.timer`, every 5 minutes by default) dials each registry `host` (its
registry address) as `user` with the key `status_hub_pull_key_ref` (a root-only file, never in a unit's
environment), checks the host against the pinned `host_key` (strict, no other key accepted) and sends
**no command**: the producer's key line is `restrict` with a forced command that prints one file
(lab-checks' `lab_checks_results_readers`). An account that serves a few files has a forced command
that lists them, `hnx-status-reader --record NAME=FILE ...`; the pull then sends the one word `ask`,
which that program compares with its own list and never runs or opens. The answer must be a non-empty JSON object under a size cap;
it is written to `<status_hub_root_dir>/<dest>` (mode 0640, the hub's group) by rename, so a failed pull
leaves the previous file, which then reads stale at the source's `stale_after_s`. The `dest` is the
hub's own configuration for the host it dialled, never a name the stream supplies. The producer never
reaches the hub: only the hub's address needs SSH to the producer.

**A certificate instead of the key (off until set).** A pull entry with `principal` uses no standing key.
For each run of it the helper makes a key pair in a private temporary folder, signs in to the secret store
with the hub's AppRole, has the public half signed for that one principal (a `for: pull` role of
`lab/ssh-ca.yml`, [private overlay](private-overlay.md#ssh-certificates-one-login-through-the-identity-provider)),
checks the certificate and dials with it. The private half is deleted with the folder. The host key stays
pinned. The AppRole's token may sign with that role, nothing else, once. What stays on the hub is the
AppRole's `secret_id` (root only): it can only get such a certificate, which the role binds to the hub's
source address. Set `status_hub_pull_store_address` (with `status_hub_pull_store_ca_src` for a CA of your
own), `status_hub_pull_role_id`, `status_hub_pull_secret_id_ref` and `status_hub_pull_sign_role`.

A pull with a certificate that fails is **could not measure** on the hub: the sources that read its file do
not show the old copy (a pull report that is too large or unreadable does the same for every file
source), and the report says why in one sentence (the store sealed or down; the sign-in or the
signing right refused; a certificate for another principal; one that is expired by the hub's clock; the
producer refused it). `sshd` gives a client no reason for a refusal, so that last sentence names the causes
together: expired by the producer's clock, a principal the account does not list, or an authority the host
does not trust. The producer's `sshd` log says which. Pages that open a delivered file themselves (not
through a source) still show the last copy with its own date.

To switch one producer, in this order, so it is never without a way in:

1. Write the store's side (`hnx ssh-ca render`) and issue the AppRole's `secret_id`.
2. On the producer, run `ssh_hardening` with the authority, the principal for the reader account and the
   command it is bound to; the standing key keeps working:

   ```yaml
   ssh_hardening_authorized_principals: {ansible: [hnx-deploy], hnx-status-reader: [hnx-pull-criteria]}
   ssh_hardening_forced_commands:
     hnx-status-reader: /usr/local/libexec/hnx-status/hnx-status-reader --dir /var/lib/hnx-criteria/results
   ```

3. Give the hub's pull entry `principal: hnx-pull-criteria`, run `status_hub` and check the pull succeeded.
   Once every entry has one, the role removes the standing key's file from the hub.
4. Set `criteria_runner_reader_principal: hnx-pull-criteria` and run `criteria_runner`: it empties the
   reader's `authorized_keys`. It refuses, changing nothing, unless `sshd` there trusts an authority, the
   principals file is that principal bound to the reader command, and the journal holds an accepted certificate
   sign-in of the reader account (so step 3 comes first).

`criteria_runner_reader_from` applies to keys only; a certificate is bound to the hub's address by the pull
role's `source_addresses`. A pull principal is named `hnx-pull-...`, and `ssh_hardening` refuses that name on
any account without a forced command, the kept account included. The AppRole's `secret_id` is bound to no
address: the spec has no field for it.

Setting the variables back restores the key. The `lab-checks` reader has no such switch yet: leave its
pulls on the key.

**A producer that is not ready yet.** The helper also writes `<status_hub_root_dir>/.pulls.json`: per
pull whether this run succeeded and whether any run ever did (a document already on disk counts). The
role goes on when the only pulls that fail have never succeeded, and says `NOT HOOKED UP YET` at the end
of the play; the source's reading says `not hooked up yet`. The unit stays failed. A pull that has worked
before and now fails still fails the play, as does a failed run that wrote no report. A status root that
was emptied or rebuilt has no memory: every failing pull then counts as never hooked up, once.

**One pull for a host's per-module verdict files.** A pull may carry `bundle: {dir, modules}` in place of
`dest`: the producer's forced command (role `criteria_runner`, `hnx-status-reader`) prints every
`<module>.<cadence>.json` of its results directory as one object `{"files": {name: document}}`, and the
hub files a member at `<status_hub_root_dir>/<dir>/<name>` only when the hub's own configuration lists the
member's module and the name is exactly `<module>.<cadence>.json`; any other member, and any that is not a
JSON object, is dropped, so the stream can never name a file another pull owns (`results.json`). A stream
that is not a bundle fails the entry and leaves the previous files, which read stale at their source's
`stale_after_s`. The hub's `poll-file` sources for a module (`invariants/<module>.<cadence>.json`, mapping
`invariants-results`) read what the bundle filed.

```yaml
status_hub_pulls:
  - {name: producer-1-criteria, host: producer-1, user: hnx-status-reader,
     host_key: "ssh-ed25519 AAAA...", bundle: {dir: invariants, modules: [source-census, velociraptor]}}
```

**Producing the verdict files.** `hnx invariants run REGISTER --module ID --cadence NAME` runs one module's
criteria of one cadence (`hourly`, `daily`, `weekly`, `monthly`, `every-Nm`, `every-Nh`, read from the
criterion's `cadence` calendar, which carries an explicit `UTC`) and writes the results document the
`invariants-results` mapping reads, by rename, at `invariants/<module>.<cadence>.json`. The document
records `generated_at` and `valid_until` (one period plus a twelfth of it, at least 30 minutes); past
`valid_until` the mapping shows every criterion of it as unknown ("not measured"), so a runner or a pull that
stopped never stays green. `hnx invariants
assemble --modules-dir DIR --module ID ... --out FILE` writes the assembled register (`--without ID` leaves out a
criterion something else runs); `hnx invariants units
REGISTER --out DIR --default-runs-on ROLE [--notify-cmd CMD --notify-ceiling LABEL | --no-notify-module ID]
[--site FILE] [--freshness FILE]`
renders one `fleet_units` service and timer per (module, cadence, `runs_on`) under `DIR/<host role>/`:
the module's own account (never root), the hardening set, `UMask=0027`, the shared last-run writer on
start and stop, and the state diff in `<state dir>/<module>.<cadence>.json`. A module with neither a
channel ceiling nor shadow status is not rendered (the command says so and exits 1). Role `criteria_runner`
installs one host role's rendered units, the check scripts they name (root-owned, `<role>.checks/` of the
render; docs/modules/contributes.md), the results and state directories (setgid, group-writable) and the
reader account whose only key line is `restrict,command="hnx-status-reader --dir <results dir>"`.
Not built: the criteria of lake-writer and alert-intake.

## 3. Views (`examples/status/views.yml`)

```yaml
views_version: 1
shell: {title: Northwind status, main: overview}   # optional act_via: {service: ...}
exports: {status.json: {tlp: clear}, activity.csv: {tlp: clear}, activity.jsonl: {tlp: clear}}
menu:
  - {id: overview, title: Overview, panel: exceptions, tlp: clear}
  - {id: modules, title: All modules, panel: grid, tlp: clear}
  - {id: governance, title: Proposals and approvals, panel: grid, select: {sources: [proposals, approvals]}, tlp: clear}
  - {id: sources, title: Sources, panel: sources, tlp: clear}
  - {id: grafana, title: Grafana, external: {service: dashboards}, tlp: clear}
  - {id: agentmetry, title: Agentmetry, external: {service: agentmetry, optional: true}, tlp: clear}
  - {id: agent-detail, title: Session detail, panel: agent-detail, group: private, tlp: red}
```

Schema: `schemas/status/views.schema.json`; `hnx status views check` also checks the menu ids are
unique, `main` is a panel view, a `select` names registered sources and modules, an external
entry names a registered service unless it is `optional` (then it is shown as unavailable), and
every entry and export declares its TLP ceiling (views 1.10; the register panels are 1.11; see
[TLP ceilings and release transforms](#tlp-ceilings-and-release-transforms)).
`hnx status views check --preview public` also prints what the public tier is shown,
`status.json` through its release transform, built from `--state` without a server
(`--preview private`: the whole document). An
external link is built from the registry: the service's public hostname, else its capability
alias. Panels:

- **exceptions** (O-05): the green count, the live work (items with `work` and a non-zero
  `value`) and the attention items (everything not `ok`, worst first, plus sources not `ok` that
  have no items to show it). With everything healthy that is one green number and the live work.
- **grid** (O-02): one tile per module with its worst state, its counts, the items that are not
  ok, and links to its service page and, where one exists, its capability contract page.
- **sources**: the source table: state, kind, module, interval and staleness, last good read,
  error, what it reports.

An optional top-level `hud:` block (views 1.12, `pins` in 1.13) maps the lab's sources onto the signed-in home
page ([the HUD](#the-hud-the-signed-in-home-page)); it is read by the HUD only and never enters
the status document.

Every other `panel:` is a page of its own (section 6): the agent pages, strategy, projects,
baselines, approvals, the generated maps and the directory pages Links, Schedule and Agent
roster (views 1.7). Every page but the agent pages is withheld from the public view and sits in
the `private` group ([TLP ceilings and release transforms](#tlp-ceilings-and-release-transforms)).

## 4. The page and `status.json` (the contract)

`hnx status render --out DIR [--now TIME]` writes `index.html` (self-contained: inline CSS, no
script, no CDN; the menu switches views with `#view-<id>` anchors and CSS `:target`) and
`status.json`. The same input renders the same bytes. `hnx status serve` answers the same two
documents live (`/`, `/index.html`, `/status.json`; with a `hud:` block and a front door, `/`
and `/index.html` answer by the viewer's grant, see [the HUD](#the-hud-the-signed-in-home-page)), **GET and HEAD only** (every other method is
405), building each response from the state file only, so no source can stall it (O-07). One
build is reused while its input files (the state file, the activity store and its `-wal`) are
unchanged and for at most 15 seconds (`homelabnext.status.serve.DocumentMemo`), so a burst of
requests does not load every activity event each time; a write or a retention purge rebuilds it,
and every response still goes through its release transform. It binds
loopback; another address needs `--allow-remote` plus `--allowed-host NAME` (repeatable) and
belongs behind the forward-auth proxy.

**Security of the console.** Binding loopback alone does not stop DNS rebinding: a web page the
operator visits can re-point a hostname of its own at the loopback address and read `status.json`
as same origin. So `serve` answers `403` to any request without a `Host` header, whose `Host`
hostname is not a loopback name (the IPv4 and IPv6 loopback addresses, `localhost`) or an
`--allowed-host`, or that carries an `Origin` whose hostname is not in that same set
(`Origin: null` included). It sends no CORS headers. Every response carries
`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer` and a Content-Security-Policy of `default-src 'none'`, `style-src`
pinned to the hash of the page's one inline stylesheet (the page has no script), `img-src 'self'
data:`, `frame-ancestors 'none'`, `base-uri 'none'` and `form-action 'none'`. The design follows
the AOS-1 monitor's `hostAllowed` (MIT).

`status.json` is the API; the HTML is one rendering of it. The **internal document** the hub
builds has this shape (`schema: homelabnext.status/1`, additive evolution); it is what the
hub's own pages read, and it is **not** what leaves as the public view (below):

| Key | Shape |
|---|---|
| `schema`, `generated_at`, `title`, `main` | strings; `main` is the main view id |
| `act_via` | the link for changes (broker/approval path) or `null` |
| `summary` | `{total, ok, warn, fail, unknown, stale}`: item counts by effective state |
| `menu` | `[{id, title, kind: panel, panel, available}]` or `[{id, title, kind: external, service, href, available}]` |
| `views` | `{<view id>: panel payload}`: `exceptions` `{panel, ok, total, live, attention}`; `grid` `{panel, modules}`; `sources` `{panel, sources}` |
| `modules` | `[{module, state, counts, service, capability, sources, links, items}]`; `links` holds `svc:`/`cap:` ids and docs paths |
| `sources` | the menu entries with `state` (`ok`, `warn` erroring, `fail` erroring liveness probe, `stale`, `unknown`), `last_attempt`, `last_ok`, `error` |
| `observations` | every observation (`schemas/status/observation.schema.json`) with `state` effective, `reported_state` as recorded, and `history` (`[[time, state], ...]`) |

That is the document the hub builds, and what its own pages read. What leaves as `/status.json`,
the static `status.json` and the public page (`/`, `index.html`) is its **public view**: only the fields
the `status-public` release transform keeps (next section). A consumer of `status.json` reads the
public view, so it cannot rely on a withdrawn key being present.

### TLP ceilings and release transforms

`/` and `/index.html` are the two routes with two readers: the public page (`clear`) and, for a
signed-in viewer of a hub with a `hud:` block, the HUD and its named view (`red`). `/status.json`
and the exports have one reader, so a front-door grant still raises no public ceiling.

The hub's data is the lab's own, so it is `red` ([ADR-0033](adr/0033-data-carries-tlp-every-reader-has-a-ceiling.md)
decision 2). Every view and export is a reader with a TLP ceiling (decision 6), declared in
`views.yml` as `tlp:` on each menu entry and under `exports:`, in the canonical spelling (the
schema refuses `TLP:CLEAR`, `white`, `amber-strict` and anything else). `hnx status views check`,
and `render` and `serve` when they load the views, refuse:

- an entry or export with no ceiling;
- a shell or menu entry title that the release's `title` value check (below) would publish as
  `withheld`, such as `Agents: activity` or `Ops/SOC`;
- a public entry (every entry outside the `private` group, an external link included) or a
  public export whose ceiling is not `clear`: anonymous readers are granted `clear` (decision 8);
- a private entry whose ceiling is not `red`: the private tier, behind the trusted front door,
  is granted `red`, and a lower ceiling would promise a filter its pages do not run;
- a public export, or a public view whose data the hub releases (`exceptions`, `grid`, `sources`,
  `agents`, `activity`, `agent-analytics`), that no release transform serves, or one whose
  transform's output its ceiling does not allow;
- a public entry or export that can show a status source labelled above the `input` of the release
  transform serving it (a source's `tlp:` in the registry, service schema 2.16: the label of what
  it reads into the hub, `red` when absent; a view reaches the sources it selects, all of them with
  no `select`, and the exports reach every source);
- a public entry for any other panel: a page no release transform shapes is **withheld** and may
  sit only in the `private` group, at `red` (below); and a `private` group entry that is neither a
  private page nor a withheld one.

The routes themselves carry the ceilings, fixed per tier in code
(`homelabnext.status.views.route_ceiling`): `/`, `/index.html`, `/status.json` and the agent
summary pages and exports are released routes (`clear`); `/private/*`, `/approvals`, `/settings` and the
withheld pages are `red`. `hnx status serve` answers `404` for any route with no declared
ceiling, whatever site would offer it, so a page added to a site without a tier is never served;
a menu entry's `tlp` is a declaration checked against its tier. The summary pages read the
activity store only through one released reader (`PublicActivity`), never row by row.

Where the hub can be reached from never enters into it: binding another address,
`--allowed-host`, a public hostname or a front door raises no ceiling. A request through the
front door gets the same `/status.json`, the same summary pages and the same exports as an
anonymous one; its grant shows only the private group.

**Release transforms** (decision 7) are the only way the hub's `red` data reaches a `clear`
reader. They are declared in `homelabnext/status/release_transforms.yml`: each names what it
serves, its input label (`red`), its output label (`clear`), the fields it keeps with the kind of
value each may hold, and the fields it withdraws with the reason. Paths: `a.b` is field `b` of
`a`, `a[]` each item of list `a`, `*` every key of a mapping keyed by data (the view ids). A
release is three steps, each fail-closed:

1. **The allow-list.** A field not kept is dropped; a kept path keeps a scalar only (a list of
   scalars only through an explicit `x[]` path), so a mapping is kept only through the fields
   listed under it.
2. **The value check** (decision 7: released output passes the egress content checks). Every
   kept value must match its kind: `slug` (a letter or digit, then letters, digits, `_`, `:`,
   `-`; at most 80, no dot), `title` (letters, digits, spaces and `,'()+-`; at most 80), `time`
   (RFC 3339, `Z`), `count`, `bool`, `const:<value>`, or `enum:<set>` over a closed set (item
   and session states, the menu kinds, and the activity kinds, outcomes and surfaces of
   `schemas/status/agent_activity.schema.json`). Every string must also hold no hostname-like
   dotted name, no IP address, no path and no TLP marker (`homelabnext.tlp_egress.markers`, the
   reader every egress point uses). A value that fails is replaced by `withheld` (`null` for a
   count or a flag): never passed, and never a failed page. So a hostname-like agent, tool or
   session id, a session id that is an address, or a page title that is not a title, leaves as
   `withheld`.
3. **The re-check.** Separate code flattens the output's key paths and compares them with the
   keep list, so a transform that passes an unlisted field fails, and the route answers
   `500 withdrawn` instead of serving it.

A name no transform serves is withdrawn the same way. The
code applies three, by id: `status-public` (`status.json` and the page), `agent-sessions-public`
and `agent-events-public` (the agent pages and `/activity.csv`, `/activity.jsonl`); a registry
without one of them is refused. The file is governance: CODEOWNERS names it and
`homelabnext/status/release.py`, so a change to either is a human approve.

**The day-one migration** (decision 8) went through every field the public view and the public
exports served, kept the ones that are safe as counts and health badges, and withdrew the rest;
where it was unclear, the field was withdrawn. Nothing that identifies a lab system is kept beside
its state: the public view says how many things are in which state, not which ones. The module
tiles are re-sorted in the release by their released content alone (worst state first, then the
most failing, stale, unknown, warning, ok and total items), never by name, since module names
are public and name order would map a tile back to its module. A view that selects specific
modules or sources (`governance`, `fleet` in the example) publishes that membership through its
own configuration: its title and its tiles say which group of systems they count. A field the hub adds later is dropped from the
public view until a transform keeps or withdraws it (a test fails until someone does).

| Served | Kept | Withdrawn, and why |
|---|---|---|
| `status.json`, the page | `schema`, `generated_at`, `title`, `main`; `summary`; `menu[]` `id`, `title`, `kind`, `panel`, `group`, `available`; the `exceptions` counts (`ok`, `total`); each module tile's `state` and `counts`, with no name; `agents.counts`; per session the agent fields below | `act_via` (the broker's address); a menu entry's `href` and `service` (an external entry's link is a lab service address; a page's path comes from the code, so page links still work, while an external entry shows as `lab only`); `live` and the whole `attention` list (each item names what is failing, by module, source, item and summary, beside its state; the counts say how many); a module's name (`module`: which lab system is in which state), `service`, `capability`, `sources`, `links` and `items`; the whole source table (`sources` and each `sources` panel: a source id beside its state names which collector is failing, and the rest is configuration, file paths, power layout and error text; the Sources panel shows that it is withheld); `observations` (every raw reading) |
| the Agents pages, `agents.sessions` | `session_id`, `parent_session_id`, `state`, `runtime`, `surface`, `agent`, `first_seen`, `last_seen`, `last_kind`, `last_outcome`, `last_tool`, and the counts (`events`, `tool_calls`, `denials`, `approvals`, `errors`, `prompts`, `tokens_in`, `tokens_out`, `cost_usd`, `idle_s`, `stuck_after_s`) | `host` (names a lab machine), `project` (names the repository or work, which can be private), `model` (which model, and so which provider, received the lab's prompts) |
| the Activity and Agent analytics pages, `/activity.csv`, `/activity.jsonl` | `event_id`, `session_id`, `parent_session_id`, `runtime`, `surface`, `agent`, `time`, `kind`, `tool`, `outcome`, `tokens_in`, `tokens_out`, `cost_usd`, `has_detail` | `host`, `project`, `model`, as above: the CSV drops their columns, the Agents page its Where and Model columns and the analytics page its By model table, and a `?project=` filter matches nothing |

The private pages are unchanged: the detail tier and the access log still show everything, at
`red`, and only through the front door.

**The detail tier has one reader outside the hub:** a memory-consolidation pass of the owning
profile (`homelabnext.agent.transcripts`, ADR-0050 decision 3; [agent.md](agent.md)). It reads the
records of that profile's own spooled sessions, without the `approval` payload, and writes nothing.

**Withheld pages.** The page panels that render inputs of their own rather than a released
document have no release transform yet, so by decision 8 they are withdrawn from the public view.
Each sits in the `private` group at `red` (`WITHHELD_PANELS` in `homelabnext/status/views.py`):

| Panel | Moved from | Why it is withheld |
|---|---|---|
| `strategy`, `requirements`, `objectives`, `rfis` | public, no group | the lab's strategy records: priorities, intelligence requirements and their gaps |
| `projects` | public, no group | the lab's own work, steps and blockers |
| `orchestration` | public, no group | agent jobs, profiles, backends and gateway turns |
| `kanban`, `lessons`, `runbooks`, `invariants` | new (views 1.11) | the lab's work queue, its failure history, its procedures and the live verdict of its standing checks |
| `baselines` | public, no group | per-guest defense coverage: which guest lacks which layer |
| `topology`, `dataflow`, `architecture`, `roadmap` | `group: maps` | guests, zones, flows, the lab's controls; the topology reads every observation and the UPS states unfiltered |
| `links`, `schedule`, `roster`, `mcp-servers` | `group: directory` | the service directory and its sign-ins, every scheduled job, the agent roster (which reads the sessions unfiltered) and the MCP servers with their grants |

`hnx status serve` judges their routes (`WITHHELD_ROUTES`: each page's path, anything below it,
the phone app and its data under `/app`, the agent board under `/board`, and the maps' script) before any site does any work: `403` to anyone not through the trusted
front door, the same `403` whether or not that site is configured, and always when no activity
store with a front door is configured; a request that passes is access-logged like every private
view. They get the full document, since only the
`red` tier sees them; the public agent pages get the released one, even for their menu and title.
`hnx status render` never writes them beside the public page: `--maps`, `--guests` and
`--roster` need `--private-out DIR` (neither inside `--out` nor holding it), and that directory
is for the front door only. Each one becomes public again only with a release transform of its
own.

### Installed as an app

The signed-in pages link a web app manifest (`/manifest.webmanifest`) and icons under `/static/`
(`homelabnext.status.webapp`), so a phone or tablet can put the hub on its home screen and open it
full screen. The routes are withheld like the maps' script (`403` without the front door), and the
manifest link carries `crossorigin="use-credentials"` so the browser sends the sign-in cookie. Those
pages' Content-Security-Policy adds `manifest-src 'self'`. The icon opens
[the phone app](#the-phone-app) (`start_url` is `/app`); on a hub without it, the home page. The
`id` is `/app` on both, so what is installed stays the same app. The public page and written files
link none of it. Its name and the word under its icon are the hub's own (`app` in `views.yml`, see
[the phone app](#the-phone-app)). Installing on Android makes the browser build a small package
through its vendor, so assume the app's name, icon and address leave the device; no hub data does.

An installed app has no browser bar. So on a hub with the phone app, every page a signed-in person
reaches starts with **Back to the app** (`/app`), fixed at the top, shown only in an installed app
(or full screen) and in a window of at most 700px; no script is involved. A bare error that a
browser would show as its whole window (a refused form, an address that is gone) is put into the
hub's page for such a reader, so it has the link too. The public page, written files and a hub
without the phone app have none. Data and file addresses (`/status.json`, the exports) are as they
were: the phone's own Back leaves them.

## 5. Events and the graph

`homelabnext.status.observed` (`schemas/events/status.observed.schema.json`) carries one
observation as `data`; its id derives from the item and `observed_at`, so a re-send is a duplicate
(see [events](events.md) ([[events]])). Each source is a knowledge-graph node `status:<id>`
with `observes` edges to its service and capability and `polls` to a polled service, so a tile
can link to the capability and runbook pages ([graph](graph.md) ([[graph]])).

## 6. Agent activity (stage 1b)

Agents are optional. When they run, the hub shows what every one of them is doing, whatever
runs it: Claude Code on a workstation or in a cloud session, Codex or another CLI with the same
hook shape, the orchestrator, the maintainer's own agent fleet, or anything that can POST JSON.
Without `--agents` none of this runs and the hub is unchanged. Code: `homelabnext.status.agents`;
decision: ADR-0013 "Stage 1b".

### Two tiers

| Tier | Schema | Holds | Where it goes |
|---|---|---|---|
| summary | `schemas/status/agent_activity.schema.json` | `event_id`, `session_id`, `parent_session_id`, `runtime`, `surface` (local, cloud), `host`, `project`, `model`, `agent`, `engine` (claude, local, codex), `workflow` (`run`, `lane`, `role`, `lens`, `phase`), `time`, `kind`, `tool` (name only), `outcome`, `tokens_in`, `tokens_out`, `cost_usd`, `has_detail` | stored at `red`; the hub pages, `status.json` (`agents`) and CSV/JSONL export show only what their release transforms keep (`host`, `project`, `model`, `engine` and `workflow` are withdrawn: [TLP ceilings and release transforms](#tlp-ceilings-and-release-transforms)); the bus (`homelabnext.agent.activity`) carries all of it, unreleased, so the bus is a `red` reader until its egress check exists ([modules](modules/egress.md#egress-points-adr-0033-decision-13)) |
| detail | `schemas/status/agent_activity_detail.schema.json` | `prompt`, `command`, `tool_input`, `tool_output`, `error`, `approval` (`decision`, `payload`), `doing` (one line, 80 characters), plus `truncated` and `redactions` set by the hub | the activity store and the private pages; never the bus, never `status.json` |

Both schemas are closed: a summary event that carries a detail field is refused everywhere
(ingest, spool, store, bus).

A **session** is every summary event with one `session_id`. Its state is derived at read time:
`done` (last event `session_end`), `errored` (last event an error or outcome `error`),
`waiting` (`stop`, a notification, or a pending approval: the agent handed back to the
operator), `stuck` (otherwise, no event for `stuck_after_s`; a model's threshold beats its
runtime's, which beats the default) or `working`.

### Configuration (`examples/status/agents.yml`)

`store` (SQLite), `retention_days`, `detail` (keep the private tier at all),
`redact_personal_data`, `caps` (per-field characters), `stuck_after_s` (`default`, `runtimes`,
`models`), `private` (the front door), `ingest` (the senders) and `approvals` (the broker
Approvals page; agents 1.1, `approvals.csrf_key` 1.2, `approvals.public_origin` 1.3). Schema:
`schemas/status/agents.schema.json`. Secrets are secret-store references (`secret:a/b`), never
values; at run time `secret:a/b-token` is read from `HNX_SECRET_A_B_TOKEN` (or the file `a/b-token` under
`--secrets-dir`; a name that resolves outside the directory (absolute, `..`, or a symlink
pointing out) is not read, while the Ansible `hnx_secret` lookup's `hnx_secrets_dir` still follows
symlinks). A reference that does not resolve **disables** what it guards (the private
tier, or that one sender) with a warning; nothing falls back to open. Since every character
but a letter or digit becomes `_`, two different references that land in one variable
(`a/b-token`, `a/b_token`) are refused, by the registry and by the agents config, and so are two
senders with the same token (a token names its sender).

**What happens to every record, in order:** schema validation; **secret redaction** with the
shared screener (`homelabnext.agent.screen`: private keys, JWTs, vendor tokens, `Authorization:
Bearer` credentials, secret-key values; typed labels such as `[REDACTED:token:1]`; e-mail,
phone, card, national id and addresses too when `redact_personal_data` is on); the **cap** (after
redaction, so a cut never leaves half a secret the screener cannot see); validation again; the
write. A secret the screener recognises never reaches the disk. Rows older than
`retention_days` (by event time or by arrival) are deleted when the store opens, on every
write, by any read once the last purge is a minute old (so a long-running console never serves a
row much past retention, even with the ingest quiet), and every minute by a timer in the
long-running `hnx status serve` and `hnx status ingest` (so an idle store is purged on disk).

### Collecting: sources and the push ingest

Registered like every source (`status_sources`, kind `agent-activity`, registry 2.2):

| `builtin` | Reads | Notes |
|---|---|---|
| `agent-spool` | `target.file`: a spool directory of one-record files `{"summary": {...}, "detail": {...}}` | the Claude Code hook writes it; so may anything else (the generic file spool). Ingested files are deleted, invalid ones moved to `rejected/` |
| `agentmetry-jsonl` | `target.file`: an Agentmetry canonical JSONL trail, from the last offset (kept with the file's inode and a hash of its first bytes, so a rotated or rewritten trail is read from the start; a line over 8 MiB is skipped and counted once) | `action.type` maps to `kind` (`tool_called` and `tool_failed` to `tool_end`, `detection` to `notification`, `config_change` skipped); arguments are hashes there, so no detail tier |
| `agent-push` | nothing: the push ingest writes the store | reports the pushed sessions |

Each source reports the sessions it fed: an errored session is a `fail` item, a stuck one a
`warn` item (both on the main page's attention list), and `working` / `waiting` are live-work
counts. `hnx status collect --agents examples/status/agents.yml` runs them.

**Push ingest** (`hnx status ingest --agents FILE [--bind ... --allow-remote --allowed-host
NAME] [--tls-cert F --tls-key F (--client-ca F [--client-name N ...] | --server-tls-only) | --plain-http]`, default port 8098, loopback by default; off loopback it refuses to serve unless it serves TLS (with client certificates, as `serve` does, or with the server's certificate alone: `--server-tls-only`) or `--plain-http` names the plaintext choice): `POST /ingest/agent-activity` with
`Authorization: Bearer <token>` and a JSON body `{"summary": [...], "detail": [...]}`. Answers:
403 foreign Host/Origin, 404 other path, 405 other method, 401 no or unknown token, 429 over the
sender's `rate_per_min`, 411 no length, 413 over `max_body_bytes` or `max_events`, 415 not JSON,
400 not the batch shape, 422 any invalid record or a detail whose event is neither in the batch
nor stored (all or nothing), 403 the sender does not own what it writes (a runtime outside the
sender's `runtimes`, a session another sender or a local source started, an event id already
stored for another session or sender: what is stored decides ownership), 409 a second, different
detail for an event (a detail is written once; the same one again is a retry), 200 `{added,
duplicates, details, detail_dropped}`. A sender with `detail: false` has its details dropped and
its summaries' `has_detail` cleared. A sender with `detail: doing` may send `doing` in a detail record
and nothing else: a batch with any other key in one is refused whole (422) and counted. Before any of that the listener bounds its peers: each read
must complete within 30 s (as the console's), and so must the whole request -- a deadline that
shuts the socket however slowly the peer drips headers in -- and at most 32 connections are
served at once (the console: 64), at most 4 from one client address (`--max-per-client`; behind a
proxy every request comes from the proxy, so raise it there), more answered 503 at once without a
thread of their own, so a peer that connects and sends nothing, or one header line at a time,
cannot exhaust the hub's threads, and one host cannot take every slot. With `--publish-to URL` (an events forwarder;
`--publish-state FILE`, default `STORE.publish.json`) each summary the store accepted -- its
redacted copy, never a duplicate -- is also published as a `homelabnext.agent.activity` event
(one attempt in the request; what fails stays pending and is flushed at the next start). It is a
separate listener: the console never accepts a write. Cloud sessions reach it through a separate edge site **without** forward auth (bearer
only).

### The agent runner's live view

Every run of the agent runner (`modules/agent-runtime-hermes`, started per job by the orchestration
controller) can report itself to this ingest, so the Agents page shows each running agent with its state
and current step. It is **summary tier only** (`detail: false` on its sender, or `doing`, below): names, kinds, outcomes and
token counts, never a prompt, a tool's input or output.

| Who | Sends |
|---|---|
| the runner body (`runner_body.py`) | `session_start` before the runtime starts; `session_end` (outcome success) when the turn completed, or an `error` (outcome error) when it did not |
| the usage plugin in the runtime | `prompt` (outcome pending) when a model call is sent, `usage` (tokens) when it is answered, `tool_start` / `tool_end` with the tool's name, `error` for a failed request, `heartbeat` while a *streaming* call delivers tokens (at most one per 30 s) |

The session id is the controller's run id and the agent the profile's key, so a hub session is the same
job the controller lists. What the Agents page then shows: `working` while events arrive (the last
`prompt` is a model call in progress, the last `tool_start` the tool running), `waiting` never (a run has
nobody to hand back to), `errored` when the run failed, `done` when it ended, and `stuck` when nothing
arrived for the threshold (`stuck_after_s` in `agents.yml`, default 900 s; set `hermes` lower when the
runs are short). **A model call that does not stream shows no progress**: the plugin sends a heartbeat
only when streamed tokens arrive, never from a timer, so a long non-streaming call looks quiet for its
whole length and is `stuck` after the threshold. Turning streaming on for the runs makes the call visible.
A run killed before it can report (out of memory, the runtime ceiling) sends no end, so it turns `stuck`.

How it travels: the plugin appends each step to the run's `$HNX_RUN_DIR/activity.jsonl` (bounded at 5000
records and 1 MiB; one append, never the network), and a daemon thread in the runner body reads that file
and POSTs batches (every 5 s, at most 50 events, a 3 s timeout) to `--activity-url`. The bearer token is the
systemd credential `activity-token` (`orchestration_activity_token_ref`, sealed per profile like the gateway
key), read by the body alone: the runtime, whose tools can read their environment, never holds it. A push
that fails (refused, timed out, 429, a redirect, which is never followed) drops that batch, counts it,
and the sender stays quiet for 15 s; the run does not wait, change or fail, and the body prints one
`activity: sent N, dropped M, failed posts K` line at the end. The only wait is a final flush of at most
5 s. The sender rebuilds every event from a whitelist (kind, tool name, outcome, counts), so a line a tool
wrote into the spool cannot add a field. The unit's firewall (`IPAddressDeny=any`) allows the hub through
`orchestration_agent_resolver_addresses`; the egress is the optional
`grants.egress.orchestration.server: [svc:status-hub]`. The hub side is the status hub role's
`status_hub_ingest_senders` (one sender, `detail: false`, `runtimes: [hermes]`) and its `hnx-hub-ingest`
unit.

**Encrypting the reports.** The runner has no client certificate, and needs none: each sender already
proves itself with its own bearer token. `status_hub_ingest_tls: server` makes the ingest serve TLS 1.2 or
later with the hub's certificate (`status_hub_tls_cert_ref`, `status_hub_tls_key_ref`) and ask for no
client certificate. The body then uses an `https://` URL; it always checks the certificate chain and the
name, against the machine's trust store or, with `--activity-ca-file FILE`, against that CA alone. The file
must be readable by the run units' users. There is no switch that skips the check; a CA file that cannot be
loaded turns reporting off (the run goes on). One port serves TLS or plain HTTP, never both, so switch the
hub and the body's URL together: a report sent in between is dropped and counted. Without the setting,
off loopback the ingest serves TLS with client certificates when the hub has them, or plain HTTP by the
explicit opt-in `status_hub_ingest_plain_http` (and then `--activity-allow-plain-http` on the body: the
token crosses the network in clear).

**What an agent says it is doing** (off by default). With `--activity-doing-agents NAME[,NAME...]`
(agent keys), a named agent's model is offered one optional argument on each tool call, `doing`:
at most 80 characters on what the call is for. The runner takes it out before the tool, its
approval check and the loop guard see the arguments, so the tool gets what it would have got.
Every other agent's requests are unchanged. A tool that has a `doing` of its own, or whose
arguments are not a closed set of named properties, is not offered one.

The line goes to the hub as a detail record, on an `https` `--activity-url` only; over plain http
it is left out and counted on the runner's last line. It needs `detail: true` on the hub and
`detail: doing` on the sender. The hub screens it for passwords and keys and cuts it before it is
stored. It is in no export, `status.json` or bus event and on no agent page;
`ActivityStore.doing(session_ids)` is the one way to read it. The screen reads patterns: a
password that is a plain word with no label before it is not caught.

The line is also in two places on the runner's host, unscreened: the run directory's
`activity.jsonl`, and the run's own conversation (which the model sees again, and which goes to
the gateway with every later request; the runtime's temporary home is removed at the run's end).
Usage records and the trace export hold no arguments.

### The Claude Code hook

`hooks/claude_code_activity.py` (standard library only; copy it anywhere) maps SessionStart,
SessionEnd, UserPromptSubmit, PreToolUse, PostToolUse (outcome from the tool response),
PermissionRequest, Notification, Stop, SubagentStart and SubagentStop to both tiers. An event
with an `agent_id` (from inside a subagent) is reported as a session of its own whose
`parent_session_id` is the session, and its SubagentStop ends it. It prints nothing (some
hook events feed stdout back into the agent's context) and always exits 0. With `--spool` it
writes the detail only after redacting it with the shared screener, and drops the detail when
the screener is not importable. In `~/.claude/settings.json` (or a project's
`.claude/settings.json`):

```json
{
  "hooks": {
    "SessionStart":     [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "SessionEnd":       [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "PreToolUse":       [{"matcher": "*", "hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "PostToolUse":      [{"matcher": "*", "hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "Notification":     [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "Stop":             [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "SubagentStart":    [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}],
    "SubagentStop":     [{"hooks": [{"type": "command", "command": "python3 /opt/hnx/hooks/claude_code_activity.py --post https://status-ingest.lab.example/ingest/agent-activity", "timeout": 5}]}]
  }
}
```

The token comes from `HNX_STATUS_INGEST_TOKEN` (`--token-env` names another variable). The hook
sends it only to an `https://` URL (plain `http://` only with `--allow-loopback-http`, and then only to a
literal loopback address: any local user can bind a loopback port the hub is not on) and follows no
redirect, so a misconfigured hub or anything on the path cannot collect it. The detail is redacted by
the shared screener on the client, whole field first and only then cut, before a `--post` or `--spool`;
without the screener no detail is sent. On the
hub's own host use `--spool build/status/agent-spool` instead of `--post`. `--surface` overrides
the local/cloud guess (`CLAUDE_CODE_REMOTE=true` reads as cloud); `--runtime codex` reports a
CLI with the same hook shape; `--no-detail` never sends the private tier.

`--engine claude|local|codex` says whose model does the thinking. Whatever starts the program on
another model (a local one behind the same CLI) sets `HNX_ACTIVITY_ENGINE`, which wins. Nothing
derives the engine from the runtime or the model's name: without either it is not reported.

### The agent board's data (ADR-0067)

`/board/runs.json` and `/board/events.json?run=<id>&after=<cursor>` answer the board. They are withheld (`403` without the front door), never cached, and read the
summary tier only. `runs.json` is a list of runs: `now` (everything heard in the last 6 hours),
`w:<run>` for each workflow run and `s:<session>` for each session outside one. `events.json` gives
one run (`run`, `agents`, `events`), `next` (send it as `after`), `more` (ask again at once),
`reset` (the cursor's event is gone: these events are from the start) and `truncated` (a cap cut
something). Unknown run: `404`; a bad parameter: `400`. An agent's `state` is the session state
above; `engine` and `model` read `not reported` when nobody said, and `run.tokens` is `null`. Caps
and the run rules: ADR-0067. Code: `homelabnext.status.agents.board`.

**The page** is `/board` (menu entry `panel: board`, private group; listed as unavailable without an
activity store). It asks the two routes every 3 s while it is visible and not while it is hidden, and
nothing on it writes. Its files are under `homelabnext/status/agents/static/board` (a fixed list, in
the wheel), served with `script-src 'self'; style-src 'self'`; nothing is inline or from elsewhere. It
is a changed copy of wave-factory's viewer (MIT or Apache-2.0; `NOTICE.txt` there says what differs).
What the hub has no data for keeps its place and says "not used".

### Memory passes on the agent page

With `--agents` and `hnx status serve --memory-passes DIR`, the Agents page shows under its table
the last memory pass of each profile: when, applied or the class it was refused with, the counts,
pending, headroom and the size ratio ([agent](agent.md#consolidation-adr-0050-what-is-there)).
`DIR` is what `hnx agent run report --passes-dir` writes, so the two share a host or a site copies
the files over; the hub does not read the event bus. The events are `red`: the rows are shown only
through the front door. No pass yet and a figure that was not measured are said in words.

### Strategy pages

`hnx status serve --strategy DIR` adds four more live pages, menu entries `panel: strategy |
requirements | objectives | rfis`: the strategy, the requirements board (CCIR / FFIR / PIR), the
objective tree with each MOP/MOE's grade, value and time, and the RFIs by triage. They read the
strategy records only; see [strategy to task](strategy.md) ([[strategy]]).

### Projects page

`hnx status serve --projects DIR [--strategy DIR]` adds the Projects page, menu entry `panel:
projects` (views schema 1.6): open projects with their step progress, blocked work and what
blocks it, and the work linked to each strategy record. It reads the project files only; see
[projects](projects.md) ([[projects]]).

### Orchestration page

`hnx status serve --orchestration-source FILE` (a status source; `--orchestration DB` is a
deprecated alias) adds the Orchestration page, menu entry `panel:
orchestration` (views schema 1.9): agent jobs of the orchestration controller per profile, backend
and lane (outcomes, p50/p95 wall time and queue wait, tokens, cache-read share, cost, retries,
fallbacks, input vs output size), the trend by day, and one job's gateway turns. It reads the
status source `hnx orchestration status-source` writes from the telemetry store, names and numbers only; see
[orchestration telemetry](orchestration-telemetry.md) ([[orchestration-telemetry]]).

### The HUD: the signed-in home page

With a `hud:` block in `views.yml` and a front door configured, `GET /` answers by the viewer's
grant ([ADR-0013](adr/0013-status-hub.md) decision 1). A request that passes the trusted front
door and holds a viewer group is granted `red` and gets the HUD. **Every other request gets
today's public page, byte for byte**: not a 403, not a redirect, not a hint. That includes a
forged identity header (stripped before the route sees it), a signed-in person outside the viewer
groups, and every visitor when no HUD or front door is configured. `/index.html` answers by the same
grant with **the named view** (below); `/status.json` stays the public view for everyone. The
signed-in left menu links its panels to the named view and starts with a Home link.

The HUD reads the built status document only (a request never calls a source), with one exception:
the number of requests that wait on this hub's own Approvals page. The `decisions` section, the
Approvals card and every station with `page: approvals` that select no source take that number: green
for none, "2 requests are waiting for a decision" as WATCH, and "Could not measure" when the broker
does not answer, never 0. Requests already approved and only not yet run are not counted. It is the
page's own call to the broker, so it needs no further right; one answer (or its absence) serves every
page for 30 seconds, and a silent broker costs a page three seconds at most. The count is never part
of the status document. Layout: a top row
of eight sections (Alarms, Decisions waiting, Cases, Findings, Agents and LLM, Data flowing,
Hardware, Safety net); under it three columns: **Control plane** cards (every menu grid view with a
`select`, plus the pages named in `hud.cards`) and Pinned; **Needs you now**, **The lab is on it** and
**What is running now** (lines of stations, each station a link; running work is listed as text);
**Incoming**. Failing and blind readings go to the middle, warnings and never-read ones to Incoming; a
source the hub cannot read is one item that stands for its readings. A red card is under The lab is on
it, with "Who:", only when the lab's words name who takes it (`seat`, below). Every other one is
the person's, so an entry that is missing or misspelt hides nothing, and it says "What to do:" or
that this is not written down yet. A section of the top row keeps its colour and adds how many
of the cards behind it are with whom. Two or more machines for which backup readings say the same
sentence, and leave the same to do, are one card. Its worded lists live under
`/hud/list` (a withheld route: `403` without the front door, access-logged), and every link on the
page goes to a page that exists. Its menu is the same as on every other page, in a bar at the top.

**The named view** (`homelabnext.status.hud_panels`, at `/index.html` and `/hud/panels` for the same
viewers) is the panels of the menu in the style of the home page's cards. A card has a title, one
line saying what that part of the lab does, the state word with its shape and colour, and, when it is
not OK, the readings that are the reason, by name and with why. The cards are in the order of what
needs the person first. "Nothing to show" is never one word; it is one of three facts:

- `○ NOT CONNECTED`, "Not connected yet: ...": the hub has never read the source, and what is missing;
- "No fresh data since 14:02Z (3h 10m ago)": it was read and has gone quiet;
- "Connected, but no data yet": it answers and lists nothing (or what that means: "No alarm is firing").

A section or station whose `missing` names a part nothing reads yet is `◐ PARTLY CONNECTED`, grey, as
long as the rest is fine, and says "Not counted here yet: ...": an OK would speak for that part too.
A reading that is not OK keeps its own state and colour.

**When, where, how often.** Under each reading that is not OK stands when it happened, on which
machine and which source says so; its name leads to the page of that one reading
(`/hud/list?source=...&item=...`): the facts, what to do, the check's or the runbook's entry, the link
into the product, and the raw text of the source last. Within one state the newest stands first. The
time is the event's own where the source delivers one, else since when the reading is in its state. A
source delivers them through `mapping.details` (service schema 2.19, declarative selectors):

```yaml
mapping:
  items: $.data[*]
  item: title
  state: severity
  summary: description
  details:
    last: [event_time, created]      # the first selector that finds something
    first: first_seen
    count: events                    # default 1
    host: machine                    # also address, account, process, domain, rule, level, ref
    id: id                           # for the link into the product
```

Entries with the same `item` then are one reading in the worst state among them. Its words, facts, first
and last time and count come only from the entries in that state, so a red line never shows the words of
one that is fine; the newest speaks (without times the first the product lists), and machines or accounts
that differ are all named. Titles that differ but make the same id are both named. A time that cannot
be read is left out, never guessed, and an event that brings no facts says "no details delivered". Only
declarative selectors deliver details; a built-in mapper ignores them. Details can name people and machines, so the hub keeps
them beside the observation and never in the status document: no public page, export or `status.json`
can carry one.

A failed check of several parts is explained by the line of its evidence that does not hold ("1 found,
none expected"), not by the first one, which may be a part that is fine. A check is named by what is
true when all is well ("Every disk has a spare"), so a red one leads with what is wrong and names the
check behind it: "3 disks without a spare. Check: Every disk has a spare (X-01)". What is wrong is the
criterion's `broken` text in the invariants register ([registers](registers.md)) with the number the
check counted, or the verdict its own tool printed (`FAIL  <id>  <text>`). With neither it says "Check
failed:", the name and the reason.

Everything no source feeds yet (sources never read, and home page sections, steps and cards without a
source) stands together under the last heading of the all-modules view, with what each one needs.

The words are the lab's data: the optional `words:` block of `views.yml` (views schema 1.14).
`modules.<module>` gives the `title` and `what` of a card; `sources.<source id>` gives a `title`,
`needs` (what is missing while it was never read), `empty` (what an answer with no readings means;
such an answer then counts as OK) and `means` (what each reading says, for a source whose own text is
only a title). Views 1.16 adds `items` (a title for each item that the source names only by an id, such
as a module's own check), `do` (what a person does about it), `runbook` (its id) and `open` (the
product that holds the event: a registry service, a path in which `{id}` is the event's own id, and
the words of the link, which say who can open it from where). Views 1.17 adds `place`: where the things
of this source are, said when a declared backup is missing there ("no backup copy exists yet on the
second store"). Views 1.18 adds who takes what is red. `words.seats` gives each seat of the lab its words,
and a source's `seat` names one. A check of the invariants register with `route: seat` belongs to its own
`seat`, else to the one named `seat`. `waits` lists what of a source is the person's all the same:
`name` (an alert on whatever machine it fires and every series of it: `name:label`, `name@digest`; or one of the parts a failed check lists, such as a
silent log source), `waits_for: owner`, `step` (what the person has to do) and `written` (the day of the
entry). A check that lists parts of both makes two cards. A `name` that matches nothing is not
reported: a part that is well is not listed either, and in a list too long for its line ("and 9 more") a
part that was cut off counts as the lab's. A warning among them stays under Incoming; its page says
what to do. A source with `means` is not named again behind each of its readings, and on the
all-modules view neither is the only source of a card. `hnx status views check` refuses a module or
source that is not registered; one without words is named from its id. Ids inside a reading get their name from files the hub already has
(`homelabnext.status.names`): a guest number from `--guests`, a host address from the registry, a
criterion id from the invariants register. Neither block ever enters the status document, so no
public page or export can carry one.

The `hud:` block (views schema 1.14) names, per lab: `sections` (the eight ids; `select`, `opens`
or `page`, `noun`, `missing`, and `needs`: what is missing while nothing feeds it), `cards`, `units`
(source id to `seconds`, `count`, `percent`, `celsius`, `watts`, `bytes`, or for a yes-or-no value
`up` or `passed`, for values whose unit the hub cannot know), `pins` (at most 12 default
pinned readings, each a source id and one of its items) and `lines` (at most 8
lines of at most 10 stations: `title`, `select` with optional `item_prefix`, `opens` or `page`).
`hnx status views check` refuses an unknown source, module, view or page. A link follows this
order: the named `page` if served, else the named view's list, else the list filtered to the
station's own sources.

Every figure is written in words (`homelabnext.status.hud_words`): what it is, the value with its
unit, a state word with a shape (OK ●, WATCH ▲, ACT ■, UNKNOWN ?), and what it means against its
limit, which is the one the source's registry mapping already holds (`warn_after_s`,
`fail_after_s`, `thresholds`). A value with no known unit shows no figure, only the
side of its limit it stands on ("over its warning limit"). An alert of severity `none`, which fires to show
that the alert rules work, is listed and not counted. A failed standing check names the parts its evidence
lists (`[MISSING] name: why`) as far as they fit.
A section, card or station no source feeds says `Not connected yet` and what is missing, never a
number.
The page reloads every 60 s with a meta refresh and has no script, form or `style=` attribute.

**Pinned readings and trend lines.** The Pinned column shows one block per entry of `hud.pins`: the
reading's name, its value with unit, state word, what the value means against its limit, a trend
line, its limit and its normal range. A pin whose source cannot be read, or whose reading is gone,
reads `? UNKNOWN` with "No reading since 14:02Z (3h 10m ago)" (or "Never read."), never its last value. Trend
lines and normal ranges need a **value history**: with `hnx status collect --hud-history FILE` the
collector keeps one sample per reading with a finite value, at most one per five minutes, in one
SQLite file (rollback journal, so two processes share it), and drops samples older than 7 days (data
retention, not a reading changing state on a date); `hnx status serve --hud-history FILE` reads it,
opens it per page and never writes (a GET leaves the file byte for byte as it was). A store error
at collect time is a warning, never a failed run. The trend line is an inline SVG (attributes and
fixed classes only; the CSP is unchanged) with its words beside it: "steady", "rising" or "falling
over the last 6h 0m: from 30m to 31m, highest 40m" (steady when the first and last quarter differ by
under 10 % of the limit, or of the range where there is no limit). The normal range is "usually 20m to
40m (last 7 days)", the 5th to 95th percentile, shown only once the samples span 24 h and number 100;
before that it says "not enough history yet (needs 24 h)", and without a history file "no history
yet". The same trend and range show on each reading of the HUD's lists and on the status cards of
Needs you now and Incoming. In the `status_hub` role, `status_hub_hud_history` (a path under the
state directory; empty: off) is given to both the collector and the hub.

Access log: the signed-in views at `/` and `/index.html` are each written at most once per person per hour (per
process: `AccessLog.append_throttled`; a restart may log one extra line), because the page reloads
itself. Refusals, the HUD's list pages, and every Approvals decision are logged every time.

Not yet: personal pins and a pin button, a predicted time to the limit, the log, buttons and forms, proposal
cards, running jobs drawn on a line, and any reading no registered source feeds.

### Register pages: Kanban, Lessons, Runbooks, Invariants

`hnx status serve --registers DIR` adds four read-only pages, menu entries `panel: kanban`,
`lessons`, `runbooks` and `invariants` (views schema 1.11; routes `/kanban`, `/lessons`,
`/runbooks`, `/invariants`), rendered server-side from YAML register files in `DIR`
(`homelabnext/status/registers.py`). They replace the old repository's hand-built dev pages: the
register is edited in its repository, the hub only shows a snapshot of it.

| File in `DIR` | Page | Shows |
|---|---|---|
| `questions.yml` (optional) | `/kanban` | the [questions to the owner](#questions-for-the-owner) above the board, and `/kanban?question=` for one; read only |
| `kanban.yml` | `/kanban` | a board: the file's open columns side by side, each coloured and headed by a count (`shown / total` while a filter is active), at most 30 cards a column with a `+N more` link to that column's list. A project (`PRJ-NNN`) card shows a `<progress>` bar, `done/total steps`, the next open step and when a step last closed; a step card (`PRJ-NNN.M`) names its project; every card carries an age badge (amber from 14 days, red from 30), priority/owner/type badges and a fold-out of its body and steps. Above the board, three lines answer *Moving*, *Stuck* and *Projects* (with no step closed in 14 days). `?status=<column>` (and `?id=`) is the paginated list; `?status=done` is the archive; `?owner=` keeps one owner. The RFI column is generated from the task queue and is not in the snapshot |
| `lessons.yml` | `/lessons` | per lesson: symptom, contributing factors, root cause, corrective action, preventive control, verification, status, recurrences, systems. The default view is the work still to do: `open` and `partial` lessons of the default scope, with a header answering *Needs work* (counts, and how many bitten more than once), *New* (dated in the last 7 days) and *Register* (every lesson is kept, counted per scope); stat tiles for open, partial, controlled and retired; `?status=all` shows every status, `?scope=all` every scope, and `?id=` always opens its lesson (with the scope and why). A search with no hit in the view says how many hits are elsewhere. Sorted open, partial, the rest; most recurrences first, then newest |
| `scopes.yml` (optional) | `/lessons`, `/runbooks` | scope rules for the Lessons page (below). Missing: nothing is scoped. Malformed: a banner, and every record is shown |
| `runbooks.yml` | `/runbooks` | a header line (how many runbooks of each kind) and one tile per kind (`?status=<kind>`, with its checklist-step count); per runbook, a coloured kind badge, step count and how many lessons apply (how many of them open), then summary, access, **gotchas** (the register's `gotchas` list, shown before the checklist), a checklist whose every step carries its own verify, key files, rollback, and every lesson sharing a systems tag (tags compared with `_` and `-` equal). 20 runbooks a page, so a page stays under 400 kB |
| `invariants.yml`, `invariants.results.json` | `/invariants` | a header (*Now*, *Criteria*, *Checked*, *Worst pillar*) over one row per pillar (how many hold, fail, were never run) and one card per criterion, sorted broken, could not measure, never run, not checked yet, holding, on hold. A card shows the id with the criterion's `title` (without one: the first sentence of its statement), the verdict as a word and a colour, the statement, when it was measured and, for one that does not hold, the first line of its evidence; how it is checked and what to do fold away. A result's `checked_at` moves only when its verdict or evidence changes, so the card says "last run ..., the same result since ...". `?id=<criterion>` is the drill-down: statement, why it matters, observable, expected, last result, check, and what to do (or a loud "No remediation recorded" on a red). An `auto` criterion the last run brought no result for is `never-run`; without the results file the hub cannot tell, so it is `untested` and a banner says so |
| `detection-checks.json` (optional) | `/invariants` | one more header line, *Alarm tests*: how many of the harmless tests raised their alarm, which did not, how many could not be measured, and whether the test that must stay silent (`dns-reserved`) did. The site collects this file from the results of `hnx exercise check`: `{"schema": "hnx-detection-results/v1", "rows": [...]}`, each row with `check`, `target`, `started_at`, `verdict` and, for a check with several entries, `entry`. The newest answer of each test counts; a later run that could not measure does not replace it. No file: no line. A file that cannot be read says so |
| `rfi-feed.json` (optional) | `/kanban` | the board's first column, `rfi` ("Open RFIs/Tasks"): the vault's open tasks (soonest LTOV first) and approved items (oldest first), the count in the column head (below). Cards written by hand in that column are not shown |
| `meta.json` | every page | `{"commit", "fetched_at"}`: the git commit the files are a snapshot of and when they were fetched |

**The RFI column** (`rfi-feed.json`). The first Kanban column is generated, not edited: it is what is
waiting in the vault, the open tasks of `tasking/queue.md` and the approved items in
`human/approved/` that have not been moved to `human/completed/` (one with a completion request filed stays, marked, until then). `hnx status rfi-feed --snapshot DIR
--out FILE [--prom FILE] [--stale-after SECONDS]` (`homelabnext/status/rfi_feed.py`) reads a vault
snapshot (a directory holding `tasking/queue.md`, which must have its `## Open tasks` section, `human/approved/`, `human/completed/` and
`proposed/`) into one JSON file, `hnx-rfi-feed/1`: per task `id`, `title` (its action), `created` and
`ltov` (by the queue's rules: created plus 7 days when missing, clamped to 24 hours to 7 days); per approved item
`file`, `title` (the front matter's), `agent`, `date` (filed), `kind` (its `type`) and
`completion_filed` (a completion request in `proposed/` lists it under `related:`); the counts, when
it was generated, and the snapshot's own age (the age of the snapshot directory, which the vault sync
builds afresh and swaps in whole). Titles and metadata only, never a body. Whatever puts `rfi-feed.json`
into the register directory owns its freshness, like `meta.json`.

The column is the feed's order, with the total (tasks plus approved items) in its head and the same
cap and `+N more` link as the others. A task shows its LTOV (`LTOV passed` once it has); an approved item
its file, its filing date and how many days ago that was, and `completion filed` once one is in
`proposed/`. **It never looks like zero when it is not measured.** A feed that is missing, unreadable, not
JSON, of another format, an error document (the exporter could not read its snapshot), carrying more than
10,000 items of one kind, or whose content is older than two hours (the feed's age plus the snapshot's age
when it was made) turns the column head to `not measured` and the column body to the reason and the age of
what it last had; the *Waiting* line of the answer block says the same. The rest of the board is not affected.
`--prom` also writes the check's gauges, for an invariant: `hnx_rfi_feed_items` (what the feed
carries), `hnx_rfi_feed_snapshot_items` (the snapshot counted again by a plainer pass),
`hnx_rfi_feed_count_difference` (written only when the snapshot is younger than `--stale-after`, so a stale
measurement reads "could not measure", not "pass"), `hnx_rfi_feed_snapshot_age_seconds` and
`hnx_rfi_feed_check_timestamp_seconds`.

**Scopes** (`scopes.yml`, optional). A register can be split into named scopes, for example two
generations of one estate, so the Lessons page leads with live work and keeps the rest one click
away, dimmed, never deleted. The patterns are data in the registers directory; nothing about a
particular estate is in this repository. Generic example:

```yaml
schema_version: 1
lessons:                      # one block per register ("runbooks" takes the same shape)
  field: lab                  # optional: a lesson's own `lab:` value, when it names a scope, wins
  default: current            # the scope shown when the address names none (default: the first)
  fallback: legacy            # the scope of a lesson no rule places (default: the last)
  scopes:                     # order matters
    - id: current             # [a-z][a-z0-9-]{0,23}
      label: Current          # at most 40 characters
      systems: ["node-*", "platform"]   # globs over a lesson's systems tags
      since: "2026-01-01"               # optional date
    - id: legacy
      label: Previous
      dim: true               # shown dimmed, labelled "kept for reference, not worked"
      systems: ["legacy-*"]
```

For one lesson the first hit wins: (1) the explicit `field`, when it names a scope; (2) the first
scope, in order, with a glob matching one of its systems tags (lower case, `_` equal to `-`; a
lesson naming systems of two scopes lands in the one listed first); (3) the first scope whose
`since` is on or before the lesson's date; (4) the `fallback`. The page prints this rule and the
loaded patterns under the list. At most 8 scopes of 200 globs (`[a-z0-9.*-]`, 64 characters);
a violation is a banner naming the key, never an error page. On Runbooks, the lessons that apply
list those of the default scope first and dim the rest. `?scope=<id>` or `all` picks a scope.

**Snapshot, not live.** Each page shows the commit and `fetched_at`; a snapshot older than two
hours, or whose age cannot be read, gets a loud `STALE` banner. Whatever syncs `DIR` from git
owns that freshness; the hub never fetches.

**Filters** are query strings. Every page has a search box, a `GET` form back to the same page
that keeps the active filters; these four routes send `form-action 'self'` (the one thing that
sets them apart from the hub's other pages) and still allow no script. `?q=` text
search, `?status=` (the column on Kanban, the runbook kind on Runbooks, `pass|fail|error|untested|
deferred` on Invariants, the lesson status on Lessons), `?system=` (Lessons, Runbooks), `?pillar=`
(Invariants), `?owner=` (Kanban), `?scope=` (Lessons), `?id=` (one record, opened) and `?page=`. A page holds at most 25 records (40
cards on Kanban, 20 runbooks); chips under the title link the values.

**Reading.** Each file is parsed once with the repository's budgeted unique-key YAML loader
(nothing is executed; a file above 16 MiB is refused unread) and cached by mtime, size and
inode, so a request never re-parses an unchanged file; a malformed or missing file gives its own
page an error banner and does not affect the others. Every value is escaped; the inline markup
the registers carry in prose (`<code>`, `<strong>`) is kept, and anything else, links included, is
shown as text.

**Withheld.** Private group, `red`, served only through the trusted front door and in no public
view; the menu entry shows as unavailable (not an error) when `--registers` is not given. They
are served live only: `hnx status render` does not write them.

### Daily brief page

`hnx status serve --briefs DIR` adds `/brief` and `/brief/archive`, in the private tier only (the
`brief` panel, `tlp: red`; role variable `status_hub_briefs_dir`). The folder is the one
`hnx brief write` keeps one dated document a day in ([Daily brief](brief.md)); the page only reads
it and never asks a source.

`/brief` shows the newest day (`?date=YYYY-MM-DD` for another): the summary and who wrote it, what
needs you, then every section with its state as a word: WORKING, STALE, EMPTY, FAILED or NOT
CONNECTED. `/brief/archive` lists every day, newest first, and names a day with no brief. When the
newest brief ends more than 36 hours ago the page says so. A missing, oversized or malformed file
is a banner on its page. It is made for a narrow screen: cards, no wide table, no script, no form.
A card of "What fired" opens in place (`<details>`, in the phone app too) to its alerts, the rule's
number and its ATT&CK techniques; a brief of an earlier release has none and its cards stay closed.

### What changed page

`hnx status serve --applies DIR` adds `/changes`, in the private tier only (the `changes` panel,
`tlp: red`; role variable `status_hub_applies_dir`): the deployments of the last 24 hours, newest
first, one card per run, with a link per machine to filter by it. It only reads `DIR`.

The deploy machine delivers two files there, `applies.jsonl` (machines a run changed) and
`applies.unchanged.jsonl` (machines it did not), one JSON line per run and machine:

| Field | Use |
|---|---|
| `id`, `host` | required: lines of one `id` are one run (a command with two playbooks writes each machine twice) |
| `started`, `finished` | ISO 8601 with an offset; one of the two is required. The latest `finished` counts; a line without one: "did not finish" |
| `playbooks`, `tags`, `skip_tags`, `start_at` | what ran, in plain words; "parts not recorded" when one cannot be read |
| `failed` | `true` on any line: failed. Only `false` on every line is OK; else "result not recorded" |
| `hnx_rev`, `overlay_rev` | 40 hexadecimal digits; `hnx_rev` links to the commit. Otherwise "version not recorded" |
| `approver` | `seat` ("a Claude session or by hand") or a broker request id (`req-` and 16 hexadecimal digits), linked to Approvals where served |

A machine a run did not change reads "no change" only when the run is OK and the file of changed
machines is whole and was delivered at or after the run's end; else "what it changed is not known
yet", or for a failed run "cannot tell what it changed": the record counts only finished changes and
does not say on which machine the run failed, so that machine may have been written to. A command of
several playbooks with fewer lines per machine than playbooks reads "result not recorded" (unless it
failed or has no end) and never "no change": a later playbook may still change the machine. A run
left out for its times, when a line of it says it failed, is named in the headline.

A missing, unreadable or cut record, one not delivered for more than one hour and lines that cannot
be read are said in words, once when both files share it, and the count then says "at least". A run
that crashed or was stopped before it could write its line cannot be listed; the page says so. The
record covers only the deploy machine and the machines it is made for: other runs are not on the
page. No script, no table, no form: it is made for a narrow screen.

To turn it on, in this order:

1. Install a release that has the page. **An older release refuses `panel: changes`** and its
   views check fails.
2. Deliver the two files into a folder owned by root, readable by the hub's group, outside
   `status_hub_state_dir` (for example `/var/lib/hnx-applies`).
3. Set `status_hub_applies_dir` to that folder and deploy the hub. This alone makes `/changes`
   answer a signed-in reader.
4. Add the menu entry to `views.yml`: `{id: changes, title: What changed, panel: changes, group: private, tlp: red}`.

### Approved, not done yet page

`hnx status serve --approved DIR` adds `/approved`, in the private tier only (the `approved` panel,
`tlp: red`; role variable `status_hub_approved_dir`): the approved items that wait for a person, for
a session or for the investigator, oldest first in each group, one card per item. It only reads
`DIR/approved-items.json`, one document of
[`schemas/status/approved_items.schema.json`](../schemas/status/approved_items.schema.json) (draft),
and it acts on nothing: no form, no button, no script.

| `answer` | Card | Group |
|---|---|---|
| `decide` | YOU DECIDE; next: the item's `step` | For you |
| `build` | CAN BE BUILT | For a Claude session (For you when `next` is `person`) |
| `done`, `moot` | ALREADY DONE, NO LONGER NEEDED | For a Claude session, which asks you to close it |
| `unknown` | NO ANSWER YET: looked and could not find out | For you, or For a Claude session when `next` is `session` |
| `none` | NO ANSWER YET | Nobody has looked yet |

- **What was approved** links to `/approvals?request=` when the item carries a request id and the hub
  serves Approvals. **What the investigator found** is `/approved?item=`, the item's `found` as plain
  text; without `found` there is no link.
- An item with `waits_for: hunt` says "This is a hunt idea; the hunt has not run yet.": approved is the
  idea, and its hunt comes first.
- "Nothing is waiting" is said only for a whole record that is not old. A record that is missing,
  written more than one hour ago (`written_at`, not the file's time), written in the future,
  malformed, larger than 4 MiB, not a plain file, or that counts more items than it holds, is "CANNOT
  TELL". An old or cut one still shows its cards, without the groups' names.
- Titles, sentences and findings are text of agents and proposals: escaped, one line, capped. The
  words, groups and colours come from the page.
- **Whoever writes the record leaves out what may not be shown.** The page cannot know what is
  missing, so its second line always names what is never listed: items about a person's account or
  sign-in, and items on hold or not yet sorted. `rest_in_work: false` (an item that may be shown is on
  hold or not yet sorted) changes the words of an empty list and nothing else.

To turn it on, in this order:

1. Install a release that has the page. **An older release refuses `panel: approved`**.
2. Deliver the record into a folder the hub's group can read, more often than once an hour; an entry of
   `status_hub_pulls` can fetch it ("Pulled status files").
3. Set `status_hub_approved_dir` to that folder and deploy the hub.
4. Add the menu entry to `views.yml`:
   `{id: approved, title: "Approved, not done yet", panel: approved, group: private, tlp: red}`.

### Who works on what page

`hnx status serve --fleet-record DIR` adds `/work`, in the private tier only (the `work` panel,
`tlp: red`; role variable `status_hub_fleet_record_dir`). It draws `DIR/fleet-record.json`, the
[fleet record](orchestration-telemetry.md) (`hnx orchestration fleet-record fold`,
[`schemas/status/fleet_record.schema.json`](../schemas/status/fleet_record.schema.json)): what waits
for you, what is being worked on, what else is blocked, what is ready, handed over and ended, the
runs of each agent, and when each source was read. It only reads.

- A part that was not measured says so, with the time its source was last read; it never reads as
  "nothing". Rows the record had to cut are counted.
- A source read more than 30 minutes ago is marked old. When all are, the page says that it shows
  how things stood then.
- A board step (`PRJ-001.2`) shows its title and links to the card when the hub has the board
  register (`--registers`); other ids are shown short.
- A file that is missing, not a plain file, larger than 256 KiB, not of the schema or from the
  future gives one sentence that says which.

### Files handed in page

`hnx status serve --file-results DIR` adds `/file-results` (the `file-results` panel, `tlp: red`;
role variable `status_hub_file_results_dir`): one card for each submission of the malware sandbox,
newest first, at most 50. It reads `DIR/file-results.json`
([`schemas/status/file_results.schema.json`](../schemas/status/file_results.schema.json), draft),
whose `lines` are the `hnx_triage` objects of the AssemblyLine module's triage log. For example
(`triage.log.1` is the part before the last rotation, once there is one):

```sh
jq -s '{schema: "homelabnext.file_results/1", written_at: (now | todate),
        lines: [.[-500:][].hnx_triage]}' triage.log.1 triage.log > file-results.json
```

- **The file is untrusted.** Each line is checked field by field; a line that fails, or that has a
  time still to come, is dropped and counted, and nothing of it is shown.
- A finished line may carry `sandbox`: what the malware sandbox did with the files (module README);
  `null` means that it could not be told, and the card says so.
  Install the hub before the module: an older hub drops lines that carry the block.
- When a file was sent to the sandbox and did not run, the card says **not run**. The verdict word
  stands beside it only from 100 (suspicious) up, never "informative" or "safe". The card says what
  was missing, and a line at the top names the missing programs once. When the same file ran in a
  later submission, the older card says so.
- When every file that did not run was nevertheless opened in the sandbox (`opened` in the block),
  the card says **opened, not monitored** in the place of **not run**, in the same colour: what the
  file did there was not recorded, so this is no all-clear. With other files that did not run, the
  card keeps **not run** and says both. Update the hub, and whatever copies the lines to it field by
  field, before the module: the older form drops a line with `opened`.
- The head of the page says that a Word, Excel or PowerPoint file often scores up to about 500,
  even an empty one.
- The verdict word is computed from the score: 1000 malicious, 500 highly suspicious, 100
  suspicious, 0 informative, below 0 safe. These are the module's defaults; a changed
  `assemblyline_verdict_*` does not reach the page.
- The page says when the file was last delivered; one delivered or written more than an hour ago is
  marked old. A short job may never be seen as running. A sandbox that stopped writing its log
  looks like one that got no file.

To turn either page on: install a release that has it (an older one refuses the `panel:`), deliver
the file into a folder the hub's group can read (an entry of `status_hub_pulls` can fetch it), set
the role variable, and add the menu entry to `views.yml`:
`{id: work, title: Who works on what, panel: work, group: private, tlp: red}` or
`{id: file-results, title: Files handed in, panel: file-results, group: private, tlp: red}`.

### Attack tests page

`hnx status serve --attack-tests DIR` adds `/attack-tests` (the `attack-tests` panel, `tlp: red`;
role variable `status_hub_attack_tests_dir`; views 1.33): what the site's own harmless attack tests
showed. It reads `DIR/attack-tests.json`
([`schemas/status/attack_tests.schema.json`](../schemas/status/attack_tests.schema.json), draft),
which the site's own exporter writes and delivers. A test is one thing done to one machine; `runs`
are its last runs, at most 6.

```json
{"schema": "hnx-attack-tests/v1", "made_at": "2027-01-15T08:00:00Z",
 "tests": [{"title": "Give an account full admin rights", "technique": "T1548.003",
            "target": "test-box-2",
            "rules": [{"number": 900031, "title": "Admin rights were given to an account"}],
            "runs": [{"at": "2027-01-14T09:00:00Z", "verdict": "missed",
                      "seconds_to_alert": null}],
            "next": "A repair of the rule is being written."}],
 "controls": [], "never_tested": [{"number": 900050, "title": "A new kernel module", "level": 8}]}
```

| Field | What it is |
|---|---|
| `tests[].title` | What was done, in plain words; at most 120 characters. At most 200 tests. |
| `tests[].rules` | The alarm rules that should fire (number and plain title), at most 5; empty: none is written. |
| `tests[].runs` | `at` (UTC), `verdict` `caught` or `missed`, `seconds_to_alert` or `null`. |
| `tests[].next` | Optional sentence for "What happens next"; without it the page says that nobody has written it down. |
| `controls[]` | Tests that must go unnoticed (`title`, `technique`, `target`, `runs`); `caught` means it was noticed. At most 20. |
| `never_tested[]` | Alarm rules (`number`, `title`, `level`) that no test expects. Which rules count is the exporter's choice. At most 2000. |

- The page shows the tests missed at their last run first, as cards: since when, how many runs in a
  row and when it was last noticed are computed from the runs. Then the noticed ones with the time
  to the alarm. A last run more than 14 days old is marked old.
- A control is never shown as missed: one quiet line, and a red card only when its last run was
  noticed.
- `/attack-tests/never` lists the `never_tested` rules, the highest level first.
- Each entry is checked on its own. One that does not have its form, or has a time still to come,
  is left out and counted, and nothing of it is shown. A file delivered or made more than two hours
  ago is marked old. Days are those of `--time-zone`.

To turn it on: install a release that has it, deliver the file into a folder the hub's group can
read, set the role variable, and add the menu entry
`{id: attack-tests, title: Attack tests, panel: attack-tests, group: private, tlp: red}`.

### Agent runs page

`hnx status serve --agent-runs FILE` adds two signed-in pages, menu entry `panel: agent-runs`
(views 1.31). `/agent-runs` lists the newest 100 runs, with filters for one agent and for runs
with a problem. `/agent-runs/run?id=ID` shows one run: its outcome, time, tokens and cloud
fallback, then every step in order with a bar for its time.

`FILE` is one JSON file, `homelabnext.agent_ops.runs/1`, that the agent-ops collector writes
(example `examples/status/agent-runs.json`). It holds names and numbers only, never what an agent
asked, read or wrote. A number it lacks reads "not known". The hub reads it again when it changes
and says so when it is more than an hour old. For a missing or wrong file the page answers 500 with
the kind of error; the hub starts and runs without it. Role variable: `status_hub_agent_runs_file`;
the hub's user must be able to read the file (`agent_ops_runs_file_group`).

Both pages are withheld: any viewer of the trusted front door sees them, each view is
access-logged, and nothing of them is in the public page or `status.json`
([ADR-0047](adr/0047-agent-runs-are-traced-budgeted-and-evaluated.md)).

### Lab map page

`/lab-map` shows every machine in a fixed place around a circle, each with one light, and a list of
what is wrong, the worst first. It is for a glance: it is served signed in only (in the private
group), reloads itself every 30 seconds, and has no form, button or script. It is served with
`hnx status serve --lab-map FILE` (role: `status_hub_lab_map_src`); without the setting there is no
page. It needs the signed-in home page (below), whose readings it shows. Nothing new is collected.

`FILE` is the site's own layout (`schemas/status/lab_map`, example `examples/status/lab_map.yml`): the groups and their machines in the
order they stand around the circle, what each machine runs (drawn as cells that carry no state), the
machines that are only planned, and notes on what the hub does not see of a machine.

| Light | When | Shape |
|---|---|---|
| red | a reading is `fail` | a disc with an exclamation mark, a ring around the machine |
| yellow | a reading is `warn` | a triangle |
| question mark | a reading is `stale` or `unknown`, or nothing measures the machine | a dashed circle with `?` |
| no light to speak of | every reading is `ok` | a small grey dot |

A machine shows its worst light, in that order. `measured_by` names the sources that say a machine
is measured at all (the one that asks whether it answers); a machine with no reading from them shows
the question mark even when other readings of it are fine. A warning stands above the question mark:
a machine with both is yellow. A red light that is new pulses for one
minute, except for a reader who asks for reduced motion. A machine that is switched off is `fail` for
a source that reports it down, so it shows red; the question mark is for a reading that stopped
coming.

**Nothing is dropped.** A reading names no machine, so `homelabnext.status.lab_map_places` works it
out from the registry, the guest directory and the reading; the layout's `places` says the rest.
What belongs to no single machine stands under "Whole lab" in the middle, and the page says how many
readings are on machines and how many under "Whole lab". `?readings=all` lists every one of them, and
`?machine=NAME` those of one machine. `?readings=silent` lists the machines that lack a reading and
why (those with a question mark, and a red or yellow one that lacks one too), and the whole lab's
readings that cannot be read.

A firing alert with a `host` label that names a machine of the map stands on that machine: the label
says what the alert is about, where `instance` may be the machine that only measures it. A rule
whose numbers are read on another machine sets `host` in its `labels`.

The list says "... was sent" only when the ledger of "Send an agent" (below) shows a job for that
failure, and "No agent on record there" otherwise. It never says that something was repaired. Agents
started any other way are not seen (the cards below show the agents that report to the hub).

**The scheduled agents (`agent_cards`, `agent_tools`, `agent_tool_words`).** With `agent_cards` in the layout the page shows the scheduled agents beside the map (under it on a
phone). Without the key the page is the one described above, byte for byte: removing it and
restarting the hub switches this part off and leaves the lights as they are.

```yaml
agent_cards:
  - id: health
    title: Health watch
    colour: teal          # teal, tan, green, purple, blue or violet: red and yellow are the lights'
    icon: pulse           # pulse, shield, clipboard or globe
    agents:
      - {name: example-watcher, job: "Are the services up?"}   # at most 70 characters
agent_tools:              # tool server, or <server>/<tool> for one tool of it (which wins)
  metrics-read: {program: Prometheus, machine: app-01}
agent_tool_words:         # plain words for what a tool does, keyed as agent_tools
  metrics-read/query: Reading the metrics   # one line, at most 70 characters
```

**Nothing new is collected.** The agents are those of the hub's own agent list: the same activity
store, the same derivation of sessions, thresholds and clock. The page reads the summary tier, plus
the one line an agent gives of what it is doing where the store keeps it (`ActivityStore.doing`); no
prompt, command, tool input or output is read.

- A card has two places. Working agents come first, the newest first, then the most recently active.
  Working agents that do not fit are counted ("3 working, 1 not shown"). A place says the agent's
  job, what it is doing, the machine and program of its latest tool call, and its name. An agent that
  is not working is dimmed. One that is stuck or waiting keeps its step, marked "Last, stuck" or
  "Last, waiting". Any other says when its session was last heard from instead of a step: "Finished
  12 min ago", or "Failed 12 min ago" where it ended in an error ("just now" under a minute, then
  minutes, hours and, from two days, days). Only a working agent whose steps are not recorded says
  "What it's doing isn't recorded"; a resting one then says when it last ran ("last run 12:10Z", in
  the pages' zone), and nothing where it never reported.
- The doing line is the agent's own words for exactly the call it is making, when there are any; else
  the words `agent_tool_words` has for that call's tool (`<server>/<tool>` before `<server>`); else
  "Using <program>, reason not recorded". The words are looked up by the tool's name alone: no
  argument is read. A tool that is not in `agent_tools` says "machine not known" and gets no badge.
- A working agent puts a badge in its card's colour at the machine of its tool, with a line from the
  card; several of one card at one machine are one badge with a number. The middle of the circle says
  "N of M working".
- An agent that reports and stands on no card is counted and named at the foot of the page.
- An alert's agent line says "On this alert" only where the hub knows it: the agent was sent to it
  ("Send an agent") and is at it, or its own words for its current call name the firing alert rule
  as a whole word. Any other agent working with a program of that machine is "Here for other work".

On a wide window the cards stand at the right edge and the map in what is left of it, and an alert's
words are cut to two lines (the whole of them on hover and behind the click), so that the map is on
the first screen. If the activity store cannot be read the cards say so and the lights go on.

#### Session cards

With `session_cards` (which needs `agent_cards`) the page also shows the working sessions a person
or a program runs on a machine, such as a coding CLI's: cards left of the map, a badge in the card's
colour at the machine a working session's command names, and on a phone the cards after the alerts.
Without the key the page is as above.

```yaml
session_cards:
  - {id: session, title: Build session, colour: blue, icon: terminal, host: app-01}
  - {id: helpers, title: Its helpers, colour: violet, icon: people, host: app-01, helpers: true, places: 3}
```

A card is for one `host` (as its reporter says it) and one kind: the sessions a person started, or
with `helpers: true` the ones another session started, and Codex's. A second machine is another card.
`icon` is `terminal`, `people` or `monitor`; `places` is 1 to 4. A session stands for a day after it
was last heard from; working ones beyond the places are counted, and sessions no card is for are
counted at the foot of the page.

- **The line** is what the CLI itself wrote about the call (the reporter's `doing`), else the words
  `agent_tool_words` has for the tool (`Bash`, `Read`), else "Using <tool>, reason not recorded",
  and with no call "What it's doing isn't recorded". A session that is not working keeps its last
  step, marked "Last:" or, where it ended in an error, "Failed:".
- **The machine** is the event's `target`, when it is a machine of the map. A command that named no
  machine, or two, stays at the session's own host and reads "machine not read"; a folder of a path
  (`/srv/keys/db-01/x`) names none. A tool that runs no command (reading a file) says the host alone.
- An alert no agent is on says "On this alert" where a working session's own words name it, else
  "Here for other work" where its command named that machine.

**Sessions are kept off the agent pages.** A sender with `agents_pages: false` (`status/agents` 1.6)
is read by these cards alone: not by the agent page, the board, their JSON or the event bus, and no
detail of it can be opened.

**The reporter** is `hooks/session_report.py` (standard library only), a small service beside the
CLI, never in the path of a tool call. It follows **only the folders its settings name** (Claude
Code project folders, Codex's sessions folder), reads at most the last hour at start, and sends
names, times, the machine's name and the one line. No command, prompt, tool input or output, path or
task title leaves the machine; a line that looks as if it holds a secret is dropped, and the hub
screens it again. Its settings are JSON:

```json
{"url": "https://status-ingest.lab.example/ingest/agent-activity",
 "ca_file": "/etc/hnx-report/ca.pem", "token_credential": "session-report",
 "host": "app-01", "agent": "build-session",
 "claude_projects": ["/home/user/.claude/projects/-home-user-work"],
 "codex_sessions": "/home/user/.codex/sessions",
 "machines": {"data-b": ["data-b", "data-b.lab.example"]}}
```

The token is the systemd credential `token_credential` names, or the environment variable
`token_env` names. On the hub the sender is `detail: doing` and `agents_pages: false`:

```yaml
- {name: session-app-01, token_ref: "secret:status/ingest/session-app-01",
   runtimes: [claude-code, codex], detail: doing, agents_pages: false}
```

`python3 session_report.py --config FILE --once --print` shows the bytes a pass would send and sends
nothing. Each part switches off alone: the cards (the layout key), the sender (the role's list), the
reporter (its service). A hub older than this refuses a batch that carries `target`, so upgrade the
hub first.

#### Start page

With `hnx status serve --lab-map FILE --lab-map-start` (role: `status_hub_lab_map_start`, off by
default) `GET /` shows a signed-in viewer what is wrong, who is working and the map. Without the
setting `/` is as before. With it the home page it replaces is at `/hud/home`, and `/hud/pages`
lists every page beside it. The top row links directly to the site's Overview, All modules and open
security alerts when present, and folds the whole menu under "All pages" over the page without
moving the map. Because the fold state lives in the address, it stays open across refreshes with no
script. A signed-out visitor gets the public page, as before. If the start page cannot be built,
`/` shows the old page and says so.

- **Problem cards**, red first, then yellow. They are the home page's own cards (a source that
  cannot be read, a reading, or several folded into one), with the machine, how long, one plain
  sentence ([below](#what-a-card-says)) and who is on it. There is no card for what has no reading:
  those are a count at the top with the list behind it (`/lab-map?readings=silent`).
- **Send an agent** and **Dismiss** are those of the home page: the same routes, door, checks and
  settings ([The closed list of writes](#the-closed-list-of-writes-and-their-door)). Without the
  sender, or an agent named for the source, or for a viewer who may not send, there is no button.
  One that was sent says "Agent sent" and does nothing.
- **Dismiss asks why** in the same card: "Known, leave it" and "Not a problem" hide it until it gets
  worse or comes back (seven days at most), "Fixed" for one day. The word goes to the access log
  (`reason`); the dismissal itself keeps only when it ends. Undo stands under the top line and in the
  list behind "N dismissed".
- **A security alert has no Dismiss** (ADR-0065 decision 5). Its card links to the product that
  holds it, where the site named one, else to the reading.
- **One problem, one card.** A check named in the layout's `counting_checks` with what it counts
  (a source, or `<source>/<item>` for one alarm rule) gets no card while that has one: for one
  alarm rule any card, else one as bad as its own. It keeps its card when an agent was sent to the
  check or it waits for a person. It stays red on the map and in the lists. Where `counts` is a whole source, a check that is red for another reason of
  that source is hidden too. Cards of the `same_endpoint` sources about one `HOST:PORT` are one
  while a down target or probe is among them (two URLs with different paths are two services, and a
  bare `HOST:PORT` joins the worst): the worst reading's sentence leads, an alarm's before a
  target's, then the oldest,
  and "and N more signs of the same" lists the others. Send an agent on it is for the leading
  reading, as on the home page. Dismiss takes the whole card: the form names each reading the card
  lists (12 beside the first at most), and each is checked and dismissed as on its own, so one that
  may not be, or that changed, stays and leads a new card, as does a later sign. Undo is one reading
  at a time. An alarm that the map puts on another machine (its `host` label) stays its own card.
- **The counts** in the middle of the map are those of the top line: the cards. `/lab-map` counts
  there what stands on no machine, as before.
- **Alarms that cannot be read.** A source of the views' category `alarms` that cannot be read, or
  never was, has a card, "The alarms cannot be read since …" or "The alarms have never been read",
  since no card of an alarm of it can show. A red card stays red; else it is yellow. A card that
  stands for other sources too keeps what it says of them, and has no Dismiss when it cannot name
  them all.
- **A rule in trial** with a failure is said as `The automation rule in trial "NAME" failed 1 of 334
  times in 7 days.`; the stored summary is as before.
- **Working now**: a card for each working agent, its newest step on top, four of them until "Show
  all N steps". The steps are made from the agent's reports (a model call, a tool call, a request to
  the broker). A tool call reads as the layout's `agent_tool_words` say, else its name; a model call
  reads "Thinking"; the full page is linked once
  the run file has the run. A working session (`session_cards`) is one line, with no steps and no
  page. The scheduled agents' cards stand beside the map as on the Lab map page.

##### What a card says

Two lines at most (about 110 characters, cut at a word; the style clamps what is left), ending with
a period. The full
text, and for a check its evidence and id, stay on the reading's own page and in the card's tool tip.

- **A sentence is said only of what was found.** Where the line of a failed check that does not
  hold measures the measurement (how old an export is, `read_ok`, a count that wants at least some,
  "cannot measure"), the card says "This could not be measured lately: <the check's title>." Where
  that line holds, so the failed part cannot be told, it says "Not so right now: <title>." A form
  `{has: "off their pin", say: ...}` is said only when the evidence contains that text; it also goes
  before "could not be measured" when an age is the check's own subject ("the run has not worked").
- **A check that does not hold** (a source read by `invariants-results`) says the site's sentence,
  `words.sources.<source>.red.<item>` of views.yml (`*`: every item of the source): one form, or a
  list of which the first whose placeholders can all be filled, and that then fits, is taken. `{one}` is "One" when the
  check found one thing, `{count}` the number when it found another (from `= N (want eq 0)`, else
  the number the finding begins with), `{what}` the names listed after the finding's last colon
  (without a machine's name and a compose prefix, two of them, then "and N more"), `{machines}` the
  card's machines. End a list with a form that has none. Without a sentence: the register's `broken`
  words, else "Not so right now: <title>".
- **A number over its line** says `{name}: {value}, over its {line} warning line.`, and the age of
  data, a backup or a restore "The newest data is 1 day 10 hours old.". A site's forms may use
  `{value}`, `{line}`, `{which}` ("warning line" or "limit") and, for a time, `{age}`.
- **An alarm** says the site's sentence by its rule's name (`red.<AlarmName>` of the source). There
  `{host}` is its machine, `{path}` the first path of its summary, `{start}` the summary's first
  word, `{drive}` the word before "composite temperature", and any other `{word}` what follows that word in the summary (`{job}` of "the sync job
  a-to-b"; an underscore stands for a space, so `{sync_job}` fills for a job of that kind only).
  A form `{read: "fan {fan} has stopped", say: ...}` takes its values from between that piece's fixed
  words, so a value with a space stays whole.
  Without a sentence: the summary up to its first `;`, without the machine names the card
  is headed with.

```yaml
words:
  sources:
    invariants:
      red:
        X-01:
          - "{one} disk has no spare."
          - "{count} disks have no spare."
          - "A disk has no spare."
```

**The machine of a check.** A check that does not hold stands on the machines of the map that its
finding names, up to three, as whole names (not a part of a longer name or of a path). More, none,
or a finding that also names what is fine or compares machines: the site's `places` or, for the
hub's own checks, the whole lab. A check that is always about one machine can say so there
(`places: {<source>/<item>: [machine]}`). The lights and counts of the map follow the same rule.

**The clock.** `--time-zone NAME` (role: `status_hub_time_zone`, default `UTC`, an IANA name) sets
the zone of every clock time on the start page and the Lab map page, tool tips included, with summer
time. Records, files, JSON and logs stay UTC, and so do the hub's other pages. An unknown name, or
a machine without zone data, stops the start.

There is no script. What is unfolded and which card asks why are in the address, and the page
reloads that address every 30 seconds, so nothing a person opened closes.

### Baselines page

`hnx status serve --guests DIR --guests-site SITE` adds the Baselines page, menu entry `panel:
baselines` (views 1.3): one row per guest with its baselines (or `missing` / `exempt` and the
reason) and the controls it gets in each defense layer, then every control with its layer, its
role (or `not bound`), its verify observable and how many guests need it. It is the same report
as `hnx guests baselines --json` and reads the guest files only; see the
[compute model](compute-model.md#baselines-and-defense-layers).

### Generated maps: topology, dataflow, architecture, roadmap

Four pages in the `maps` menu group (views 1.5, `panel: topology | dataflow | architecture |
roadmap`), each **generated** from models already in the repository and never drawn by hand
([ADR-0018](adr/0018-generated-maps.md) ([[adr/0018-generated-maps|ADR-0018]])). Each is a pure
function model -> view-model -> page (`homelabnext/status/maps/`, goldens in
`tests/maps/golden/maps/`). Architecture and Roadmap are an inline SVG (no script, no `style`
attribute, themed by the hub's one stylesheet, so it reads in light and dark; `title` and `desc`
for assistive technology) with the same facts as tables below it. A map whose inputs are not
given is listed as unavailable; a source that cannot be read gives the page an error line
instead of a half-drawn picture.

| Page | Input | Drawn from |
|---|---|---|
| `/topology` | `--guests DIR --guests-site SITE` (as the Baselines page), `--guests-registry FILE` (default `--registry`) and, for the event flows, `--maps ROOT` | the site model (zones, VLANs, subnets, gateways, internet egress, router, switches, the zone flows the network IR allows, service exceptions), the guest model (status, placement, resources, image, zone and address, capability groups, firewall rules, baselines) with `_nodes.yml`, the registry (services per guest, with their descriptions) and the dataflow model's flows |
| `/dataflow` | `--maps ROOT` (a checkout), with the same `--guests` options to place services on guests | producer -> transport -> consumer, one row per flow, labelled: event types (`schemas/events`, their contract samples, an AST scan of the code for who builds and who decodes each type, workflow pack triggers), status sources (polled, or pushed on the bus), the OCSF lake tables and workflow lookups, object-store upstreams, broker actions and lanes; with the guests also the registry's service calls and the guests' firewall allows |
| `/architecture` | `--maps ROOT` | capabilities -> fakes, real adapters, products -> registry services (the knowledge graph's registry, compose and capability readers: the [capabilities](capabilities/README.md) matrix), then the control plane: agents, bus, workflows, decision, broker, status hub, with an edge only where the repository declares one |
| `/roadmap` | `--maps ROOT [--invariants-results FILE]` | `docs/build-order.md` phases and steps; each phase's `Checklist` cell names its `docs/checklist.md` rows (a section letter for that section's rows of the phase's tag, an id, or a range); per criterion `pass`, `fail`, `error`, `skip` from the results file (`make invariants` writes `build/invariants/results.json`), else `untested`; a progress bar per phase and every row no phase names as unphased |

**Topology.** A canvas of server-rendered cards: on top the uplink chain (the site's `edge`:
internet, modem, router, ...; without one, the internet, the router and the switches), the
switches not in it, the UPSes (site `power.ups`, each with what it feeds), then the hypervisors (`_nodes.yml`, or any node another guest is placed on) and every other
physical host; below, one lane per zone (VLAN badge, purpose, subnet, gateway, internet egress;
a zone the site does not define gets a dashed lane), collapsible. A lane with more than four
guests in at least two capability groups is split into **stacks**, one per guest's first
`capability_groups` entry (the grouping the Ansible inventory already deploys by, so no new
field). Each card shows the name and address; kind and provisioning, resources, image,
capability, its `extra addresses` (guest 1.6 `network.extra_addresses`, listed apart from the
address) and its hypervisor; badges for its service count, `vmid`, `not IaC` (`manual` or
`host-only`), `planned` / `retired` (guest schema 1.4 `status`) and, on a powered device,
`UPS: <id>` or `no UPS` (the reason in its tooltip; [power](network-model.md#power-11)); a UPS
with a NUT reading in the hub also gets its live state (`on line`, `on battery`, `on battery, low`,
or the state word), with the reading in its detail panel ([section 8](#8-ups-power-network-ups-tools)). Click a card for the detail
panel: the guest descriptor as YAML, "What it does" (`description`, else `display_name`), its
services with their descriptions (service registry 2.4 `description`), its power (a VM's is
inherited from its hypervisor) and its data flow as IN and OUT lines. "Show Power" draws a dotted
line from each UPS to what it feeds. "Show Data Flows" draws curved arrows between cards (and zone lanes): the
dataflow model's flows split at their transport's host, the registry's `upstreams`, each guest's
`firewall_rules` (a single-address CIDR, /32 or /128, at any of a guest's addresses is that
guest, `any` is the internet) and the
site's service exceptions; an arrow with a planned end is dashed, one with a retired end is not
drawn; a selected card highlights its own flows and dims the rest. The toolbar filters by host,
address, service or type (Ctrl+F focuses it, Esc clears), resets the view, and switches between
the dark theme the page starts in and the hub's light one; drag pans, the wheel zooms, the view
fits on load and on resize, a hover shows the address, VLAN, type and services.

**Dataflow.** Counts on top (flows, live, planned, gaps, samples, guests touched), then one
collapsible group per transport (and, with the guests, *Service calls* and *Firewall allows*);
each row is producer -> what it carries (and how) -> consumer, the service ends placed on their
guest and address, with a state: `gap` when an end is not declared, `sample` for a contract
sample, else `retired` / `planned` / `live` from the guests it touches. The toolbar filters the
rows by text and by state.

**Script and CSP.** These two pages are the hub's only script. One packaged file,
`homelabnext/status/maps/static/maps.js` (with `maps.css`), serves both. Live, the page loads it
from `/static/maps.js` under its own CSP (`script-src 'self'`, the two stylesheets by hash;
every other page keeps the script-free policy); `hnx status render` inlines both and pins them by
sha256 in a CSP `<meta>`, so `topology.html` and `dataflow.html` are self-contained and can be
served on their own. No font or CDN is fetched. The data travels as `<script
type="application/json">` with `<`, `>` and `&` written as JSON escapes, and the script builds
the DOM with `textContent` only (a test refuses the HTML-parsing sinks and `eval`). The cards,
rows and a **table view** (guests, zones, host flows, the zone flow matrix; the dataflow's flows
and transports) are server-rendered, so the page reads without script.
`tests/browser/test_phone_width.py` checks that no page is wider than a phone's window (400 px), in
headless Chromium where one is installed and by the page's structure everywhere.
`tests/browser/test_maps_browser.py` drives both pages in headless Chromium (Playwright for Node;
skipped when it is not installed), with hostile names, and fails on any console error or CSP
violation.

`examples/lab-topology/` is a fictional lab to look at: two hypervisors, five zones, eighteen
guests (physical, manual, planned and retired ones among them), a modem in the edge chain, two
UPSes covering everything but one bench machine (`ups: none` with its reason), and its registry:

```bash
hnx status render --out build/hub --guests examples/lab-topology/guests \
  --guests-site examples/lab-topology/site.yml \
  --guests-registry examples/lab-topology/services.yml --maps .
```

`hnx status serve ... --maps . --invariants-results build/invariants/results.json` serves them
**No checkout, and as JSON.** A hub deployed from a wheel has no checkout, and needs none for three
of these pages: given `--guests` and `--guests-site` (the role's `status_hub_guests_src` and
`status_hub_site_src`) it serves the Topology, draws the Dataflow from the registry's services,
status sources and upstreams (plus the guests' firewall allows), and draws the Schedule from the
registry's status collectors and the jobs the hosts report (every item of a `job-last-run` source,
under "Jobs the hosts report", with its hosts, newest run and worst state; with a checkout the
timers, fleet units, CI and packs the repository declares are listed too, and only a job none of
them covers appears under "reported"). Each of the three is also served as JSON, the same view-model
the page draws (`/topology.json`, `/dataflow.json` as `{model, host_flows}`, `/schedule.json`), withheld
at `red` like the pages and written by `render --private-out` as `<panel>.json`; a lab's `views.yml`
lists them as `private` group entries (`panel: topology | dataflow | schedule`, `tlp: red`). The topology draws a guest set that breaks a rule `hnx guests validate` enforces (it shows the lab as it is) and lists the problems on the page and as `guest_problems`; a guest file that cannot be read or does not fit its schema still refuses.

live, through the trusted front door only (the maps are withheld from the public view,
[above](#tlp-ceilings-and-release-transforms)); `hnx status render --out DIR --private-out PRIV`
with the same options writes each available map as `<panel>.html` into `PRIV`, never beside the
public `index.html`, together with a private `index.html` (the full document, as the front door's
tier sees it) that their menu links back to. The architecture and the
dataflow model are built once per process (they change only with the code); the topology, the
dataflow's placement on guests and the roadmap are read on each request. A test keeps
`docs/build-order.md` naming every checklist row and only real ones.

### Directory pages: links, schedule, agent roster

Three more generated pages (views 1.7, `panel: links | schedule | roster`), withheld like the
maps in the `private` group, served with `--maps ROOT` through the front door and written by
`hnx status render --private-out PRIV` as `<panel>.html`. Like the
maps they are built only from the repository's data (`homelabnext/status/maps/links.py`,
`schedule.py`, `roster.py`; goldens in `tests/maps/golden/maps/`, tests in
`tests/maps/test_directory.py`), script-free under the hub's usual CSP, every value escaped. A
page whose inputs are missing is listed as unavailable; one that cannot be read gives an error
line.

| Page | Input | Shows |
|---|---|---|
| `/links` | the hub's `--registry` | every service, one table per registry zone, by registry name (`svc:`, `cap:`): an http(s) service links to its public hostname, else its capability alias (as the external menu entries do), with its `http` health check and its MCP endpoint; any other protocol is listed by alias and port, not linked. Access: `public` (a public hostname) or `lab only`, the sign-in (`auth`), and **private tier** for a service with a `front_door` (its private pages open only through the trusted front door). No address is ever written (`tools/no_raw_endpoints.py`) |
| `/schedule` | `--maps ROOT`, the registry and the hub's state | every scheduled job: each `.timer` a role or profile ships (`OnCalendar=`, a `{{ var }}` resolved from the role's defaults and vars, `RandomizedDelaySec=`) with the catalogued scripts whose header names `timer:<role>/<unit>`; each fleet_units entry (a retired one says what replaced it); each `.github/workflows` `on: schedule` cron with its jobs and scripts; each workflow pack (event-driven: `on each <event> event`); each status source (`every 5 minutes`, or a pushed one's staleness window) |
| `/roster` | `roster.yml` (`--roster FILE`, default `ROOT/examples/status/roster.yml`; `schemas/status/roster.schema.json`) and, with `--agents`, the activity store | every agent profile a compiled profile, a broker grant, a workflow pack or the roster names: owner and runtime (the roster's own fields), model role and its backends, data tier, granted tier, capabilities and MCP servers, broker actions (approval-gated ones marked), the lanes its actions write (its own or shared), the packs that act as it, and its last session (time, state, runtimes) |
| `/mcp-servers` | the [MCP catalog](mcp-catalog.md) (`--mcp-catalog DIR`, default `ROOT/examples/mcp`) and the profiles the roster names | every MCP server: id, description, owner and record file, origin and pin (an unpinned one marked), transport and where it runs (`svc:` endpoint, or the command and `agent-local`), data tier, classes, tool count, approval-gated tools, parameters, the contracts it implements, the profiles granted it, its lifecycle state with reason and replacement, and its current reviews; a grant naming no catalog server is listed above the table. No address is written |

**Cadence and last/next run.** A calendar is described in plain words (`daily at 05:20 UTC`,
`weekly on Sunday at 02:50 UTC, up to 15 minutes later (randomized)`, `every 15 minutes`) and its
next run computed after the page's time (`status.json` `generated_at`, or `render --now`) only
when the expression is read exactly: systemd `OnCalendar=` values ending in `UTC` and five-field
cron (GitHub's, UTC) with values, lists, ranges, steps and weekdays. A shorthand (`daily`), a
calendar in the host's local zone or anything else keeps its raw text and reads `not computed`:
a wrong next run is worse than none. Last runs are never guessed either. A collector's last run
is its last poll (`sources[].last_attempt`; a pushed source's last good read) and its next one
that plus its interval. Any other job's last run comes from the observations whose **`item` is
the job's id** (`timer:aide/scan`, `fleet-unit:lake-compact`, `ci:nightly`) **or the id and a
host** (`timer:aide/scan@web-1`, what [`job-last-run`](#scheduled-jobs-last-run-records-job-last-run-registry-26)
reports): the run is dated `observed_at` less the observation's `value` (its age in seconds) when
it has one, else `observed_at`. The row shows the newest run, how many hosts report it, the worst
state over them, and each host that is not `ok` with its own summary (`overdue since ...`,
`failed: ...`, a `stale` report); without a report the page says `not reported`. The page's
problems also name every role or profile timer whose service does not run the last-run writer on
start and stop with its own job id, calendar and delay, or whose role does not install it
(`schedule.record_problems`, [role interface section 8](role-interface.md#every-role-timer-reports-its-runs)).
A test keeps every catalogued `timer:` trigger, every scheduled workflow and every status source
of the example registry on the page, each with a computed next run, and no problem.

**The roster file** names where the facts are and adds only what none of them holds:

```yaml
roster_version: 1
profiles: ["../../schemas/agent/examples/profile.*.json"]   # compiled profiles (relative paths, globs)
brokers: [../broker/manifest.yml, ../../workflows/broker.manifest.json]
packs: ["../../workflows/packs/*.yml"]
model_roles: ../model_roles.json
agents:
  - profile: profile:triage
    owner: platform-team                 # a team slug, never a person
    runtime: claude-code                 # in the activity tier's words
    what: Triages the alert queue, keeps findings and memory, files proposals.
    activity_names: [triage-agent]       # other names its sessions report as `agent`
```

Paths are relative to the roster file and may climb, but every file they name (by `..`, a glob
or a symlink) must resolve inside the checkout the hub reads (`--maps ROOT`); one that does not
is the page's error, never read. Grants are never restated there (the schema refuses them): they come from the compiled profile
and the broker manifests, so the page cannot disagree with what is enforced. A profile some file
names without a roster entry, or a roster entry with no compiled profile, is listed with that
gap. A session belongs to a profile when its `agent` is the profile id, its bare name or one of
its `activity_names`. The page is withheld (private): its last session, state and
runtimes come from the hub document's `agents.sessions`, the summary tier
([section 6](#6-agent-activity-stage-1b)), never the detail tier the private pages show.

### Pages

Menu entries in `views.yml` (`panel: agents | activity | agent-analytics`, and `agent-detail`,
`agent-access-log` in `group: private`), served live by `hnx status serve --agents FILE`; the
static page lists them as live-only. No script anywhere: filters are links with query strings,
the stream refreshes with a meta refresh, the inspector is a second pane chosen by `?event=`.

| Path | Shows |
|---|---|
| `/agents` | sessions with state badges and counts; filters `?runtime=`, `?state=` (`?project=` matches nothing: the release withdraws `project`) |
| `/agents/session?id=` | one session's facts and timeline (a link to its private detail when authorized) |
| `/activity` | the event stream, newest 200; filters `runtime`, `outcome`, `kind`, `session`; `?event=` opens the inspector |
| `/activity.csv`, `/activity.jsonl` | the same selection exported, summary tier only, through the `agent-events-public` release transform (CSV cells that would run as a spreadsheet formula are quoted) |
| `/agent-analytics` | counts by outcome, runtime, tool and day (no By model table: the release withdraws `model`) |
| `/private/sessions`, `/private/session?id=`, `/private/event?id=`, `/private/access-log` | the detail tier and the access log: **private** |
| `/approvals`, `POST /approvals/decide` | broker requests awaiting an approver, recent decisions, approve and deny: **private**, with an approver group (below) |
| `/settings`, `POST /settings/notify` | [which kinds of message ring](#messages-by-category): **private**; only an approver changes them |

### The private tier: Caddy + auth proxy + IdP setup

The private pages and the `private` menu group exist only for a request that passes **all** of:

1. it comes **from a trusted proxy address**: `private.trusted_proxies` (registry host names;
   without the key, the hosts of the registry's `edge-proxy` services; the `status_hub` role
   always writes it, from `status_hub_trusted_proxies`), and, when the hub serves TLS, **over a
   verified client certificate** that passes the pin (below, "The edge-to-hub hop"); a local
   process on the hub's host is not one, so the loopback listener alone never serves the private
   tier. A request that is not from a trusted proxy has every identity header removed before any
   page sees it (any header carrying `auth-request`, and `X-Forwarded-User`, `-Preferred-Username`,
   `-Email`, `-Groups`, `X-Remote-User`, `Remote-User`), so it names nobody;
2. it carries the **front-door header** with the shared secret. The registry declares it on the
   hub's service (`front_door: {header: X-Hnx-Front-Door, secret: "secret:status/front-door-secret"}`,
   needs `auth: idp` and a `public_hostname`), and the generated Caddy site adds it:
   ```caddyfile
   status.lab.example {
   	request_header -*auth-request*
   	request_header -*auth_request*
   	# and import hnx_strip_foreign_identity: other proxies' identity headers (below)
   	import hnx_forward_auth hub-approvers,hub-private-viewers
   	reverse_proxy <the hub's capability alias and port> {
   		header_up X-Hnx-Front-Door {env.HNX_SECRET_STATUS_FRONT_DOOR_SECRET}
   	}
   }
   ```
   Give the edge and the hub the same value in `HNX_SECRET_STATUS_FRONT_DOOR_SECRET` from the secret
   store;
3. it carries the **identity** the forward-auth proxy sets: the person's username, the IdP's
   `preferred_username` claim, which the auth proxy sends as `X-Auth-Request-Preferred-Username`
   and the generated `hnx_forward_auth` snippet copies from its answer (the one identity-header
   set is `homelabnext.edge_identity`, ADR-0034). Not `X-Auth-Request-User`: under the auth
   proxy's defaults that is its user-id claim, an email or the token's `sub`, which names nobody
   the hub's groups or the broker's approver allowlist list. A token without `preferred_username`
   gives no identity and is `403`; the generated realm does not let a user change their username
   (`editUsernameAllowed: false`);
4. that identity is in a **viewer group** (`X-Auth-Request-Groups`, `,`-separated): the groups
   the hub's registry row names under `roles.viewer` (the group-to-role table the IdP realm is
   generated from, so the generated realm creates the group; add the people who may read
   prompts and commands to it).

The pieces (ADR-0034): Caddy (the edge, the generated `caddy` output), the **auth proxy** (the
registry's `auth-proxy` service, oauth2-proxy by default, run with `--set-xauthrequest` and
`--reverse-proxy`, its client and cookie secrets from the secret store) and the **IdP** (the
registry's `idp` service, Keycloak by default, its realm imported from the generated
`idp/realm.json`, which requires a second factor at sign-in). The generated `hnx_forward_auth`
snippet proxies the auth proxy's `/oauth2/*` paths under the hub's own host, asks its
`/oauth2/auth` check about every other request with `allowed_groups` set to the groups of the
hub's `roles` (its argument on the import; the auth proxy answers `403` to a signed-in user in
none of them, so only viewers and approvers reach the hub at all) and sends a signed-out browser
to `/oauth2/sign_in` (a script's request, which could not follow that, gets a `401`). To let other
signed-in people see the hub's non-private pages, give their group a role of its own on the hub's
row (say `reader`); the hub ignores roles it does not read.

**Provisioning the people.** The realm requires a password and a passkey (WebAuthn, with user
verification) on every browser sign-in, refuses every direct grant, offers no one-time code, and
makes a user with no key register one at their first browser sign-in (ADR-0034 decision 2,
amended 2026-11-13). That enrolment is **trust on first use**: whoever first signs in with an
un-enrolled account's password registers the key, so someone who learns that password before its
owner signs in registers their own and holds the account. Create each viewer and approver with a
temporary password (the realm's `UPDATE_PASSWORD` action makes them change it) and have them
register their key in person, at a session you watch; do not leave an account with a password and
no registered key. The realm refuses the reserved usernames (the Stage 4 proof approver
`operator-one`, and the site's own `--reserved-username` list) as a username.

Anything missing, repeated or malformed is `403`. Run the hub with `hnx status serve --agents
examples/status/agents.yml --bind <address> --allow-remote --allowed-host status.lab.example` and
its TLS options (the next section).
**Check your edge** once: a request to the site with a forged `X-Auth-Request-Preferred-Username`
and no login must not reach the hub with that header. Run Caddy 2.11.2 or later (2.9.0 to 2.11.1
keep a client-sent header the auth proxy omits) with the generated snippet, which deletes every
client-sent header whose name contains `auth-request` (any case, `-` or `_` at each separator)
twice: first in the site, so no path of the site reaches the hub with one, and again inside the
`route` before `forward_auth`; `tools/caddy_lint.py` fails CI on a pin or a config that does not.
Every private view is appended to the access log (the auto-refreshing HUD at `/`: at most one line per person per hour) (`private.access_log`, JSONL, mode 0600: `at`,
`user`, `view`, `session`, `event`), which is itself a private page. Detail content is rendered as
escaped text only (never HTML or markdown) and nothing in this code feeds it back into an agent's
context.

### The edge-to-hub hop: mTLS (Stage 5)

Off loopback the hop from the edge to the hub is TLS with **client-certificate authentication**,
so "came from the edge" is a cryptographic fact rather than a source address (an address can be
shared: a subnet router that SNATs its clients, containers NATed out of the edge's host):

```
hnx status serve --agents agents.yml --bind <address> --allow-remote --allowed-host status.lab.example \
  --tls-cert server.crt --tls-key server.key --client-ca edge-ca.crt --client-name edge.example.internal
```

- **The handshake refuses** a peer with no client certificate, with one from another CA, or with
  one whose extended key usage excludes client authentication; plain HTTP to the TLS port gets no
  HTTP answer. The handshake runs on the connection's own thread with a 5 s deadline (and a whole
  TLS connection has 60 s), so a peer that connects and stalls cannot stop the hub accepting
  others. Refused connections are counted, with one line on stderr at most once a minute.
- **`--client-name` pins the edge** (repeatable; `NAME@ADDRESS[,ADDRESS...]` also binds the name to the source addresses it is accepted from, IPv4-mapped spellings included: the hooks' own certificate is bound to the hub's address): a certificate the CA signed that names none of
  them (its DNS subjectAltNames, or its CN only when it has no subjectAltName extension at all;
  exact, no wildcard) is closed
  right after the handshake. Without it, any certificate the CA signed is admitted.
- **Trust needs both**: a request's identity headers count only when it comes from a trusted
  proxy's address *and* over a verified, pinned certificate. The front-door secret header stays
  the second check, and the group checks are unchanged.
- **Plain HTTP** stays on loopback, and off loopback only with `--plain-http`, the explicit
  opt-in for tests and lab-in-a-box; trust is then the source address alone, as before.
- The edge needs a client certificate from an internal CA (a public CA does not issue client
  authentication), and its `reverse_proxy` must present it to the hub. The `caddy` generator's
  upstream mTLS transport (a `tls: mtls` row's `edge_tls`) is a separate change (Stage 5, H2):
  until the edge you run presents a client certificate, an off-loopback hub behind it keeps
  `--plain-http` (`status_hub_plain_http: true`).
- **Pin the edge whenever the client CA signs anything else.** Without `--client-name` any
  certificate the CA signed is admitted, and from a trusted proxy's address it is as good as the
  edge's. The hooks' own certificate (below) joins the same pin, so give it a name only the hub's
  hooks hold and keep its key off the edge's host.
- **No revocation check**: client certificates are not checked against a CRL or OCSP. Keep them
  short-lived and rotate the CA (or drop the name from the pin) to withdraw one.

The `status_hub` role turns this on when `status_hub_tls_cert_ref`, `status_hub_tls_key_ref` and
`status_hub_client_ca_ref` are set (secret references, written 0640 to `/etc/hnx-hub/tls`, never
inline), with `status_hub_client_names` as the pin; off loopback without them it needs
`status_hub_plain_http: true`. `status_hub_trusted_proxies` names the proxies the hub trusts:
registry host names, or the exact address the registry gives a host (it must give no other host
the same address), at least one, never a wildcard or a range; the role writes them to
`agents.yml` as host names (default: the hosts of the registry's `edge-proxy` rows), for example
`status_hub_trusted_proxies: [edge-core]`. **Health and readiness** run `hnx status probe-tls` on the bind
address, trusting exactly the installed server certificate's leaf by `status_hub_tls_server_name`:
a peer without a client certificate must be refused with a TLS alert (an HTTP answer, a bare close,
a plain listener or no listener fails). The hooks never hold the edge's certificate; give them their
own (`status_hub_health_client_cert_ref`/`_key_ref`, signed by the client CA, its name
`status_hub_health_client_name`, which joins the pin, **bound to the hub's own address**: the unit
passes `--client-name NAME@ADDRESS`, so the same certificate presented from any other host, the
edge's included, is closed in the handshake rather than answered) and they also fetch `/status.json`
over mTLS and check it is the status document. Without one, the end-to-end check is the edge's own health of
the hub's route.

### The edge side of the hop (`edge_tls`, registry 2.10)

The front-door secret proves only that a request carries a value the edge knows. With mTLS the
hub also requires the **edge's client certificate**, so "came from the edge" is a property of
the TLS session, not of a source address. The registry declares both sides on the hub's row:

```yaml
status-hub:
  protocol: http
  port: 8099
  tls: mtls                       # the hub serves TLS and requires a client certificate
  public_hostname: hub.example.internal
  front_door: {header: X-Hnx-Front-Door, secret: "secret:status/front-door-secret"}
  edge_tls:
    client_cert: "secret:edge/hub-client-cert"   # the edge's client certificate (PEM)
    client_key: "secret:edge/hub-client-key"     # its key (PEM)
    ca: "secret:pki/internal-ca"                 # the CA the hub's server certificate chains to
    server_name: status-hub.svc.example.internal # optional: default, the alias the edge dials
```

and the generated site reaches the hub with:

```caddyfile
reverse_proxy https://<the hub's capability alias and port> {
	header_up X-Hnx-Front-Door {env.HNX_SECRET_STATUS_FRONT_DOOR_SECRET}
	transport http {
		tls
		tls_client_auth /etc/hnx/edge-tls/edge/hub-client-cert.pem /etc/hnx/edge-tls/edge/hub-client-key.pem
		tls_trust_pool file /etc/hnx/edge-tls/pki/internal-ca.pem
		tls_server_name status-hub.svc.example.internal
	}
}
```

- **The material is never in a generated file.** Each `edge_tls` entry names a secret; the
  Caddyfile names the file `/etc/hnx/edge-tls/<secret path>.pem`, and the generator writes
  `caddy/edge_tls.json` listing every file (path, secret, mode `0600` for a key and `0644` for a
  certificate, the sites that read it) for the edge's role to write from the secret store.
- **Verification is never off.** The upstream's certificate is checked against `ca` (not the
  system roots) for `server_name`. The generator refuses to render `tls_insecure_skip_verify`,
  a test fails if any registry in the tree renders it, and `tools/tls_verify_lint.py` fails any
  Caddyfile in the tree that holds it.
- **The rules** (the registry refuses each, the generator again for a hand-built model): a
  public `tls: mtls` row needs `edge_tls`; `edge_tls` needs a `public_hostname` and `tls:
  internal` or `mtls`; `client_cert` and `client_key` go together, are required for `mtls` and
  refused otherwise; the key is never the certificate or the CA. `tls: internal` with only `ca`
  is the IdP's case: TLS verified against the lab CA, no client certificate.

### One deployment's edge (`--edge-host`)

A registry can hold two deployments, as an overlay does while a new lab is built beside an old
one. By default the `caddy` generator publishes every public primary, which is right for a
registry that is one deployment and is what it always did. **An edge that serves one deployment
of a shared registry renders with its hosts:**

```sh
hnx registry generate services.yml out/ --only caddy \
  --edge-host edge-01 --edge-host core-01 --edge-host idp-01
```

- Only the public rows on those hosts become sites; every other row (the old lab's) is left out.
- **A dial outside the hosts is refused**, not skipped. For a valid registry the case that
  matters is the forward-auth proxy: an in-scope `auth: idp` site whose `auth-proxy` primary is on
  another deployment's host is refused, so the new edge can never ask the old lab to sign anyone
  in. (A site dials its own row's capability alias, which is that row, so its own dial is in scope
  by construction; the generator checks it again for a hand-built model.) When no in-scope site
  needs forward auth, the `hnx_forward_auth` snippet is not rendered at all.
- An unknown host name, a set with no public row, and `--edge-host` with no generator that takes
  it (`--only dns_zone`) are refused, so a typo cannot render a harmless-looking empty edge.

The default stays "every public primary" because every existing registry is one deployment and
the lint (`tools/caddy_lint.py`) renders each one whole. That leaves the shared-registry case to
the caller: **an edge module for a shared registry must always pass `--edge-host`** (an acceptance
check of the edge module, H3: its role refuses to render without it). The same repeatable option
scopes `idp_realm`: it includes only `auth: idp` clients hosted on those deployment hosts, and
limits the auth-proxy callback redirects and role grants to those clients. The auth-proxy client
is still included for the edge. Without the option, the realm keeps its existing all-deployments
render. For example, render the realm for the deployment above with:

```sh
hnx registry generate services.yml out/ --only idp_realm \
  --edge-host edge-01 --edge-host core-01 --edge-host idp-01
```

The DNS zone and hosts block remain unscoped.

### Other proxies' identity headers

The hub reads only the platform's identity headers (`X-Auth-Request-*`), which the edge deletes
from the client and the auth proxy alone sets. An app behind the edge may instead read
`X-Forwarded-User`, `X-Forwarded-Groups`, `X-Forwarded-Email`, `X-Forwarded-Preferred-Username`,
`X-Forwarded-Access-Token`, the `Remote-User` family or `X-WEBAUTH-USER`; the edge never sets
those, so every client-sent copy is deleted too, in every `-`/`_` spelling, at site level before
forward auth runs (the generated `hnx_strip_foreign_identity` snippet, which every site imports;
`homelabnext.edge_identity.FOREIGN_IDENTITY`). It deletes every header containing one of the
stems (`forwarded-user`, `forwarded-group`, `remote-user`, `webauth`, ...), so `-Username` and
`-Groups` variants go too; it is a deny-list and cannot be complete, so an app that trusts some
other header needs its own strip.

### The Approvals page (broker stage 2b)

With an `approvals:` block in `agents.yml` (it needs `private:`), `hnx status serve --agents FILE`
adds `/approvals`: the broker requests awaiting an approver (action, actor, target, params,
created, digest, age) and the last 20 approvals and denials, with an approve/deny form on each
request. `?request=ID` shows one request (the broker's notification links there). The page is laid out as the
old approvals board: an amber "Needs your approval" panel with a count, a risk-coloured edge and
badge per request (from the request's own `risk`/`severity`), a kind badge (the note `type`, else
the action), summary, age and agent. **Approve and Deny stand under that title, above the text**, one set of
them, so nobody scrolls past a text to decide; the text as written, lightly styled (see *The text is shown as written*), follows below. The
query string drives `risk=`, `kind=`, `agent=`, `state=pending|approved`, `sort=queue|oldest|newest|risk`,
`open=all` and `refresh=15|30|60` (opt-in meta refresh). **Nothing needs the Back button.** A card
opens and closes with the native `<details>` of its title, and the page's style shows the text while it is open; Approve, Deny and *Approve with changes* are plain forms
and the filter and sort chips are plain links, so the page works with scripting off, where a decision
answers `303` back to `/approvals?flash=...` (one sentence says what happened) instead of a result
page. The page's one small inline script (allowed by its hash in the CSP, with `connect-src
'self'`) only makes those in place: a decision is posted with `fetch` and the card shows its new
state (no buttons, the "Needs your approval" count down, a row in Recent decisions), and a chip
fetches the board and swaps it with `history.replaceState`, so no history entry is added. A card
that cannot be decided says why in words (`Approved by sso:alice 2m ago - waiting for the bridge to
apply it.`, `Approved with changes by ...`, `Waiting for an approver. You can read this request but
not decide it.`; `?request=ID` of a request that has left the queue says `Applied` or `Denied`),
never a disabled row of buttons. A request is approved or denied as filed, with an optional note, or
**approved with changes**: a card whose proposal has text carries an *Edit before approving* box (a
`<textarea>` of the proposal body, never the bridge's header block, and a note) whose form posts
`decision=modify` with `modified_text` and `modified_param`; the hub sends the text and its sha256
to the broker, which binds the approval to the request digest **and** that sha256
([broker](broker.md#approval-with-changes)).

**The proposal form on the card.** With `--approvals-form FILE` (the role's
`status_hub_approvals_form`; a JSON file of at most 256 KiB, read once at start -- a file that is
missing or of another shape is said on one line and the page is served without the form), each
card shows under its title what the agent that filed it said about what it asks: "Asks to: …",
what is wrong, the system and the three chips (*Changes access*, *Deletes*, *Other systems*), the
way back and a folded *more* with the rest.  A field the note left out is always said, never
dropped; a note written before the form says `No form fields: written before the form.`; and when
the form of a note cannot be read, the card says so and stays decidable.  The board ends with a
folded list of what the agents could not say, of the cards that still wait.  A request that says it
was denied before links the earlier note when this page has it, and says its name in plain words otherwise.
Every value and every label is escaped, so nothing an agent wrote becomes markup.  On a hub with a
form configured, `/app/request.json` carries the same facts as plain data under `form` (or `note`
when a note has no form or cannot be read), and the phone app draws it above the proposal text with
*more* folded; it only displays and never changes what is sent or when Approve opens.  Code:
`homelabnext.status.approval_form`.

**The broker's score.** With the [risk gate](broker.md#risk-gate) on, shadow or enforce, a card
shows between its title and its buttons, outside the request's own text, what the broker judged when the request was filed: "Broker's
score 7 of 12 when filed: waits for you" and the reasons in words (folded when more than two). The
words follow the record's verdict: in shadow "would wait for you. The gate was only watching then", for a
caller the policy does not apply to "The gate does not apply to this caller", and once approved no
outcome. The hub reads it from the audit record of the filing through the relay's `audit`
operation; the request cannot write it. A judged program request is coloured, filtered and sorted
by the broker's tier (`auto` low, `auto_notify` medium, `needs_approval` high, `operator_only`
critical), its tag says "high, by the broker", and what it calls itself is one small line. Every
card on such a board has a tag saying where its colour comes from. For a request that files a text
(its action has a request format, below) the broker judged only the filing, not what it proposes: the line says so, gives no reasons, and the rating stays the
filer's own word, as its tag says. A score that cannot be read leaves a program request
`unrated`. Once any waiting request is judged, the others say they were not; with none judged the
board looks as without the gate. A program request, judged or unread, has no *Edit before
approving* (it gets the params as filed) and says why. Records are read once per request while the
hub runs; one load asks at most 21 times, starts no read after 3 s, and none for 45 s after one
failed. A record not found is asked for again: 5 s later while the request is young, else 5 minutes. A request whose own read fails waits 5 minutes so the others are reached, and after a failed
read of the newest filings the next load asks one at a time, newest first.

Each card's header shows
the proposal-validator's verdict as a coloured badge; spaces and underscores are read as hyphens
and case is ignored, and a missing or unrecognised word is a dashed grey `unvalidated` (advisory
only, never green):

| verdict | colour | meaning |
|---|---|---|
| `VALIDATED` | green, filled | the claims check out, and every indicator it cites was found (below); else yellow, with why in the badge |
| `VALIDATED-WITH-CAVEATS` | lime | holds, with caveats to read |
| `NOT-URGENT` | sky | valid, can wait |
| `STALE` | yellow | the facts it rests on have aged |
| `SCOPE-MISMATCH`, `DUPLICATE`, `SUPERSEDED` | orange | the request does not fit as filed: wrong scope, already asked, or replaced |
| `CONTRADICTED` | red | the facts disagree with it |

Beside the verdict badge, when the validator's response is shown, a **grounding badge** says how
many of the indicators that response cites (addresses, hashes, hosts, accounts, CVE and ATT&CK ids)
are in the proposal text it was given (`hnx grounding check`, plain code, no model;
[ADR-0061](adr/0061-ai-answers-are-grounded-checked-before-they-leave-and-name-their-source.md)):
`grounding 3 of 3` (green), or `grounding 2 of 3, not in the proposal: cve` (orange; hover for the
values). A response that cites nothing checkable, or a response with no proposal text to check against, or a failed
check, shows dashed grey (`cites nothing checkable`, `grounding not measured`), never a score or a
pass. A validated verdict is **green only when the grounding check found everything**; else its badge
and pane are yellow and say `validated, not all grounded`, `nothing to check`, `grounding not
measured` or `grounding not recorded` (no response). The app reads `grounding.outcome` (`grounded`
for green). Observe only: the grounding check does not change the verdict, the buttons or the decision, and a person can
overrule it. The proposal text is the body only: a hash or file name the validator quotes from the
bridge's header block shows as not in the proposal. A technique id outside the pinned ATT&CK
table shows as `unknown technique id`, even when the proposal has it. Above 20,000 characters of
response and proposal together the badge is `grounding not measured`. A card with no validator
response has no badge. In the front matter the vault server writes at the top of the verdict note, its own
lines (title, proposal file name and sha256, dates, fixed words, file names of duplicates) are not
checked; what the validator wrote there (`new_items`, an `event:`) is. A response the bridge cut short is never shown as fully grounded, and a
cut proposal never shows a value as missing: both read `grounding not measured`.

**The score and its record.** Above the board one line counts the answers on the waiting cards by
outcome and, under it, everything recorded so far: how many answers cite only what is in the
proposal, how many cite something that is not (or a technique id outside the pinned table), how many cite nothing checkable or were not measured,
and how many cited values checked out. An answer filed again (a new request id after an expired
approval) is counted again. `GET /approvals/grounding.json` gives the same as
JSON (schema `homelabnext.grounding-record/1`) behind the same front door. The record is
`grounding.jsonl` beside the access log: request id, digest and counts, never a value or any text.
A card is recorded only if it was waiting when the page or the JSON was read. It names no model:
the hub is given none with a validator response, so card and record say `not recorded`.

Bulk approve is not offered (the
broker has no edit-then-approve and decides one digest at a time). Its menu
entry is `panel: approvals` in `group: private` (views 1.4): it is listed only when `approvals:`
is configured, only to a request through the front door in a viewer group, never on the
static page or in the served `status.json`. A person in only an approver group sees no private
menu group; they reach the page by its URL or the notification link. Code:
`homelabnext.status.approvals`; the broker side: [broker](broker.md#front-door-approvals)
([[broker]]).

```yaml
approvals:
  socket: /run/hnx-broker/broker.sock   # the broker's Unix socket (absolute)
  issuer: sso                           # the broker manifest's approval_relays[].issuer for the hub
  # who may decide: the hub's registry row, roles.approver (never a viewer group; agents 1.4)
  csrf_key: "secret:status/approvals-csrf-secret"   # the form tokens' HMAC key (agents 1.2)
  public_origin: https://status.lab.example   # the page's origin in browsers (agents 1.3)
  # timeout_s: 10
```

**The public origin.** `public_origin` is the page's origin as people's browsers see it
(`scheme://host[:port]`, no path). A decision's `Origin` (or, without one, its `Referer`) must
equal it in scheme, host and port: another port or scheme on the same hostname is another origin
(another service on the hub's host, or a plain-`http` page behind the TLS edge) and is refused.
Without it the hub compares the `Origin` with the request's `Host` header, host and port (a `Host`
without a port matches the scheme's default port) but cannot check the scheme, since the edge
terminates TLS; it warns once at startup (`approvals.public_origin is not set: ...`).

**The form-token key.** `csrf_key` names, in the secret store, the HMAC key the forms' CSRF tokens
are signed with (delivered like every reference: `HNX_SECRET_STATUS_APPROVALS_CSRF_SECRET`, or the file
under `--secrets-dir`). With it a form survives a hub restart and verifies on every hub instance
given the same key. The key must be at least 32 characters and its own secret (not the front
door's): a shorter key, or the front door's reference, is refused when the config is loaded. With
`csrf_key` absent, or naming a secret that is not set, the hub draws a key when it starts and warns
once at startup (`approvals.csrf_key is not set: ...`, naming the setting, never a value): forms
then stop verifying on restart and between instances (reload the page). **Rotation:** there is one
key at a time; replacing it invalidates the forms already shown (at most 30 minutes of them), so
rotate when no one is mid-decision, or accept that they reload the page.

**Who.** The page is behind the same front door as the private tier, by the same code
(`homelabnext.status.agents.auth.authorize`: trusted proxy, front-door secret, identity header),
then a group. **Viewers** (`roles.viewer` on the hub's registry row) may see the queue, read
only: a pending request's params are as sensitive as the private tier's details, and people who
already read prompts and commands can see what agents ask to do. **Deciding** needs an
**approver group** (`roles.approver`, none of them a viewer group; the generated realm creates
it; a person in only an approver group may also see the page). Both come from the one
group-to-role table (ADR-0034); a hub row without `roles` still reads the deprecated
`private.viewer_group` and `approvals.approver_group`, and a row with `roles` refuses them.
The approver the hub sends to the broker is `issuer` from the config and `subject` = the
username the front door passed (`X-Auth-Request-Preferred-Username`, the IdP's
`preferred_username`, the claim the SSH CA signs certificates from too), unchanged, never a form
field. The broker matches
its approver allowlist exactly and an IdP's usernames may be case-sensitive, so the hub never
folds one username into another: a username that is not already a canonical approver subject
(lower-case: a letter, then letters, digits, `.`, `_` or `-`) is read only on this page and its
decisions are refused (`403`). Give approvers lower-case usernames. The broker then applies its
own approver rules (allowlist, no self-approval, no agent approver).

**The write of this page.** `POST /approvals/decide` answers, in
order: `403` the front door or the approver groups fail; `403` a foreign `Host`/`Origin` (the
console's DNS-rebinding guard), an `Origin` (else `Referer`) that is not `public_origin` (scheme,
host and port; without it, not the `Host`'s host and port), or a `Sec-Fetch-Site` other than
`same-origin`; `415` not `application/x-www-form-urlencoded`; `411` no length; `413` over
`MAX_FORM_BYTES` (8 KiB plus six times the 64 KiB text limit: a browser's percent-encoded newline is
six bytes); `400` a field other than `request_id`, `digest`, `decision` (approve, deny, modify), `token`,
`note` (at most 500 characters: the approval schema's `note.maxLength`) and, with `modify` only,
`modified_text` (non-empty UTF-8, at most 65536 bytes, no control character but newline and tab;
line ends become `\n`; it must differ from the proposal) and `modified_param` (which must be this
request's own proposal text param), a repeated or malformed one; `403` a CSRF token that is not the
HMAC (under the `csrf_key` above, else a key drawn when the hub starts) of its issue time, the
request id, the digest shown and this approver, or older than 30 minutes; `409` the broker's current digest for the request is
not the one in the form (**the person approves exactly what they saw**) or the request no longer
awaits approval; `403` a broker refusal (with its reason); `502` the broker is unreachable (before
anything was sent: "refused, nothing was sent") or the outcome is unknown (below); done:
`200` JSON (`ok`, `outcome`, `message`, `state_html`, `recent_html`) to a request that asks for
`Accept: application/json` (the page's script), else `303` to `/approvals?flash=WORD.REQUEST_ID`.
Re-submitting a decision the same person already made is "already" (`outcome: already-approved |
already-denied`) and files nothing. Every attempt, refused or not, is a line in the access log (`view: approve | deny |
decide | modify`, `request`, `outcome`: `ok | unchanged | refused | unknown`, `reason`), shown on `/private/access-log`. The page's CSP is
the hub's with `form-action 'self'`, `script-src` its one script's hash and `connect-src 'self'`
(no `unsafe-inline`), and it is served with `Referrer-Policy:
same-origin` (the rest of the hub sends `no-referrer`, under which a browser posts the form with
`Origin: null`, which is refused).

**Unknown outcomes.** The page says "nothing was sent" or "refused" only when that is known. When
`approve` or `deny` itself fails without a refusal of the broker's (`transport-error`,
`internal-error`, or no reason of the broker's own), the decision may have been filed: `502`, `{"ok": false, "outcome":
"unknown", ...}` or the same words as text, and `unknown` in the access log. The script says the same
when no answer comes back, or one that is not the hub's (an error page or JSON from a proxy, which it
never prints); without the script it says to open `/approvals`, not to reload. With auto-refresh on, a
later poll of a card marked that way says it no longer waits for a decision, or that it is still
waiting. A press on a request already approved with other text (*Approve with changes* after
*Approve*, or the reverse) is `409`, says what is on file and changes nothing. A `401` from in front of
the hub reads "You are signed out, so nothing was sent." The same decision given again files nothing while the first still stands,
is refused once the request has run, and
files a new approval if the first ran out unused; a *Deny* after an approval that has not run yet denies the
request. An approved request shows no buttons, so *Deny* after an approval works only from a card that
is still open (the one that pressed). Known limit: of two approvals filed in the same second, the
broker may order either one last, and the page then names that one. "Already" means the decision still stands: a request whose
approval expired shows its form again, under a line that says who approved it and that nothing used
the approval in time (otherwise it looks like a request nobody has seen), and one whose approval was consumed (it ran) is no longer
awaiting approval (`409`).

**The broker side.** The `status_hub` role ([deploying with Ansible](broker.md#deploying-with-ansible))
does what this paragraph says. Run the hub as its own system user (`hnx-hub`) in the broker socket's group
and list it in the broker manifest's `approval_relays` with the same `issuer`; add each person who
may approve to the manifest's `approvers` (`{issuer: sso, subject: <username>, kind: human}`).
**Caddy:** the generated site for the hub's service (the `caddy` generator, `caddy/sites.caddy`)
already puts every path and method of the hostname behind `import hnx_forward_auth` and the
front-door `header_up`; it has no path matcher, so `/approvals` and `POST /approvals/decide` are
covered with no change (a test pins this).

**The text is shown as written.** The proposal, the validator's response and every other text on the
card, and the `_html` fields of `request.json`, come from `mdsafe.literal`: every character stands
where it was written, and Markdown only styles it (the marks stay, in a quiet colour). The hub
compares the text of the HTML it built with the source; where they differ, or past 200,000
characters, it shows the source unstyled and whole. So nothing is cut or lost.

**Which text is the proposal.** The first of the params `content`, `body`, `text`, `proposal` and
`note` that holds a text, in that order, never by its length or its lines; the line *the proposal is
the parameter `content`* stands directly above it. **Who speaks.** A header, and the validator's response under its marker, count only for a request
that one of the hub's request formats reads: its `action` and its `actor` as the broker recorded
them. From anyone else they are part of the text, the agent shown is the actor, and the badge says
`no validator answer`.

**Request formats.** `request_formats` in `views.yml` names the programs of this site that file
texts for a decision. Such a program writes a header above the text: a first line of its own,
`key: value` lines (`title`, `agent`, `type`, `file`, `validator verdict`, `response marker`) and a
rule of at least 20 dashes. Under the text it may add a reviewer's answer, below a line that holds
the marker its header declared.

| key | says |
|---|---|
| `id` | a name for the format |
| `action`, `actor` | whose requests it reads; two formats never name the same pair |
| `first_line` | how the header's first line starts (at least 8 characters) |
| `own_lines` | whole lines that say nothing about the request; the card leaves them out |
| `reviewer` | who the answer is from (`reviewer`) |
| `review_line` | the line above the answer, with `{marker}` in it (`===== response {marker} =====`) |
| `applies_changes` | whether the program takes the text a person changed while approving (no) |

All of these are compared as they stand, never as patterns. A format never touches a request or its
digest. It decides how the card looks and what may be pressed there: a header that cannot be read
locks *Approve*, and `applies_changes` opens *Approve with changes*. A request that no format reads
is shown as it is, with every parameter; if its `action` is one that a format names, it still counts as
a filing (its score is the filing's, and *Approve with changes* is offered where every program of that
action takes changes), so name an action that only files texts. The list replaces the built-in format: with an empty list
no request is read so, and without the key the hub reads the format of a vault bridge
(`vault.gate`, filed by `profile:vault`).

**Every parameter is on the card.** A card with a proposal text lists under *Also part of this
request* each parameter it does not show otherwise: one line with the name and the exact value
(lists, objects, numbers, booleans and null as JSON; a text in quotes when it is empty, has blanks
at an end or could be read as a number or a word of JSON). A name is always written `parameter
<name>`, quoted as a JSON text when it holds a line break, a colon, quotes, or blanks at an end or
in a row, so it cannot pose as the page's own words. Of a header, only the filing program's own
sentences, whole and exact, and a `sha256` or `bytes` that fits the text are left out; every other
line that says something the card does not is listed. A value of more than 200 characters shows its
start and a *show all* (no script) with the whole. Hidden, control and direction characters, blanks
other than the plain space, variation selectors and private-use characters are drawn as a mark with
their code, in names, values, target, actor, title and the filter chips; a tab in a text of one
line too. Text is laid out left to right in the order it is written. A request without a proposal
text shows all params as JSON (JSON writes C0 controls as `\u....`; the others are drawn as marks).
The hub hides no value. Where the broker put its keyed stand-in for a secret argument
([broker](broker.md)), the card says `hidden by the lab: parameter <name>`.

The page then checks its own output: if a name or a value of the params is not on the card, the
card says which (*Part of this request is not shown here*), offers no Approve and no edit, and
`POST /approvals/decide` refuses an approval with `409` and that reason, filing nothing. Past 500
parameters the card says *too many parameters to show* and does the same. Denying stays possible.

**What the card also says.** A header that cannot be read (a key said twice, or no rule
that ends it) gives no verdict and no answer; the whole stands as text and the card offers *Deny*
only, and an approval, with changes or without, answers `409`.
JSON nested deeper than 32, or longer than 500,000 characters laid out, is shown compact and whole.
Python before 3.12 cannot write JSON nested near 1000 levels: that card says it is nested too
deeply to show and offers *Deny* only.
A risk badge says it is the filer's own word, and `low` is grey, not green. A text the bridge cut
says `cut: N of M bytes`. Right-to-left letters are announced: text is shown in stored order. A
combining mark with no letter before it is marked. A request that cannot be drawn gets its own card
with the type of the error and *Deny* only; the other cards stay.

**Notes, holds and calls.** Where the broker keeps records ([broker](broker.md), ADR-0044), the
page has three more blocks under the requests; without a records lane it is as before.

- *Notes waiting for your decision*: Approve or Deny, on the closed card. A completion request has
  *Complete* and lists the items it closes, with the age of each approval. A kept reason goes with
  *Deny* only. A note above your ceiling shows no text and cannot be decided, and a completion that
  lists such an item has no *Complete*. A text over 20,000 characters (2,000 once the page carries
  400,000) is cut; the card says so beside its buttons, and *Approve* and *Complete* stay dead until
  *Show all of it* has loaded the rest (without the script it opens the note's own page, `?note=`). A note that changes under an open page takes no press
  until the page is loaded again.
- *On hold*: what is held, by whom and until when, with *Release*, and the form that places a hold.
  The target is picked from the actions, the waiting requests and the approved items; the page
  says how many approved items are above your ceiling. A hold lasts until released, 2, 8 or 24
  hours, or until a time you type. Times are UTC.
- *Call everyone in*: open calls with who has answered, *End the call*, and the form that calls the
  agents in. *This is a drill* is ticked at first; a real call asks once more, without the script
  on a second page.

These go through the same door, form token and digest check as a request's decision, and the broker
judges the person. The notes count as waiting, in the page's head, the menu and Home, which says
requests and notes apart. The phone app's number counts requests only; a line on *Now* and on
*Approvals* says the notes and leads to the website, where they are decided.

### The memory page

ADR-0070 step 4c. `hnx status serve --memory-reader-socket PATH` adds `/memory`: the entries of
a memory index, read only unless picking is on (below). It needs `approvals:` in `agents.yml`. Without the option there is no
route and no menu entry. Only the approver group gets the page or its menu entry.

- **Tabs**, by URL: *Worth a look* (entries with a mark, or in more than one place), *All notes*
  (with a search and two filters that run in the browser) and *Taken out* (what
  [take-out](../modules/memory-files/docs/take-out.md) removed or sent elsewhere, with its note; never a button).
- **Where the text comes from:** when the page opens, the hub asks a reader on the socket, one line
  of JSON each way: `{"want": "all"}` (or `taken-out`, for that tab), answered by `{"ok": true, "asked_at": ..., "page": ...}` with
  `page` as [memory_page.schema.json](../schemas/status/memory_page.schema.json), or by `{"ok":
  false, "code": ..., "last": ...}` with the times and counts of the last good answer. The hub takes
  at most 5 MiB and waits at most 25 s. The reader is [the memory reader](#the-memory-reader).
- **Where the text goes:** to that page only. The hub writes it to no file, log or `status.json`.
  The access log gets the view's name. Text is drawn escaped, with unseen characters marked.
- A reader that cannot answer is a sentence on the page with the last counts, not an alarm.

**Picking** (ADR-0070 decision 14) is off by default: `--memory-pick` with the option above (role:
`status_hub_memory_pick`, with `status_hub_memory_reader` and
`status_hub_memory_reader_proposes`). Off, the page is as described above and
`POST /memory/pick` answers `405`.

- Each entry of the first two tabs gets a tick box, except one that only a deploy writes (it says so).
  A bar says how many are picked, with *Send to*, *Take out* and *Clear*. A source is offered under
  *Send to* only when the answer's `targets` name it and every picked entry stands in its `from`;
  front matter cannot be sent. The bar needs the script.
- A press makes one proposal for all picked entries (1 to 50). It changes no note: a person approves
  it on [Approvals](#the-approvals-page-broker-stage-2b) and then runs `take-out` or `send`.
- `POST /memory/pick` passes [the door](#the-closed-list-of-writes-and-their-door) with the fields
  `action`, `to`, `entries`, `seen`, `tab` and `token`; the token is bound to the person and to the time the
  page's notes were read. The hub asks the reader, `{"want": "propose", "action": ..., "to": ...,
  "entries": [...]}`, holds and forwards no text, and answers `303` back to the same tab with one
  sentence, so a reload asks nothing again. After a press that made nothing the ticks are still there
  (the browser keeps their ids for that one step). Where the reader gave no sure answer the page says to
  look on Approvals before pressing again.
- The access log gets the outcome, the action, the count and the note's name: no ids and no text.
- With picking on, the page's policy allows posting a form to the hub itself (`form-action 'self'`).

### The closed list of writes and their door

`homelabnext.status.door.WRITES` is every `POST` the hub may answer: `/approvals/decide`,
`/settings/notify`, `/item/dismiss` and `/item/undo` (with the item store on), `/item/dispatch`
(with the sender configured), `/memory/pick` (with [picking on the memory page](#the-memory-page)),
`/question/answer` (with [answers](#answering-a-question) on) and `/alert/close` (with
[closing](#close-one-alert) on). One that is not configured answers `405`, like every other `POST`; a test walks
the routes to hold that. A write passes one door, the same code for each: the host guard, the front
door and an approver group, a canonical username, the same-origin check, a form body of a bounded
length with exactly the route's fields, then its form token; one access-log line per attempt, a
stranger's refusals rate-limited. The token of a write other than a decision is bound to the route,
the thing, the occurrence the person saw and the person, under a key drawn when the hub starts (never
the Approvals key), so a form open across a restart is refused and reloaded.

### Messages by category

The views name the kinds of message and, per status source, which kind its items are:

```yaml
messages:
  change_category: alarms          # whose topic carries "somebody changed the settings"
  categories:
    alarms: {title: Alarms, level: loud}          # off, quiet or loud until a person saves another
    checks: {title: Backups and checks, level: quiet, topic: lab-checks}   # default topic: hub-checks
    cards: {title: Graphics card failures, level: loud, hub_sends: false}  # another sender rings
sources:
  metrics-alerts: {category: alarms}
  job-runs: {category: checks}
  card-temperature: {no_switch: gpu-temperature}   # dead-man, gpu-temperature or mains-power
```

With a `messages` block, `hnx status views check` refuses a registered source without an entry, an
unknown source and an unknown category (`--require-messages` also refuses a file without the block:
the role runs it when messages are on). A file without the block is valid and the hub sends nothing
by category.

`hnx status collect --messages off|shadow|on --views FILE` (role: `status_hub_messages`, default
`off`) sends for the hub's own items, on a change only: one message when an item goes `fail` or
`stale`, one when that is over; a stale source is one message and its items are held. The topic is
the category's; `quiet` is priority 2, `loud` priority 4, `off` is not sent (switched on again, what
is still wrong is sent). `shadow` appends each message as a JSON line to `--messages-shadow FILE`
(the role: `messages-shadow.jsonl` beside the state file; one line per change) and sends
nothing, so a week of it can be read beside what rings today. Over 4 MB the file is replaced by its
newest half, in whole lines, with the same owner and mode (follow it with `tail -F`); when that fails,
the run says so and goes on. It does not replace `--notify-topic`.

**What a message says** (`homelabnext.status.message_words`). The words are those of the card the
home page shows, with no second set:

* **Title**: the card's title, at most 60 characters. **Body**: the card's sentence and "Open the
  hub.", at most 180. Both are cut at a word with "...", on one line, without control or bidi marks.
* A title or sentence that holds a machine form (an item's key, a metric expression, an exit code, an
  ISO time, JSON) is left out; such a title becomes the source's title with "needs attention". In a
  message that is not private, a sentence with an address (`://`), a path, an error class or an
  `errno` is left out too, and a URL in a title is the first label of its host name. When the sentence
  is left out, or the title was cut and there is no sentence, the body gives the criterion's
  "Check: ..." (for a check) or the title in full.
* A single source that cannot be read is titled "Cannot be read now: <source>", its end "Can be read
  again: <source>": a message has no tag that would tell it from an alert. Its error text is never
  sent.
* **One message per card.** What the home page folds into one card is one message with the card's
  count. Members that join it later are one further message for the card; one that leaves says
  nothing; the last one says "Over: <title>". The hub keeps one record per item as before, each with
  the card it was told under, so a card that falls apart or folds again tells nothing twice.
  A card of sources whose categories have two topics is one message on each topic, each with the
  count and the names of that topic's sources. A source whose category moves to another topic is not
  told again, and its end goes to the topic that was told.
* **Which thing.** A title that cannot name its thing (a disk, a pool or a guest without a label in
  `words.sources.<id>.items`, in the modules `backups` and `hardware`) keeps the general title, and
  the body says it: "sda on host-a: ...". A message about a backup copy says where the copy is
  (`words.sources.<id>.place`): two sources copy the same machine.
* **A folded card's body** does not say its title again. Where the card's sentence is left out, it
  names the card's first three things ("sda, sdb, sdc on host-a and 3 more") when each has a plain
  name, else only "Open the hub.". In the modules `backups` and `hardware` a name is the one the hub
  knows (`words.sources.<id>.items`, a guest's name). Names that would not fit in the body are left
  out and counted in "and N more".
* **Nothing private.** For a card with one security member (`security`, above, also a source of an
  `*-alerts` mapping without the word) or of the category `security`, the message is made only of
  the lab's words (`words.sources.<id>` `title`, `means`, `items`), an alert's rule name, the count
  and the machine's host name. No path, file name, user or address, and no text of the reading.

A source without a `words.sources.<id>.title` is called by its id, and a security source without
`means` says less. After an update, what was already told is not told again. With `--registers` and
`--guests` (the role gives both) the collector uses the pages' names. A pass reads the hub once for
the messages, their cards and the dismissals (with the item store also once before the sources are
read), and parses the guest files once.

**Three alarms have no sender and no switch here**: the metrics server gone silent, a card over its
temperature and mains power lost. The hub never sends a source marked `no_switch`, the alerts
`Watchdog`, `GpuTemperatureCritical`, `UpsOnBattery` and `UpsLowBattery` among an alerts source's
items, or a UPS reading on battery. (`--notify-topic`, the older single topic, is unchanged and
still says "UPS on battery".)

**Settings.** With `serve --person-store FILE` (role: `status_hub_person_store`, default empty: off)
and the Approvals page configured, `/settings` shows each person their own level per category and
night hours (UTC; loud is quiet in them), and `POST /settings/notify` saves them through the door.
A topic is shared by everyone who follows it, so of the settings people saved the loudest counts. The
hub does not know who follows a topic: somebody who never saved gets what the others chose. While the
store cannot be read, the collector sends every kind loud.
A change is told in one loud message that names it, sent by the next collection (not while messages
are `off`). A category that is off for everybody is named on its section of the home page. The page
has no script and a `GET` writes nothing. The store is one SQLite file in the state directory: the
state export and restore carry it.

### Send an agent

ADR-0065 decision 6. A person asks that an agent looks at one item that is not OK. The process that
relays approvals never starts work, so a second small service does: `hnx status sender`, a user of
its own, on a Unix socket that answers the hub's user alone (`SO_PEERCRED`).

**The button** stands on every card of something that is not OK, and on that card's page, when its
source names an agent, none is on it, the person is an approver and the sender's socket is there: on
the website's home page and lists, and in the phone app under all three lanes. One press opens a
confirm step that names the agent, says that it gets no new rights for this and that a repair comes
as a request, and how many are sent an hour; a `GET` never sends. Where the source names no agent, the
card and the page say so, to a person who may send.

| The card stands for | Its page | What one press sends |
|---|---|---|
| one reading | `/hud/list?source=&item=`, `/app/reading` | one job for that reading |
| several readings (more than five of one source and state, or several that say the same sentence) | `/hud/list?card=`, `/app/group?card=`: every reading, each a way to its own page | **one** job for all of them. No button when their sources do not all name one and the same agent (the card says so), or for more than 300 |
| one source that cannot be read | `/hud/list?card=`, `/app/group?card=` | one job for the source, whose task says that the hub cannot read it and gives the error |
| several sources that cannot be read | the same, with each source | each source has its own button on that page; the card has none, because each may name another agent |

No button, though something is wrong: the sender is off or its socket is missing; the sender's ledger
or the item store cannot be read (said); an agent is on it; an agent was sent to it within the hold
time (the card says when another can be sent); a request of the agent that was sent waits for an
approval (that request is decided first); what became of the agent cannot be read.

**A second send.** When the job for this occurrence has ended and left the item with you (it needs
your hands, or the agent gave up or failed), the button says **Send an agent again**, on a reading, a
source that cannot be read and a card of several readings. The confirm step says who was sent before
and how it ended. There is no limit on how often this repeats beyond the hourly one, and each send is
for a person to press. An agent that no report was heard of for six hours reads as given up, so it can
be followed too.

**`POST /item/dispatch`** passes the door of every write ([ADR-0065](adr/0065-the-hub-gains-four-guarded-writes.md),
`homelabnext.status.door`): the fields are `token`, `item`, `occurrence`, `note` and, where the form
names them, `agent` (who the confirm step showed) and `after` (the run a second send follows), bound
into the token like the others, and the person is the
signed-in name. The hub checks `after` against its own reading at the time of the press: a different
or missing run id, or a job that has not ended, answers `changed` and sends nothing. The same form a
second time goes on to the sender, which answers `already-sent`. For a card of several readings `item` is the card's id and `occurrence` a
digest of what it holds: the hub works the card out again from its own state, and answers `changed`,
sending nothing, when the digest differs. So a browser never says what a job is about. Without
`--sender-socket` the route answers `405` like any unserved write;
with it and the socket missing it answers `405` and says that nothing was sent. A send without the
script answers `303` to the reading, the source or the card with the sender's sentence.

**What a page says afterwards** comes from the sender's ledger, which the hub reads through the
sender's group (the file is `0640`) and never writes; the hub keeps nothing of its own, and shows a
person's note nowhere. Who sent the agent is named; to that person it says "Sent by you". While the agent works the item stands under "The lab is on it". When it asks
for an approval, needs your hands, or gave up or failed, it is back under "Needs you now". After a
second send all of this, "What it found" too, speaks of the new run once confirmed. "Solved"
is said for a day, only when the source was read after the send without an error and the reading
itself is OK for the failure that agent was sent for. A ledger that cannot be read is said so on
every card that could send, also while the sender is down, and
no button is drawn. The ledger of a stopped sender is still read. When the waiting requests or the
agent reports cannot be read, or no source of reports is given, the page says so and the item is with
you. A request that is approved and not yet run keeps the item with the lab until six hours pass
without any sign of life from the run, its retries or its session. A request that names its run is
matched by that run across retries; one that names none is matched by agent and time until the last
run of the chain has ended.

**What it found** (off by default: `status_hub_agent_answers_dir`, `--agent-answers DIR`). Under that
sentence the page of the item, on the website and in the phone app, shows what the agent wrote down in
**this** run: its own summary, when it wrote it, and the rest and the run's id to unfold. The home page
does not. The hub reads one record, `agent-answers.json` (`schemas/status/agent_answers`), which the
agent's host writes and a pull can fetch; it gets no way to the agent's notes themselves
([orchestration-telemetry.md](orchestration-telemetry.md), "What a sent agent found"). An answer is
shown only when the record names the run of the sender's ledger, and only for the failure that run was
sent for: when the item has failed anew since, the page shows none. Everything else is said, never as
if nothing had been found:

| The page says | When |
|---|---|
| nothing | the agent is at work and has not answered, or it was sent for an earlier failure |
| its answer is not here yet | it has ended and the record was read before that |
| no answer was written for this run; that does not mean nothing is wrong | the run ended without a note, or was refused or cancelled before it began |
| whose answer that is cannot be said | it wrote while another run of the same agent was at work |
| it wrote an answer that cannot be read here | the note has another form, is too large, or is not of the time its file says |
| it cannot be shown, and why | the record is missing, unreadable or not of this agent, does not name the run, or its host could not read the agent's folder |
| it cannot be shown, the record has not been renewed since | the record is older than half an hour and does not name the run, or has it still at work |

An answer, and a final reason why there is none, is shown from a record of any age.

The title and the text are an agent's words: escaped, cut at 300 and 12000 characters, without a
link, with every unseen character written as its code. Nothing reads them to act. The page of a
reading that its source no longer lists says that the item is solved, without the answer.

**Request**, one JSON line. For one item exactly these four strings (at most 8192 bytes), as an
older release sends it too:

| Key | Value |
|---|---|
| `item` | the reading's key in the state file, `source/module/item`, or `source/_source` for a source that cannot be read |
| `occurrence` | `homelabnext.status.dispatch.occurrence_of`: when the item left OK, or `<item id>.<episode>` from a hub with an item store; of a source, the time of its last good read, or `never` |
| `person` | the signed-in person the hub authenticated |
| `note` | their words, at most 500 characters, may be empty |

A second send adds one string, `after`: the run id of the job that ended. A request without it is the
same, byte for byte, as before the key existed. The sender accepts `after` only when its ledger's row
for that item and occurrence (for several readings: every row) has that run id, and answers `changed`
otherwise. An older sender answers `bad-request` to the key and sends nothing; an older hub never
sends it, so update the two together to get the button to work.

For several readings it is `{items, person, note}`, `items` being `[[item, occurrence], ...]` (2 to
300). The sender checks each one as it checks a single item. A reading that is OK again, or that an
agent is already on, is left out; with none left the answer is `not-needed` or `recent`. A sender of an
older release answers `bad-request` to this form and sends nothing.

**Answer**, one JSON line: `ok`, `code`, `message` (one sentence for the page) and, when a job
exists, `agent`, `run_id`, `sent_by`, `sent_at`. `homelabnext.status.dispatch.send` does both.

| `code` | `ok` | Meaning |
|---|---|---|
| `sent`, `already-sent` | true | the job is queued; a second post answers with the first job |
| `recent` | false | the item was sent to within the hold time, under another occurrence; `sent_by`, `sent_at` and, when known, `run_id` are that job's |
| `changed`, `unknown-item`, `not-needed`, `no-agent` | false | the page is old, the item is gone or OK, or its source names no agent |
| `mixed-agents` | false | the readings do not name one and the same agent |
| `cap`, `queue-full`, `refused`, `broker-down` | false | nothing was queued |
| `sender-away` | false | the sender's socket could not be connected to: nothing left the hub |
| `unconfirmed`, `sender-down` | false | not known; trying again makes no second job |
| `unrecorded` | false | the job was given to the agent, but could not be written down; trying again makes no second job |
| `bad-request`, `not-allowed`, `state-unreadable` | false | nothing was sent |

**The job.** The agent is `words.sources.<source>.agent` of `views.yml`; a request that names another
one is answered `changed` and sends nothing.
The task holds the item's facts; everything a reading carried from outside stands inside the
untrusted-data envelope (`homelabnext.agent.envelope`), the person's note outside it, marked as
theirs. One job per item and occurrence (the idempotency key is their hash, and the sender keeps a
ledger), at most `status_hub_sender_max_per_hour` (6) an hour. An unsure send counts.

The task asks for a short answer to this one item: it says that this is not the agent's scheduled
round, and asks for the cause first (or that it was not found, and what would be needed), then what
was checked, then what to do. A fix comes as a request to approve; a step that only the person can
take is written out.

**The site's own text** (views 1.29, optional) is for what every sent agent should know, such as
which read-only checks the site offers it:

```yaml
words:
  sent_agents:
    all: |                    # every agent the sender sends, at most 600 characters
      The read-only checks you may run are listed in your notes under "checks".
    agents:                   # one agent alone, after `all`, at most 300 characters each
      host-health: Start with the free space and the last restarts of the machine.
```

It stands in the task under "From this site, for every agent it sends:", outside the envelope, as
it is the site's own. No page or app shows it, and the public status document never holds it. It may
have line breaks, and neither `<`, `>` nor a template marker; `hnx status views check` also refuses a
key under `agents` that no source names as its agent. The limits leave room in the task's 4000
characters for the longest facts: where it would not fit, the reading's own text is cut shorter
(never under 100 characters), not the site's. A card of readings from many sources holds a line per
source as well and can still be too long, which is answered `refused`.

**The job of a second send** has the hash of the same input and the run id it follows as its key, so
a repeated press or an unconfirmed send asked again makes no further job. Its task says, in the hub's
own words, that an agent was sent for this same failure before, with that run's id and how long ago,
that it ended with the item still not OK, and asks to read that finding first and not to repeat the
same steps. Nothing the earlier agent wrote goes into the task.

**The ledger** holds one row per item and occurrence: `item`, `occurrence`, `person`, `agent`, `at`,
`run_id` (null while unsure) and, where they apply, `job` (the job's key when it is not the row's),
`after` and `after_at` (the run a second send followed and when that one was sent) and `earlier`
(`[job key, time]` of the last hour's jobs whose rows later ones replaced, so that the hourly limit
still counts them). A second send keeps the earlier run id in the row until the new run is confirmed,
and then takes the place of the first. A send that is surely refused puts the earlier row back, or
clears an unconfirmed row for the same job. Rows older than 90 days are dropped at the next write.

**One job for several readings.** The task holds each source's facts once, then one line per reading
(name, state, since, summary) inside the untrusted-data envelope, as many as 4000 characters hold,
then "and N more, listed on the hub"; it asks for one common cause first, then for what has a cause of
its own. The ledger holds one row per reading, written in one step, with the same `run_id` and, as
`job`, the job's key: the hash of the sorted items and occurrences, so the same group gives the same
job. The hourly limit counts jobs, not rows. While the agent works the readings stay one card, and
when it asks, needs hands or fails that card is back under "Needs you now". Each reading's own page
says who is on it.
Where the page shows the answer (`--answers-shown`, set by the role with `status_hub_agent_answers_dir`), the
task says so and asks for a title that says in one plain sentence what is wrong, and for no person's name.

**An occurrence** starts when the item leaves OK. **With the item store** (`status_hub_item_store`,
"Dismiss and Undo") it is `<item id>.<episode>`, and a new episode begins only after three reads of
the source that worked in which the item was OK or not listed. The hub works it out, refuses a page
of an older episode itself and hands it to the sender in the request. The sender's user gets no right
on the store: it checks that the id is this item's and that the item is not OK, and takes the episode
on the hub's word (the hold time and the hourly limit still bind it). A store that cannot be read
gives no button.

**Without the store** it is the time the item left OK, which the hub keeps in the state file
(`since`); an OK spell shorter than three intervals of its source does not end it. `since` is lost
when a list-only source (one that lists only what fires) drops an item for a short time, and "OK for
three intervals" measures time, not passes, so one OK pass followed by a pause of the collector
counts as three. Turning the store on or off changes the form once: what was sent before is then
taken for an earlier occurrence.

**One open job per item.** The sender cannot see whether a job has ended. An item it sent to less
than `status_hub_sender_hold_s` (3600) ago gets no second agent, whatever its occurrence (`recent`).
Set it longer than a job of these agents takes; where your controller limits one agent's run time, take that limit.

**Coming back** (`homelabnext.status.dispatch.job_end`): from the agent
reports, one of working, has asked for an approval since then (a waiting request that names the run
or one of its retries, or, when a request names none, one of that agent while the chain runs), needs
your hands, gave up or failed; after six hours without any sign of life from the run, its retries or
its session, it is no longer working. Solved only
when the item's own reading is OK, or when a list-only source (`dispatch.lists_only`) no longer lists
it (`reading_state="gone"`).

**Install** (role `status_hub`): `status_hub_sender: true`, with `status_hub_collect` and
`status_hub_views_file`, and in the broker's manifest a caller for the sender's user whose profile
is granted `agent.job.submit` and nothing else. A grant
cannot limit parameters: to limit the agents, give the site's manifest a second, narrower action with
the same handler script (its own handler document with `agent_key` as an `enum`), grant only that, and
name it in `status_hub_sender_action`. The broker host must have the account first. With
the sender on, the hub's state directory is `2710` and `state.json` `0640` in the sender's group;
of that directory it can read that file and no other. The hub gets the flags that draw the button,
and reads the ledger in the sender's directory (`0750`). Switching it off takes the button away and
stops the unit. For the answers: the record on the agent's host first, then its `status_hub_pulls`
entry, then `status_hub_agent_answers_dir`; emptying that takes the part off the page. A state file that the hub had
to set aside as corrupt is written anew as `0600`: every request then answers `state-unreadable`
until the role is applied again.

### The memory reader

Off by default (`status_hub_memory_reader`). `hnx status memory-reader` asks one other machine for a
page of the memory entries it keeps as markdown files, and, when allowed, files one proposal about picked entries
([ADR-0070](adr/0070-memory-kept-as-markdown-files-is-read-and-tidied-by-a-person.md)). It runs as a
user of its own on a Unix socket that answers the hub's user alone (`SO_PEERCRED`); another peer gets
nothing. [The memory page](#the-memory-page) asks it.

**What it may read.** It signs in to `status_hub_memory_reader_host` as
`status_hub_memory_reader_ssh_user` with a key of its own. That key's line in `authorized_keys` there
must run one forced command with `restrict`: see
[the module's page](../modules/memory-files/docs/page.md#the-forced-command). The command decides what
is read: every entry of the sources its configuration names, with its text. A key line without the
forced command would be an ordinary sign-in, so write it as that page shows.

A request is one line, `{"want": "all"}`, `{"want": "marked"}` or `{"want": "taken-out"}`; the word
goes to the command on standard input and never onto the command line. The host key is pinned. The
answer is checked against `schemas/status/memory_page.schema.json`, at most 4 MiB, within 20 seconds,
one question at a time. A refusal is a code (`asleep`, `refused`, `bad_answer`, `busy`, `bad_request`)
with the counts and times of the last good answer. Text is held in memory only: the service has no
state directory, and its log lines are a code and a duration (for `propose` also a count of entries).
Its unit may reach that one address.

**Proposing picked entries** (ADR-0070 decision 14). Off by default
(`status_hub_memory_reader_proposes`). One more request, from the hub's user:

```json
{"want": "propose", "action": "send", "to": "notes", "entries": ["0123456789abcdef"]}
```

`action` is `take-out` or `send` (`to` only for `send`), with 1 to 50 different ids. The reader sends
the [`note` request](../modules/memory-files/docs/page.md#the-note-request) to the other machine and
checks that the answer is for exactly that action, target and set of ids. It writes the note itself
and files it with the broker action `proposal.file`. The answer is `{"ok": true, "name": ...}` (the
file in the inbox) or `{"ok": false, "code": ...}`. Filing is not approving: a person decides on
Approvals, and `take-out` or `send` is still run by hand. It can take the 20 seconds of the other
machine and then 10 of the broker.

| `code` | Meaning |
|---|---|
| `bad_request`, `busy`, `asleep`, `refused`, `bad_answer` | as above |
| `changed`, `at_source`, `not_received`, `front_matter`, `already_there`, `other` | the other machine's refusal |
| `off` | no broker is configured |
| `too_many` | 6 notes in the last hour (counted in memory) |
| `denied` | the broker said no |
| `unconfirmed` | the broker did not say (also when it is away): look at Approvals before pressing again |

With the setting on, the unit joins `status_hub_broker_clients_group` and the configuration names
`status_hub_memory_reader_broker_socket`; off again removes both. The broker's manifest (the site's
own) needs a caller for the reader's user whose profile has `proposal.file` and nothing else. The
broker host must have the account first. For example:

```yaml
callers:
  - {user: hnx-hub-memory, actor: "profile:memory-reader"}
grants:
  - {profiles: [memory-reader], actions: [proposal.file]}
```

### Dismiss and Undo

**Off by default.** `hnx status serve --item-store` and `hnx status collect --item-store` (role:
`status_hub_item_store`) turn it on; both need `--person-store FILE`, the item store is three more
tables in that file. It needs the Approvals page (its sign-in and door) and the collector. Without
the setting there is no button, both routes answer `405` and nothing is stored.

**What it does.** A signed-in approver can take a card off *their own* lists: *Dismiss* on the home
card (until it gets worse or comes back, seven days at most), or on the page of one reading (that, or
for one day). Nothing else changes: the item keeps its state and colour, other people see it as before, a
section counts "2 red, 1 dismissed", and the home page lists *Dismissed* with who, when, until what
and an *Undo*. *Undo* removes only your own. The pages work without a script.

**A dismissal ends**, and the card is back, when:

- its state gets worse (`ok` < `warn` < `fail`), or becomes `stale` or `unknown`; an item that was
  already `stale` or `unknown` when dismissed comes back when its state changes at all;
- its value moves one step further from good: a quarter of the gap between `warn` and `fail`, or a
  tenth of the only limit (no limit, or a limit of 0: state only). A check that counts what is wrong
  (it wants none) has that count as its value, with a step of 1. A value in seconds is an age, which
  grows while nothing new happens: it has no step (state and time only);
- the chosen time passes; no dismissal lasts longer than seven days;
- it is over and comes back: `ok` in three reads in a row. A source that lists only what is wrong
  has no `ok` record, so there it is three reads that worked without the item. A read that failed
  does not count, and a run of the collector without a new read is no read;
- a folded card gets a new member, or what it names is now marked `security`.

**On the start page** ([Start page](#start-page)) the form sends `why` (`known`, `fixed`,
`not-a-problem`) in place of `how`; each word stands for one of the two ends, and is written to the
access log. A form with both, or neither, is refused.

**With "Send an agent".** A dismissed item an agent is on stays off your lists until the agent asks
for an approval, needs your hands or gives up; what you had already seen when you dismissed it does
not count. The card and the item's own page then say "Back on your list:" and why. Each turn of the
agent counts once: dismissed again, the item stays away until the agent wants something new, such as
a second request. Which job of an agent filed a request is not known: while it is on two items at
once, its request brings back both. An item that reads OK does not come back for it, and neither does
one of which it is not known what became of the agent (the waiting requests, the agent reports or the
sender's ledger cannot be read); its own page says so, beside *Undo*. Of a folded card only this item
comes back; the reasons above end the whole dismissal. A reading that stood apart from a folded card
because an agent was on it is not dismissed with that card: when it is back in the card, the card
shows again until you dismiss it anew.

The pages work the end out as they are read; the collector writes it once, so a value at the edge
does not flap. One dismissal brings an item back at most once. For the ends that come from an agent
the collector reads what the page reads: `hnx status collect --sender-ledger FILE --broker-socket PATH
--agent-reports FILE` (the last is the file `serve` has as `--agents`; `--orchestration-source FILE`
where `serve` has it). The role sets the first three with `status_hub_sender` and
`status_hub_item_store`; the collector runs as the hub's user, so that is no new right: it asks the
broker which requests wait, and nothing else. What it cannot read it says once in a pass, and no
dismissal ends for it; the page goes on by its own reading, so such an item leaves the list again when
its agent works again. A store from an older release gets the new column (what the person had seen of
the agent) at the next write; an item whose agent needs you by then comes back once.

**No Dismiss** on a security alert, a request that waits for a decision, or a source that was never
connected. A source in `views.yml` says `security: true`, `false`, or a list of the alert names that
are security findings (`security: [SomeSighting]`); a source of an `*-alerts` mapping without the
word counts as security. `views check --require-security` (the role runs it when the
item store is on) refuses such a source without the word.

**Messages.** A dismissed item sends nothing while every person the hub knows of has dismissed it:
whoever saved settings and whoever holds a dismissal. A topic is shared, so one person alone cannot
silence it for them. The hub does not know who follows a topic: somebody who never saved
settings and never dismissed anything is not counted. Once it is back, what is still wrong is sent;
an agent's request may so ring twice, as the request and as the item. The older `--notify-topic`
is unchanged.

**When the store cannot be read**, every item is shown, the page says so, a write answers `503`, and
the collector's run ends with an error after collecting. The file is in the state export and restore
(with the person store), and the log of who did what is append-only.

**Retention.** A dismissal that has returned is removed 30 days later
(`status_hub_dismissal_retention_days`; `hnx status collect --dismissal-retention-days`), in the
collector's pass over the item store, once its item's occurrence is over. An open dismissal is never
removed by age. The log of who did what is kept.

### The hub's data for the phone app

`GET` routes give the signed-in pages as JSON (`homelabnext.status.app`), each with a schema
in `schemas/status` (`app_<name>.schema.json`, draft). They compute nothing of their own: every
state, word and count comes from the function the page draws from.

| Route | What it says |
|---|---|
| `/app/home.json` | the home page: sections, the three lanes, lines, running work, pins with their trend, how many requests wait, who asks, and which wide pages of the website this hub has |
| `/app/reading.json?source=&item=` | the page of one reading: its facts, what to do, the runbook and the way on; `send` when an agent can be or was sent to it (also on the items of `home.json`, where a card of several readings or of sources that cannot be read also lists them as `members`, and `send_why` says why there is no button); `found` when there is something to say of what that agent found |
| `/app/requests.json` | the requests on the Approvals page, without their text, with what a card needs to decide one (the form token for an approver, what cannot be shown); `notes` counts the waiting notes, not listed; `unread` counts the rows of the broker's answer that cannot be read, which `waiting` counts too; each request with `broker`, the card's [score line](#the-approvals-page-broker-stage-2b) and reasons, `score` null with the sentence in `said` when there is none, and `risk` as the board rates it |
| `/app/request.json?request=` | one waiting request in full, with its form token for `POST /approvals/decide` when this person may decide |
| `/app/brief.json` | the newest daily brief, as stored and in its page's words |
| `/app/projects.json` | the open cards of the kanban register: projects with their steps, single tasks, whose turn it is, and how old the hub's copy is; and the design decisions, with what is built; and the [questions to the owner](#questions-for-the-owner) |
| `/app/site.json` | what this hub's app is called, what to do when it cannot be reached, `features` (the parts of the app this hub has) and `api`, the version of all these answers |

- **Who.** `/app` is withheld (`403` before any work is done). The two routes about requests follow
  the Approvals page's rule instead: a viewer who may not decide gets `can_decide: false` and no
  token, and an approver outside the viewer group sees these two only.
- **Unknown is never zero.** A figure that could not be read is `null`, and a sentence beside it
  says why. With the broker silent, `home.json` is `200` with `requests: null`, and the two request
  routes are `502` like their page. Running work is counted only when every source that reports it
  was read (`running_said` says why not), and a section that repeats the number of waiting requests
  has no card count. A request that is not waiting, an unknown source and a malformed
  or doubled parameter are `404`; no answer repeats what was asked.
- **When.** `last_read` is when the hub last read the source, never when the phone asked, and there
  is no age. A few of the pages' sentences do count time ("since 13:53Z (20m ago)"): they count from
  the answer's `Date` header.
- **Parameters.** `request.json` carries the card's list as `also` (`name`, `value` as exact text,
  `is_json`, `header_lines`; empty without a proposal text, where `params_text` holds everything) and `not_shown`,
  the names the page could not show. While `not_shown` is not empty an approval is refused and
  `modified_param` is `null`; `can_decide` is still about this person's right, and denying works.
  `not_shown_why` is the card's reason, `text_param` the parameter the proposal text is, and `notes`
  the card's other lines about the request (cut by the bridge, right-to-left letters, an unreadable
  header, compact JSON, a secret the lab keeps back).
- **The unfinished work.** `projects.json` reads the copy that `/kanban` reads, and its counts and
  ages come from that page's functions. What waits for the operator is first and what is parked last;
  single tasks go by priority. `held` says whether the board has a card as `blocked` or `parked`; a parked
  one is nobody's turn on the screen. A card may carry `short`, a name for a small screen, and the
  next open step (or a card without steps) `waits_on` (`operator`, `lab`, `other`) with `waits_for`.
  Without a short name the whole title is sent; without `waits_on` it is `null`, which is not the lab's
  turn, and the screen says beside its count of what waits for the reader how many cards name nobody. A
  step that is only a text counts, as open. `can_decide` says whether the reader is the operator meant. An old copy has a sentence in
  `stale`; a register that cannot be read gives `why` and no list, never an empty one. The cards the
  board makes from the request feed are not in it.
- **The design decisions.** `decisions` is the list `adr.json` of the same copy, as `hnx registers adr` writes
  it ([registers](registers.md)), whole: the open ones first, those that wait for a yes before the others.
  **Accepted does not say built**: `open` is false only for a decision that is replaced, turned down, or
  accepted with a `build` of `built` or `not_needed`; one that nobody wrote a `build` for stays open and says so.
  A list that cannot be read, or that was delivered with an `error`, gives `decisions_why` and no list; a hub
  that is given no `adr.json` says nothing of decisions. `pages` in the file (`main`, `pull`) is where their
  pages are; without it there is no link. A project's `decisions` are the numbers (`ADR-0001`) its card names.
- **Text.** Every string is plain text, for the app to insert as text. Only a field whose name ends
  in `_html` holds HTML, made by the hub's own renderer (`homelabnext.status.mdsafe`).
- **Access log.** Polling is one line an hour per person and route; opening one request is a line
  every time, with the request's id.

### Questions for the owner

An optional sixth register file, `questions.yml` in the `--registers` folder, holds what the lab
asks its owner. The hub never writes this file. Unless it is told to take
[answers](#answering-a-question), there is no form, no text box and nothing to press, and the screens
say "Answering here comes later. For now, answer in the chat."

```yaml
questions:
  - id: Q-001
    asked: "2026-09-01"
    about: PRJ-001.2          # a card, a step, or a name in plain words
    kind: decide              # decide, tell (a fact only they know) or do (work by hand)
    ask: Which day may the share be off?
    why: The copy needs the share to stand still. Only you know the quiet day.
    facts: {Machine: files.example.com}   # the only place for a host name or an address
    holds: The copy of the data.
    options:
      - {label: Saturday, then: We copy on Saturday., hard_to_undo: false}
      - {label: Delete the old share, then: It is gone for good., hard_to_undo: true}
    pick: {option: Saturday, because: Nobody works then.}
    state: open               # open, picked_up, done, withdrawn (with answer and result)
```

A `do` question has `how`, a list of steps, instead of options. A card or step of `kanban.yml`
names its question with `question: Q-001`; `about` links them too.

- **Where.** The app's *Decide* tab lists the open questions above the requests, and the number on
  *Now* counts both (`decide`, `decide_parts` of `home.json`). A project shows its question in
  place of the next step. `/kanban` lists them too, and `/kanban?question=Q-001` is the page of
  one. `projects.json` adds `questions`, `questions_why`, `questions_unread`, `question_counts`
  and `no_question`.
- **Who.** Exactly those who may open `/kanban`. An approver who may not see the board still gets
  the requests, and nothing of the questions.
- **No question written.** An open card or step with `waits_on: operator` and no question is listed
  and says "No question is written yet". It is never counted as a question.
- **No file, no change.** Without `questions.yml` the pages and the data are as before (the app's
  tab is still called *Decide*).
- **A file that cannot be read** is said to be so (`questions_why`), never shown as an empty list,
  and the number on *Now* is then not measured. An entry that cannot be read is counted and said.
  A field the hub does not know is ignored. An option is marked *Hard to undo* unless it plainly
  says `hard_to_undo: false`.
- **Text** is shown as text, never as markup or a link.

### Answering a question

`hnx status serve --answers FILE` (role: `status_hub_answers`, off) lets an approver answer on the
website and in the app ([ADR-0072](adr/0072-the-hub-takes-an-answer-and-asks-to-close-one-alert.md)
part 1). It needs `--person-store`, `--registers` and the Approvals page. **An answer is not an
approval:** it answers its own question, calls no broker and starts nothing.

- **What can be sent.** `decide`: one option, with or without a note. `tell`: options, words or
  both. `do`: *I have done it*. Each open question also takes *I can't answer this yet*, with or
  without words. At most 1000 characters and no control character but a line break. On the website
  without a script, several options of a `tell` question are typed as their numbers (`1,3`).
- **The write.** `POST /question/answer` with `token`, `question`, `digest`, `options`, `text` and
  `mode`, through [the door](#the-closed-list-of-writes-and-their-door). The digest is of everything
  the person saw and of the answers already on record. A question that changed, or that somebody
  answered meanwhile, is `409` and nothing is written; the same answer from the same person again is
  "Already recorded". A question read only in part, finished or withdrawn takes none.
- **Hard to undo.** In the app the button is held for 0.9 s; the website shows a second page. The hub
  queues one loud message, in the same transaction as the answer and whatever a person's message
  settings say; the collector sends it. The message names the question and the option, never typed
  words; the hard options come first. The file marks the answer `not_before` ten minutes after that
  message went, and null while it has not. A channel whose TLP ceiling would withhold the message
  counts as messages not on (below).
- **Without messages on** (`off`, `shadow`, or `--notify-ceiling` below `red`) nobody would be told, so such an option cannot be
  picked: the pages show it and say to give it to the lab in the chat, the write refuses it, and a
  `decide` question whose options are all hard to undo has no form. A site whose owner has no
  messages may say that such an option is taken all the same
  (`--answers-hard-without-messages`, off by default; role `status_hub_answers_hard_without_messages`):
  the second page stays, no message is made for the answer and the ten minutes then count from the
  answer itself.
- **The record.** The table `question_answers` in the person store's file: rows are only added, and
  triggers refuse a change or a removal. A change before pick-up is a second row, and the latest is
  the answer. After pick-up only a message in words is taken. 20 rows per question and 200 per person
  in 24 hours, then `429` (`--answers-per-question`, `--answers-per-day`); an answer that is hard to
  undo and still inside its wait can be changed up to 5 times past a limit.
- **The file for the lab.** After each row, and at start, the hub writes FILE (`answers.json`, schema
  `schemas/status/answers.schema.json`, mode 0640): each open or picked-up question's latest answer,
  the numbers of earlier ones and any messages. A question that is no longer in the register is left
  out like a finished one; while the register cannot be read, none is. When the file cannot be
  written, the page says that the answer is saved but has not reached the lab, and the hub tries
  again by itself. Over 4 MiB the changed entries go first, then the oldest, and `left_out` says how
  many. Each entry has `changed`: true when the question is no longer as it was answered,
  or cannot be read. The collector makes the file anew when that differs (`hnx status collect
  --answers`), so it follows the register within a pass, and not while the collector does not run.
  Do not act on a changed answer. `checked` is renewed at least every 10 minutes by the same pass:
  a reader must not use a file whose `checked` is older than 30 minutes. With `status_hub_answers`
  off the role removes the file; the table stays. The role puts the file in `status_hub_answers_dir`, read by
  `status_hub_answers_group`: give the lab's reader that one file, for instance as a named record
  of a read-only account (`hnx-status-reader --record answers=FILE`, role `criteria_runner`).
- **Picking up.** The lab writes into `questions.yml`: `state: picked_up`, the words of the answer in
  `answer`, and the row's number in `answer_seq`; push it before acting, so that a row is acted on
  once. Later `done` with one sentence as `result`.
- **What the person sees.** *Recorded*, then *Picked up* and *Finished* when `answer_seq` names that
  answer (otherwise the page says which earlier answer was used, or that none was named or given
  here).
  After 4 hours (`--answers-late-hours`) an answer nobody picked up says so. Nothing is sent for it.
- **Copies.** The nightly copy takes the person store through SQLite while answers are on. The hub
  removes no row.

### Close one alert

`hnx status closer` (role: `status_hub_closer`, off) lets an approver close **one** security alert of
the case manager, with a reason
([ADR-0072](adr/0072-the-hub-takes-an-answer-and-asks-to-close-one-alert.md) part 2). There is no bulk
close, no silencing, no case closing and no reopening from the hub.

- **The alerts.** `hnx cases alerts-record --config FILE --out FILE [--account LOGIN [--context
  NAME,...]]`, run where `hnx cases mcp` runs and with its read-only account, writes the open alerts
  with their ids (`schemas/status/case_alerts.schema.json`). Run it every few minutes: after 15 the
  record is old. Bring the file to the hub as any named record (`hnx-status-reader --record`), and
  register a source with `mapping: {builtin: case-alerts}`, marked `security` in the views. The hub
  holds no key for it.
- **The machine and the rule.** `--context` copies the values of these names from the alert's own
  context into the record. The source says which is which, as for any other:
  `details: {host: context.seen_on, rule: context.rule_id}`. They are for the page only. The digest
  leaves them out, and they never replace the alert's id, status or severity.
- **Where the button is.** On the alert's own page and on its cards and rows in the app (press and
  hold, 0.9 s), and on `GET /hud/alert?item=<source>/<module>/<id>`, a confirm page. Only for a
  person who may decide on the Approvals page. An alert in a case has no button. With
  `serve --close-ledger FILE`, an alert the closer's ledger records as closed is shown as closed
  just now without the button or form (`?said=closed` says so only when the ledger has that close),
  and after a `changed`, `already-closed` or `in-case` refusal the confirm page offers no form until
  the list is read again.
- **The reasons.** *Harmless* (resolution *Legitimate*), *Our own test* and *Repaired* (both *True
  Positive Without Impact*), with a note of at most 500 characters. The note is in the case manager
  and, as a parameter of the action, in the broker's audit record: write no password there.
- **The way.** `POST /alert/close` (`token`, `item`, `occurrence`, `reason`, `note`), through the
  door, to the closer on a socket only the hub's user is answered on. It takes the alert's id from
  the hub's own state, never from the form, and asks the broker for `alert.close`
  ([Closing one alert](broker.md#closing-one-alert)). At most 30 an hour
  (`status_hub_closer_max_per_hour`).
- **Messages.** Each close sends one loud message that names the alert by id, severity, reason and
  person; never its title or the note. A hub whose messages are not on still closes, and marks the
  message told only once a pass with messages on has sent it.
- **No clear answer.** The page says it is not known whether the alert was closed, and the message
  says "may have been closed". Look in the case manager.
- **Reopening** is done in the case manager. Closing silences nothing: the same finding tomorrow is a
  new alert.
- **Switching off.** `status_hub_closer: false` stops the service: no button, and the write answers
  `405`. For good, also remove the broker's grant and disable the closing account.
- **The daily check.** `hnx status close-check --record FILE --audit DIR [--ledger FILE]` reads the
  record made with `--account <the closing account's login>` and the broker's audit directory, on a
  host where one user may read both. Exit 1: a change of that account in the last 7 days (counted
  back from the record's `generated_at`) has no `alert.close`,
  so somebody else may hold its key; or not one `alert.close` that ended well has its change, so
  the wrong account is watched or nothing was closed. One without a change beside others that have
  theirs is named and not red: the handler refused that press (the alert had changed, say), and
  the audit does not keep what a handler answered. With `--ledger` (the closer's ledger, read only),
  a run explains a change only when the ledger has a matching `closed`, `unsure` or `asking` row for
  that alert; an unreadable or missing ledger is exit 100 unless no `alert.close` ran yet and the
  file does not exist yet.
  Exit 100: it could not be measured.

### The phone app

`/app` is the hub for a phone: a page that holds no data, one script and one style sheet
(`homelabnext/status/static/app/`, served by `homelabnext.status.appshell`), which draw the answers
above. A hub serves it when it serves those (`hnx status serve` with a front door). What it changes:
a person's decision on a request, [sent as the website's own form](#deciding-in-the-app), and, on a
hub that takes them, an [answer to a question](#answering-a-question).

| Address | View |
|---|---|
| `/app` | Now: how many requests wait, then the home page's three lanes |
| `/app/requests`, `/app/requests?request=` | *Decide*: the open [questions](#questions-for-the-owner) and the requests with their buttons, each under its own heading; and one request in full, with its decision and a link to it on `/approvals` |
| `/app/lab` | pins, lines, running jobs, every section, and when each source was last read |
| `/app/reading?source=&item=` | one reading: what to do, its facts, runbook and trend |
| `/app/group?card=` | what a card of several readings, or of sources that cannot be read, stands for, with [Send an agent](#send-an-agent) |
| `/app/projects`, `/app/projects?project=`, `/app/projects?decision=` | the unfinished work by whose turn it is, one project with its steps, one design decision with what is built |
| `/app/projects?question=` | one question to the owner, with the form for an [answer](#answering-a-question) where the hub takes them |
| `/app/more`, `/app/brief` | the website's wide pages and who is signed in; the daily brief |
| `/app/hubs` | this hub's name, its address and who is signed in, with a code another phone's camera can read: the address of the app and, if it fits, the hub's name (`#v=1&name=`), nothing of a sign-in |

- **Whose hub it is.** The code names no lab. `app` in `views.yml` gives `name`, `short_name` (under
  the icon) and `reach_hint` (what to do when the phone cannot reach the hub); each has a neutral word
  when it is left out, and a wrong one stops the hub at start with the key. The hub writes them into
  the app's page, because the phone needs them before and without an answer, together with the parts it
  has: a hub without the Approvals page, the daily brief or the registers gets an app without that part, and an
  old link to it finds no such page. Another name is
  another page, so the phone loads it like a new version. A refusal (`403`) does not say whose hub it is.
- **Left out on purpose.** The home page's Control plane cards are not in `home.json` and so not in
  the app: they are on the website, which *More* links.
- **Who.** All of `/app` is withheld (`403` without the front door), the files too.
- **How old.** It asks every 30 seconds while it is on the screen, at once on return, never while
  hidden. A view says when the hub last read its source; *Now* and *Lab* have many sources and name
  the newest reading, and *Lab* lists every source's own. An answer older than a minute gets a line
  that says so and takes the count off the tab; the page's title never holds a count.
- **No answer is not a figure.** Each has a screen of its own, without old figures: signed out
  (`401`, or a redirect to the sign-in), not allowed (`403`), an answer that is not the hub's, and
  the lab out of reach. Signing in returns to the same address. After a lost round the view comes
  back where its reader was, with the new answer.
- **A request.** The card's notes stand above the text.  The text stands there as written, as on
  the card, followed by every parameter under *Also part of this request*, never folded.  Title,
  agent, kind, action, target and actor mark a tab and every hidden character, as the card does.  A
  row of the broker's answer that cannot be read is not listed; the list says how many there are and
  sends the reader to the Approvals page.  The file, the text id
  and, for a proposal (`vault.gate`), the action and target are behind *Technical text*; for a
  program's request action and target are what is asked for, and stay in sight.  The grounding badge
  is green when all was found, plain when there was nothing to check, and else amber.
- **Text.** Every value goes in as text; only a field ending in `_html` becomes elements, through a
  fixed list of them. The policy of `/app` allows the hub's own files and nothing inline.
- **What the phone keeps.** The service worker (`/app/sw.js`) keeps the page, the script, the style
  sheet and one icon, each checked against its hash, under a name made from their content: a new
  release is there at the next start. It never answers or keeps a request for data, and if the
  phone's storage fails the app opens from the hub. `localStorage` holds the ids of the readings a
  person pinned, and nothing the hub said. `sessionStorage` holds what a person typed for a
  decision, for the trip to the sign-in only ([below](#deciding-in-the-app)).
- **Taking the app back.** The app has no switch of its own: a hub serves it with its data, whenever
  it has the signed-in home page (`hud:`). A phone keeps an installed service worker until the hub
  gives it another, so a hub without the app answers `/app/sw.js` with one that removes itself and
  the app's stores (`sw-gone.js`): a phone that opens the app gives it up by itself, about a second
  later, and then finds a page that links the website. **After going back to a release from before
  the app, a phone keeps the old version until somebody presses *Load the new app* on it**: such a
  hub answers `/app/sw.js` with `404`, and a browser then keeps the worker it has. The old version
  shows no figures there, only *This hub has no phone app* with that button and a link to the
  website. So take the app back with a release that has `sw-gone.js`, where there is a choice.

#### Deciding in the app

The app posts the closed form of the Approvals page to `POST /approvals/decide`. The hub judges it
as it judges the website's: front door, approver group, origin, form token, digest and the broker.
The app is only stricter.

- **From the request or its card.** A waiting request's card in the list has *Deny* and *Hold to
  approve* too, for every risk, and *Read all of it* when the request holds more than the card
  shows; Edit is on the request's own view, and nothing in an address decides anything. The card
  takes the form token, what cannot be shown and why from `/app/requests.json`; with a part that
  cannot be shown it has *Deny* and the reason only. The list is what is read again within a minute,
  and it is the list's digest that is posted. A finger or a button that moves more than 10 px, or a
  scroll that starts on the button, approves nothing. After a press the card keeps its place and
  says what was recorded until a later answer of the hub no longer has the request; what was
  decided stays decided on every view until a list read after it still has the request waiting.
  Every card names the action and the target in a line of the hub's own, "no target" for none. A
  changed text waits three seconds on its card; the wait does not run while a filter hides the
  card, but it does while the card is only scrolled out of sight.
- **Approve is press and hold, 0.9 s.** A tap does nothing. With a keyboard or a screen reader:
  press twice within 5 seconds. A finger that leaves the button, a second finger, the phone locking
  or the app losing focus cancels the hold.  For 3 s after the text on the screen changed there is
  no hold. Only time in which that text is on the screen counts, without a break: after the app was
  out of sight, behind a screen without an answer, left, or switched to or from the box to edit in,
  the 3 s start anew, and who reopens the request finds the notice again. What one person read does
  not count for another who signs in under an open request.
- **From the top, whatever the risk.** Approve and Deny stand at the bottom of the screen from the
  moment a request opens, and nobody has to scroll for them. The line above them says what is about to
  be approved: the risk in words ("High risk.", "Risk not rated."), whose word a medium or lower one is
  when the broker did not judge it, and "There is more text below." until the end of the text has been
  on the screen (under a box to edit in: when other texts are approved with it). It locks nothing; a
  screen reader says it with the button.
- **The exact text.** Under the rendered text stands the proposal's own, and every further text,
  folded.  The app compares the two character for character (a mark of a hidden character standing
  for that character); where they differ it stands open and Approve waits, for every risk, until its
  end has been on the screen. The hub's own rendering leaves nothing out, so this is the one case that
  still asks for a scroll, and a rare one.
- **What the card refuses.** While the card cannot show part of a request, the app offers no
  Approve and no edit, in no state and from no kept draft, and says why in the card's words; Deny
  stays.
- **Hidden characters** are drawn as the card draws them, as marks with their code; what is edited
  and posted keeps them.
- **Deny** asks for a reason (optional, 500 characters), then a second button, which takes no press
  for the first 0.6 s: two quick taps file nothing. While no box for a reason can be opened (below),
  *Deny without a reason* stands there instead: a denial needs no name. **Edit** puts the proposal
  text in a box, with the card's notes, every other parameter and every further text below it, and
  is approved with the same hold; an exact text that has to be read first is read on the request's own
  view.
- **What is sent is what stands there.** A box that does not show what would be sent sends nothing.
  While a reason or a changed text goes out there is no box and no button: the text stands there
  read-only, unless it is in doubt who is there, and while the person is on that request it is
  compared once more just before it is posted.
- **Nothing was sent.** A line with the request's title says so: on that request's view, and on
  every other view with a link to it; a signed-out or refused screen stands alone.  It goes when it
  was on a view for 3 s and the person leaves that view, or when the person presses Deny, Edit, Go
  back or sends again there.  The box holds the text again, unless somebody else is signed in.
- **Under whose name.** At the box for a reason and at the edit box the screen says who is signed
  in.  Where `home.json` names nobody, a reason already in the box stays unsent and *Deny without a
  reason* is offered beside the button; it says so.
- **A fresh copy.** A text that can be decided is read again once it is a minute old and on return
  to the app (so an open request is a line in the access log each minute). A changed text is shown
  with what changed, and says that nothing was approved or denied.  In those lines blanks stand, and
  a line that ends in one is in quotes.
- **Sent once.** The app queues nothing and sends nothing again, the service worker never sees the
  request, and one request has at most one decision under way. A browser may repeat a POST by
  itself when the connection closes without an answer; the hub files it once.  A refusal is said
  with its reason, also one in plain text from before the request was judged.
- **What happened is read, not guessed.** After every answer, and after none, the app reads the
  request and its recorded decision and says that.  With a decision on record it says nothing of
  what this press did, except for a request somebody had approved otherwise.  If it cannot read:
  "We don't know if it arrived", or after the hub's yes "Your decision is recorded", also on the
  signed-out, not-allowed and out-of-reach screens.
- **Signed out.** A typed reason or edited text is kept in `sessionStorage` under the request's id
  and digest, with the name of the person, until that person is back.  Anybody else's is dropped.
  It goes with a decision or another digest, from the tab's store too.  What was typed before
  `home.json` had named anybody cannot be kept, and the screen says that it will be gone, or was
  dropped.
- **Who is here now.** After the app was out of sight or signed out, and while the tab's store holds
  a draft, no box opens until `home.json` has named the person.  A reason or a changed text is sent
  only if the person was named at the press and `home.json` names the same one again; an answer
  without a name, or one asked for before the app was out of sight, sends nothing.
- **A viewer** who may not decide gets no button and no token, and is told why.

The tests run the script in jsdom (`tests/status/test_app_script.py`, the decisions in
`tests/status/test_app_decide.py`, `test_app_card.py` and `test_app_review.py`, with
`HNX_JSDOM_DIR`) and in
a browser (`tests/browser/test_app_browser.py`, in named steps, which `pytest -s` shows;
`HNX_APP_SHOTS=DIR` saves a picture of every view).

## 7. Product collectors (stage 2)

Each product is either a **kind** with its own collector (`homelabnext.status.products`: several
requests, product-specific options) or a **built-in mapping** over `poll-http-json` (one request
says it all). Every one goes through the same path as stage 1: the target by registry name, the
credential by secret name, a bounded read, its own timeout (`timeout_s` bounds the whole poll,
every request of it), staleness from expiry, and a response it cannot read is the source's error,
never an `ok`. The response shapes were checked against each product's source and, where it fits
the lab, against the running product; the tests (`tests/status/test_status_products.py`) replay
them from `tests/status/fixtures/`.

| Product | How | Verified against | Where it runs in CI |
|---|---|---|---|
| Prometheus | kind `poll-prometheus` | `web/api/v1/api.go` (`QueryData`, `Alert`) and `json_codec.go`, unchanged from 2.54.1 to 3.15.1 (the lab's); a real 2.54.1 | fixtures (recorded) + lab-in-a-box nightly |
| Uptime Kuma | kind `poll-uptime-kuma` | `server/routers/status-page-router.js`, `model/{status_page,group,monitor,heartbeat,incident}.js` (1.23 and 2.5); a real 1.23.16 and 2.5.6 | fixtures (recorded) + lab-in-a-box nightly |
| StackStorm | kind `poll-stackstorm` | `st2common/openapi.yaml` (`/api/v1/executions`), `ActionExecutionAPI`, `constants/action.py` | fixtures only: it needs MongoDB, RabbitMQ and a dozen st2 services, far over the 4 GB lab's remaining 256 MB |
| Apache NiFi | kind `poll-nifi` | `FlowResource` (`/flow/status`, `/flow/bulletin-board`), `ControllerStatusDTO`, `BulletinBoardEntity`, `BulletinEntity`/`BulletinDTO` | fixtures only: its default JVM heap alone is 1 GB (`bootstrap.conf`), four times what the 4 GB lab has left |
| LLM orchestrator | builtin `orchestrator-queue` | `internal/api/server.go` (routes), `orchestrator/internal/store` `QueueSummary` | fixtures only (the maintainer's own service, not in the lab) |
| Agentmetry | builtin `agentmetry-audit` | `apps/orchestrator/api/routes/audit.py` (`/audit/status`), `core/auth.py` (`X-API-Key`) | fixtures only |

### Prometheus (`poll-prometheus`)

```yaml
- id: metrics-targets
  kind: poll-prometheus
  target: {path: /api/v1/query}
  interval_s: 60
  timeout_s: 10
  mapping:
    query: up                      # an instant vector or a scalar; matrix results are refused
    item: job                      # the label that names an item (default: the metric name)
    thresholds: {fail: 0, direction: below}   # warn/fail at or above (below: at or below)
    empty: fail                    # optional: an empty result is one item in this state
  what: Whether each scrape job's targets answer.
- id: metrics-alerts
  kind: poll-prometheus
  target: {path: /api/v1/alerts}
  interval_s: 60
  timeout_s: 10
  mapping: {builtin: prometheus-alerts, item: instance}
  what: Every firing alert, fail or warn by its severity label.
```

A **query** is sent URL-encoded as `?query=`; each series is an item named by `mapping.item`
(series that share a name are told apart by a stable digest of their labels), its value judged by
`thresholds` (required: a number alone is never read as healthy; NaN and native histograms read
`unknown`). A raw address in the query (`instance="..."`) is refused like anywhere else in a
source. An error document (`"status": "error"`) or a non-2xx answer is the source's error.
**`prometheus-alerts`** lists only **firing** alerts: pending ones (inside their `for:`) and
resolved ones are not reported, so a resolved alert's item disappears. The `severity` label picks
the state: `critical`, `error`, `page`, `high` fail; `warning`, `warn`, `medium`, `low`, `info`
warn; `none` (the always-firing-by-design convention of Watchdog and InfoInhibitor) ok; a missing
or any other severity fails (unmapped is never healthy). `states` overrides or extends that table
(`{ticket: warn}`); `item: <label>` appends that label's value to the alert name.

### Uptime Kuma (`poll-uptime-kuma`)

```yaml
- id: uptime-monitors
  kind: poll-uptime-kuma
  target: {path: /api/status-page/lab}   # the status page's slug
  interval_s: 60
  timeout_s: 10
  what: Every monitor on the public status page.
```

It reads the **public status page** API, which needs no login and no API key:
`GET /api/status-page/<slug>` (the monitors of the page's public groups) and
`GET /api/status-page/heartbeat/<slug>` (each monitor's last heartbeats and its 24-hour uptime).
Each monitor is an item named after it, from its newest heartbeat: up `ok`, down `fail`, pending
`warn`, maintenance `unknown`, no heartbeat yet `unknown`; the summary carries the 24-hour uptime,
the ping and the heartbeat's age. Each pinned incident is one more item (`danger` fail, any other
style warn) named `incident-<id>` after Kuma's incident id, from 1.x's single `incident` and 2.x's
`incidents` list alike, so an incident keeps its item while others come and go and across the
upgrade (`incident` only for one without an id). A monitor and an incident of the same item name
are both kept, each suffixed with a digest of its labels, as are two monitors of one name. `states`
overrides the four words (`{maintenance: ok}`). Publish only the monitors the hub should see on
that page. Two things from the product itself: Kuma caches these answers (the page 5 minutes, the
heartbeats 1 minute), so a reading can be that old; and an unknown slug is a 404 in Kuma 2.x
(`Status Page Not Found`) but no answer at all in 1.23, where it reads as a timeout.

### StackStorm (`poll-stackstorm`)

```yaml
- id: automation-executions
  kind: poll-stackstorm
  target: {path: /api/v1/executions}     # behind st2web's nginx; st2api itself serves /v1/executions
  interval_s: 120
  timeout_s: 15
  auth: {secret: "secret:stackstorm/status-token", header: St2-Api-Key}
  mapping: {window_s: 3600, limit: 100}
  what: Actions with failed or timed-out executions in the last hour, and the running ones.
```

Two requests, each with the API key: `?limit=<limit>&sort_desc=true&timestamp_gt=<now -
window_s>&exclude_attributes=result,trigger_instance` (the newest executions in the window,
without their potentially large results) and `?status=running&limit=100`. Every action
(`action.ref`) with an execution that is `failed`, `timeout` or `abandoned` in the window is a
`fail` item ("1 failed, 1 timeout in the last 1h 0m; latest ..."); `executions` counts what the
window held and `running` is live work. A canceled execution is an operator's choice and is not
reported; `states` changes that (`{canceled: warn}`, keys are StackStorm's execution statuses).
`limit` is at most 100, StackStorm's `api.max_page_size` for a non-admin key; a summary says when
the window held more than one page. Use a read-only API key (an RBAC role with
`action_execution_list`/`action_execution_view` only).

**Shadow evidence** (`builtin: automation-shadow`, service schema 2.14): the same kind and key,
another question: what has each rule done in shadow? ([stackstorm](stackstorm.md), "Shadow, then
live".)

```yaml
- id: stackstorm-shadow
  kind: poll-stackstorm
  target: {path: /api/v1/executions}
  interval_s: 900
  timeout_s: 30
  auth: {secret: "secret:stackstorm/status-token", header: St2-Api-Key}
  mapping: {builtin: automation-shadow, window_s: 604800, limit: 100}
```

It pages `?action=homelabnext.step&limit=<limit>&offset=..&sort_desc=true&timestamp_gt=<now -
window_s>&include_attributes=id,action,status,start_timestamp,parameters,result` (at most 50
pages; a summary says when it stopped there) and makes one item per pack, `shadow:<pack>` (the pack
of rule `on_<pack>`): `would-act` counts the step runs that recorded the broker request they would
have made (`result: shadow`, the item's value), `quiet` the ones whose `when` did not hold
(`skipped`), `failed` the failed, timed-out or abandoned ones, `other` a live result or a refusal;
with the first and latest record in the window, plus `last failure TIME` when any run failed. An
item is `warn` while a failure is current: the newest finished run of the rule failed, a failure is
newer than a day, or more than 5 of 100 finished runs in the window failed; otherwise it is `ok`,
still counts the failures and names the last one. A running or canceled step is evidence neither
way.
`shadow` totals the would-act records. The window defaults to 7 days, the shadow window `st2-live`
asks for; a rule with no record in it has no item. `states` is not taken.

### Apache NiFi (`poll-nifi`)

```yaml
- id: dataflow-status
  kind: poll-nifi
  target: {path: /nifi-api/flow/status}
  interval_s: 60
  timeout_s: 10
  auth: {secret: "secret:nifi/status-token"}   # optional: Authorization: Bearer <token>
  mapping:
    thresholds: {warn: 10000, fail: 100000}  # on queued flowfiles; absent: the queue is only live work
  what: Queued flowfiles, invalid and stopped components, and error bulletins.
```

`GET /nifi-api/flow/status` gives `queued` (flowfiles, live work, judged by `thresholds`),
`running` (components and active threads, live work), and the counts `invalid` (`fail` when
non-zero), `stopped` (`warn`), `disabled` (`ok`, a deliberate state) and `sync-failure`
(versioned groups that failed to sync, `warn`; absent without registry clients).
`GET /nifi-api/flow/bulletin-board?limit=100` adds one item per component (`bulletin:<source
name>`) with ERROR (`fail`) or WARNING (`warn`) bulletins and its latest message; INFO and DEBUG
are not attention, and a bulletin the credential may not read is only counted (`bulletins`).
NiFi keeps bulletins for five minutes, so a component's bulletin item disappears once it stops
reporting. `states` overrides the item states (`invalid`, `stopped`, `disabled`, `sync-failure`)
and the bulletin levels (`error`, `warning`). The token is any bearer token NiFi accepts (for
example one issued to a read-only user with the "view the user interface" policy).

### The LLM orchestrator (`orchestrator-queue`)

The maintainer's Go controller exposes no health or metrics endpoint; its status is
`GET /admin/queue-summary` (`{"by_state": {...}, "active": [{agent_key, state, count}],
"oldest_queued_run_id", "oldest_queued_age_seconds"}`), so the example declares it with
`on_error: fail` (not answering is the reading):

```yaml
- id: orchestrator-queues
  kind: poll-http-json
  target: {path: /admin/queue-summary}
  interval_s: 60
  timeout_s: 5
  on_error: fail
  mapping: {builtin: orchestrator-queue, warn_after_s: 3600}
  what: Queued and running orchestrator jobs; the oldest queued job waiting over an hour is warn.
```

Items: `queued` (live work; `warn` when the oldest queued job has waited over `warn_after_s`),
`running` (live work, with the running count per agent) and `history` (the all-time
done/failed/cancelled totals, informational: they never reset, so they are not a window). The
controller binds loopback (`http_addr`), so poll it from its own host or through the edge.
`/admin/backend-status` returns an external probe script's output verbatim and is not mapped.

### Agentmetry (`agentmetry-audit`)

Agentmetry is already a source through its canonical JSONL trail (`agentmetry-jsonl`, section
6). Its orchestrator API also answers `GET /api/v1/audit/status`, the freshness behind its
dashboard badge, which tells whether that trail is being written at all:

```yaml
- id: agentmetry-audit
  kind: poll-http-json
  target: {path: /api/v1/audit/status}
  interval_s: 300
  timeout_s: 10
  auth: {secret: "secret:agentmetry/api-token", header: X-API-Key}   # keyless only from loopback
  mapping: {builtin: agentmetry-audit, module: agents, warn_after_s: 86400}
  what: Whether the agent dashboard's audit trail is being written.
```

`audit-trail` is `warn` when the export is disabled, has no event yet, or its last event is older
than `warn_after_s` (a silent hook failure), else `ok` with the per-source counts of the last 500
events. The export path the endpoint also returns is never shown. (`GET /api/v1/health`, no key,
is a declarative `{state: status, states: {up: ok}}` if only liveness is wanted.)

## 8. UPS power (Network UPS Tools)

The site model lists the UPSes (`power.ups`: `id`, `model`, `monitored_by`, `nut_name`, `serial`,
`mac`) and what each feeds ([power](network-model.md#power-11)); the kind `poll-nut` (registry
2.5, `homelabnext.status.nut`, standard library only) reads their live state from the NUT data
server, `upsd`, the program every NUT install runs next to the UPS's driver. Register upsd as a
`tcp` service (port 3493) and give it one source:

```yaml
ups-monitor:
  capability: ups-monitor
  impl: nut
  host: nas-1
  protocol: tcp
  port: 3493
  # ...
  status_sources:
    - id: power                    # a template: no mapping.ups
      kind: poll-nut
      interval_s: 30
      timeout_s: 5
      auth: {secret: "secret:nut/monitor-password", username: hub-monitor}   # optional
      mapping:
        tls: starttls              # the default; or none
        ca_file: config/nut/upsd-ca.pem   # under the status root; default: the system's CAs
        # ups: ups-a               # one UPS by its NUT name; absent: every UPS upsd lists
        # limits: {charge: {warn: 50, fail: 20}, runtime_s: {warn: 600, fail: 120}, load: {warn: 80, fail: 95}}
        # states: {bypass: fail}   # ups.status flag -> state, over the table below
      what: UPS state from the NUT server; on battery is warn, low battery or replace battery is fail.
```

**Generated from the site.** With `--site SITE` (`render` and `serve` default to `--guests-site`),
a `poll-nut` source without `mapping.ups` is a template: the hub replaces it with one source per
site UPS that has `monitored_by: nut` and a `nut_name`, id `<template id>-<ups id>`
(`power-ups-a`), the template's timing, credential and TLS settings and `mapping.ups:
<nut_name>`. `--site-guests DIR` (default `--guests`) adds the power inheritance: each generated
source knows the devices that UPS feeds (router, switches, edge, hypervisors) and every guest on
it, its own power or its hypervisor's. A `poll-nut` source that already names a UPS's `nut_name`
is kept and gains the same facts; two templates with UPSes left to expand are refused, as is a
generated id that is already a source. Give `collect` the same `--site` as `render`/`serve`.
[`docs/status/sources.md`](status/sources.md) lists the harbor example's generated source.

**The protocol** ([`docs/net-protocol.txt`](https://github.com/networkupstools/nut/blob/master/docs/net-protocol.txt)),
one connection per poll under `timeout_s`: `STARTTLS` (answer `OK STARTTLS`, then a TLS 1.2+
handshake with `ssl`, verifying upsd's certificate and its name), `USERNAME` and `PASSWORD` (only
with `auth`; the password is read by secret name at run time like every source's credential),
`LIST UPS` (only without `mapping.ups`), `LIST VAR <ups>` and `LOGOUT`. Elements are parsed and
quoted by NUT's parseconf rules, a reply line is capped at 4 KiB and a list at 2000 entries.
`STARTTLS` is the default: upsd without a certificate answers `ERR FEATURE-NOT-CONFIGURED`, which
is the source's error ("give upsd a certificate, or set tls: none"). With `tls: none` and a
credential, the password is **refused** to any non-loopback upsd unless the source also sets
`allow_plaintext: true`, the same rule as the HTTP clients' `allow_plaintext`. A credential
holding a control character is the source's error and is never sent (nor shown), and a reply
that is not the protocol (an `ERR` without its code, an overlong line) is the source's error. Two facts from the
real server: upsd answers `OK` to `PASSWORD` whatever it is (it checks the pair only for a command
that needs it, such as `LOGIN`; reads follow upsd's own access rules), so a wrong password is not
an error here; and anonymous reads are what most installs allow today, so `auth` is optional.

**Items** (per UPS; prefixed `<upsname>:` when the source reads every UPS):

| Item | From | State |
|---|---|---|
| `status` | `ups.status` (and `ups.alarm`) | the worst of its flags, below; no line flag (`OL`, `OB`, `OFF`, `BYPASS`) is `unknown` |
| `battery-charge` | `battery.charge` (%) | at or below `limits.charge` (default warn 50, fail the UPS's own `battery.charge.low`, else 20) |
| `battery-runtime` | `battery.runtime` (s) | at or below `limits.runtime_s` (default warn 600, fail `battery.runtime.low`, else 120) |
| `load` | `ups.load` (%) | at or above `limits.load` (default warn 80, fail 95) |

| `ups.status` flag | Meaning (NUT `docs/new-drivers.txt`) | State |
|---|---|---|
| `OL`, `CHRG`, `TRIM`, `BOOST` | on line power; charging; correcting the input voltage | ok |
| `OB`, `DISCHRG` | on battery; discharging | warn (degraded) |
| `BYPASS`, `CAL`, `HB`, `ALARM` | on bypass (no battery protection); calibrating; high battery; an alarm (`ups.alarm` says which) | warn |
| `LB`, `RB`, `OVER`, `OFF`, `FSD` | low battery; replace battery; overloaded; not powering its load; forced shutdown | fail (critical) |
| `WAIT` | upsd has not heard from the driver yet | unknown |
| anything else | a newer or vendor flag: shown, otherwise ignored (clients must accept any token) | -- |

A UPS whose driver is gone (`ERR DRIVER-NOT-CONNECTED`) or whose data is stale (`ERR
DATA-STALE`) is a `status` item `unknown`; an unknown UPS name, `ERR ACCESS-DENIED` or any other
error is the source's error. A `status` summary always starts with the raw flags (`OB DISCHRG:
on battery, discharging; 87% charge, 25m runtime, load 33%`).

**On battery is an event.** A UPS on battery is only `warn`, which does not page, but losing
mains power is exactly what someone should hear about: `hnx status collect --notify-topic T --notify-ceiling red`
also sends **"UPS on battery"** through the same state-diffed Notifier, one key per UPS
(`status-power/<source>/<ups>`): `on-battery` (warn) and `low-battery` (crit, `OB` with `LB`)
page, line power (`OL` or `BYPASS`, without `OB`) is `ok` and sends the one **"UPS back on line
power"** recovery. The state is read from the flags the mapper records beside the observation,
never re-parsed from its summary. The message lists what the UPS feeds and every guest on it, from
the power inheritance (without a site: says that it is not known). No reading is held, never a
false recovery: a source gone stale during the outage, an `unknown` status (`DATA-STALE`,
`DRIVER-NOT-CONNECTED`, `WAIT`, no `ups.status`) and a status with no line or battery flag.

**Tested against** a real upsd 2.8.1 (the Ubuntu 24.04 package, NSS build, `dummy-ups` driver,
STARTTLS with a certificate database): the replies are recorded in `tests/status/fixtures/nut/`
and replayed by a fake upsd on loopback (`tests/status/fake_upsd.py`), which also does STARTTLS
with a certificate minted by `openssl` at test time (that test is skipped without it). upsd is
not added to the lab-in-a-box: it needs a driver, and a dummy UPS proves nothing the recorded
transcripts do not.

## What needs a server

Shipping the role timers' last-run records from each host into the hub's status root (section 1,
`job-last-run`) is left to the lab: the records, their group and the hub's reader are proven
here, the copy between hosts is not. The per-module verdict files have their pull (`bundle`, above);
the same bundle reader could carry the last-run directory, which is not wired.

The checklist rows O-02 and O-07 are also measured against a real deployment: stopping a monitored
service turns its tile red within 5 minutes, and with one source blackholed the page still renders
in under 2 seconds. Stage 1 proves the mechanisms with fakes (`pytest tests/status`). The
lab-in-a-box runs **Prometheus** (scraping itself, with a warning and a critical rule that always
fire) and **Uptime Kuma** (provisioned headlessly through its own socket.io API by
`config/uptime/provision.js`: an admin user, a monitor that answers and one that cannot, the
public status page `lab`), and the nightly smoke (`smoke_checks.py`, checks `metrics` and
`uptime`) polls both through the real `poll-prometheus` and `poll-uptime-kuma` collectors and
expects exactly warn + fail alerts, the self-scrape target `ok`, and the two monitors `ok` and
`fail`. StackStorm and NiFi do not fit the lab's 4 GB budget and are tested against their
fixtures only.

### Developer follow-ups

* **Wire push-event status sources.** Nothing in tree calls `StatusHub.ingest_event`: add a
  consumer (an `hnx status` command or a bus subscriber that feeds the hub) and a publisher for
  `homelabnext.status.observed`. Until then a declared `push-event` source reads stale. The
  consumer must feed the hub from one thread, or hold a lock around the read-compare-write in
  `StatusHub.ingest` (the keep-newer guard is not atomic, and nor is the history update in
  `_put`). An ignored older event still refreshes the source's `last_ok`; consider recording an
  ignored count so a replaying publisher is visible.
* **Restate `private.identity_header` at the next `status-agents` schema version.** The frozen
  1.4 description of `identity_header` (`schemas/status/agents.schema.json`) still names
  `X-Auth-Request-User` as the value it must equal. Since ADR-0034 decision 4 was amended
  (2026-11-06) the hub reads `X-Auth-Request-Preferred-Username` and takes the old value with a
  warning only; the next schema version should say the key is ignored and name the username
  header, so the description stops telling an overlay author to set a value that is not obeyed.

**A credentialed poll over plain http: the opt-ins and the real path.**

A credentialed `poll-http-json`/product source over plain http to a non-loopback host is refused
(F15). Three ways to deal with it, best first:

1. **An https endpoint.** Point the polled capability at the edge's https name: role variable
   `status_hub_endpoints: {<capability>: https://<public hostname>:443}` (the collector's
   `HNX_ENDPOINT_<CAPABILITY>`), with the CA that signed the edge's certificate trusted by the
   collector: `status_hub_extra_ca_refs` (added to the generated bundle, hub TLS on) or
   `status_hub_collector_ca_file` (a host path used as the collector's `SSL_CERT_FILE` instead, e.g.
   the system store for a public CA).
2. **The row's own opt-in.** `mapping.allow_plaintext: true` on a source of a row the site owns
   (accepted on the builtins, the product kinds and declarative mappings).
3. **The site's opt-in for a row it cannot edit** (a module-contributed source): the hub's
   `status_hub_plaintext_sources: [<source id>, ...]`, one `hnx status collect
   --allow-plaintext-source <id>` each; an unknown id is refused.
