

https://github.com/user-attachments/assets/ee56c393-538a-4f41-921e-4280db8ac2ac

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `prometheus`: the metrics provider

A provider module ([module manifest](../../docs/modules.md), draft, ADR-0027 accepted 2026-12-08) that fills
the `metrics` slot with [Prometheus](https://prometheus.io), a pull-based time-series store with
alert rules. It is a **service, not a machine**: the guest it runs on is the site's guest file, and
the site's selection places the module's one host role (`server`) on it. Nothing in this directory
names a real host, address, VM id or secret value; those live only in the private overlay.

| | |
|---|---|
| Slot | `metrics`, provisional (no contract yet; see "The slot") |
| Adapter | the shared `homelabnext.conform.adapters.metrics:make`, a read-only client of the query, alert, rule and target endpoints |
| Product | Prometheus 3.17.0, `docker.io/prom/prometheus` pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `base`, footprint 2 vCPU, 2 GB, 40 GB |
| Role | `prometheus` (role interface v1), a wrapper of the core `compose_app` |
| Beside it | the core role `node_exporter` (control `metrics-agent`), applied to every guest |
| Requires | `cap:secrets` (the publish token, scrape credentials), `cap:notify` (the alerts) |
| Egress | none (the scrapes are in-lab; the interface and the alerts are the only traffic) |
| Public route | none; **no web login**: the interface is reached on the guest's address (see "Reaching the interface") |

## What it does

- **Scrape targets are generated from the registry, never listed by hand.** The role runs the
  metrics generator on the controller (`hnx registry generate <registry> <scratch> --only
  prometheus --node-exporter-port N [--node-exporter-exclude HOST]...`) and installs its output:
  every service row with a `metrics:` block is a scrape job (the scheme and the secret-referenced
  basic or bearer authentication of registry 2.11 included; the credential is written from the
  secret store, group-readable by the container, and removed again when the registry stops naming
  it), and every host of the registry is a host-exporter target on the one port. The lab's registry
  holds the new lab only, so no other lab's host can become a target. An appliance with no exporter
  is named in `prometheus_node_exporter_exclude`, never left to alert as down. A row whose program has no
  metrics path on this site (the row is a module's and names its default program's) is named in
  `prometheus_scrape_exclude`. Then no alert that reads the row's own metrics can fire for it: an
  up/down probe (below) is what watches it, and only with `prometheus_probes_enabled` on and a row
  that is published at the edge or declares an http health endpoint.
- **The service scrapes itself inside its own container.** The generated job for the instance's
  own row targets port 9090 on `localhost` inside the container (no round trip through the guest's address),
  with the `instance` label kept as the registry's address, so series, dashboards and alerts do not
  change. Only a plain-http row is rewritten.
- **Host metrics on every guest** are the core role `node_exporter` (below), bound to a baseline
  control the overlay attaches to every guest.
- **Retention** is `prometheus_retention_time` (default `30d`), with an optional size cap
  (`prometheus_retention_size`), both in `prometheus.yml` (`storage.tsdb.retention`: the command-line
  flag is deprecated in 3.x). Health reads the running value back.
- **A small default rule set**, rendered with the thresholds as settings:

  | Alert | Fires when | For | Severity |
  |---|---|---|---|
  | `TargetDown` | `up == 0` | 10m | critical |
  | `NoTargets` | no host target is scraped at all (the generated list is empty or was not loaded) | 10m | critical |
  | `DiskAlmostFull` | a filesystem is over 90 % used | 10m | warning |
  | `FilesystemReadOnly` | `node_filesystem_readonly == 1`, less the mount points of `prometheus_alert_readonly_ignore` (deliberate read-only mounts) | 2m | critical |
  | `MemoryPressure` | under 10 % of memory available | 10m | warning |
  | `UpsOnBattery` | `nut_ups_on_battery == 1` (a host with a UPS, control ups-protection, lost mains) | 1m | critical |
  | `UpsLowBattery` | `nut_ups_low_battery == 1` (the host is shutting down) | 0 | critical |
  | `UpsReplaceBattery` | `nut_ups_replace_battery == 1` (the UPS status carries RB: replace the battery) | 2h | warning |
  | `UpsMonitorDown` | `nut_monitor_active == 0` (no automatic shutdown on power loss) | 5m | critical |
  | `UpsUnreadable` | `nut_ups_up == 0` (driver or USB cable) | 5m | warning |
  | `UpsCheckStale` | the UPS check has written no metrics for 5 minutes | 5m | warning |
  | `HostRebootRequired` | `host_reboot_required == 1` (role `needrestart`, control `restart-required`, LL-564) | 24h | warning |
  | `RetroHuntSighting` | `hnx_retro_sightings_last_run > 0` (module `retro-hunt`: a late-known value found in old events) | 0 | warning |
  | `DecideGateFailedOpen` | a fail-open decision question let an item through unjudged in the last hour (`hnx decide ask`, `docs/decide.md`) | 0 | warning |
  | `DecideGateMostlyFallback` | over half of a question's asks of the last day (10 or more) were answered by the fallback role | 1h | warning |
  | `DecideGateNobodyAnswers` | over half of a question's asks of the last hour (3 or more) got no answer because a model erred or timed out | 0 | warning |

  A host with no UPS exposes none of the `nut_*` families, so the five UPS rules never fire there.
  A host that has not set `needrestart_reboot_metric_dir` exposes no `host_reboot_required` series,
  so `HostRebootRequired` never fires there either; ntfy is the first line that pages on the state
  change and this rule is the second line that catches the case nobody acted on it for a day.

  The rules are proved with the product's own `promtool test rules` against series that should
  and should not fire them (`tests/roles/test_prometheus_role.py`).
- **HTTP(S) up/down probes (opt-in, `prometheus_probes_enabled: true`)**: the function an uptime
  monitor serves. A **blackbox exporter** (a second container of the same compose project, pinned by
  digest, no published port) is probed through by a `probe` job. The target list is generated from
  the registry (`hnx registry generate --only prometheus --probe-targets`): every service row that
  is published at the edge (`public_hostname`) or declares an `http` health endpoint, less
  `prometheus_probe_exclude`. A routed row is probed by its **edge name** (what a user types: name,
  certificate, edge and backend), any other by the name it answers by. An edge answer of 2xx, 3xx,
  401 or 403 is up (a sign-in redirect is the edge working); a 5xx, a refused connection, a bad
  certificate or no answer inside `prometheus_probe_timeout` is down. The `ProbeDown` rule
  (`probe_success{job="probe"} == 0`, `for: 5m` = `prometheus_alert_probe_down_for`, critical) goes through the
  same state-diffed forwarder as every other alert, so a probe going red posts once, and its
  recovery posts once. Limit: a row behind the edge's forward auth answers with the sign-in redirect
  whether or not its backend is up, so for those the probe proves the name, certificate and edge;
  the row's own health check is the backend's proof.
- **The alert path reuses the one the lab's alerting controls already use**: a timer
  (`hnx-prometheus-alerts.timer`, every 60 s) runs `prometheus-alert-notify`, which asks the local
  service which alerts fire and posts to the notify service by logical id (`prometheus_notify_id`),
  with a publish token by secret reference, as the `needrestart` and `lynis` roles do: state-diffed
  (a message only when the set of firing alerts changes, naming new and resolved ones, "cleared"
  once when it empties; a failed post stays owed), no redirect followed, no proxy taken from the
  environment, the token never in an error, a critical alert posted at priority 4, `--test` at
  deploy when the channel changed (LL-567: a control deployed green whose channel could never
  deliver fails the play), and the last send's outcome recorded for `health`. No second server
  (an alert manager) is run: this is one rule set and one channel. **It also covers the case the
  service cannot cover itself**: when the service cannot be asked for
  `prometheus_unreachable_after_minutes` in a row, that is posted once, and so is its recovery.
  **The post is size-capped** (`prometheus_alert_body_max_bytes`, default 4000 bytes; the notify service answers HTTP 400 over 4096):
  over the cap the body keeps the recovery line, new FIRING (critical first), RESOLVED, then the still-firing
  summary, and ends `... and N more (see Prometheus /alerts)`.
- **Who watches the watcher.** The service cannot page about itself, and the forwarder runs on
  the same guest, so three things look from outside or at the forwarder: (1) the forwarder alerts
  once if the service cannot be asked, and on its recovery; (2) every forwarder run writes the
  shared **last-run record** (`/var/lib/homelabnext/last-run/timer%3Aprometheus%2Falerts.json`,
  role `last_run`), which the status hub's `job-last-run` mapping reads and judges for lateness from
  the calendar the record carries, so a dead timer or a dead guest is a red item on the hub, not
  silence; the unit's `ReadWritePaths` names that directory, and the role's `health` hook fails when
  the record is missing or older than five runs (the unit ignores a writer failure by design, so
  health is what makes it visible: LL-567); (3) the registry row's `health` probe (`/-/healthy`) is
  what the hub and the hypervisor-side checks poll. The overlay should ship the last-run directory
  to the hub as it does for the other role timers.
- **The outside dead-man (LL-571).** (1)-(3) all live on this guest or ask this guest, so a stopped
  metrics container, a dead timer, a dead guest or a rule file that never loaded are silent to
  them. On 2026-11-16 the container sat `Exited` for 16 hours after a power cycle and nothing paged.
  So the forwarder also posts a **heartbeat**: one minimum-priority message to the topic
  `prometheus_heartbeat_topic` (default `hnx-heartbeat-metrics`) of the notify service, at most
  every `prometheus_heartbeat_every_minutes` (5), and **only on a run that proved the whole chain**:
  the metrics service answered AND the always-firing `Watchdog` rule (`vector(1)`, severity `none`,
  never posted as an alert) is firing, i.e. rules loaded and evaluated. A timer on the notify
  service's host (module `ntfy`, `ntfy_deadman_beats`) pages once when that topic goes quiet and
  once when it returns. The heartbeat is silent on a failed post (it stays owed; the unit exits 2).
  **The receiver must not be on this guest**: the role compares the metrics row's and the notify
  row's registry `host_id` (and the endpoint's address against loopback and this guest's own
  addresses) and refuses a heartbeat whose receiver would die with it. It also **resolves the
  receiver's name as this guest does** (`getent ahosts`: DNS, aliases, CNAMEs, IPv4 and IPv6) and
  refuses when any answer is loopback or one of this guest's own addresses, or when the name does not
  resolve (`prometheus_heartbeat_allow_unresolved: true` accepts that). A failing alert post skips
  that run's heartbeat on purpose (the notify path is broken, so the watch's silence is the signal); `prometheus_heartbeat_topic: ""`
  turns the heartbeat off, and with it any outside monitor.
- **Muted alerts** ([below](#muted-alerts-planned-work)): a host, instance or service can be muted for up to an hour
  before planned work; security alerts and the `Watchdog` cannot.
- **The quiet topic** ([below](#the-quiet-topic)): good news, planned work and the alerts a site lists, without a sound.
- **Alert routes** (`prometheus_alert_routes`, default `[]`; see "Alert routes" below): additive
  per-route topics, priorities and an optional content-free webhook, beside the one alert topic.
- **A boot unit** (`prometheus_boot_unit`, default true; `compose_app_boot_unit`): a oneshot
  `hnx-compose-prometheus.service` runs `docker compose up -d` after docker at every boot, so a
  container that did not come back after a power cycle is started and a failure to start it is a
  failed unit. `remove` disables and deletes it, and so does `prometheus_boot_unit: false` (an
  existing unit is disabled and deleted, so the opt-out opts out).
- **Nothing reloads through an HTTP API.** The lifecycle API stays off (anyone who could reach the
  port could shut the server down); a changed configuration is a `SIGHUP`, sent once the service
  reports ready (a signal sent earlier kills a process that has not installed its handler).

## Alert routes

The lab runs no Alertmanager: the forwarder posts the whole firing set to one topic. An **alert
route** is the role-level equivalent of an Alertmanager receiver, and it is **additive**: the
forwarder's own post to `prometheus_notify_topic` is unchanged, and a routed alert is posted there
too. Each route is:

```yaml
prometheus_alert_routes:
  - name: gpu
    match: {label_regex: {service: "^qwen4-"}, alertname_in: [GpuLost, GpuCountDropped, GpuDriverError, GpuNotComputing, GpuTemperatureCritical, LlmProbeFailed, LlmDecodeCollapsed]}
    topic: gpu-critical
    priority: 5
    webhook_url: http://localhost/trigger  # the lab: a reverse tunnel on the guest's loopback
    webhook_auth_ref: secret:prometheus/gpu-repair-webhook-token
```

- **`name`** (required): a lowercase slug (`^[a-z][a-z0-9-]{0,31}$`). It names the route's state
  file (`<state dir>/route-<name>.json`), its token file and the webhook's event.
- **`match`** (required, not empty): an alert matches when its `alertname` is in **`alertname_in`**,
  **OR** when **every** `label_regex` entry matches that label from its start (Python `re.match`;
  a label the alert lacks is the empty string). So `label_regex` **alone matches any alertname**:
  above, `ProbeDown`/`TargetDown` (or any other rule) is routed only when its `service` label
  starts with `qwen4-`, and the listed `Gpu*`/`Llm*` rules are routed whatever their labels.
  Pending alerts and the `Watchdog` are never routed.
- **`topic`** (required, not the heartbeat topic) and **`priority`** (1-5): where and how loud. The
  forwarder's publish token posts it, so the token must be allowed on that topic; the deploy's
  `--test` (`prometheus_notify_test_on_change`) sends one test message to every route topic too.
- **`hold`** (default `false`): with `true` the route's post waits too for what `prometheus_alert_hold`
  holds back ("Held alerts" below), so a loud topic does not ring before the alert topic does. The
  webhook does not wait: it starts an agent, which should look first. The body's last line then ends
  `held back: N`, and a "cleared" message says first when a held alert still fires. An alert the
  route has already posted is never taken back.
- **State-diffed per route**: a message goes to the route's topic only when the SET the route
  matches changes, with a **stable title** (`<name> alerts firing on <lab>`; LL-208: no count in a
  title, the body ends `firing now: N, new: N, resolved: N`) at the route's priority, and once
  `<name> alerts cleared on <lab>` when it empties. A message with nothing new in it (only resolved,
  or cleared) is good news and goes at priority 2, shown without a sound (never above the route's own
  priority); the same holds for the post to `prometheus_notify_topic`, also for "the metrics service
  answers again". A message that carries something new keeps its priority, and so does one of the main post while a
  critical alert still fires (it may have risen from a warning, which the key does not show). A failed post stays owed (the
  unit exits 2) and is retried on the next run; each route keeps its own state file.
- **`webhook_url`** (optional, http or https) with **`webhook_auth_ref`** (required with it, a
  `secret:` reference) and `webhook_every_minutes` (default 30): while the route's set is not
  empty, the forwarder POSTs the webhook at most every `webhook_every_minutes`, with
  `Authorization: Bearer <token>` and the **fixed body `{"event":"<name>"}`**. **No alert text
  ever reaches the webhook**: it is meant to start an automated agent (the lab's GPU repair run),
  and a label or a summary is text whoever can write a metric chooses, so the receiver learns only
  that the route fires and reads the state itself. No redirect is followed, no proxy is used, and
  a failed call is retried on the next run (exit 2). The token is written owner-only to
  `/etc/homelabnext/prometheus-route-<name>.auth` (0600) from the store, and removed when the route
  loses its webhook. The deploy's `--test` never calls a webhook.

## Incident routes

One machine that loses a graphics card fires several rules, some for minutes and some for half an hour,
and restarting it stops its measurements. An **incident route** tells that as **one notification per host
that changes**, instead of one message per change of the alert set. It has a sender of its own
(`prometheus-incident-notify`, `hnx-prometheus-incidents.timer`, every minute), so a fault in it never
stops the forwarder. Off by default (`prometheus_incident_routes: []` installs nothing, and removes it).

```yaml
prometheus_incident_routes:
  - name: cards
    topic: gpu-critical
    match: {alertname_in: [GpuLost, GpuCountDropped, GpuDriverError], label_regex: {service: "model-[ab]$"}}
    lingers: [GpuDriverError]        # its rule fires on for half an hour after a repair
    hosts:
      - name: gpu-a
        instance_regex: "gpu-a\\.example\\.com:9100"
        service_regex: "model-a"
        self_repair: true            # the machine restarts itself after such a failure
        recovered_when:
          - hw_gpu_count{host="gpu-a"} == bool 2
          - time() - hw_collector_last_run_timestamp_seconds{host="gpu-a"} < bool 180
          - probe_success{service="model-a"}
prometheus_incident_timezone: Europe/Berlin
prometheus_incident_history: [{host: gpu-a, start: "2026-01-31T12:00:00Z"}]   # from before the log
```

| Message | When | Sound |
|---|---|---|
| `Graphics card on gpu-a: dropped out` | first sight of an alert | none (priority 2); rings (5) when `self_repair` is false or the host is unknown |
| `... still down` | not back `ring_after_seconds` (900) after the first sight, unless it rang already | rings (5), once |
| `... back` | proven back | none (priority 2) |

All messages of one incident carry the same `X-Sequence-ID`, so a phone app that knows it changes the
notification it has. `mode`: `quiet_then_ring` (the table), `at_once` (the first message rings), `quiet`
(nothing rings) or `off`. `match` works as in an alert route; an alert belongs to the first host that fits
(`instance_regex`, `service_regex` or all of `label_regex`, each over the whole value). One that fits none
is an incident of an unknown host, which rings at once. `subjects` changes the words "Graphics card".

- **"Back" needs proof.** Every `recovered_when` expression must give a sample not older than 3 minutes and
  only samples above 0 (so compare with `bool`), in two runs in a row, not before 5 minutes after the
  first sight, and no alert of the incident may still fire except the `lingers` ones. A silent host is
  down. Include the age of the host's own collector: a dead one leaves its last values standing.
  `prometheus-incident-notify --check` prints what each expression gives now and posts nothing.
- **What is posted twice, and what is not.** The forwarder leaves an alert off `prometheus_notify_topic` only
  when the incident sender has taken it (the incident's last due message was delivered) and has had a good
  run (metrics service asked, every message delivered) in the last 10 minutes. No state, a broken one, a
  sender that stopped 10 minutes ago, an alert not taken within 3 minutes, also because the topic refuses:
  the forwarder posts as if there were no route, with its hold.
  Security alerts are always posted by the forwarder too. `general_topic_too: true` posts everything in
  both places; use it until the owner has seen a message of the topic on the phone.
- **One incident is one failure.** Alerts of the host that start within 30 minutes of the first sight join it
  and are not told again. One that starts later, or returns after 30 minutes, is a new failure: a new
  incident with its own messages, also when the host was never proven back.
- **Every doubt rings:** a state file that cannot be read is put aside (`.broken`) and every host that is not
  proven fine rings; a clock that stepped back makes a waiting ring due. When the metrics service does not
  answer nothing is decided, and a ring that is due still goes out.
- **Mutes** are the forwarder's ("Muted alerts"): a muted alert opens no incident, and one whose every alert
  is muted waits. After the end it is told. (A security alert is muted here too; the forwarder posts it.)
- **The log** `<state dir>/incidents.jsonl` gets one line per ended incident (host, start, end, alert names,
  whether it rang), kept 400 days; "Third time in 7 days." counts it together with
  `prometheus_incident_history`. A message shows host and alert names only, no other label and no summary.

## Held alerts

Every firing alert is posted to `prometheus_notify_topic`, which in most labs rings a phone. A
**held alert** is kept out of that one post at first and is posted only when it still fires after a
set time. Off by default (`prometheus_alert_hold: []`).

```yaml
prometheus_alert_hold:
  - match: {label_regex: {alertname: "SystemdUnitFailed$", name: "(?!.*backup)"}}
    for_seconds: 14400
  - match: {label_regex: {alertname: "JobLastRunFailed$", unit: "(?!.*backup)"}}
    for_seconds: 14400
prometheus_alert_hold_textfile_dir: /var/lib/homelabnext-textfile  # optional, for the gauge
```

- **`match`** is `alertname_in` or `label_regex`, one of the two. Every `label_regex` entry must
  match its label from the start (`re.match`; a missing label is the empty string), so end a name
  with `$`. To leave some out of a hold, use a lookahead, as for the backup units above, on a label
  that the rule really has (a unit rule has `name`, a job rule `unit` and `exported_job`; on a
  missing label the lookahead passes and the alert is held). **The first entry that matches
  wins.**
- **The time** counts from the alert's start as the metrics service gives it, or from the
  forwarder's first sight of it, whichever is earlier. The first sight is kept in
  `<state dir>/hold-state.json`, so a restart or a reboot does not start it again. An alert that
  is missing for less than 15 minutes keeps its first sight (a restarted metrics service has its
  rules pending again for a while).
- An alert that **ends while held posts nothing**, neither firing nor resolved. One that lasts is
  posted once, with `(firing since <time>, held back until now)`, and its `RESOLVED` as usual. An
  alert already posted is never taken back. One that ends and starts again 15 minutes or more later
  is held anew, so one that flaps with such gaps, faster than its hold, is never posted.
- **Any doubt posts at once:** an entry that does not compile (nothing is held and the run exits 2),
  a hold state that cannot be read or written, a clock that stepped back, a start in the future.
- Only the post to the alert topic is held, and the post of an alert route with `hold: true`. **Every
  other route, every webhook and the alert events see the alert at once**, and the heartbeat is never
  held. Whoever should see a held alert early reads the metrics service's `/api/v1/alerts`, a route
  without `hold`, or the events.
- With `prometheus_alert_hold_textfile_dir` set to the host exporter's textfile directory on this
  guest, the gauge `hnx_alerts_held` says how many are held right now.

## Seat-only alerts

A machine failure that someone else follows up (an operator seat or agent that reads the metrics
service's `/api/v1/alerts`) need not ring a phone:

```yaml
prometheus_alert_seat_only:
  - {alertname: AgentJobFailed, agent: "nightly-.*"}   # agent is optional: a regex over that label
```

A matching alert is never posted to `prometheus_notify_topic`, neither firing nor resolved. It stays
firing in the metrics service, and alert routes, webhooks and events treat it as before. Security
alerts (the list that no mute touches) and the Watchdog are posted whatever is listed. An `agent`
regex that does not compile leaves nothing out and the run exits 2.

## The quiet topic

A phone that rings for good news and for a failed report job is soon not heard any more. With a second topic, what
needs no sound goes there, always at priority 2 at most (shown, not heard):

```yaml
prometheus_notify_quiet_topic: quiet-topic      # "" (default): none, and everything is posted as before
prometheus_alert_quiet:                         # default []: no alert is quiet by itself
  - {label_regex: {alertname: "(JobLastRunFailed|JobNotRunRecently)$", unit: "report-"}}
  - {alertname_in: [AgentJobFailed]}
```

- **What goes there:** the message about planned work; a post to `prometheus_notify_topic` that is only good news
  (resolved, cleared, the metrics service answers again); and the alerts of `prometheus_alert_quiet`, firing and
  resolved, instead of the alert topic. An entry is shaped like the `match` of a held alert: `alertname_in` or
  `label_regex`, one of the two.
- **What never does:** an alert of severity `critical`, a security alert (the list no mute touches), the `Watchdog`,
  and "the metrics service is unreachable". A quiet warning that becomes critical is posted to the alert topic on the
  next run and stays there until it ends (its one "resolved" too); so does every alert the alert topic knew before it was listed.
- **Two sets, two states:** what the quiet topic has been told is in `<state dir>/quiet-state.json`, so each topic
  hears of its own set, and a failed post is repeated on its own topic only. "Cleared" on one says how many still
  fire on the other, and how many nobody has been told of (held back, or a post that failed). Holds, mutes, seat-only alerts and incident routes come first and mean what they meant; alert
  routes, webhooks and events see every alert as before.
- **Every doubt rings.** An entry that does not compile, or that fits any alert, makes nothing quiet (the role refuses
  it, the script exits 2). A state that cannot be read or written leaves the alerts to the alert topic. So does a
  quiet topic that has taken no post for 15 minutes, for what is new; once it takes one again it says so.
- **A failed quiet post** ends the run with exit 2 but stops neither the heartbeat nor the routes nor the events.
  A run that dies in a route or the heartbeat (a state that cannot be written) has still made the quiet post.
  Good news that could not be posted stays owed, and an alert that comes back meanwhile rings again.
  `<state dir>/send-status.json` (what the health hook reads) has the outcome of the run's last post only, on whichever
  topic: a post refused earlier in the same run shows in the exit code and the journal, not there.
- The quiet topic must be a topic of its own: the role refuses the alert topic, the heartbeat topic and the topic of
  a route (an alert would be told twice there, or ring). The publish token must be allowed on it; the deploy's
  `--test` posts to it too.

## Rule files of the site

The module ships its own `rules.yml`. A site's further alerts (a job of its own that exports metrics) go in files of its own:

```yaml
prometheus_extra_rule_files:
  - /srv/site/monitoring/nightly-jobs.rules.yml   # absolute path on the controller
```

Each file is a plain Prometheus rule file (`groups:`), ends in `.yml`, and no two have the same name. The role checks each with `promtool check
rules` before it replaces anything, puts it in `config/extra-rules/` beside `rules.yml`, names it under `rule_files:` and reloads. A file taken
out of the list is removed from the host and from `rule_files:`. A file promtool refuses stops the run with the old configuration still named.
`health` expects every alert these files name to be loaded and ok. Their alerts are forwarded like any other: severity, routes, hold and mutes
apply.

## Muted alerts (planned work)

A planned stop should not page. A **mute** names one host, instance or service, a reason, who asked, and an end at most
60 minutes ahead. Set it on the metrics guest before the stop:

```bash
sudo /usr/local/libexec/homelabnext/prometheus-alert-notify --mute guest-a service:scanner --minutes 30 \
  --reason "planned stop" --who operator
sudo /usr/local/libexec/homelabnext/prometheus-alert-notify --mutes               # what is muted
sudo /usr/local/libexec/homelabnext/prometheus-alert-notify --unmute guest-a service:scanner   # before the end
```

From the deploy seat, one line that the stop can be chained to (the remote shell splits the words again, so
quote a reason with spaces twice):

```bash
ssh "ansible@$METRICS_GUEST" sudo -n /usr/local/libexec/homelabnext/prometheus-alert-notify \
  --mute guest-a service:scanner --minutes 30 --reason "'planned stop'" --who deploy-seat && ./stop-then.sh ...
```

- **A target** is one of two things, and one call takes several, each named (a planned stop needs the host and
  the service that is probed there): a host or instance, compared exactly with an alert's `host` label, its
  `instance` label or the instance without its port; or `service:<name>`, compared exactly with the `service`
  label (a probe's `ProbeDown` names no machine, only its service) and with the `backend` label of an LLM gateway's
  alerts, which name the service there. No patterns and no
  lists: empty, `*`, `service:*` and anything like `host-.*` are refused, and one refused target refuses the
  whole call. An alert that names the guest only in another label (the hypervisor's view of a guest) is not
  muted by the guest's name.
- **A muted alert is recorded and not paged.** It is listed in `<state dir>/planned-state.json` and by
  `--mutes`, announced once on the alert topic (or the [quiet topic](#the-quiet-topic)) as `planned work on <lab>` at priority 1 (the minimum), and
  counted in later messages. No post, no alert route, no webhook and no alert event carries it. With
  `prometheus_alert_hold_textfile_dir` set, `hnx_alerts_muted` counts them and
  `hnx_alert_mute_until_seconds{target}` says of each running mute when it ends, so an agent that reads the metrics
  can tell planned work from a fault. The reason and the name of who asked stay in the file.
- **After the end** an alert that still fires is posted as new, also one that was posted before the mute. A
  held alert keeps its clock: it is posted when its hold has run out, counted from its start. One that was
  posted before the mute and ends during it is posted as resolved.
- **Never muted:** the `Watchdog` (the heartbeat goes on as before) and the security alerts: `Siem*`,
  `LogPipeline*`, `NetworkSensor*` and `Security*` rules, any alert with the label `category: security` or
  `security: "true"`, any host whose `role` is `siem` or `sensor`, and any alert with a label value that
  names `wazuh`, `siem`, `suricata`, `zeek`, `velociraptor`, `auditd`, `crowdsec`, `vector`,
  `alert-intake`, `alert-webhook`, `network-sensor`, `log-pipeline`, `audit-trail`, `agent-audit` or `endpoint-forensics` (`-` or `_`). The
  rules carry no security label of their own, so this list errs towards ringing. The list is in the
  script; no setting changes it.
- **The file** is `<state dir>/mutes.json` (`{"mutes": [{"target", "reason", "who", "since", "until"}]}`, times
  as `2026-01-01T12:00:00Z`). One entry that is not valid, an end over 60 minutes after its start, a start in
  the future (over 5 seconds) or an unreadable file mutes **nothing**: the run exits 2, messages say
  `The mute file is broken`, and `hnx_alert_mute_file_ok` is 0. `--mute` then keeps the broken file as
  `mutes.json.broken` and writes a new one.
- A mute counts from the forwarder's next run (within a minute). It only stops the forwarder's posts: the
  metrics service still shows the alert, and a watcher that posts by itself is not touched.

## Alert events

Off by default. With **`prometheus_event_intake_url`** set (the events intake's POST URL, path
`/v1/events`, [events](../../docs/events.md)) the forwarder publishes one
`homelabnext.ops.alert.firing` event per **firing episode** of an alert, so that a StackStorm rule
can start a diagnosis agent ([docs/stackstorm.md](../../docs/stackstorm.md), D01). With it unset
the forwarder behaves exactly as before.

- **Names only.** The event carries `alert_ref` (`alert:<AlertName>@<instance>`, or
  `alert:<AlertName>`), the name, the instance and severity labels, and the time the episode began.
  Never a summary, a description or another label: that text is chosen by whoever can write a
  metric, and this event starts an agent. An alert whose name or instance is not in the strict
  character set (letters, digits and `_ . : - /`, no spaces) is skipped and logged once, never
  rewritten.
- **One event per episode.** The id derives from the alert's key and its start (`activeAt`), so a
  retry is a duplicate at the intake. The forwarder keeps its own state
  (`<state dir>/events-state.json`, the episodes accepted, only while they fire). A post that failed
  stays owed and is retried on the next run (exit 2); `200` and `202` are accepted, a `409` is
  recorded and not retried, any other `4xx` stays owed and is logged without the token. At most
  `prometheus_event_max_per_run` (10) events go out per run, oldest first. Events are posted last:
  a failure here never stops or delays the notify posts, the routes or the heartbeat.
- **Ignored alerts.** `prometheus_event_ignore_alertnames` (default `[AgentJobFailed,
  "EventBridge*"]`, an entry ending in `*` is a prefix) keeps the alerts about agent jobs and the
  event bridge from starting an agent, so a failed diagnosis cannot start another. A site that sets
  the list replaces the default, so it keeps both.
- **Credentials.** `prometheus_event_intake_auth_ref` (`secret:prometheus/event-intake-token`) is
  read only when the URL is set, and written owner-only to
  `/etc/homelabnext/prometheus-event-intake.auth`. The intake needs a publisher entry for it that
  allows the type and `prometheus_event_source` (default `svc:metrics`, which the pack pins). Plain
  http needs `prometheus_event_intake_allow_plain_http: true`, as the notify endpoint does.
  The deploy's `--test` posts no event.

## Indicator ingest alerts

Rule group `hnx-intel-ingest`, on the textfile gauges of module `intel-ingest` (its README, "Backlog
metrics"). A host without the job never fires them, unless the site says it expects the job.

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `IntelIngestBehind` | an event is still unread after more than two finished runs past the first full pass | 0 | warning |
| `IntelIngestFirstPassStuck` | the first full pass is not over and no event was recorded in two days | 1h | warning |
| `IntelIngestStale` | no run finished in a day, held for another; with `prometheus_alert_intel_ingest_expected: true`, also no series at all (held a day, so that a long first run does not fire it) | 1d | warning |

## The broker's risk gate

Rule group `hnx-broker-gate`, on the gauges role `broker` writes with `broker_gate_metrics_dir`
([the test actions](../../docs/broker.md#the-test-actions)). `prometheus_alert_broker_gate` says how much
of it is on: `"off"` (default) none, `wired` the first three while the gate runs in shadow, `enforcing` all
five from the day it enforces. So neither period stands red for what it is.

| Alert | Fires when | For | Severity | From |
|---|---|---|---|---|
| `BrokerGateMetricsMissing` | the gauges are older than 20 minutes, or there are none | 10m | warning | `wired` |
| `BrokerGateCanaryStale` | the last full set of test actions is older than 45 minutes, or there was none in a day | 5m | warning | `wired` |
| `BrokerGateNotWired` | a fresh set, and the gate did not score each into its band by the site's policy | 5m | critical | `wired` |
| `BrokerGateNotEnforcing` | a fresh set, and one of the answers is not the enforcing one | 5m | critical | `enforcing` |
| `BrokerGateModeNotEnforce` | the gate's last judgement was not made in mode `enforce` | 5m | critical | `enforcing` |

Switch `wired` on only once the rule that asks for the test actions is live: until then no set exists.

## Hardware alerts

A rule group `hnx-hardware`, always rendered (a host without a family never fires its rules), on the
host exporter's own temperature sensors and on the families the core role `hardware_metrics`
(control `hardware-metrics`, docs/compute-model.md) writes to the exporter's textfile directory:

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `CpuTemperatureHigh` / `Critical` | a CPU package sensor (hwmon `k10temp`, `coretemp`) over `prometheus_alert_cpu_temp_warning_celsius` (85) / `_critical_celsius` (92) | 5m / 1m | warning / critical |
| `NvmeTemperatureHigh` / `Critical` | an NVMe composite temperature over 70 / 80 C (settings) | 10m / 2m | warning / critical |
| `GpuTemperatureHigh` / `Critical` | a GPU over 85 / 92 C (settings) | 5m / 1m | warning / critical |
| `GpuPowerOverCap` | a GPU's draw (`hw:gpu_power_watts`: its reading, or the rate of its energy counter) over `prometheus_alert_gpu_power_cap_watts` (200) for the window (a spike during prefill is accepted) | 5m | warning |
| `GpuPowerCapNotApplied` | a GPU's power limit in force is over the cap (a restarted guest whose cap script did not run) | 10m | critical |
| `GpuLost` | the driver reports a card it cannot reach, or the host has more GPU PCI functions than the driver lists (fallen off the bus; a display adapter the driver never lists is left out through the host's `gpu_ignore_pci_ids`) | 2m | critical |
| `GpuCountDropped` | fewer GPUs are reachable than at any time in the last day | 5m | critical |
| `GpuDriverError` | a new driver fault report (an Xid, a wedged device) in the kernel log; clears after `prometheus_alert_board_event_window` | 0 | critical |
| `GpuNotComputing` | a host marked `expect_gpu_processes` has no process holding GPU memory: the inference server fell back to the CPU or stopped | `prometheus_alert_gpu_idle_for` (10m) | critical |
| `PoolUnhealthy` / `PoolDataErrors` / `PoolDeviceErrors` | a pool not ONLINE / files with permanent errors / device error counters over 0 (until `zpool clear`) | 1m / 0 / 0 | critical / critical / warning |
| `DiskReallocatedSectorsIncreasing` / `DiskPendingSectorsIncreasing` / `DiskOfflineUncorrectableIncreasing` / `DiskNvmeMediaErrorsIncreasing` | the SMART counter (`hw_smart_*`, hardware-metrics `smart` collector) rose within 2h: an increase, never a threshold, so a disk that is steadily bad stays quiet and one that is getting worse pages (LL-717). `prometheus_alert_disks_kept` (serial numbers of worn disks the operator keeps until they fail) leaves them out of the first of the four only | 0 | critical |
| `DiskSmartCriticalWarning` / `DiskSmartUnreadable` | an NVMe critical warning or a failed SMART overall verdict / the disk's SMART data could not be read | 0 / 30m | critical / warning |
| `PoolAlmostFull` | a pool at `prometheus_alert_pool_used_percent` (85) or more | 15m | warning |
| `BoardSensorCritical` / `Warning` | a board sensor past its critical (or non-critical) threshold, or a discrete sensor (a power supply) asserting a fault | 1m / 10m | critical / warning |
| `FanFailed` / `FanReadingLost` | a fan under its critical speed or at 0 RPM / a fan that had a reading in the last day has none | 2m / 5m | critical |
| `BoardCriticalEvent` | a new critical, non-recoverable or failure entry in the board's event log (a thermal trip), with its sensor and event; clears after the window | 0 | critical |
| `GuestDown` | a hypervisor guest set to start at boot is not running | 5m | critical |
| `ContainerCrashLooping`, `ContainerRestartingRepeatedly`, `ContainerNotRunning`, `ContainerUnhealthy` | container restarts, state and health (see Container alerts below) | | |
| `SiemAlertDeliveryStalled` | a SIEM alert has waited over 30 minutes for the case store, or delivery is not measured (see SIEM alert delivery below) | 10m / 15m | critical |
| `SiemAlertSenderStopped` / `SiemAlertSenderRefused` / `SiemAlertSenderLoss` | the SIEM module's alert sender has not read the alert stream for over 10 minutes / it holds an alert the case store refused for good / in the last day it met an unreadable line or lost its place ([wazuh](../wazuh/README.md#the-alert-sender)) | 5m / 0 / 0 | critical / critical / warning |
| `SiemIndexReader…` (six rules, off by default) | the SIEM module's index reader (see SIEM index reader alerts below) | 0 to 30m | critical / warning |
| `JobLastRunFailed`, `JobNotRunRecently`, `JobNeverRan` | a scheduled job failed, missed its next run, or never ran (see Scheduled job alerts below) | | warning |
| `AgentJobFailed` | a job the orchestration controller ran ended failed, by agent (see Dispatched job alerts below) | 0 | warning |
| `RuntimeServiceOnReplacedRelease` | a service still runs a homelab-next runtime release other than the current one (see Runtime release alerts below) | 10m | critical |
| `EventBridgeEventsQuarantined` | an event bridge refused to forward an event, which is not retried (see Runtime release alerts below) | 0 | critical |
| `HardwareMetricsStale` / `HardwareCollectorDown` | the metrics file is over 5 minutes old / a collector cannot read its source | 5m / 10m | warning |
| `GpuWatchdogCannotPage` / `GpuWatchdogStale` | the GPU watchdog's textfile (role `gpu_watchdog`) says the host cannot page (`hnx_gpu_watchdog_can_page` 0) / its last tick is over 10 minutes old | 15m / 0 | critical / warning |

All of them go through the same state-diffed forwarder as every other alert. The rules are proved
with `promtool test rules`, each firing on its series, silent on the healthy twin, and the event
rules clearing after their window (`tests/roles/test_prometheus_role.py`).

## SIEM alert delivery

The SIEM module's liveness timer exports how long its alert webhook's undelivered alerts have waited
([wazuh](../wazuh/README.md#liveness-and-the-stale-stream-alert)). `SiemAlertDeliveryStalled` (group
`hnx-siem`, critical) fires when

* `siem_alert_outbox_oldest_age_seconds > 1800` for 10 minutes. The age of the oldest **held** alert, not of
  the last delivery: a SIEM with nothing to send pages nobody;
* for 15 minutes, a guest exports the SIEM liveness metrics and no `siem_alert_outbox_files` (the writer cannot
  read the outbox, or is an older one): silence is red;
* with `prometheus_alert_siem_delivery_expected: true` (set it in every site whose SIEM forwards alerts), also
  when there is no SIEM series at all for 15 minutes.

The rules do not prove that the SIEM calls the webhook at all, and a webhook that is never run holds nothing.

## SIEM index reader alerts

`prometheus_alert_siem_index_reader: true` (default false; set it where the SIEM module runs its
[index reader](../wazuh/README.md#the-index-reader)) adds the group `hnx-siem-index-reader`:

| Alert | When | For | Severity |
|---|---|---|---|
| `SiemIndexReaderStopped` | no look at the indexer for over 10 minutes, also a reader that never came up, or no series of it at all | 5m | critical |
| `SiemIndexReaderNoNewEvent` | it looks, but has written no new line for over 15 minutes. A SIEM with no agents will fire this | 5m | critical |
| `SiemIndexReaderCountingRulesSilent` | the monitors' alerts cannot be read, so every counting rule is silent | 15m | critical |
| `SiemIndexReaderLost` | in the last day events were deleted unread, or it is not known whether they were | 0 | warning |
| `SiemIndexReaderIndexerUnanswered` | answers of the indexer keep being missing or partial | 30m | warning |
| `SiemIndexReaderOddData` | a row without its text, a repeated read, a monitor in error or a failed write, in the last hour or in a new series | 0 | warning |

`SiemIndexReaderStopped` also fires when no reader reports at all: turning the flag on says that one is expected.
With two readers, one whose file is gone while the other reports is not seen.

## Container alerts

Docker restarts a crashed container by itself, so a crash loop is invisible to a failed-unit alert
and, unless the kernel killed the process, to `HostOomKill`. The `containers` collector of the core
role `hardware_metrics` (control `hardware-metrics`: add `containers` to the guest's `collectors`;
it runs on any guest that has Docker, and exports nothing, fails nothing and pages nothing on one
that does not) writes, per container, to the host exporter's textfile directory:

| Metric | Meaning |
|---|---|
| `hw_container_restarts_total` | the runtime's `RestartCount` (counter) |
| `hw_container_running` / `_restarting` | state, 1 or 0 |
| `hw_container_oom_killed` | 1 when the kernel's OOM killer killed the last run (a JVM `OutOfMemoryError` is not this) |
| `hw_container_exit_code` | exit code of the last run |
| `hw_container_healthy` | 1 healthy, 0 unhealthy; absent without a healthcheck or while it is starting |
| `hw_container_uptime_seconds` | seconds since the last start |
| `hw_container_should_run` | 1 when the restart policy is `always` or `unless-stopped` (not `on-failure` or `no`: a one-shot job may exit and stay stopped) |

Labels: `container`, and `project` / `service` when the compose labels exist. The collector asks the
runtime for those fields only: a container's environment, command and mounts (secrets) are never
read. Rules (group `hnx-hardware`):

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `ContainerCrashLooping` | restarts rose by 3 or more in 30 minutes (a tight loop) and it has not settled: started under 5 minutes ago, unhealthy or not running, or the restarts are spread (below) | 8m | critical |
| `ContainerRestartingRepeatedly` | restarts rose by 3 or more in 3 hours (a slow loop: the 2026-12-02 Trino Metaspace loop restarted every 40 to 80 minutes and never reached 3 in 30), spread (below) | 0 | warning |
| `ContainerNotRunning` | the restart policy is `always` or `unless-stopped` (`should_run`) and it is not running | `prometheus_alert_container_down_for` (10m) | critical |
| `ContainerUnhealthy` | its healthcheck fails and it is not stopped | `prometheus_alert_container_unhealthy_for` (10m) | warning |

A burst of restarts that ended is not a loop: a service that starts before its database when the
guest restarts can be restarted eight times in 30 seconds and then run well. Restarts are **spread**
when more than 15 minutes of the window had a restart in the 10 minutes before them, which one burst
of up to 5 minutes never reaches. So a real loop with a minute between tries rings as critical about
10 minutes after it starts and a burst that ends healthy rings nothing. Two bursts far apart inside
3 hours count as spread and raise the warning.

`ContainerNotRunning` also fires for a container stopped on purpose with a keep-up policy: remove it
(`docker compose down`) or set its policy to `no`. The log pipeline's own `LogPipelineCrashLooping`
is a separate rule and is left alone. A container that is removed leaves no series and no alert.

Docker reports a container with a healthcheck as unhealthy once it has stopped, whatever it read before.
`ContainerUnhealthy` therefore leaves a stopped one out (`hw_container_running == 0`): one that should run is
`ContainerNotRunning`'s; one whose restart policy does not keep it up (`no`, `on-failure`) raises neither,
whether it was stopped or crashed. With no running series at all the rule still fires.

Both container rules skip a container that has no Compose project, and one labelled
`privilege=service` with `app=assemblyline`: AssemblyLine's scaler starts its service containers
(cape, badlist and the like) itself, outside Compose, and stops them when they are idle, so a stopped
one is normal. The scaler (`assemblyline-scaler-1`, a Compose service) still pages when it is down.
AssemblyLine's service health is judged from the scaler, not from these containers (LL-770).

**Triage** (on the host named in the alert; all read-only):

```
docker inspect -f '{{.State.OOMKilled}} exit={{.State.ExitCode}} restarts={{.RestartCount}}' <container>
docker logs --tail 300 <container> 2>&1 | grep -n 'OutOfMemoryError\|Killed\|Traceback\|FATAL'
docker inspect -f '{{json .State.Health}}' <container>      # an unhealthy container's last probes
```

`OOMKilled true`: the container's memory limit is too low for the kernel (raise `mem_limit`). Exit 0
with `OutOfMemoryError: Metaspace` in the log (what Trino did): the JVM killed itself, so the limit
is fine and the JVM's own limit (`-XX:MaxMetaspaceSize`, heap) is what to raise. Exit 137 without
`OOMKilled`: killed by something else (`docker kill`, the host's OOM). A dependency that is down
shows in the log as repeated connection errors.

## Scheduled job alerts

The `last_runs` collector of the core role `hardware_metrics` (control `hardware-metrics`: add
`last_runs` to the guest's `collectors`) exports the records role `last_run` keeps for every role
timer ([status](../../docs/status.md#scheduled-jobs-last-run-records-job-last-run-registry-26)), read
from `hardware_metrics_last_run_dir`:

| Metric | Meaning |
|---|---|
| `hw_job_last_run_timestamp_seconds` | when the last run ended; while it runs, when it started |
| `hw_job_last_run_age_seconds` | seconds since that time, as of the collector's run |
| `hw_job_last_run_running` | 1 while the job runs |
| `hw_job_last_run_ok` | 1 when systemd's `SERVICE_RESULT` is `success`, else 0 (`exit-code`, `signal`, `timeout`, `unknown`, ...); **absent while it runs** (the record then holds no result) |
| `hw_job_last_run_duration_seconds` | end minus start of a finished run |
| `hw_job_next_run_due_timestamp_seconds` | the next elapse of the timer's calendar after the run ended, plus its randomized delay |
| `hw_job_last_run_unreadable_total` | record files skipped by this run (corrupt, partial, not named after their job, over 64 KiB or past 256 records). Recounted every run: read its value, not `increase()` |

Labels are `job` (`timer:<role>/<unit>`) and `unit`; the host is the scrape's `instance`. Because
`job` is also Prometheus's own scrape label, the job id is queried as **`exported_job`**:

```
hw_job_last_run_ok{exported_job="timer:trino/lake-maintenance"}
```

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `JobLastRunFailed` | the last finished run (of the past 10 minutes of samples) did not succeed | `prometheus_alert_job_failed_for` (15m) | warning |
| `JobNotRunRecently` | the next run is past due and the metrics file is fresh | `prometheus_alert_job_overdue_for` (1h) | warning |
| `JobNeverRan` | an enabled job has no record at all and its first run was due | `prometheus_alert_job_overdue_for` (1h) | warning |

Limits, deliberately silent rather than guessed:

- **Never ran** has its own series and alert. The jobs a host should have are its enabled timers
  (`timers.target.wants`) whose service runs the writer: each one without a record is
  `hw_job_never_ran`, 0 until its first run was due (counted from the newest of enabling and
  rewriting its units) and 1 after, which fires `JobNeverRan`. A timer that was never installed or
  enabled is not seen, nor is a host without the `last_runs` collector.
- No due time (so no `JobNotRunRecently`) when the job has no installed timer file in
  `hardware_metrics_systemd_dir`, the timer's `OnCalendar` is not exactly the record's (changed since
  the last run), `systemd-analyze` cannot evaluate it, or the job is running. A run that hangs for
  ever is therefore its unit's `TimeoutStartSec` to catch.
- A rerun that takes over 10 minutes clears `JobLastRunFailed` until it ends.
- A job that several template instances share (lake-writer) has one record: the last instance's run.
- The hardware-metrics job itself is always running when it reads its record: `HardwareMetricsStale`
  covers it.
- A retired job leaves its record behind; delete the file to clear `JobLastRunFailed`.

## Dispatched job alerts

A job the orchestration controller's dispatcher starts (a module's `hnx-<id>@<job>-<lane>.service`)
is invisible to the two families above: the dispatcher resets the unit once it has read the result,
so the unit is `failed` for about a second and reads `inactive` at every scrape (`SystemdUnitFailed`
and `TimerJobNotSucceeding` average over minutes), and it is not a role timer, so it writes no
last-run record (`JobLastRunFailed`). Until this rule the only detector of such a failure was a
site's hourly lab check of the job's freshness: up to an hour late.

The controller counts the runs that ended `failed` per agent, in
`hnx_orchestrator_agent_jobs_failed_total{agent}` (its `/metrics`, scraped through the registry
row's `metrics` field):

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `AgentJobFailed` | the count for an agent rose within `prometheus_alert_agent_job_failed_window` (30m), or the series first appeared above zero | 0: the evaluation after the failure | warning |

The alert names the agent; the controller's log line for the run names the run and the reason. It
holds for the window after the last failure, so an agent that fails every hour pages once, not
hourly. `prometheus_alert_agent_job_failed_ignore` (a regular expression over the agent key) leaves
out an agent whose failures are expected. Limits: the counter restarts with the controller, so a
failure in the same scrape interval as a restart is not seen; a job that never ran is not a failure
(a freshness check names that).

## Runtime release alerts

Role `hnx_runtime` installs each release beside the running one and moves `current`. A service
started before the move keeps executing the replaced release, and once that directory is pruned it
fails at its next import while its unit reads active: an event bridge in that state dropped every
event as unprocessable. The role now restarts such services at the end of the switch and never
prunes a release a live process uses; these two rules are the detectors for a miss. Both read the
core role `hardware_metrics` (control `hardware-metrics`): add `runtime_release` to the guest's
`collectors`, and `event_bridge` with `event_bridge_stats_files` on the guest that runs a bridge.

| Metric | Meaning |
|---|---|
| `hw_runtime_release_stale_unit{unit,kind,release}` | 1 for a service with a process on a release other than the current one: `kind` `service` (long-running: it should have been restarted), `excluded` (the site told the role not to restart it), `oneshot` (a job in the middle of a run: its next run uses the current release) |
| `hw_runtime_release_stale_units{kind}` | how many, per kind, always exported (0 when none); `kind="session"` counts processes outside any system service (a login session) |
| `hw_event_bridge_quarantined_total{bridge}` | events the bridge refused to forward and will not retry, since it started |
| `hw_event_bridge_dead_lettered_total{bridge}`, `hw_event_bridge_state{bridge}`, `hw_event_bridge_stats_age_seconds{bridge}` | events given up on; the bridge's own state (0 ok, 1 warn, 2 fail); the age of its statistics file |

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `RuntimeServiceOnReplacedRelease` | `hw_runtime_release_stale_unit{kind=~"service\|excluded"} == 1` | `prometheus_alert_runtime_stale_for` (10m) | critical |
| `EventBridgeEventsQuarantined` | the quarantine count rose within `prometheus_alert_event_bridge_quarantine_window` (1h), or first appeared above zero | 0 | critical |

A oneshot mid-run and a login session never fire the first rule; a host without the runtime exports
nothing. The bridge's own `state` stays `ok` after a quarantine (poison is refused by design), which
is why the count, not the state, is the alert. Its counters restart with the bridge.

## SNMP polling (opt-in)

`prometheus_snmp_enabled: true` runs an SNMP exporter beside the service (a third container of the
compose project, pinned by digest, no published port). Every entry of `prometheus_snmp_targets`
(`{host: <registry host id>, modules: [...], watch_ports: <ifName regex>}`) is a job `snmp-<host>`:
the address is the registry host's (a host the registry lacks is refused by name), the modules are
the exporter's bundled ones (`if_mib`, `system`, ...) or the role's `nas_storage` (a storage
appliance's disk, fan and volume tables), and the community is read from the store by reference
(`prometheus_snmp_community_ref`) into a file only that container mounts. An interface whose
`ifName` matches the job's `watch_ports` is labelled `watched="1"`; only watched ports alert:
`NetworkPortDown` (enabled, no link, 5m, critical), `NetworkPortErrors` (over
`prometheus_alert_port_errors_per_minute`, 15m), `NetworkPortSpeedDropped` (linked below its speed
of the last week, 15m). `NasDiskUnhealthy`, `NasDiskTemperatureHigh`, `NasVolumeNotReady`,
`NasVolumeAlmostFull` and `NasFanStopped` read `nas_storage`. A device that does not answer is the
`TargetDown` of its job.

## Inference probes (opt-in)

With the probes on, `prometheus_llm_probe_roles` (model role names) are asked every
`prometheus_llm_probe_interval` (5m) for a one-token chat completion through the gateway row
`prometheus_llm_probe_gateway`, with the gateway key `prometheus_llm_probe_key_ref` (a file only the
probe exporter mounts). A refusal, a 5xx (the gateway's `upstream_unavailable`) or no answer in
`prometheus_llm_probe_timeout` is down: `LlmProbeFailed` after 10m (critical); an answer slower than
**`LlmDecodeCollapsed` (critical, always rendered)** reads the llama.cpp servers' own metrics: tokens generated per second of generation over `prometheus_alert_llm_decode_window` (15m), below `prometheus_alert_llm_decode_min_tps` (5) for 10m while the server is generating. It exists because a model server that loses its GPU falls back to the CPU and keeps answering: on 2026-11-25 the large model ran at 0.46 tok/s (normal ~19) for 17 h, the one-token probe still passed in time, and only `GpuNotComputing` fired. This alert names the impact (tokens/s) so the page reads as "every AI job is crawling". `prometheus_alert_llm_probe_slow_seconds` for 15m is `LlmProbeSlow` (warning). This is the caller's
own path; `GpuNotComputing` is the earlier, cheaper signal of a server that fell back to the CPU.

## Gateway role alert

**`GatewayRoleAllFailing` (critical, always rendered, group `hnx-gateway`)** reads the LLM gateway's own
counters (`hnx_gateway_requests_total{role,outcome}`, scraped from its `/metrics` with the telemetry
reader's key, the gateway row's `metrics.auth`): a model role with at least
`prometheus_alert_gateway_role_min_failures` (5) failed calls (`error` or `client_gone`) and not one `ok`
over `prometheus_alert_gateway_role_window` (6h), for `prometheus_alert_gateway_role_for` (15m). Refusals
(scope, TLP, limits) are the caller's, not the role's, and never count. It exists because on 2026-12-02 a
decision role answered every call 502 `upstream_unavailable` for five days (its backend had been repointed
to another model and never reverted) and nothing watched the gateway's outcomes: the probes ask chat roles
only, and the one caller failed open. Calls come in bursts of a few an hour, so the window is hours (over
1h the rule would fire and clear all day); the cost is that a role which last succeeded within the window
fires only once that success ages out. The gateway starts every role's outcome counters at 0, so a role that
never succeeds reads 0, not absent; a scrape that stops is `TargetDown`.

When it fires: compare the role's bound model (the site's role table) with what the backend serves
(`GET /v1/models` on it); `hnx_gateway_upstream_attempts_total{role=...,result="failed"}` names the failing
deployment, and the gateway's log line `deployment failed, trying the next` gives its reason.

## Gateway prompt refusal alert

**`GatewayPromptRefused` (warning, always rendered, group `hnx-gateway`)** fires when the gateway's
[prompt check](../../docs/llm-gateway.md#the-prompt-check-on-model-requests) refused a call to a role that
leaves the lab (`hnx_gateway_prompt_refused_total{role}`) within
`prometheus_alert_gateway_prompt_refused_window` (1h). It fires at once: nothing was sent, and the job that
asked only lacks an answer. A gateway with no such role has no series. In `observe` mode nothing is refused,
so nothing is counted. A refusal between a gateway restart and the next scrape is not seen: it is in the
log only.

When it fires: the gateway's log line `prompt check` with `verdict=refused` names the caller, the classes
and the digest. If the gateway holds refused prompts (`hold_dir`), `hnx prompt-check held --settings FILE`
lists them, and an operator looks at one and releases it once (`show` and `release <sha256> --by NAME`);
the caller then sends the same request again. If the refusal was right, nothing needs doing.

## Gateway backend probes

A role-level alert cannot see one dead backend of a role that has several: the gateway routes around it,
and least-in-flight routing gives a dead backend little or no traffic rather than errors. On 2026-12-07 one
of the four `main-reasoner` backends was dead for 49 minutes (its process had been killed) and nothing paged.
So, opt-in (`prometheus_gateway_backend_probes: true`, needs `prometheus_probes_enabled`), every backend is
also **asked directly**, from this guest, through the blackbox exporter.

- **Targets are generated, never listed by hand.** At deploy the role runs the gateway role's own generator
  (`hnx gen gateway render <prometheus_gateway_spec> <scratch> [--root <prometheus_gateway_spec_root>]`, on the
  controller) and writes `config/generated/gateway_backend_targets.yml`: one target per **local** deployment of
  every role, `<base_url><prometheus_gateway_backend_probe_path>` (default `/health`, which llama.cpp and Basalt
  answer without a key), labelled `role`, `deployment` and `backend`. Cloud deployments and
  `prometheus_gateway_backend_exclude` are not probed. A backend added to the spec is covered at the next deploy
  of this module; until then **`GatewayBackendUnprobed`** (warning, 30m) names any deployment the running gateway
  counts (`hnx_gateway_upstream_attempts_total` starts every configured deployment at 0) that no probe covers.
- **`GatewayBackendDown` (critical, group `hnx-gateway-backends`)**, two rules with one name:
  - `reason="unreachable"`: the probe failed with anything but a loading answer (refused, reset, timeout, a
    status other than 200 or 503) for `prometheus_alert_gateway_backend_down_for` (5m);
  - `reason="loading"`: the backend answers 503 (llama.cpp while it loads) or 200 with a body saying it is
    loading (Basalt: `"loading": true`; a model status `"loading"`) for `prometheus_alert_gateway_backend_loading_for`
    (10m): a load that long is stuck.
- **`GatewayBackendFailing` (warning, group `hnx-gateway`, always rendered: it needs only the gateway's
  counters)**: a deployment with at least `prometheus_alert_gateway_backend_failing_min` (5) failed attempts and
  none answered over `prometheus_alert_gateway_backend_failing_window` (30m), for 10m, while its probe does not
  already say it is down. This is the backend that answers health but not calls (a different model loaded, a
  broken template).
- Like every other alert these go through the state-diffed forwarder: one message when the alert starts
  firing, and one `RESOLVED` when it clears (the recovery pair).

### Draining a backend for planned work

A planned stop (a bench, a model swap, a card pull) must not page. Write a file into the **drain directory**,
`<prometheus_data_root>/config/drain/` on the metrics guest (`/var/lib/hnx-modules/prometheus/config/drain/`
in the first lab), as root, naming the deployment ids as targets; Prometheus re-reads the directory within
30 s, no reload:

```sh
printf -- '- targets: [reasoner-b]\n  labels: {reason: "node-b card1 bench", by: "operator", until: "2026-12-08T06:00Z"}\n' \
  | sudo tee /var/lib/hnx-modules/prometheus/config/drain/reasoner-b.yml
# ... the work ...
sudo rm /var/lib/hnx-modules/prometheus/config/drain/reasoner-b.yml
```

A drained deployment gets `up{job="gateway-backend-drain", deployment="reasoner-b"} == 1`, and
`GatewayBackendDown` and `GatewayBackendFailing` exclude it. An alert already firing when the drain is written
clears (the forwarder posts it as resolved); one still firing when the drain is removed pages again. A drain is
not forgotten silently: **`GatewayBackendDrainedTooLong`** (warning) fires when one is still in place after
`prometheus_alert_gateway_backend_drain_max` (24h). The labels in the file are free text for the reader;
`until` is not enforced, the 24h warning is. The role creates the directory and never removes a file from it.

This is the metrics side of a drain only. A GPU host's own auto-repair (for example a GPU watchdog that restarts
a stopped model server) has its own pause mechanism, and a drain needs both.

## Reliability alerts

Rendered by default (group `hnx-reliability`) from the host exporter's series; a host without a series never fires its rule. They route like every other alert: the forwarder posts the firing set to the notify topic (ntfy), critical at priority 4, so no routing setting is needed. The families the old lab had, rebuilt after 2026-11-27 (seven `wazuh-agent` units failed for 8 h and four lake writers failed every run for two days, and nothing paged):

| Alert | Severity | Expression (defaults) |
|---|---|---|
| `SystemdUnitFailed` | warning | `avg_over_time(node_systemd_unit_state{state="failed", name!~<critical list>}[15m]) > 0.7` |
| `CriticalUnitFailed` | critical | the same over `5m` for units matching `prometheus_alert_critical_units` (default `hnx-lake-writer@.+`; a site adds its agents, shippers and model servers) |
| `TimerJobNotSucceeding` | critical | a oneshot failed for `prometheus_alert_timer_job_failing_for` (1h) while its `.timer` fired inside that window: `avg_over_time(...{state="failed", type="oneshot"}[1h]) > 0.9 and on (instance, name) label_replace(changes(node_systemd_timer_last_trigger_seconds[1h]) >= 1, ...)` |
| `HostOomKill` | warning | `increase(node_vmstat_oom_kill[10m]) > 0` |
| `FilesystemFillPredicted` | warning | `predict_linear(node_filesystem_avail_bytes{fstype!~"tmpfs\|overlay\|..."}[6h], 24*3600) < 0`, the same over `[75m]` or over the six hours before (`[6h] offset 6h`), and under 50% free, for 1h |
| `CertExpiringSoon` / `CertExpiryCritical` | warning / critical | with probes: `probe_ssl_earliest_cert_expiry - time()` under 14 d / 3 d (an expired certificate stays critical) |

`FilesystemFillPredicted` asks twice because the six-hour trend goes on falling for hours after a copy has ended. The recent window (`prometheus_alert_fill_recent`) says whether the filesystem is still falling; it is a little longer than an hour so that an hourly step always lies in it. The six hours before find a filesystem that falls in steps hours apart. What the rule cannot tell from a fill: a copy or a daily job that is still running, or that ended less than 75 minutes ago. What it does not find: steps four hours or more apart that empty a filesystem within eight hours. `DiskAlmostFull` catches that one, and a disk that is simply almost full.

The state is averaged over a window rather than held with `for:` because a timer's oneshot flips to `activating` for seconds at every run, which would reset a `for:` clock; a unit stays `failed` until a run succeeds, so "failed for the whole window while the timer fired" is "every run in the window failed". `prometheus_alert_unit_failed_ignore` is a regex of units the warning skips. The two unit rules and `TimerJobNotSucceeding` also want the unit's series in at least half of the window's successful scrapes (`up`): systemd unloads some units (a user's service after logout), and the average would then be taken over the few failed samples alone. A unit first loaded already failed therefore rings after half the window.

Gaps, stated: (1) the `hnx-last-run` records under `/var/lib/homelabnext/last-run` are JSON files, not metrics, so there is no "minutes since the last success" series; `TimerJobNotSucceeding` uses the systemd state instead (a job that stopped being triggered at all is the timer's own unit going `inactive`, not covered here). (2) No container metrics (cAdvisor or docker) are scraped in this lab, so there is no container OOM alert; `HostOomKill` covers a guest's kernel, not a cgroup limit inside Docker. (3) Nothing scrapes cloudflared, so there is no `CloudflaredTunnel*` rule; it needs a `--metrics` scrape job first.

## The slot

`metrics` has no contract yet, so it is **provisional** in `examples/modules/slots.yml`
(`contract: null`, not required in core): the obvious standard is the exposition format the scrape
reads plus the query and alerts API. The shared adapter
`homelabnext.conform.adapters.metrics` is that API as a read-only Python client (`query`,
`alerts`, `rule_names`, `targets`), on `HNX_ENDPOINT_METRICS`; it is what a future suite would
drive. There is no conformance target here because there is no suite to bind.

## The host-metrics role and its control

`ansible/roles/node_exporter` installs the distribution's `prometheus-node-exporter` package and
sets its arguments: it **listens on the guest's own address only** (never all interfaces; the
package starts on all of them until the first restart, which the role does at once), with the
textfile collector off and pseudo filesystems excluded, so the alert rules read real disks. Its
`port` is required (no default): the one number the overlay also gives the generator
(`prometheus_node_exporter_port`). `health` asks `/metrics` and requires the metric families the
default rules read. The endpoint has no authentication, so **the guest's `firewall_rules` must
admit only the metrics guest** on that port (as ntfy's), and, on the metrics guest itself, the
container's subnet (next section).

The role is bound to a baseline control by the overlay's `guests/_baselines.yml` (the example
baselines are the platform's and bind none, so every site chooses; the control id is the
overlay's):

```yaml
controls:
  metrics-agent:
    layer: detection
    description: Host metrics (CPU, memory, filesystems, network) are exposed to the metrics service.
    role: node_exporter
    settings: [port]
    verify: the exporter answers /metrics on the guest's address and exposes the filesystem and memory families
```

and listed in the baseline every guest names (`base`), with `with: {port: 9100}`.

**The hypervisor (node-a in the first lab) is a target too** and is not a module guest: it is
covered by the same control through its own baseline. The `hypervisor` baseline (or whatever the
overlay names the one its nodes use) lists `metrics-agent` with the same `port`; `hnx guests
baselines` then shows the hypervisor covered, and the role runs on it as on any Debian-family
host (`apt`, `ansible_host` as the bind address). The hypervisor's own host firewall
(`host_firewall` in `_nodes.yml`) admits the metrics guest on that port. A hypervisor that is not
Debian-family, or that the site does not manage with this role, is named in
`prometheus_node_exporter_exclude` and monitored another way; it is never left as a permanent
`TargetDown`.

## The guest's own exporter (the metrics guest scrapes itself)

Prometheus runs in the compose network `prometheus_default`. A packet from the container to the
guest's **own** address never leaves the VM: it arrives on the guest's `INPUT` chain with the
container's address as the source, where a guest with the `host-firewall` baseline drops it unless a
rule names it. (The hypervisor's per-VM firewall never sees it.) So the target for the metrics
guest's own exporter, `<guest address>:<port>`, is down ("context deadline exceeded") until the
guest admits the container. The platform has no hook by which a module contributes a rule to a
guest's firewall (the rules are the guest file's `firewall_rules`, one language for the hypervisor
and the guest), so the module does two things and the site does one:

1. **The module pins the network** (`prometheus_network_subnet`, **required**, no default: an
   address range is the site's), so the source address is stable across recreates. It is judged in
   one place (`compose_app`'s `network_subnet.yml`): an RFC 1918 network address (host bits zero)
   with a prefix from /16 to /29, never loopback, link-local, multicast or public space, and not
   overlapping the guest's own network (`ansible_default_ipv4`, when facts are gathered) or
   containing its address. A /24 is plenty for one project, and the narrower the range the fewer
   sources the guest's rule admits. The first apply after pinning recreates the network and the
   container.
2. **The site admits exactly that subnet to exactly that port** on the metrics guest, nothing wider
   (the overlay's guest file, beside the other readers):

   ```yaml
   firewall_rules:
     inbound_allow:
       - {name: metrics-self-exporter, proto: tcp, ports: "9100", source: <prometheus_network_subnet>}
   ```

   The rule's `ports` is `prometheus_node_exporter_port`. The container's own port 9090 needs no
   rule (see "What it does").

Still pick a range no other docker bridge on the guest uses (the role cannot see them).

## Reaching the interface (the decision)

**Not through the edge.** The row has no `public_hostname`, so the edge renders no site for it, and
Prometheus has no login of its own (`auth: none` states that). The documented production shape
(docs/architecture.md: "behind the forward-auth proxy") is a public route with `auth: idp`; this
module does not ship it, because the lab's alerts and status already reach the operator by the
notify service and the status hub, and a UI with a query language that can read every label of every
host is better one SSH tunnel away than one session cookie away. The interface is on
`<guest>:9090`, reachable from the zones the guest's firewall admits (the status hub and the
operator's management host). A site that wants the SSO'd route adds it as a **module change**, not
an overlay edit: the row's `public_hostname`, `auth: idp` and `roles` (a public route also needs
`grants.public_routes` and a name on the edge's certificate), because the registry-row equality
check refuses a row that gains a public route on its own.

## Secrets (names only)

| Secret | What | Read by |
|---|---|---|
| `secret:prometheus/notify-token` | a publish token for the notify service (write-only is enough) | the role at deploy; the forwarder reads the owner-only copy `/etc/homelabnext/prometheus-notify.auth` |
| the secrets a registry row's `metrics.auth.secret` names | scrape credentials | the role at deploy; written under `<data root>/scrape-credentials/` |
| each alert route's `webhook_auth_ref` (optional) | the route's webhook bearer token | the role at deploy; the forwarder reads the owner-only copy `/etc/homelabnext/prometheus-route-<name>.auth` |
| `prometheus_event_intake_auth_ref` (only with `prometheus_event_intake_url`) | the forwarder's token at the events intake | the role at deploy; the forwarder reads the owner-only copy `/etc/homelabnext/prometheus-event-intake.auth` |

A missing entry is refused **by name before anything is written** (readiness, and `main` again): the
message names every `secret:` reference the store has no value for. The notify token may be the
notify module's publisher token copied under this name (one writer, one store), or a token of its
own; the overlay decides.

## Hooks

| Hook | What it checks or does |
|---|---|
| `readiness` (also the module's preflight) | `docker_engine` readiness, the settings, the targets render from the registry, every secret reference exists in the store and has its form |
| `health` | every container running and healthy; `/-/ready`; the running configuration is the one on disk (the last reload succeeded), with the configured retention; the default rules (and ProbeDown, when probes are on) are loaded and healthy; the host job (and the probe job, when on) has targets; the forwarder's last send (or `--test`) reached the notify service. A target that is down is an alert, not a failure of the service. |
| `backup` | `compose_app`'s manifest naming the data root (the window and the scrape credentials ride along, so a backup of this host holds them) |
| `export`, `restore` | nothing: the samples are a rolling window the targets produce again |
| `upgrade` | refuses a target not pinned by tag and digest or from another repository, then records the bump (`compose_app` upgrade). A kept 2.x data directory opens in 3.x, but can then be downgraded only to 2.55. |

## Using it in a site

The overlay carries every real value ([selection](../../docs/modules/selection.md),
[registry rows](../../docs/modules/registry-rows.md), [apply path](../../docs/modules/apply.md)):

1. **A guest file** (`lab/guests/<name>.yml`): a VM, baseline `base`, resources covering the
   footprint (and the docker engine), `firewall_rules` admitting the readers on 9090 and SSH from
   the deploy host, and the exporter port from the metrics guest on **every** guest; a `backup:`
   policy if the window is worth keeping.
2. **The selection** (`lab/modules.yml`): `hosts.<name>: {guest: guest:<name>}` and
   `slots.metrics: [{provider: prometheus, instance: <instance>, placement: {server: <name>}}]`.
3. **The registry row** (`lab/services.yml`): `registry/services.yml`'s `metrics` row renamed to the
   instance, `host` the guest's name, `version: "3.17.0"`, plus at most `standing`, `backup_job` and
   `scope`. Rows of the other services that expose metrics carry their own `metrics:` block: they
   become jobs without a line of configuration here.
4. **The secrets**, by name, in the store (above).
5. **The role's variables** (`group_vars/mod_prometheus_server.yml`): `prometheus_logical_id:
   <instance>`, `prometheus_registry: <absolute path of lab/services.yml on the controller>`,
   `prometheus_node_exporter_port: 9100`, `prometheus_network_subnet: <a CIDR of the site's own>` (and the guest's rule for it, above), and the `hnx` command (`prometheus_hnx_cli`, default
   `[hnx]`), optionally `prometheus_node_exporter_exclude`, `prometheus_scrape_exclude`, `prometheus_retention_time`,
   `prometheus_notify_id`/`prometheus_notify_topic`, `prometheus_heartbeat_topic`/`prometheus_heartbeat_every_minutes`, `prometheus_alert_readonly_ignore`, `prometheus_alert_schedule` (every minute, or every 30 seconds), `prometheus_alert_routes` (above), `prometheus_notify_quiet_topic` with `prometheus_alert_quiet` (above), `prometheus_event_intake_url` (alert events, above) and `prometheus_notify_allow_plain_http: true`
   while the notify service has no TLS (LAN only; the role says so in the run).
   **The dead-man's other half is in the notify module's variables** (`group_vars/mod_ntfy_server.yml`):
   `ntfy_deadman_beats: [{name: metrics, topic: <the same as prometheus_heartbeat_topic>,
   max_age_minutes: 15}]` (`ntfy_deadman_alert_topic` defaults to the forwarder's alert topic); the
   notify service must be placed on a guest other than the metrics guest.
6. **Apply**: `docker_engine` on the module group (`mod_prometheus_server`), the exporter role on
   every guest (the baseline), then the rendered `modules.yml` twice (the second `changed=0`),
   then `checks/prometheus.yml`.

## Known limits

- **Plain HTTP and no login inside the lab.** Prometheus listens on the guest's own address with
  no authentication, and the alert token travels in clear to a notify endpoint without TLS (the
  explicit opt-in). The guest's `firewall_rules` are the control for traffic from other machines
  (the hypervisor's per-VM firewall, and the guest's own where it has the `host-firewall`
  baseline); a container's traffic to the guest's own address is only ever seen by the guest's own
  firewall (above).
- **Targets are addressed by the registry's alias names** (`<capability>.svc.<domain>`), so the lab's
  resolver must serve them to the metrics guest; a name that does not resolve is a `TargetDown`.
- **One channel, no inhibition or grouping.** A burst of unrelated alerts is one message per
  change of the set. An alert manager is the answer if the lab outgrows that.
- **The exporter never listens on all interfaces**: the role writes its arguments before the package
  can start the service (the package keeps an existing argument file).
- **The container's network is Docker's default bridge**, so `egress: none` is what the service is
  configured to do, not a network rule.
- **Removal** stops the timer, removes its units, the script and the token, and takes the container
  down; the data root (the window, the rendered configuration, the scrape credentials) and the
  compose project stay for the operator.
