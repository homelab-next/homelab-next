

https://github.com/user-attachments/assets/bc6d9d0a-c5a6-4eca-83c6-f40effbc4511

<!-- SPDX-License-Identifier: Apache-2.0 -->
# lab-checks: the lab's continuous checks

A feature module that answers one question every hour: **do the lab's invariants still hold?** It runs the
site's invariants register with `hnx invariants run` from a systemd timer, keeps each criterion's last status,
and **pages the operators once when a criterion turns newly red** (and once when it recovers), through the
notify slot. A standing red is never re-paged; a page that could not be delivered is retried next run
([ADR-0049](../../docs/adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md) decision 7, the runner's
`page_changes`).

**Who hears it (`route`).** A criterion may set `route: phone` (the default) or `route: seat`. A `seat`
criterion is never put into a message of the runner: not when it turns red, not when it could not be measured,
not when it recovers, and not in the standing digest. It still runs and stays in the results, which the hub
reads, so something else has to read them for it. `route` covers only the runner: a status hub that was given
a notify topic (`status_hub_notify_topic`, empty by default) pages every failing result it reads, `seat` ones
too. Any other value is refused when the register is loaded. A runner
from before this field ignores it and pages every criterion: update the runtime on the runner host before
installing a register that uses it.

**With a sound or without.** A newly broken criterion is posted at priority 4, a recovery at 2, the daily "still
red" at 3. `lab_checks_notify_priority: 2` is an upper limit for all of them (shown, not heard; never a raise). The
criteria that must ring all the same are listed by id:

```yaml
lab_checks_notify_topic: quiet-topic
lab_checks_notify_priority: 2
lab_checks_ring_checks: [A-01, B-02]   # their "newly broken" goes to the topic below, in a message of its own
lab_checks_ring_topic: ringing-topic   # empty: lab_checks_notify_topic
lab_checks_ring_priority: 4            # 3 to 5
```

- Only the "newly broken" of a listed criterion rings; its recovery and the "still red" stay with the others. Each
  topic owes its own set: when one refuses a post, only its own criteria are owed, and the other is told all the same.
- What the ringing topic was told is in `<state>.ring`, for that topic only. A listed criterion that is red and is not
  in it rings: after a new topic, a lost file, or when a criterion is listed while it is red. The first install with a
  list records what the same topic already heard, so nothing rings twice.
- An id that is not in the register, or one with `route: seat`, is refused by the role (at run time it is named in the
  journal), so a typing error silences nothing. The role also refuses a runtime that does not know `--ring-id`, before
  it changes a topic.
- The pager's configuration (which topic is silent) is written last, after systemd has loaded the unit with the list. An
  install that stops before that leaves the old pair at work, and the next one reloads systemd when it runs an older unit
  than the one on disk. To see that it took: `systemctl show -p ExecStart <unit>` has `--ring-id`.
- **That the runner itself does not run is not the runner's to say.** Its last-run record is: `JobNotRunRecently`,
  `JobLastRunFailed` and `SystemdUnitFailed` of module prometheus. Keep its unit out of `prometheus_alert_quiet`.

**Standing reds.** A red that stays red is paged once and then never again, which is how one gets ignored.
Set `lab_checks_standing_after_h: N` (0 = off, the default) and the run also sends, at most once a day, an
"Invariants still red" page: every criterion red for N hours or more, oldest first, with its age and statement.
The time each was first seen red is kept beside the state file (`<state>.standing`); a criterion's own
`checked_at` seeds it, so the age is never overstated.

The results document says when the run was (`generated_at`) and until when it counts (`valid_until`: one period of
`lab_checks_valid_for`, default hourly, plus a grace). Past that the status hub and invariants-results tables take it as not
measured. Change `lab_checks_valid_for` together with `lab_checks_oncalendar`. The installed runtime must know `--valid-for`.

**Counting over time (opt-in).** The results document holds only the last answer. Set
`lab_checks_textfile_dir` to the host exporter's textfile directory (empty, the default: off) and each run also
writes `hnx_lab_checks.prom` there, whole:

| Series | Value |
|---|---|
| `hnx_lab_check_pass{check="<id>"}` | 1 passed, 0 failed; **no line** when the check could not measure |
| `hnx_lab_check_measured{check="<id>"}` | 1 measured, 0 could not (the runner's ERROR, or a plugin's skip) |
| `hnx_lab_checks_run_timestamp_seconds` | the end of the run (the document's `generated_at`) |

Only the id leaves. A run that dies leaves the old file, which the timestamp shows. A partial run (`--only`,
`--fast`, `--skip`, `--module`) writes none, so an old answer is never counted as a new one. A file that cannot be
written is one journal line and changes nothing else. The unit may write that one file and not its directory, so it
is written in place; a scrape that lands during the write reads a partial file once. No alert is built on these.
The role refuses a runtime that does not know `--metrics-out`. Turning it off again leaves the last file: delete it.

A page says what broke in words: for each newly red criterion its id, status and **statement**, then the
first plain lines of its evidence (up to four; lines of a serialized object are skipped), within 3000 bytes
so the notify service's message limit never refuses it; when many break at once the later ones keep their
statement, then only their id. A check that covers several things should therefore print what failed first,
one line each, before any status object: evidence over 4000 characters keeps its start and its end.


The register is the **site's** (the overlay's `lab/registers/invariants.yml`: real names, owners, thresholds). The
module ships the mechanism and the read-only probes the criteria are written with.

## What it installs (host role `runner`)

| Path | What |
|---|---|
| `<bin dir>/hnx-lab-probe` | probes: `http`, `tcp`, `dns`, `prom`, `lastrun`; exit 0 pass, 1 fail, 100 could not measure |
| `<bin dir>/hnx-lab-notify` | the pager (`--notify-cmd` of the runner): one POST to the notify topic with the token from an owner-only file |
| `<config dir>/invariants.yml` | the register, validated on the host before it replaces the live one |
| `<config dir>/credentials/notify-token` | the publish token, 0400 |
| `<config dir>/ca.pem` | optional (`lab_checks_ca_ref`): the lab CA the probes pass as `--ca` to verify internal TLS services |
| `hnx-<id>.service` / `.timer` | one run of the register, hourly on a calendar (`*-*-* *:07:00 UTC`), never an interval |
| `<data root>/results/<id>.hourly.json`, `state/<id>.hourly.json` | the results document and the paging state (derived) |

The unit runs as root with **one capability** (`CAP_DAC_READ_SEARCH`, so a criterion can read a lane's run records
that an unprivileged account owns), a read-only system, no new privileges and writes only to its results and state.
The runner exits 1 when a criterion is red and 100 when one could not be measured; the unit accepts both
(`SuccessExitStatus=1 100`), because the page is the signal.

**A catalog with a sign-in (off by default).** The lake-table probes (`lake-table-fresh`,
`lake-table-stats`) can carry a token of their own client:

```yaml
lab_checks_catalog_token_url: https://idp.example.com/realms/lab/protocol/openid-connect/token
lab_checks_catalog_client_id: lake-catalog-checks
lab_checks_catalog_client_secret_ref: secret:lab-checks/catalog-client-secret
lab_checks_catalog_client_scope: lake-catalog   # only if the provider needs one
lab_checks_catalog_client_audience: ''          # only if the provider needs one
```

The first three go together. The secret is written 0400, the other settings to
`<config dir>/catalog-signin.json`, and the runner's unit names that file for the probes
(`HNX_LAB_CATALOG_SIGNIN`; by hand, or over `hnx lab gate --ssh`, pass `--sign-in FILE`). Each probe
asks for one token, keeps it in memory and ends with it. Token address and catalog address must be
https (plain http only to this machine); otherwise the probe cannot measure. The CA of
`lab_checks_ca_ref` is trusted for the token address, beside the system's; the catalog's still comes
from `--ca`.

**A first run at install (opt-in).** With `lab_checks_run_on_install: true` an install that changed the units or the
register starts one run at once and waits for it (up to `lab_checks_max_runtime_s`). The install fails when the run
ends outside the unit's `SuccessExitStatus`, so a red or unmeasured criterion does not fail it; a unit still failed
from an earlier run is started again. That run pages each newly red criterion, as any run does. Off by default: the
run then waits for the timer.

## Using it in a site

1. Select it in `lab/modules.yml`: `hosts: {<guest>: ...}` and a placement of its `runner` role on a guest that
   carries `hnx` (`/opt/hnx/bin/hnx`, installed by the module that runs it there).
2. Write the register (the central register schema, `docs/registers.md`): a pillar for the lab, and one criterion per
   observable, each `evidence: auto` with an `observable` that is a command, an `expected` text, a `remediation` and an
   `owner` (the module or area that owns the check). Use the probes:

   ```yaml
   - id: N-01
     owner: metrics
     statement: Every metrics target answers its scrape.
     evidence: auto
     observable: hnx-lab-probe prom "$METRICS_URL" 'count(up == 0)' --eq 0 --empty zero
     expected: no target is down
     remediation: find the target (`up == 0` in the metrics UI) and restart or fix it
   ```
3. Seed `secret:lab-checks/notify-token` (a copy of the notify provider's publisher token) and set the group
   variables `lab_checks_logical_id`, `lab_checks_register_src` (and `lab_checks_notify_allow_plain_http` for a LAN
   endpoint with no TLS).
4. Run the install twice (the second `changed=0`), then the hooks.

**Letting another module read the results (opt-in).** By default the results document is root's alone (0600).
`lab_checks_results_group: <group>` makes the role create that system group and the results directory
`root:<group> 02750`, so the document is `root:<group> 0640` (the unit's umask becomes 0027; a document an earlier run
wrote is set by the role). Nothing else of the module is shared: the state, the credentials and the configuration keep
their owner. The workflow engine's lookup steps use it: mount `<data root>/results` into its action runner with that
group (the automation module's `stackstorm_table_mounts`, docs/stackstorm.md, "Tables").

## The SIEM alert delivery criterion

A site whose SIEM forwards alerts to a case store declares this one (its own id, metrics URL and owner). It is
built on module wazuh's delivery metrics, and **an unmeasured result is a fail**: the liveness writer's own
timestamp must be fresh (a stopped writer leaves frozen ages in its textfile), and an absent series fails
(`--empty fail`). A metrics service that does not answer exits 100, which the runner also treats as red.

<!-- criterion: siem-alert-delivery -->
```yaml
- id: N-44
  owner: wazuh
  statement: No level>=12 alert waits more than 30 minutes for the case store (an unmeasured result is a fail).
  evidence: auto
  observable: >-
    hnx-lab-probe prom "$METRICS_URL" 'max(time() - siem_manager_check_timestamp_seconds)' --max 300 --empty fail &&
    hnx-lab-probe prom "$METRICS_URL" 'max(siem_alert_outbox_oldest_age_seconds)' --max 1800 --empty fail
  expected: the delivery state was measured within 5 minutes and no held alert is older than 30 minutes
  remediation: >-
    do not purge the outbox (manager/logs/hnx-alert-outbox on the SIEM guest; it is the only copy the webhook will retry). From inside
    the manager container, as the wazuh user, request the hook URL's /healthz with the product's Python: a TLS, DNS or token fault shows
    there. Held alerts are sent by the next alert that reaches the webhook's level.
```

The level is the webhook's threshold (`wazuh_alert_forward_level`): set it to 12 or lower for the statement to hold.

## The event bus criteria (ADR-0009 decision 5)

A site with an event bus declares these three before any rule goes live (checklist T-03). They read the textfile
metrics `hnx events health` writes (dead-letter depth and lag per consumer, the forwarder's liveness, and the
check's own timestamp), which a timer on the bus guest refreshes. **An unmeasured result is a fail**: a stale
timestamp (a stopped writer) and an absent series (`--empty fail`) are red. The thresholds are settings of the
runner's environment, with these defaults: `EVENTS_METRICS_MAX_AGE_S` (300), `EVENTS_LAG_MAX` (100 messages).

<!-- criterion: bus-dead-letters -->
```yaml
- id: N-46
  owner: events
  statement: No consumer of the event bus holds a dead letter (an unmeasured result is a fail).
  evidence: auto
  observable: >-
    hnx-lab-probe prom "$METRICS_URL" 'max(time() - events_health_check_timestamp_seconds)' --max "${EVENTS_METRICS_MAX_AGE_S:-300}" --empty fail &&
    hnx-lab-probe prom "$METRICS_URL" 'max(events_dead_letter_depth)' --max 0 --empty fail
  expected: the bus was measured within 5 minutes and every consumer's dead-letter list is empty
  remediation: >-
    a dead letter is an event no rule saw. Read it (the consumer's dead letters), fix the cause, then replay or discard it
    by decision; never let the list grow unreviewed.
```

<!-- criterion: bus-consumer-lag -->
```yaml
- id: N-47
  owner: events
  statement: No consumer of the event bus is behind by more than the lag bound (an unmeasured result is a fail).
  evidence: auto
  observable: >-
    hnx-lab-probe prom "$METRICS_URL" 'max(time() - events_health_check_timestamp_seconds)' --max "${EVENTS_METRICS_MAX_AGE_S:-300}" --empty fail &&
    hnx-lab-probe prom "$METRICS_URL" 'max(events_consumer_lag)' --max "${EVENTS_LAG_MAX:-100}" --empty fail
  expected: the bus was measured within 5 minutes and no consumer has more unsettled messages than the bound
  remediation: >-
    find the consumer whose `events_consumer_lag` is high and check that its process runs and settles its deliveries;
    a stuck handler holds messages in flight until the lease lapses.
```

<!-- criterion: bus-forwarder-liveness -->
```yaml
- id: N-48
  owner: events
  statement: The event forwarder answers and its bus is up (an unmeasured result is a fail).
  evidence: auto
  observable: >-
    hnx-lab-probe prom "$METRICS_URL" 'max(time() - events_health_check_timestamp_seconds)' --max "${EVENTS_METRICS_MAX_AGE_S:-300}" --empty fail &&
    hnx-lab-probe prom "$METRICS_URL" 'min(events_forwarder_up)' --min 1 --empty fail
  expected: the forwarder's health answer was read within 5 minutes and reported its bus as not down
  remediation: >-
    on the bus guest check the forwarder's unit and its health URL; a producer's publisher keeps its events in its state
    file and resends them, so nothing is lost while it is down, but no rule sees them.
```

## The role drift criterion (ADR-0004 decision 5)

A site that runs role `drift_check` on its controller (a daily `hnx drift check` of the service playbooks in
`--check --diff` mode) declares this one. It is red when any role's playbook would change something, and **an
unmeasured result is not a pass**: a missing or stale results document, or a playbook that could not be checked,
exits 100.

<!-- criterion: role-drift -->
```yaml
- id: N-45
  owner: platform
  statement: No service role's check-mode run would change anything (an unchecked role is a fail).
  evidence: auto
  observable: hnx drift verdict /var/lib/homelabnext/drift-check/results.json --max-age-s 129600
  expected: every service playbook ran in check mode within 36 hours and reported no change
  remediation: >-
    read the roles named in the output and the tasks the document lists under changed_tasks
    (`hnx drift verdict` on the controller; the diff itself is not stored: rerun that playbook with
    `--check --diff`). Either the host drifted (apply the playbook) or the role is not idempotent (fix the role).
```

## Proving it pages

Add a criterion whose observable fails (for example `exit 1`), run `systemctl start hnx-<id>.service`: one page
arrives. Start it again: no page (a standing red). Make it pass and start it: one "recovered" page. Remove the
criterion. This is the module's positive control; the same sequence is in `tests/modules/test_lab_checks_scripts.py`
against the runner itself.

## Delivering the results to the status hub

Set `lab_checks_results_readers` to the status hub's pull public key (and `lab_checks_results_reader_from` to the hub's
address): the role adds a locked account (`hnx-lab-results`, in the group sshd allows) whose key runs only
`/bin/cat <the published copy>` under `restrict`, and the unit publishes a copy of each run's results document
(0640, the account's group, by rename) beside the account's keys; the results and the paging state stay root's. The hub
pulls it with `status_hub_pulls` (`docs/status.md` "Pulled status files") into its `invariants` `poll-file` source. Health
then also checks the copy is recent.

## The post-deploy health gate (`hnx lab gate`)

`hnx lab gate REGISTER` is the deploy script's last call: it runs the site's register once, now, and exits **0** when
every check holds, **1** when one is red and **100** when nothing is red but one could not be measured (an unreachable
host, a metrics service that did not answer: never a pass). A red prints the criterion's own `remediation`. It adds the
one check a register cannot make from the runner guest, because it needs the pin and SSH to every module host:
**runtime freshness** (LL-605), each host's installed wheel hashed against the pin's `hnx_runtime_wheel_sha256`.

```
hnx lab gate lab/registers/invariants.yml --ssh <runner guest> \
  --runtime-pin ansible/inventory/production/group_vars/hnx_control_plane.yml \
  --runtime-inventory <rendered inventory>/hosts.yml --runtime-group-vars group_vars
```

`--ssh HOST` runs each observable on the runner guest as `sudo -n` (where the probes, and the firewall's openings to the
model servers and the lake, are). `--runtime-inventory` plus `--runtime-group-vars` derive the hosts: those in a `modhost_*`
group whose group variables set `hnx_runtime_wheel_sha256`. `--only N-30,N-31` narrows it. It pages nobody: the hourly
timer pages a newly red criterion once, and the deploy script reports the gate's exit.

The register criteria the gate was built for use the probes this module ships. The shapes (the site writes the real ones):

| Check | Observable |
|---|---|
| failed units | `hnx-lab-probe prom $M 'count(node_systemd_unit_state)' --min 1 --empty cant && hnx-lab-probe prom $M 'count(node_systemd_unit_state{state="failed"} == 1)' --eq 0 --empty zero` (the first half: the series exists, so an exporter that stopped is not "no failed units") |
| lake writer lag | `hnx-lab-probe prom $M 'min(hnx_lake_writer_measured{check="lag"})' --eq 1 --empty cant && hnx-lab-probe prom $M 'count(hnx_lake_writer_oldest_pending_age_seconds > hnx_lake_writer_oldest_pending_limit_seconds)' --eq 0 --empty zero` |
| lake metadata integrity | `hnx-lab-probe prom $M 'min(hnx_lake_writer_measured{check="metadata"})' --eq 1 --empty cant && hnx-lab-probe prom $M 'count(hnx_lake_table_metadata_ok == 0)' --eq 0 --empty zero` |
| alert path | `hnx-lab-probe lastpost <prometheus state dir>/send-status.json 1200 && /usr/local/libexec/homelabnext/prometheus-alert-notify --self-test-storm` |
| model servers | `hnx-lab-probe http http://<card0>/health && ... http://<card1>/health && ... http://<front>/health` |

`hnx-lab-probe lastpost FILE MAX_AGE_S` reads the alert forwarder's record of its last post (`{time, ok, error}`): ok, and
younger than the bound. The forwarder posts a heartbeat every few minutes while it works, so a stale record is a path that
stopped posting.

`hnx-lab-probe notify-canary NOTIFY_JSON [--topic hnxconf-canary]` (LL-616) is the receiving-end check for the notify path: it publishes one
minimum-priority synthetic message to a scratch topic and reads it back with the same publish token (ntfy lets the publisher read only the
`hnxconf-*` scratch topics), exiting 1 when the post is refused, the service is unreachable, or the message was accepted but is not served
back. It refuses (exit 100, nothing sent) any topic that is not `hnxconf-*` or that equals the page topic in the config, so it can never
reach a topic the operator watches. Point it at the runner's own `notify.json`. `prom ... --empty cant` makes a series that should exist, and does not, exit 100 (could not measure).

## Hooks

* **readiness**: systemd, `hnx` and the register are present, the token has its form.
* **health**: the files are in place, the timer is armed and the last results document is younger than
  `lab_checks_results_max_age_s`. A red criterion is **not** unhealthy: that is the page's job. A checker that
  stopped running is the failure nobody is paged for, which is what health catches.

## Not here

* The criteria of the SOC data plane (source census, manager errors) arrive with the modules that own them
  (ADR-0049 decision 8). Until then a criterion is written in the site's register with the probes above.
* The generated `checks/<module>.yml` playbooks (every module's readiness and health hooks) are an operator-side
  gate that needs the deploy host's secrets; they are not run from this unit.
