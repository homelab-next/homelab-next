<!-- SPDX-License-Identifier: Apache-2.0 -->
# core-recovery

The recovery criteria of the core ([ADR-0042](../../docs/adr/0042-restores-are-tested-and-the-lab-can-cold-start.md)
decision 4). A core module: every site has it. It adds no guest or service.

| Criterion | Passes when |
|---|---|
| `core-recovery/restores-proven` (F-10) | every listed guest was verified in a drill within 90 days |
| `core-recovery/recovery-targets-met` (F-14) | each `recovery` entry's export was restored and the drill's time is within its `rto` |
| `core-recovery/exports-exercised` (X-07) | each `recovery` entry's export was verified in a drill within 90 days |
| `core-recovery/dumps-current` (half of X-02) | each `recovery` entry has a dump by its method, younger than its `rpo` |
| `core-recovery/engines-supported` | no pinned data engine is past its end of support, and every date was looked up |

The first four run daily: a drill runs at most daily and its limit is counted in days, so an
hourly run only repeats an answer. `engines-supported` runs weekly. Exit 100 (could not measure)
when a check cannot judge; that is never a pass.

## On the backup host

The role `core_recovery` runs all but the last as a daily timer (14:23 UTC). Off by default. Set on
the backup host, which must carry hnx (`/opt/hnx`):

```yaml
core_recovery_logical_id: core-recovery
core_recovery_schedule_enabled: true
core_recovery_registry_src: /path/on/the/controller/services.yml
core_recovery_required_guests: [app-01]   # the ids in drills.json that must have a drill
core_recovery_manifests_dir: ""           # optional: export manifests, to judge dumps too
```

It is the unit `hnx-recovery-checks` and runs as the account of that name. It reads the copy of
`drills.json` that systemd hands it for the run (`LoadCredential`; no secret) and changes nothing but
its results: `recovery-checks.daily.json` in the criteria runner's results directory
(`/var/lib/hnx-criteria/results`). For the hub, list `recovery-checks` in the results pull's
`bundle.modules` and add a `poll-file` source (mapping `invariants-results`) for
`invariants/recovery-checks.daily.json`; without the source nothing reads it. The role installs no
reader and pages nothing (the drill pages on its own changes).

`tasks_from: remove` takes it away, and does nothing where the role's unit is not there: after an
install that stopped half way, finish the install first, then remove.

A site that also runs the [criteria runner](../../docs/status.md) leaves what this role runs out of
the assembled register, or those criteria also run there, without the records:

```sh
hnx invariants assemble --modules-dir modules --module core-recovery --out assembled.yml \
  --without core-recovery/restores-proven --without core-recovery/recovery-targets-met \
  --without core-recovery/exports-exercised --without core-recovery/dumps-current
```

The two share no unit, account or results file.

On a host, the runner runs the checks `hnx invariants units` installed (no source tree). Without
`--without`, the first four run there too, as the unit's account, and could not measure until the
site puts what they read, readable by that account:

| What | Where |
|---|---|
| the drill records | `/var/lib/homelabnext/restore-drill/drills.json` |
| the service registry | `/etc/hnx-modules/core-recovery/services.yml` |
| the guests that must have a drill, one id per line | `/etc/hnx-modules/core-recovery/required-guests.txt` |
| the export manifests | `/var/lib/homelabnext/recovery/manifests` |

`engines-supported` needs the image pins and no source tree: `hnx invariants units` reads them at
deploy time and they are installed beside the check (see [End of life](#end-of-life)).

Dumps are judged only with `core_recovery_manifests_dir`. Nothing brings the manifests there: the
site does, readable by the unit's account, one folder per registry host where two hosts run one
application. Not judged by any of this: that every stateful row has a `recovery` entry, and that
registry rows match live listeners.

The time judged by F-14 is the guest restore and its checks: no drill starts a service yet.
The end-of-life check is not run here: the role `core_recovery` installs no pins. The criterion
units (role `criteria_runner`) run it.

## End of life

[data/end-of-life.yml](data/end-of-life.yml) has one row per data engine and the vendor's own version
line the modules pin, and names every other pinned image under `not_engines`.

The pins are read from role variables (also split over `_repository`, `_tag` and `_digests`),
compose files and Dockerfiles. An image that cannot be put together is "not looked up". A release a
role downloads (`_release_repository` and `_version`) is judged when a row names it: the secret
store's is in its image's row. Not read: any other software installed from an archive (for example
`nats-server` in `events_bus`), and an image a site supplies itself in a required variable.

`--site lab/modules.yml` judges the selected modules, the core modules and `ansible/roles` only (no
compose stack); a selected module that is not in this tree is "not looked up". Without `--site` the
whole tree is judged, so a module the site does not run can fail it, and the first line says so.
The shipped criterion names no selection.

| Row | Result |
|---|---|
| ends within 90 days | warning |
| ended | fail; a `rolling` line warns for 180 days first |
| ended and `accepted` | warning until its day, while the cited file is there and names the product |
| `none-published` | ok for 180 days after `looked_up`, then "look again" (exit 100) |
| nobody looked | "not looked up" (exit 100) |

The workflow [end-of-life](../../.github/workflows/end-of-life.yml) runs the criterion on this tree
every Monday through `hnx invariants run`. A failure fails the run and is put in one tracking issue.
**On a host** (role `criteria_runner`), `hnx invariants units` writes `data/pins.json` (the pins and
the day they were read) and `data/pin-freshness.json` (the report) beside the check. Give it `--site
lab/modules.yml`, or the whole tree is judged. The host judges what the last deploy read: pins older
than 35 days, or a report older than 14 days, are "could not measure". The day is the day the tree was
read, not the tree's age: from a git checkout the first line also names the commit and its date. So make the report, render and
install the units at least every 14 days.

The check also reads the pin-freshness report (`python tools/pin_freshness.py report --json
build/pin-freshness.json`, or `--freshness FILE`). Missing, unreadable, dated in the future or
older than 14 days is "could not measure" (exit 100), never a pass; a row past its end still fails.
Newer releases are listed as information. The `pin-freshness` workflow uploads the report and
`end-of-life` downloads the newest one.

A site writes it itself. Run this in the checkout before the check, or before `hnx invariants units`
(which takes `build/pin-freshness.json`, or `--freshness FILE`), at least every 14 days (a weekly
timer does; it asks the releases upstream, so it needs the network). Without it the criterion could
not measure:

```sh
python tools/pin_freshness.py report --json build/pin-freshness.json
```

Read 2026-12-27, the check fails on no row. It warns on Elasticsearch 8.10, RabbitMQ 3.13, MongoDB 5.0 and 6.0 (all
accepted until 2027-03-31; an upgrade from 4.4 only passes through the two MongoDB lines), NiFi 2.12 and Prometheus 3.17.
