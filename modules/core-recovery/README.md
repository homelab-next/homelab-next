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

All run daily. Exit 100 (could not measure) when a check cannot judge; that is never a pass.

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

It runs as `hnx-core-recovery`, reads the copy of `drills.json` that systemd hands it for the run
(`LoadCredential`; no secret) and changes nothing but its results, `core-recovery.daily.json` in the criteria runner's results directory
(`/var/lib/hnx-criteria/results`), where the hub's reader takes it. The role installs no reader and
pages nothing (the drill pages on its own changes). `tasks_from: remove` takes it away.

Dumps are judged only with `core_recovery_manifests_dir`. Nothing brings the manifests there: the
site does, readable by the unit's account, one folder per registry host where two hosts run one
application. Not judged by any of this: that every stateful row has a `recovery` entry, and that
registry rows match live listeners.

The time judged by F-14 is the guest restore and its checks: no drill starts a service yet.
The end-of-life check is not run here: it reads the pins of a source tree, which a backup host
does not hold.

## End of life

[data/end-of-life.yml](data/end-of-life.yml) has one row per data engine and the vendor's own version
line the modules pin, and names every other pinned image under `not_engines`.

The pins are read from role variables (also split over `_repository`, `_tag` and `_digests`),
compose files and Dockerfiles. An image that cannot be put together is "not looked up". Not read:
software a role installs from an archive (for example `nats-server` in `events_bus`), and an image a
site supplies itself in a required variable.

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

**No role schedules this one, so it does not turn red on a site by itself.** Run the check, or
schedule the register from a checkout.

Read 2026-12-27, the check fails on two rows: **Elasticsearch 8.10** and **RabbitMQ 3.12**, neither
accepted anywhere. It warns on MongoDB 4.4 (accepted until 2027-06-30), NiFi 2.12, Prometheus 3.15 and Prometheus 3.17.
