<!-- SPDX-License-Identifier: Apache-2.0 -->
# ups

Ordered shutdown when a UPS runs on battery
([ADR-0042](../../docs/adr/0042-restores-are-tested-and-the-lab-can-cold-start.md) decision 9).
Each host shuts down only itself. Everything ships off, and switched on it is a dry run.

What it does, the triggers and what the operator does afterwards:
[docs/recovery.md](../../docs/recovery.md#when-the-power-fails-the-ups-plan).

## Switching it on

1. Give the site a `power` section, set `fleet_stop_dir` on the gateway's and the broker's
   registry rows ([stop files](../../docs/recovery.md#when-the-power-fails-the-ups-plan)), then write the plan:
   `hnx recovery ups plan --registry services.yml --guests guests --site site.yml --monitor ups-a=host-a --out plan.json`
2. On the monitoring host, role `nut_ups` with `nut_ups_listen_addresses`, a certificate
   (`nut_ups_tls_certfile`, or `_certpath` with `_certident_name` and `_certident_ref`) and one
   `nut_ups_remote_users` entry per other host.
3. On each host in the plan (it must carry hnx, role `hnx_runtime`), role `ups_shutdown`:

```yaml
ups_shutdown_logical_id: ups
ups_shutdown_enabled: true          # a dry run: it only says what it would do
ups_shutdown_act: false             # true lets it create stop files and shut this host down
ups_shutdown_plan_src: /path/on/the/controller/plan.json
ups_shutdown_upsd: ups.example.com  # on the monitoring host: localhost
ups_shutdown_user: host-b
ups_shutdown_password_ref: secret:ups/host-b
```

Read the dry run in `journalctl -u hnx-ups-shutdown` through one real outage or a test on the
UPS before setting `act`. `ups_shutdown_enabled: false` stops and disables a runner installed
earlier.

## Criteria

| Criterion | Passes when |
|---|---|
| `ups/power-declared` (F-20) | every machine names a known UPS or `none` with a reason |
| `ups/shutdown-plan-current` | the installed plan is what the site's files give, and each host's dry run creates the stop files first |

They read `site.yml`, `guests/`, `services.yml`, `plan.json` (the file the runner reads) and,
where `--stop-point` was used (it replaces what the registry places on that machine), `stop-points` (one `MACHINE=PATH` a line) in
`/etc/hnx-modules/ups`; the role writes `plan.json`, the site places the others. Without the files they could not measure; on a criteria runner's host the account of the unit reads them (the checks are installed with the units). No role of this module schedules them:
run them with the criteria runner or from a checkout. The second one makes the plan again
without `--selection`; a plan made with a module selection reads as out of date there.
