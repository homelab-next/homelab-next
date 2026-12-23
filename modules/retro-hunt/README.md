<!-- SPDX-License-Identifier: Apache-2.0 -->
# retro-hunt

Once a day it reads the threat-intel platform's new indicators and searches the lake's event
history for them. A hit is "found later, not caught at the time": a thing to look at, not a finding.
Plain-language guide: [docs/retro.md](../../docs/retro.md); decisions: ADR-0063.
It names slots, never a product. The job is `hnx retro run` in the runtime release; this module
places its settings, two credentials, the platform's CA, a service and a daily timer (03:40 UTC).
The job sends nothing: a failed run (exit 2, 3 or 100) fails the unit and shows in the last-run
record. Every run first proves on a test table that a planted indicator is found.

## Hits

With `retro_hunt_textfile_dir` (the host exporter's directory) set, the job writes
`hnx_retro_hunt.prom`, and the metrics service's `RetroHuntSighting` warning fires on a sighting
until the next run starts. Who hears it is the site's choice (`prometheus_alert_seat_only`). A
metrics file that cannot be written fails the run.

## What the overlay adds

* A guest for the `job` host role with the runtime release (`hnx_runtime`) applied, in the site's
  `modules.yml` selection, plus `config.lake_domain`, `lake_warehouse`, `lake_catalog`, `intel_url`.
* Three secrets: `secret:retro-hunt/reader-password` (the lake login), `secret:retro-hunt/threat-intel-key`
  (a platform account of its own, read access to attributes only; never the ingest's key) and
  `secret:retro-hunt/ca` (the platform's CA).
* Optionally the bounds and how the platform is read (`retro_hunt_lookback_days`, `..._batch_size`,
  `..._first_days`, `..._overlap_hours` and the others; each has a hard ceiling in the command, and a value
  above it stops the deploy), `retro_hunt_ignore_domains`, `..._ignore_networks`, `..._oncalendar`.

## Derived feeds (off by default)

`retro_hunt_baseline_enabled` with `retro_hunt_baseline_inside` (the site's networks) adds `hnx retro
baseline run` after the daily run: inbound pairs and rare domains (docs/retro.md). The login then also
needs `SELECT` on `cti.nrd`.

## Lake grants (the site applies them)

The login `retro-hunt` may `SELECT` on `soc.dns_activity`, `soc.http_activity`,
`soc.network_activity` and `soc.file_activity`, and may create, read, insert and delete in the
namespace `retro`, and nothing else. The risk scorer's login has no grant on `retro`. This module
states the grants and tests its own side only (the job writes nowhere but `retro`); the proof that
the grants hold is a check on the live lake.

## Hooks

`health` (settings, CA and both credentials present, the credentials 0600; `hnx retro check` accepts
the settings as the service user; it runs no job and calls no lake), `readiness` (the runtime
answers `hnx retro run --help`; every secret is set), `backup` (declares the export), `export` and
`restore` (a copy of the state with its sha256; restore never over a state that holds a queue),
`upgrade` (records the runtime release).
