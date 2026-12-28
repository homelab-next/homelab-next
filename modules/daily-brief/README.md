<!-- SPDX-License-Identifier: Apache-2.0 -->
# daily-brief

Writes one dated brief a day from the lake: what fired in the last 24 hours against the seven days
before, who reported this week and not today, what needs a person, and which sections have no
source yet. Plain code, no model. It sends nothing and pages nobody; nothing deletes a brief.
The command, the document and the reading rules: [docs/brief.md](../../docs/brief.md).

## What the overlay adds

* A guest for the `writer` host role with the runtime release (`hnx_runtime`), in the site's
  `modules.yml`, plus `config.lake_domain`, `lake_warehouse` and `lake_catalog`.
* The engine login `daily-brief` with `SELECT` on `soc.detection_finding` and `soc.raw_archive`
  only, and `secret:daily-brief/reader-password` in the secret store.
* `daily_brief_private_hosts` for a machine whose alert titles must not be copied (a person's PC).
  Its alert cards still give the time and the host, and say that this setting hides the titles.
* Optionally `daily_brief_notices_url` and `daily_brief_notices`: lines of "Needs you" from the
  site's metrics service ([docs/brief.md](../../docs/brief.md#notices)). Empty address: off.
* Optionally `daily_brief_not_covered` (the operator's lines) and `daily_brief_reader_group` (the
  status hub's group, so it can read the briefs).
  Set it at the first install: briefs written before it is set keep their old group.

The timer runs at 12:30 UTC. A run that could not read a source still writes the brief, which says
so, and fails its unit (read it from the last-run record; give that source a seat route, not a
phone route).

## Hooks

`health`, `readiness`, `backup` (the briefs folder), `export`/`restore` (the dated files; restore
keeps a date that is written; name the export directory, not its `briefs` folder), `upgrade`. Export
and import on staging: [staging-proof.md](staging-proof.md).

A missed day, while the lake still holds it, run as the service user with the unit's endpoints
(`--collect`: a run that exits 1 leaves no failed unit behind):

    systemd-run --wait --pipe --collect --uid=hnx-daily-brief --gid=hnx-daily-brief \
      -p EnvironmentFile=/etc/hnx-modules/daily-brief/brief.env /opt/hnx/bin/hnx brief write \
      --config /etc/hnx-modules/daily-brief/brief.yml --date YYYY-MM-DD
