<!-- SPDX-License-Identifier: Apache-2.0 -->
# risk-score

Scores every host the SOC can see, every ten minutes, from the findings in the lake: how many
different kinds of suspicious thing it showed in the last 24 hours and 7 days (a repeat never adds).
A host the scorer cannot see has **no score**, never a zero, and is listed first. Plain-language
guide: [docs/risk.md](../../docs/risk.md); decisions: ADR-0060.

It is a feature module that names slots, never a product. The scorer is code in the runtime release
(`hnx risk`); this module places the settings, the expected host list, the reader's credential, one
service and one timer. It reads the lake only: it sends nothing, publishes no event and pages nobody.

## What it does each run

`hnx risk run` (under a file lock: a second start exits 0 and does nothing) reads the detection
findings as hourly buckets into a small SQLite ledger, proves which expected hosts can be seen,
scores each visible host over 24 and 168 hours, stores the scores and prunes. A run whose intake
failed or is behind stores **no** score and exits 1 (the unit fails; nothing is paged). Read it with
`hnx risk top`, `explain HOST`, `coverage` and `pairs` (these read the ledger, never the lake);
`hnx risk backfill --hours N` reads history once and stores a snapshot for every past hour that has a
full window behind it.

## What the overlay adds

* A guest for the `scorer` host role with the runtime release (`hnx_runtime`) applied, in the site's
  `modules.yml` selection, plus `config.lake_domain`, `lake_warehouse` and `lake_catalog`.
* The reader `risk-score` in the engine's logins, with `SELECT` on `soc.detection_finding` and
  `soc.raw_archive` only, and `secret:risk-score/reader-password` in the secret store.
* **`risk_score_expected`**, the hosts to prove (never empty). Each entry is
  `{name: <host as the SIEM names it>, sensor: true|false, reason: <why, required when sensor is false>}`;
  names are letters, digits, `_`, `.` and `-`, unique ignoring case. The overlay generates the list from
  its guest records.
* Optionally: `risk_score_unattributed_rules` (rule keys that describe somebody else's traffic),
  `risk_score_score` (per-rule `rule_confidence` and `rule_weight`, `weights`, `half_life_hours`, caps),
  `risk_score_silence_hours`, `risk_score_stale_minutes`, `risk_score_lake_ca_file`.

## Expected changes (optional, off by default)

Set `risk_score_expected_change_applies_file` to an absolute path and a file change that your own
rollout explains scores nothing. A change counts as expected only when the host has an apply record
that covers the time it was seen, and the same file, with the same hash, was seen on at least
`risk_score_expected_change_min_hosts` (2) hosts that were applied too; a host's finding is expected
only when every finding in that hour is. A rule that is not clear, or any read that fails, leaves the
score exactly as it would be without this. The expected lines are stored and stay visible under
"expected change (no points)" in `hnx risk explain`, and the run summary counts them.

* The applies file is JSON lines, `{"host", "started", "finished", "id"}` with RFC 3339 times with an
  offset. Something else writes and ships it; this module does not. A bad line, an apply longer than
  six hours, or one that ends in the future or before it starts is ignored and counted.
* The reader needs `SELECT` on `soc.file_activity` as well. Without it the query fails, the run
  still succeeds and says so in its summary, and nothing is treated as expected.
* `risk_score_expected_change_live_paths` (absolute prefixes, whole path components: `/etc/cron.d` matches
  `/etc/cron.d/x`, not `/etc/cron.daily/x`) names files your sensor reports at once; for them an apply
  must cover the change within `..._live_lag_minutes` (15) instead of the 13 hours. Empty by default.
  `..._never_paths` (default: the account, sudo, ssh and pam files) are never expected, and so is any
  `authorized_keys` or `authorized_keys2` file.
* Limit: any identical change on two or more hosts that were both rolled out to shortly before looks
  like the rollout, whether or not it went through the deploy path, so it is treated as expected. That
  is why the lines stay visible in `explain`.

## Process pairs (optional, off by default)

With `risk_score_process_pairs_enabled: true` a run also reads each closed UTC day once (two hours
after it ends) and keeps, per host, which program started which, as base names with version numbers,
ids and temporary names taken out. `hnx risk pairs --config FILE [--days N] [--host H]` lists what was
new after the first `risk_score_process_pairs_learn_days` (7) days; it reads the ledger alone, scores
nothing and pages nobody.

* A Linux host is measured only when an audit rule on the execve call has one of
  `risk_score_process_pairs_keys`. The baseline holds only what that rule records: one limited to login
  sessions leaves out everything a service starts. A Windows host needs Sysmon process creation (or 4688 with the parent name). Every
  other host is listed as `not measured`.
* Starts inside an apply of the same host (the applies file above) are not new.
* The first runs read `risk_score_process_pairs_backfill_days` (14) days, two a run. A day that cannot
  be read fails the run (the scores are stored first) and is read again.

## Hooks

`health` (settings, expected list and 0600 credential present; `hnx risk check` accepts them),
`readiness` (the runtime carries `hnx risk`; the credential is set), `backup` (declares the export),
`export`/`restore` (a consistent SQLite copy with its sha256; restore never over a ledger that holds
runs), `upgrade` (records the runtime release).

`risk_score_db_dump: true` copies the ledger every night (`risk_score_db_dump_calendar`, 08:10 UTC) with SQLite's online
backup while the module runs: `integrity_check` on the copy, one previous copy, mode 0600, lowest CPU and
I/O priority, into `<export>/db/`, with its own last-run record. Off by default.
