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
`hnx risk top`, `explain HOST` and `coverage` (these read the ledger, never the lake);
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

## Hooks

`health` (settings, expected list and 0600 credential present; `hnx risk check` accepts them),
`readiness` (the runtime carries `hnx risk`; the credential is set), `backup` (declares the export),
`export`/`restore` (a consistent SQLite copy with its sha256; restore never over a ledger that holds
runs), `upgrade` (records the runtime release).
