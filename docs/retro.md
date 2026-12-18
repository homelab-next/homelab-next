---
summary: "How to read hnx retro: what the retro schema stores, how the run and day caps hold work back without losing it, and the commands for sightings and rulings."
summary_of: outline:sha256:9a01903965327fa7
---
# Retro: re-check old logs for new indicators

When a new indicator arrives (a domain, an address, a SHA-256 hash or a URL), `hnx retro` searches
the lake's past events for it. A hit means "this indicator was in our old events", found later; it
is a thing to look at, never a finding. Nothing pages anyone, opens a case or blocks anything.

## What is stored

Four tables in the lake's own `retro` schema, owned by the retro login. All are append only: the
login inserts, and nothing is ever updated or deleted. No `soc` table is read for storage or written.

- `indicator`: one row per state of an indicator. It is `queued`, then `swept` or `skipped` (with
  the reason). The newest row of an indicator is its state. A swept row names the window really
  searched and `tables_short`, the tables that held less than the window (a zero there is not clean days).
- `sighting`: one row per indicator, table and entity seen. Every row says `found_how = retro` and
  `caught_at_the_time = false`, and carries TLP red. An indicator seen on more than `noisy_entities`
  entities gives one summary row marked `noisy` instead.
- `run`: one row per run: the numbers, what waited, what was skipped and why, the notes.
- `ruling`: a person's call on a sighting. The newest ruling stands; the older ones stay as history.

## The caps

Each run is bounded, and what does not fit stays `queued` for the next run. It is counted as
`waiting` (and `skipped_budget`) in the run record, so a small cap never looks like "nothing found".

- per run: `max_statements` and `max_seconds`; per day: `max_indicators_per_day`
- per statement: `deadline_s`, and `max_rows`, which is an error ("not searched whole"), never a cut answer

The defaults are starting points. Set the caps from the first measured run, not from a guess.
One run at a time (a file lock); a second start exits 0.

## Commands

| Command | What it does |
|---|---|
| `hnx retro run --config F [--indicators-file L]` | queue the list, then sweep the queue within the caps and store sightings |
| `hnx retro list [--open] [--json]` | sightings, newest first; `--open` means no ruling yet |
| `hnx retro show SIGHTING` | one sighting, its window and the rulings |
| `hnx retro status` | last run, the queue, skipped by reason, "found later: N" |
| `hnx retro rule SIGHTING benign\|confirmed\|needs_case\|wrong_indicator --by NAME --note TEXT` | append a ruling |
| `hnx retro ignore VALUE --reason TEXT` | never search this domain or network again (the site's ignore file) |
| `hnx retro sweep --indicators-file L` | a person's own read-only sweep that stores nothing |

A ruling can be given or changed at any time. `needs_case` and `confirmed` are notes for a person
to act on later; nothing here opens a case or writes to the threat-intel platform.
