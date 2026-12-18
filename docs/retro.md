---
summary: "How to read hnx retro: the retro schema, the run and day caps, reading new indicators from the intel service by watermark, and the commands for sightings."
summary_of: outline:sha256:a6ea4f8234413421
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

## Reading new indicators

`homelabnext/retro/intel.py` reads new indicators from the threat-intel service. It is a library
for now: nothing schedules it until the module slice, and `hnx retro run` still takes a list file.

- Per type (domain, hostname, ip-dst, ip-src, sha256, url) it asks for detection-flagged attributes,
  newest first, one page at a time, with lean parameters and the service's warning lists enforced.
- It keeps a watermark per type, the highest attribute id done, in a small state file written
  atomically. Only ids above it are returned.
- The watermark moves only after the batch is stored as `queued`. If the store fails, the next run
  reads the same attributes again.
- A type with no state yet starts at its current highest id and reads no history. A deeper backfill is
  a person's own `hnx retro sweep` of a list.
- A run reads at most a few pages per type. If it ends before reaching the watermark, the type is
  listed under `gaps` in the result: counted, never silent.
- An attribute of a type the reader did not ask for is ignored and counted by type.
- TLS is checked against a CA file, host name included. A missing or unusable CA file is refused before
  any connection, and there is no way to turn the check off. A 4xx or a redirect is not retried; a
  5xx or a dropped connection is, a few times with a growing wait. The key is read from a file and never
  appears in a message or in the state file.
- A damaged state file is refused rather than started afresh, which would skip what arrived meanwhile.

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
