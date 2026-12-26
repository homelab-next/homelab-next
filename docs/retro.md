---
summary: "The retro job: sightings, tables, bounds, self-test, commands, the derived feeds (inbound pairs, rare domains) and the retro-hunt module."
summary_of: outline:sha256:c6912b0ca97b0e26
---
# The retro job

When a new indicator reaches the threat-intel platform, the lake's old events may already hold it.
The retro job looks. It is `hnx retro run`; the decisions are in
[ADR-0063](adr/0063-search-the-lakes-history-when-a-new-indicator-arrives.md) (status: accepted). A
person's own one-off search is `hnx retro sweep`: it reads the lake and stores nothing.

## What a sighting is

A **retro sighting** says: *this indicator appears in events that are older than the day we learned
of it.* It is a thing to look at, never a finding. It is labelled `found_how = retro` and
`caught_at_the_time = false` (the job can write no other value), TLP red, and the job
raises no alert, opens no case and tells nobody. Where the module writes its metrics file, the metrics
service warns that a run stored sightings (the count only). A person reads the rows and decides.

A URL is compared without its scheme. An `http_activity` row whose `url` is only a path is compared
as `host_name` and path together, so an `http` and an `https` indicator for the same address both
match it. The indicator is compared in the form a request shows: scheme and host in lower case, `/` for
an empty path, no fragment. A port in the indicator does not match a `host_name` that was stored
without one, and a path-only row that carries no `host_name` (the IDS sensor's HTTP records, as the
log pipeline maps them today) cannot match any URL.

It does not say the value was bad at the time, that anything happened, or that nothing else did.
Subdomains, addresses inside DNS answers, MD5 and SHA-1 are not matched.

## What it writes

Only its own namespace, `retro`, in three tables. Version 1 columns never change; a later slice
adds optional columns only. The DDL is pinned by golden files in `tests/retro/golden/`.

| Table | One row is | Key |
|---|---|---|
| `retro.indicator` | a value read from the platform, and whether it is searched | `indicator_id`, `batch_id` |
| `retro.sighting` | an indicator seen in one table for one entity (or one noisy row) | `sighting_id` |
| `retro.self_test` | the planted event of the negative control; removed after each run | `uid` |

`retro.indicator`: `indicator_id`, `kind` (`domain`, `ip`, `sha256`, `url`), `value`, `intel_type`
(the platform's own type), `attribute_id`, `batch_id`, `status` (`search` or `never_searched`),
`reason` (set when never searched), `seen_at`, `run_id`, `tlp`, `source`.

`retro.sighting`: `sighting_id`, `indicator_id`, `kind`, `value`, `event_table`, `event_column`,
`entity_kind`, `entity`, `events`, `entities`, `noisy`, `first_event`, `last_event`, `window_from`,
`window_to`, `table_oldest`, `intel_at`, `lag_s`, `found_at`, `found_how`, `caught_at_the_time`,
`batch_id`, `run_id`, `tlp`, `source`.

- `intel_at` is when the job first read the indicator. The platform's own attribute time is not
  used for it: some feeds re-touch it daily, so it cannot say when a value became known.
- `lag_s` is `intel_at - first_event` in seconds; negative when the event came after.
- `table_oldest` later than `window_from` means the table did not hold the whole window.
- `noisy` is true when more entities than `max_entities` saw the value. Then `entity` is `*`,
  `entities` is the count (at least that many when it was counted per span), and this is the only
  row for that indicator, table and column.

## The derived feeds: inbound pairs and rare domains

`hnx retro baseline` keeps two views of the lake's own history, in the same namespace. They alert
nobody; a row is a thing to look at. Off unless `retro_hunt_baseline_enabled` is set.

* `ingress_pair`: every (inside address, port, protocol) reached from outside the site's networks
  in the last `history_days`, with first seen, last seen and days seen. `ingress_new`: the pairs
  first seen on a day. Refused or unanswered connections are not counted. Nothing is new until the
  lake holds `learning_days` of network history.
* `rare_domain`: registrable domains asked for by at most `max_hosts` sources on a day and by none
  in the `history_days` before, with the newly-registered list's date and band (`cti.nrd`). The
  newly registered come first; `max_rows_per_day` bounds the list and the summary says how many
  there were.

Before switching it on, run `hnx retro baseline sql --config FILE` and run the two statements it
prints as any lake reader: they return counts per day only. If the new pairs are more than a few a
day, it is not ready. The login also needs `SELECT` on `cti.nrd`.

The settings file takes a `baseline` section: `inside` (required: IPv4 /8, /16 or /24 networks),
`learning_days` 14, `history_days` 30, `max_hosts` 2, `max_rows_per_day` 500, `max_rows` 50000,
`keep_days` 365, `catch_up_days` 3.

## Never searched

Every value is stored. These are stored with `status = never_searched` and a fixed reason, and are
never part of a statement: loopback, link-local, multicast, unspecified, "private or documentation
address", reserved, "on the ignore list", an unstored hash type, a value that is not a domain,
address, SHA-256 or URL, "type says X, value reads as Y", and "a big public resolver" (a short list
in the code of the addresses and names half the Internet asks; a URL on one of them is still
searched). Content delivery networks are not listed: add their addresses or names to the ignore
settings if they make noise; until then one value costs at most one noisy row per table and column.

**The platform's warning lists.** Every search asks which switched-on lists match. A value on a list
of the category `false_positive` is stored as never searched, with the reason `on a warning list:
NAME` (the first such list of the reply, cut at 200 characters). A list of the category `known` (a
"known identifier") does not stop the search. The summary's `warning_lists` says how many of the
values read are on a `false_positive` list. Zero can also mean that no list is switched on: the platform ships them off
(the [misp module](../modules/misp/README.md) can switch chosen ones on). A value that was searched
before its list was switched on is not taken back. Choose the lists with care: a list of host names
that also covers the type `url` stops every URL on those hosts from being searched, and lists of
cloud ranges, link shorteners or popular sites hold what attackers use too.

## Bounds

Every bound is in the settings file with a hard ceiling in code; a value above its ceiling is
refused, never clamped. The defaults are starting notes, not gates.

| Setting | Default | Ceiling |
|---|---|---|
| `lookback_days` | 30 | 365 |
| `span_days` | 7 | 31 |
| `statement_deadline_s` | 300 | 900 |
| `batch_size` | 2000 | 5000 |
| `chunk_size` (values per detail statement) | 200 | 400 |
| `max_statements_per_run` | 400 | 2000 |
| `max_runtime_s` | 3000 | 21600 |
| `max_indicators_per_day` | 20000 | 200000 |
| `max_pages_per_run` | 50 | 500 |
| `max_entities` | 50 | 500 |
| `first_days` (the first run reads this far back) | 0 | 30 |
| `overlap_hours` (each walk starts this long before its mark) | 12 | 168 |
| `search_timeout_s` (one search of the platform) | 60 | 600 |

The platform page size is fixed at 1000. At load, one batch must fit in one run and in one day;
otherwise the settings are refused with the two numbers.

## How a run goes

1. Load the state, make sure the tables exist.
2. **Self-test** (below). A failure stops the run: exit 3, the platform is not read, nothing moves.
3. **Intake**, per platform type (`domain`, `hostname`, `ip-src`, `ip-dst`, `sha256`, `url`): what was
   created or changed since the type's mark, see [below](#how-the-platform-is-read). Under a small
   `max_pages_per_run` the type that has waited longest for a page goes first, and a type that was
   not read to the end is listed in `types_unfinished`.
4. **Sweep**, oldest batch first: per event table and span one joined summary statement, then the
   per-entity detail for values on few entities. Work over a bound waits and is counted.
5. Write the summary: standard output and `state_dir/last-run.json`.

A batch is written whole or not at all. The lake is written first and the state second; a crash
between them redoes the work: the intake names its batches in the state before writing them and
removes those rows before reading the page again, and the sweep's write deletes that batch's old
rows first.

## How the platform is read

The job keeps one **mark** per type: a time up to which every attribute has been read. It asks for
everything the platform changed from the mark (less an overlap) to the moment the run began, oldest
first, in slices of two days and pages of 1000, and moves the mark when that walk is at its end. Every
search has a time bound and is ordered by time, then id; a platform with tens of millions of
attributes answers it from its index in well under a second, while a search ordered by id alone sorts
everything it holds and may not end. A reply outside the bound or in another order fails the run.

| Case | What happens |
|---|---|
| The first run | The mark is set to now and no history is read. `first_days` reads that many days back. One search a type is sent, so a wrong key fails here. The mark is kept once the platform has answered: a first run that never reached it leaves none. |
| Many rows with the same time at a page border | The next page starts at that same second again. A second with more rows than a page is paged by position, each page starting a little above the place reached. |
| A row arrives with an older time (a feed or another server that keeps the source's time, a long import, an event opened to the account later) | It is read when it is at most `overlap_hours` behind the mark. **Later than that it is not read**: raise the overlap for such a feed, or sweep its values with `hnx retro sweep`. |
| A row with a time in the future | It is read when that time has come; it does not move the mark. |
| The same row or value comes again | Known by kind and normalised value for 366 days: not stored and not searched again, whichever attribute, event or sibling type carries it. A value stored as never searched that may be searched now (it left the ignore list) is new when it comes again. |
| An old attribute was changed | A new value is searched like a new one. So is one the job never stored, because it is older than the first run. With the value already stored (a new comment, a feed's daily touch) it is known. |
| A bulk import larger than the page cap | The run stops at `max_pages_per_run`; the next one goes on at that place, not at the overlap. `left` names the type, the time it is read to and the hours still to read (the platform cannot count them without reading them). |
| A search gets no answer in `search_timeout_s` | The run starts no other search: the first one may still run in the platform's database, where it has to be ended. What was stored before is swept, then the run fails with exit 100. The next run starts with another type. For a week the type is asked for in quarter slices (a quarter again after each further timeout, never under an hour), then in whole ones. |
| The platform takes values on its allow list out of a page | Its own count says whether more follows, and the walk goes on. |
| The account's role allows fewer rows a search than a page | The run fails with exit 100 and says how many rows the role allows: lift the role's result limit. The mark does not pass the rows that were held back. |
| The clock is wrong | A run whose clock is more than five minutes ahead of the platform's, or behind a time already read to, is refused (exit 2) before a mark moves. |
| The state holds the id marks of an earlier version | They are ignored with a log line, and each type starts as on a first run. The waiting queue stays. |

The platform's clock comes from its reply; behind a proxy that leaves the `Date` header out, a clock that
is ahead cannot be seen. When it was an *earlier* run's clock that was ahead, the marks lie in the
future and every run is refused. Then stop the timer, take the types' entries out of `types` in
`state.json`, set `first_days` to reach back before that run, and run the job once: values that are
stored already are known.

## Reading the summary

`intake.read` is what the platform gave, and is the sum of `known`, `search` and `never_searched`; with an
overlap, some `known` on every run is normal.

`waiting` is never left out and never folded into "nothing found": a run that found nothing and left
work waiting says so (`status: waiting`; `why` is `daily cap`, `statement budget`, `time budget` or
`page cap`). A run that could not read the platform to the end sweeps what it has, writes its summary
(`status` and `why` are `platform not read`) and then fails. `tables_short` names event tables that held less than the window: a zero there is not
clean days. There is no `retro.sweep` table yet, so the state file and `hnx retro status` are the
only record that a batch was swept and found nothing.

## The self-test

Before each real run the job plants one event in `retro.self_test` (upper case, trailing dot) and
two indicators, one planted and one absent, and runs the real statement builders on them. It passes
only if the plant is found exactly once and the absent value not at all. It proves the statement
builder, the join, the case and dot folding, the time bound, the namespace, the engine sign-in and
the read and write rights on `retro`. It does **not** prove that the four real event tables hold
the columns the sweep names, or that events are arriving.

## Commands and exit codes

| Command | Does |
|---|---|
| `hnx retro run --config F [--now T] [--json]` | the run above |
| `hnx retro self-test --config F [--json]` | step 2 alone |
| `hnx retro check --config F` | load and check the settings; no lake, no platform |
| `hnx retro status --config F [--json]` | the last run and the queue; reads no lake |

Exit: 0 the command ran (hits or not, work waiting or not); 2 settings or a refusal (including a
lost state); 3 the self-test did not find its plant; 100 the lake or the platform could not be read.
`run` has no option to skip the self-test.

## The module

The module `retro-hunt` ([README](../modules/retro-hunt/README.md)) puts the job on a host: the
settings, the lake login's password and a platform key of its own (two owner-only files), the
platform's CA, one service and one daily timer (03:40 UTC by default, a random delay of up to five
minutes). The settings are checked by `hnx retro check` before they replace the live file, so a bad
or unknown setting stops the deploy and the old file stays. The unit runs exactly
`hnx retro run --config <file>`, so the self-test cannot be skipped, and reports each run to the
shared last-run record. Exit 2, 3 and 100 fail the unit on purpose; nothing is paged.

The state (`state.json`) holds the marks and the waiting queue. The module exports and restores
it with a sha256, and never restores over a state that holds a queue.

The lake grants are the site's, not this repository's: the login `retro-hunt` may `SELECT` on the
four event tables and may create, read, insert and delete in the namespace `retro`, and nothing
else; the risk scorer's login has no grant on `retro`.
