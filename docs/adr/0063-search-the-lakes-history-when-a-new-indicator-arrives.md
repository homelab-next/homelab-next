---
summary: New threat-intel indicators are searched in a bounded window of the lake's history; a hit is stored as found later, never as a detection.
summary_of: outline:sha256:a8e495b12c4e4cce
build: partly
---
# ADR-0063: Search the lake's history when a new indicator arrives, and label a hit as found later

- **Status:** accepted (by the operator, 2026-12-22)
- **Date:** 2026-12-18
- **Related:** ADR-0027, ADR-0033, ADR-0056, ADR-0060, [lake](../../homelabnext/lake/README.md),
  [checklist](../checklist.md) E-03, `homelabnext/retro/`, `modules/retro-hunt/`
- **Depends-on:** ADR-0027, ADR-0033

## Context

The threat-intel platform learns indicators after the fact: a domain is listed days after a host
resolved it. The lake keeps a year of events, yet nothing looks back when an indicator arrives,
and the indicator ingest records no sightings. A hit found this way is a different fact from an
alert: nothing caught it when it happened. If it were stored with the findings it would inflate
detection counts and a host's risk score with something no rule saw. Feeds publish indicators by
the hundred thousand, so one query per indicator does not fit a shared engine.

## Decision

1. **A feature module `retro-hunt`** with the code in the runtime release (`hnx retro`): settings,
   one lake login, one threat-intel key, one service and one timer, and a last-run record.
2. **New means a higher attribute id.** The job keeps a per-type watermark of the highest
   attribute id it has handled and reads only detection-flagged attributes above it. A first
   install starts at the platform's current highest id; older indicators are swept only by an
   explicit, person-started command.
   *Note (2026-12-23):* the mark is now a time, not an id: a platform with tens of millions of
   attributes did not finish a search ordered by id, and its search has no "id above N". New
   means a value (kind and normalised value) the job has not stored in the last year, on an
   attribute created or changed since the mark less an overlap; the first run starts at the
   current time. The rest of this decision stands. Details: [docs/retro.md](../retro.md).
3. **Indicators are swept as a batch.** New indicators are written to `retro.indicator`; a sweep
   statement joins one event table to one batch over one span of whole UTC days on the partition
   column. Matching is equality on a normalised value (domain, address, SHA-256, URL).
4. **Every bound is in code.** A look-back of at most 365 days (30 by default), a span of days per
   statement, a statement deadline, a row limit that is an error and never a short answer, a
   statement and time budget per run, and an indicator cap per day. Work over a budget waits and
   is counted; it is never dropped and never reported as "nothing found".
5. **Some values are never searched:** private, loopback, link-local and documentation addresses,
   the site's ignore lists, and values the platform's warning lists flag. Each is stored with its
   reason.
6. **A hit is a row in `retro.sighting`** with `found_how: retro` and `caught_at_the_time: false`,
   the window really searched, the first and last event and the lag between event and intel. An
   indicator seen on more entities than a bound is one row marked `noisy`.
7. **A retro sighting is never a detection.** The package has no writer for a `soc` table, emits
   no alert or event and imports no notify function; a test proves each. The rows live in their
   own schema, which the risk scorer's login cannot read.
8. **A person rules, any time.** `hnx retro rule` appends `benign`, `confirmed`, `needs_case` or
   `wrong_indicator` to `retro.ruling`; the newest ruling wins and nothing is edited. The job opens
   no case and pages nobody.
9. **Rows are `red`** (ADR-0033: a lab sighting is red even when the indicator is `clear`).

Example: `bad.example.com` is listed on day 10. The sweep finds that the host `web-a.example.com`
resolved it on day 3. The sighting says found later, lag seven days; the day-3 detection count
does not change.

## Consequences

- A late indicator is checked against history without a person asking.
- Detection counts and risk scores keep meaning "seen at the time".
- The job is a second reader of the threat-intel platform; warm, that is one page per type.
- Subdomains, addresses in DNS answers, MD5 and SHA-1 are not matched in this release.
- A too-small cap shows as a growing `waiting` count, which someone must look at.

## Alternatives

- One query per indicator (the referenced design): rejected, cost grows with the feed, not the lake.
- Write hits to the findings table with a label: rejected, every reader of that table would have
  to know the label, and the risk scorer would count it until it did.
- Extend the indicator ingest: rejected, it is a standard-library script with a graph login and no
  lake client; the sweep's bounds and tests live with the lake library.
- Report sightings back to the platform automatically: rejected for this release; a sighting
  shared before a person confirms it spreads a possible false match.
