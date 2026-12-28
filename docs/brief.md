---
summary: The daily brief a job writes from the lake, what each section reads, how a rule is read as new or chronic, and how an empty or stale source is named.
summary_of: outline:sha256:6679a5d201699f2d
---
# Daily brief

`hnx brief write --config FILE` reads the lake and writes one JSON document for the day
(`schemas/status/brief.schema.json`). It is plain code: no model is called, nothing is sent, and no
brief is ever deleted. Nothing runs it by itself: a site that does not schedule it has no brief.
It signs in to the lake as its own reader, `daily-brief`, with `SELECT` on the two tables below and
the password in an owner-only file.

The brief covers the 24 hours that end at `window_end_hour` (12:00 UTC by default) and compares
them with the seven days before. A written date is left alone unless `--replace`.

## Sections

| Section | Read from | State |
|---|---|---|
| Needs you | the other sections of this brief | built |
| What fired | `soc.detection_finding` | built |
| Blind spots | `soc.raw_archive` (sender names and times) | built |
| Reported in the wild, and we run it | vulnerability findings and a list of exploited CVEs | no source yet |
| Cases and response | the case store and the automation runs | no source yet |
| Honeypot | the decoy's event table | no source yet |
| Our own agents | the agent audit table | no source yet |

A section is `ok`, `empty` (the source holds nothing for the window), `stale` (the newest event is
older than `stale_hours` at the window's end: 6 for findings, 2 for the raw archive), `failed` (the read failed or hit its row limit) or
`no_source`. None of the last four is shown as a zero or as all clear.

"Who reported" can only compare with itself: a sender that was never seen this week is not listed,
because there is no list of the hosts that should report.

## How a rule is read

Only earlier days that hold findings count. **New**: the rule fired on none of them. **Chronic**:
on at least five sevenths of them, with five or more. **Recurring**: the rest. With no earlier day
it says so. **Rising**: today's count is at least 1.5 times the mean of those days; **falling**: at
most half; else **steady**.

A host listed in `fired.private_hosts` is counted and named, but no finding title of it is copied
into the brief; a card with no other title names that setting.

A card names up to three hosts, then "and N more", and holds its newest 20 alerts of the 24 hours:
time, host and title (at most 500 characters, a longer one ending in "…", control characters
removed). They are read with one more statement, for the rules that have a card; if that one fails
or runs out of time the cards stay, and an opened card says why its alerts could not be read. If the alerts of all cards would add more than
about 500 kB to the file, the oldest are left out and counted as not shown.

## Notices

Small things to hear once a day, never on the phone. Optional:

```yaml
notices:
  url: http://metrics.example.com
  items:            # at most 8
    - {name: missing-episodes, query: 'episode_missing_days > 7', label: episode,
       text: TV episodes still missing after a week}
```

Each item is one instant query (`GET /api/v1/query`, 10 s, at most 1 MiB, no redirect, no proxy).
Each result's `label` value is one name. "Needs you" gets one line: the `text`, a colon and the
names, at most 20 and then "and N more"; episodes of one show are written `Example Show S01E01,
S01E02`. No result, no line. A service that does not answer, or answers with an error or a partial
answer, gives "`text`: could not be read."; the rest of the brief stands and the run does not fail.

## Who wrote it

Every text block carries the `ai_answer` record (ADR-0061): `source` `code` (producer `hnx.brief`)
or `human` (the operator's "not covered" lines). A block written by a model must name its model role
or provider, and the schema refuses one that does not.

## Commands

A written date that says a source could not be read is written again by the next `write`.
`write` exits 0 (written, or already written), 1 (written, but a source could not be read), 2
(nothing written: settings, lake login or disk), 100 (unexpected). `check` loads the settings.
`show` prints a stored brief as text.
