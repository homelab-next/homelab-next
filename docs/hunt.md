---
summary: "Intel to hunts: the hypothesis card of a threat lead (`hnx hunt propose`), the read-only hunt of one card (`hnx hunt run`) and its verdicts."
summary_of: outline:sha256:e075f2b62838afc9
---
# Intel to hunts

One threat lead, or one research report, becomes one **hypothesis card**; a person reads it; the card is hunted, read-only.
This first part is the card and the hunt. It files nothing, stores nothing and schedules nothing.

```
hnx hunt propose --leads-file examples/hunt/leads.json --attack-snapshot examples/hunt/attack-ids.yml --json
hnx hunt propose --report-file examples/hunt/report.json --attack-snapshot examples/hunt/attack-ids.yml --json
hnx hunt run --hypothesis card.json --config examples/hunt/config.yml --print
```

## The card

`propose` reads rows of `cti.threat_lead` from a file. No model is asked.

- A card is made only for a lead that matches the stack and names at least one technique the
  ATT&CK snapshot knows. A lead without a card is counted with the reason. The snapshot in
  `examples/hunt/` is a short example: give your engine's own.
- The id comes from the lead's id, so one report never makes a second card.
- Confidence is the lead's word, and only ever lowered: fewer than three sources is `low`.
- What to search for comes from the blue planner's `observables`; the lead's free text is cleaned
  and shown only as quoted lines.
- `not_hunted` lists what the lead named and no read covers: everything the planner leaves out, an
  md5 or sha1 (no table holds one), an unknown technique id, a cut text, and any backticked span or
  address- or path-like word in the lead's texts that is not searched for. Bare numbers share one
  line, and the names of the lead's fields are not listed. `dropped` is the
  entries the planner and the technique check left out, with their reasons.
- `coverage` and `already_checked` are taken from the lead document when it carries them,
  otherwise every technique is `unknown`.
- `plan` is what a hunt reads: technique ids (and their parents), and one read per observable, table
  and way to match. It has a digest. `run` rebuilds the plan from the card and refuses a card whose
  plan differs, so a card cannot name a table or a column of its own.

## A card from a research report

`--report-file` takes one record of module `cti-research` (`hnx-cti-research/1`). The report is text a
model wrote from web pages and nobody has reviewed, so little of it is used:

- Only a run that ended `ok`, marked `amber` or lower.
- A technique counts when its id stands in a sentence of the report (its source lists are left out),
  the ATT&CK snapshot knows it, and that sentence cites a page by number which the report's appended
  source list and the record's `sources` both hold. Those pages are the card's `source.urls`.
- Confidence is always `low`: the record states none. The reasons say that the report is unreviewed,
  and when every cited page is MITRE ATT&CK's own, that the use of the technique is the report's claim.
- The sentences are shown as quoted lines. Nothing named in them is searched for, so a hunt of such a
  card reads only the findings tagged with its techniques, and a clean negative is weak.
- The id comes from the report's run id, so one report never makes a second card.

A report without a card is counted by reason under `reports_without_a_card`. That is not an error.

## The hunt

The hunt reads as `analyzer:hunt` and signs in as that account. The config carries its entry in the
own copy of the site's `tlp_readers` entry, and the ceiling has to be `red`: a lower one hides rows that the hunt cannot
count, so "not found" would say nothing about them, and `run` refuses (exit 2). The result is marked
`red`.

Every statement is one `SELECT` that passes the lake reader's `select_only`, with bound values and a
time range of whole UTC days on the partition column. The reader's account and the engine's deadline
are the real limits. It reads: what each table and each searched column holds in the window, the
findings tagged with the technique, its parent or (for a technique without a dot) its
sub-techniques, per host and rule, and one count per observable read.

**A clean negative is given only when every thing the lead named was searched in a column that can
show it, over the whole window; any doubt makes it weak, with the reason in words.**

"Over the whole window" means, for each table read and each column searched in it: a value within the
first hour, one in the last hour, and one on every day before today.

What a clean negative still cannot tell, so do not read it as more:

- A gap shorter than a day in the middle, or a column filled in only some rows, is not seen.
- A table is judged over all hosts together: one host that sends nothing is not seen. That is what
  `coverage` is for, and `coverage` is believed as the lead document states it.
- Behaviour told in plain words ("adds a scheduled task", a tool named without a dot or digit) is
  searched only through the technique tags.
- A domain is looked for in DNS queries and HTTP destinations, not in DNS answers or command lines.
- An address stored in the IPv4-mapped form (`::ffff:` and the address) is not matched.
- The engine's own access rules decide which rows the account gets. If they are stricter than the
  declaration in the config (rules not yet rendered from it, or edited), rows are hidden silently;
  make the rules from the same `tlp_readers`.
- A row stamped ahead of the clock hides that its source stopped.
- `exposure_fix` is advice and is not read for things to search.

| Verdict | When |
|---|---|
| `positive-finding` | a hit on a concrete indicator of the lead (domain, address, hash, command line, file name, URL path). It means "look at this", never "compromised". |
| `inconclusive` | no indicator hit, and: the technique was seen in a finding (nothing ties it to this lead), or a CVE id was found (exposure, not activity), or a statement failed, or did not fit the statement budget |
| `negative-weak-visibility` | no hit, but a table or searched column did not cover the window, the card has no observable read, a technique is not `covered`, or something is `not_hunted`. The reasons name which. |
| `negative-good-visibility` | no hit, whole tables, every technique `covered` |

When a technique is seen, one more statement counts the tagged findings in the window and in the same
length of time before it (`not measurable` where the data does not reach back); no verdict comes from
the numbers. Weak reasons stay listed beside it.

## Our own lookups

An enrichment of a domain looks that domain up. Without a word about it, every indicator we enrich is
"found" in `dns_activity` minutes later, and a real hit drowns. A site can say who looks things up for
it, under `hunt` in the config:

```
own_lookups: {sources: [<enrichment address>, <resolver address>], within_minutes: 30}
```

`sources` are single addresses, written as the lake stores them: the enrichment's hosts and the
resolvers that ask on for it. `within_minutes` is 30 when left out. A row is ours only if both hold:

- its source address is in `sources`, and
- it lies from 1 minute before to `within_minutes` after an `enriched_at` in `cti.enrichment` for the
  domain or a name below it (`ioc_key` `domain:...`, defanged or not), and the row asks for that
  enriched name itself or for it with service labels in front (a label that starts with `_`, as in
  `_dmarc` or `default._bimi`). Any other name below it is not ours.

Rows are judged in groups of one name and one minute: a group that reaches past the window counts as
not ours.

`cti.enrichment` holds one row for each key, the newest enrichment only. The lookups of an older
enrichment of the same name therefore count as not ours.

The hunt's login needs `SELECT` on `cti.enrichment`. Without that grant every row counts, as before,
and a reason says the rows were not sorted out.

A hit then says `count` (rows that are not ours; `first_seen` and `last_seen` are theirs) and `own`
(rows that are). A domain whose rows are all our own is no hit: the reason says how many rows and on
which date, and the verdict is decided as if there were none.

Only DNS lookups of a domain are sorted this way, and only their hits say `own`. A web request, a
connection or any other table always counts. If `cti.enrichment` cannot be read, the
table has no source address column, or the answer is longer than `max_rows`, all rows count as not ours
and the reason says why. A row without a source address is not ours. This takes one more statement, and
none when there is no domain hit.

The limit: a machine in `sources` that somebody also uses (a resolver host that browses, or a resolver
passing on another client's question) can have a real lookup counted as ours when it falls in the window
of an enrichment. A client's own query to a resolver carries the client's address and is never ours.
List as few sources as you can. Not set: every row counts, as before.

`rejected-hypothesis` is a person's verdict; a run never gives it. A grouped answer with more rows
than `max_rows` counts as a failed statement, never as a short list.

Not here yet: filing the card for approval, storing results, a scheduled job, the look-back sweep
of indicators (`hnx retro`).
