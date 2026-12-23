---
summary: "Intel to hunts: the hypothesis card of a threat lead (`hnx hunt propose`), the read-only hunt of one card (`hnx hunt run`) and its verdicts."
summary_of: outline:sha256:ab7ca6964c72bde3
---
# Intel to hunts

One threat lead becomes one **hypothesis card**; a person reads it; the card is hunted, read-only.
This first part is the card and the hunt. It files nothing, stores nothing and schedules nothing.

```
hnx hunt propose --leads-file examples/hunt/leads.json --attack-snapshot examples/hunt/attack-ids.yml --json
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
- `not_hunted` lists what the lead named and no read covers: an md5 or sha1 (no table holds one),
  an unknown technique id, anything past a limit. `dropped` is every entry left out, with its reason.
- `coverage` and `already_checked` are taken from the lead document when it carries them,
  otherwise every technique is `unknown`.
- `plan` is what a hunt reads: technique ids (and their parents), and one read per observable, table
  and way to match. It has a digest. `run` rebuilds the plan from the card and refuses a card whose
  plan differs, so a card cannot name a table or a column of its own.

## The hunt

Every statement is one `SELECT` that passes the lake reader's `select_only`, with bound values and a
time range of whole UTC days on the partition column. The reader's account and the engine's deadline
are the real limits. It reads: what each table holds in the window, the findings tagged with the
technique or its parent (per host and rule), and one count per observable read.
A table is judged by its oldest and newest row and by whether the columns read hold anything at
all. **A gap in the middle of the window is not seen.**

| Verdict | When |
|---|---|
| `positive-finding` | any hit. It means "look at this", never "compromised". |
| `inconclusive` | no hit, and a statement failed, or did not fit the statement budget |
| `negative-weak-visibility` | no hit, but a table was empty, held less than the window or had nothing new for a day, had a column with no value, a technique is not `covered`, or something is `not_hunted`. The reasons name which. |
| `negative-good-visibility` | no hit, whole tables, every technique `covered` |

`rejected-hypothesis` is a person's verdict; a run never gives it. A grouped answer with more rows
than `max_rows` counts as a failed statement, never as a short list.

Not here yet: filing the card for approval, storing results, a scheduled job, the look-back sweep
of indicators (`hnx retro`).
