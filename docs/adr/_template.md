---
# After the first real edit run `python3 -m homelabnext.registers summaries --restamp <this file>`: it adds a `summary_of:` line below `summary:` (this template is skipped by the lint).
summary: One line, at most 160 characters - what this ADR decides (ADR-0032; the lint fails an ADR without one).
# Once it is accepted, say how much is built: `build: none | partly | built | not_needed`; with a table "Status of the build"
# (columns Step and State) also `build_done:` and `build_total:`, its rows. `hnx registers adr docs/adr --check` compares them.
# A row whose State starts with "Dropped" (say the date and reason) counts neither as built nor in the total.
---
# ADR-NNNN: Title in the imperative

- **Status:** proposed | accepted | superseded by ADR-NNNN | rejected
- **Date:** YYYY-MM-DD
- **Related:** other ADRs, schemas or docs
- **Depends-on:** ADR-NNNN, ... (optional: the ADRs this decision rests on; an accepted ADR may
  depend only on accepted ones)
- **Amends:** ADR-NNNN, ... (optional: the ADRs this one changes; each of them lists this one under
  **Amended-by**, and an **Amended:** line in prose names it too)

## Context

What forces are at play. Describe the shape of the evidence, never real identifiers.

## Decision

What we do, as numbered, testable statements.

## Consequences

What becomes easier, what becomes harder, what it obliges us to maintain.

## Alternatives

What else was considered and why it was not chosen.
