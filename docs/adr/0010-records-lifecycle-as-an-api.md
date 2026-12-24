---
summary: The records lifecycle (propose, find, complete) is written through the records library and the broker's records-inbox lane, never by moving files.
summary_of: outline:sha256:5cbd1fe67bd124f3
build: built
---
# ADR-0010: The records lifecycle and register edits are an API, not file moves

- **Status:** accepted (by the operator, 2026-12-18)
- **Date:** 2026-10-15
- **Related:** ADR-0003, ADR-0005, `schemas/records/`
- **Amended:** 2026-11-07 by ADR-0044 (decision 14): decision 3's "`records.complete` ... may
  follow" is decided; records decisions are relay operations of the broker, and its lanes are the
  broker's records tree
- **Amended-by:** ADR-0044

## Context

A records store with a propose, approve, complete lifecycle is often implemented as files moved
between directories by a sync job plus a guard hook. The semantics live in the sync job; many
scripts write directly into the directories; edits to registers (boards, lessons, runbooks) are
proposed as prose. The governance layer's only contract is a frontmatter convention.

## Decision

1. Code writes a proposal, finding or completion request through the `records` library
   (ADR-0003) or, for an agent, through the broker's `records-inbox` lane
   (`homelabnext/broker/lanes.py`), which validates, renders and names the note with the
   library's own functions (`validate_note`, `render_note`, `build_filename`) and writes it with
   the broker's lane rules (no-follow path walk, quotas, a keyed name tag). Notes are
   validated against `schemas/records/note.schema.json`. Both paths stamp a note and put it on
   disk through one writer, `homelabnext/records/inbox.py` (`stamp`: `requesting_agent`,
   `created`, a proposal's `status`; `decided_clash`: a name already in `decided/*` is refused;
   `write_inbox`: exclusive, no-follow, fsynced create), and `tools/shared_helpers_lint.py` (rule
   `records`) refuses a file write into an inbox anywhere else.
2. Lanes are `inbox/` (the only agent-writable lane) and `decided/{approved,denied,completed}`
   (operator-only). A `completion-request` note with a `related:` list moves its targets to
   `completed/` on approval.
3. The lifecycle is exposed through the broker: the `records-inbox` lane files notes today
   (`examples/broker/manifest.yml`, `proposal.file`); `records.complete` and `register.update`
   handlers with digest-bound approvals may follow. The file store, a forge or a project
   tracker is the adapter behind them.
4. Any guard hook remains defence in depth, not the mechanism.

## Consequences

- One write path and one audit record for the lab's own records, the same as for hosts.
- Approval consoles and sync jobs become thin clients of the library.

## Alternatives

Keep file moves and a guard hook: works for one operator; every new writer re-implements the
convention.
