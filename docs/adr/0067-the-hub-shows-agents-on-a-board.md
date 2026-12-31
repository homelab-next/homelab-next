---
summary: The hub draws every agent on one view-only board, a page with a packaged script fed by the activity store; the sender says the engine; starting runs is out.
summary_of: outline:sha256:13568b644a319f5c
build: built
build_done: 3
build_total: 3
---
# ADR-0067: The hub shows agents on a board

- **Status:** accepted (by the operator, 2026-12-31)
- **Date:** 2026-12-26
- **Related:** ADR-0033 (TLP ceilings), ADR-0065 (the closed list of writes, unchanged here), `schemas/status/agent_activity.schema.json` (1.1), [status hub guide](../status.md)
- **Depends-on:** ADR-0013
- **Amends:** ADR-0013

## Context

The hub already holds one store of agent activity for every runtime, with two tiers and states
derived by one set of rules. Its pages are tables. Seeing what many agents do at once, which
belong together, and replaying a finished run needs a drawing that moves. A viewer for one
runtime has such a drawing (wave-factory's `wave-viewer`, MIT or Apache-2.0): a script-only page
that draws from a small JSON shape (runs, lanes, agents, events) in which nothing is about one
model provider.

Three things were missing from the store: which run and lane a session belongs to, which engine
does its thinking, and the difference between two subagents of one type.

## Decision

1. **One more page, `/board`, with a packaged script.** This **amends:** ADR-0013, whose agent
   pages need no script: those stay as the fallback. The script is a file of the package, served
   by the hub under `script-src 'self'`; it loads nothing from elsewhere and inserts every value
   as text.
2. **View only.** `/board/runs.json` and `/board/events.json?run=&after=` are reads. No route of
   the board writes, and the closed list of ADR-0065 is unchanged. Starting a run from the board
   is a second step that needs its own decision.
3. **Withheld, `red`.** The board and its data are served only through the trusted front door,
   access-logged, never cached (`Cache-Control: no-store`), and have no public version.
4. **Summary tier only.** The board never reads a detail record. A prompt, command, input,
   output, report or finding's text is in no answer.
5. **Additive fields** (schema 1.1, event `homelabnext.agent.activity` 1.3), both optional; a
   sender without them behaves as before.
   - `workflow`: `{run, lane, role, lens, phase}`, short identifiers with no `/` and no spaces.
   - `engine`: `claude`, `local` or `codex`.
   The public release transforms withdraw both.
6. **The engine is said, never worked out.** The runtime does not tell it: a local model driven
   by Claude Code reports runtime `claude-code`. A model's name does not tell it either, without
   a list of names that goes stale. So only the sender states it (the hook: `--engine`, and
   `HNX_ACTIVITY_ENGINE` set by whatever starts the program on another model, which wins).
   Without it the board says `not reported`.
7. **A subagent is a session.** An event with an agent id is a session of its own whose
   `parent_session_id` is the session; its stop ends it.
8. **The hub's own states** (`working`, `waiting`, `stuck`, `errored`, `done`), for agents and
   for a run (`working` while any agent is, else the worst of the others).
9. **Runs.** `now` is everything heard in the last 6 hours, one lane per session (with its
   subagents) or per workflow lane. A workflow run and a session outside one are each a run of
   their own, to replay while the store keeps them.
10. **Not shown:** tokens left, a cost or a token count nobody reported (`not reported` or
    `null`, never 0), and the parts of the drawing this hub has no data for, which stay in place
    as not used.
11. **Bounded answers:** the newest 50 000 events, at most 100 runs, 24 lanes, 200 agents and
    2 000 events an answer. The cursor is the store's order of arrival, so a batch that arrives
    late is not skipped, and it names its event, so a purge or a new store is noticed.

### Status of the build (2026-12-26)

| Step | State |
|---|---|
| 1. The fields (`engine`, `workflow`) and the hook's subagent sessions | Built |
| 2. The data routes | Built |
| 3. The page | Built |

## Consequences

Easier: every runtime that reports to the hub is on one board; a producer joins by sending two
optional fields.

Harder: a page with a script and an outside JSON shape to keep in step; a sender must be told its
engine, or its agents carry no mark. The summary tier has no call id, so a result is paired with
its call by the tool's name, and two calls of one tool at once show as one. A tool's name says
little: the shell is one part of the drawing, and tests and git cannot be told from it. A
session that only waits for its subagent for longer than its threshold reads `stuck`, as it
does on the agent pages. Any sender may name any run, so one sender can put a lane into
another's run.

## Alternatives

- **Install the viewer as it is.** One runtime, one host, reads files the runtime does not promise
  to keep, and a second place beside the hub.
- **Teach its server to read more formats.** A fork of a young project in another language.
- **Work the engine out from the runtime or the model name.** Wrong for a local model behind a
  cloud vendor's client, and silently so.
- **A column in the hub's agent tables.** No change of runtime would be needed, but it does not
  show who works beside whom, or replay.
