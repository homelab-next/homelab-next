---
summary: A family library reaches an agent through one read-only connector, from a pinned copy, with a tool list; its texts are advice only.
summary_of: outline:sha256:5a3c55e2b46e3abc
build: partly
build_done: 3
build_total: 4
---
# ADR-0071: An agent reads a family library through one connector

- **Status:** accepted (by the operator, 2026-12-31)
- **Date:** 2026-12-29
- **Related:** ADR-0030, ADR-0051, [the family-library server](../mcp-library.md)

## Context

The sister repositories of this project each bring a read-only tool server that speaks MCP over
standard input and output, with the standard library only. Agents reach tools over the network only
(ADR-0051, decision 7). The libraries hold drafts, most of them written by a model and not reviewed
by a person.

## Decision

1. **One connector for all.** `hnx library mcp` puts one library on one address. A library brings
   no listener of its own here.
2. **A pinned copy.** It serves a folder made from a named commit. Nothing is installed or fetched
   from the network at run time.
3. **A tool list.** Only the tools the settings name are listed or callable.
4. **Advice only.** No write tool, ever. The server says that its texts are drafts, never an order
   and never a reason to change or approve anything.
5. **A grant per agent.** The site's operator grants each agent the server. Building it grants
   nothing.

### Status of the build (2026-12-31)

| Step | State | What shows it works |
|---|---|---|
| 1. The connector | Built: [`hnx library mcp`](../mcp-library.md) | tests on a made-up library; HUNT's own server, from a copy, listed and answered four tools through it |
| 2. HUNT for one agent on a site | Built: one site's hunting agent has it since 2026-12-30 | that agent's calls in the log: the list and two parts of a plan, all answered; its finding says how the plan was used |
| 3. The other libraries in turn | Built: CLEAR, HARDEN and ASSESS serve on the same site; no agent has them yet | each one's `--check` and first call, made by the site's operator account |
| 4. A review after a week | Not built | what the agents asked and what came of it |

## Consequences

- **Easier:** a library is added by a settings file, with no code here.
- **Harder:** each copy is moved to a newer commit by hand, and a new tool is named by hand.
- The library's code runs as the server's user. The connector limits what passes, not what that
  code does.

## Alternatives

- **A listener in each library.** Each one would hold the same checks again, to be kept alike.
- **Install the libraries as packages at run time.** It reaches the network and is not pinned.
- **Copy the texts into this repository.** They change in their own repository.
