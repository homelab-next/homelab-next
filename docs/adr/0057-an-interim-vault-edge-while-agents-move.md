---
summary: While agents move hosts, a scoped vault server on the runner's host reads a snapshot and writes an outbox; the old file vault stays the record.
summary_of: outline:sha256:cb818aaff6fb5881
---
# ADR-0057: An interim vault edge while agents move

- **Status:** accepted (2026-12-11, by the operator: chose the interim vault server over building ADR-0044's steps 2 to 12 first)
- **Date:** 2026-12-11
- **Related:** ADR-0044 (the broker carries the vault's lifecycle), ADR-0051 (the agent runner), ADR-0045 (per-principal
  credentials), ADR-0010 (the records lifecycle), [mcp](../mcp.md), `homelabnext/vault_mcp.py`
- **Depends-on:** ADR-0044, ADR-0051
- **Amends:** ADR-0044

**In plain words.** The agents are moving, one at a time, from the old orchestrator host to the agent runner. Most of them read and
write the file vault (notes, findings, proposals). ADR-0044's broker lifecycle is the end state, but it is many steps away, and every
move that needs the vault would wait for it. So, for the move only: a small vault server runs on the runner's host. It reads a copy of
the notes each agent may read, and it writes each agent's new findings and proposals into an outbox. A job on the old host copies the
outbox into the real vault, once each, and refreshes the copy. The old vault stays the one record the whole time, so there are never
two vaults that disagree.

## Context

ADR-0044 decision 1 moves the agents' grants from the vault to the broker only when the broker carries the whole lifecycle and its
history (steps 2 to 12, not built). ADR-0026 decision 6 would have ported the old vault and tasking-queue servers as modules, and
ADR-0044 records that as an inconsistency: ported as they are, they keep the vault alive behind a module with a self-asserted identity
(each server's agent name is a label in its own configuration).

The agent runner (ADR-0051) now runs agents on a different host from the vault. A run is granted network MCP servers only: a grant is
a URL and the addresses its unit may reach, with no credential (the grants file is readable by the profile's group). The agents still
on the old host keep writing the old vault throughout the move.

Two facts make a narrow interim possible. Each run unit runs as its own OS user (ADR-0045), and a server on the same host can learn,
from the kernel's socket table, which user owns the connecting socket: an identity no process can assert for itself. And the old vault
already accepts notes that arrive from elsewhere into its writable lanes, create-only.

## Decision

1. **A scoped vault server on the runner's host**, `hnx vault mcp`. Tools: `read_vault_file`, `list_vault_files`, `write_finding`,
   `write_proposal`. It serves one tree: `snapshot/` (read-only to it) and `outbox/` (its only writes, create-only). It never writes
   the vault itself.
2. **Identity is the socket's owner.** For each request the server finds the connecting socket in the kernel's table, reads its uid,
   and maps the user to one caller in its settings. No token, no label in a call. A caller that does not map is refused. Only callers
   on the same host can be identified, so the listener's unit allows only that host's address.
3. **Scopes are per caller and lane**, ported from the old server's rules: an entry is an exact file or a directory prefix (no globs),
   writable implies readable, nothing under `human/` is ever writable, findings go only to the caller's findings prefix, a proposal's
   name is `<date>-<agent>-<slug>` and never overwrites. Symlinks, hard links and hidden segments are refused.
4. **The old vault stays the system of record** until the last agent has left the old host. A sync on the old host pulls each new
   outbox note into the vault's same path, create-only and once (a ledger by path and hash), refusing any note whose path no lane of
   its `agent:` may write; and it pushes each lane's readable files as a new `snapshot/`, swapped in whole.
5. **It is interim and it does not replace ADR-0044.** The broker lifecycle stays the end state, and its parity suite is still the gate
   for retiring the file vault. When the old host has no agents left, the record moves to the runner's host (the snapshot becomes the
   tree, the sync stops), and that move is its own change.

## Consequences

- Agents can move now; an agent's grants name the vault server like any other network tool.
- A write reaches the record one sync period later (minutes); an agent reading its own new note reads it from the outbox meanwhile.
- The interim adds a second copy (the snapshot) and a sync job to watch: a failed sync is loud (the job fails and pages), and a stale
  snapshot shows in what the agent reads (a fact file carries its generated time).
- The old server's other tools (markdown section and query tools, verdicts, duplicate and settled-decision gates) are not ported; a
  profile that needs one keeps its old host until it is.

## Alternatives

- **Build ADR-0044 steps 2 to 12 first.** The right end state, but every move that needs the vault waits weeks for it.
- **Move the vault whole to the runner's host now.** The agents still on the old host would then need it over the network, or write a
  second vault: two diverging records.
- **Port the old servers as they are** (ADR-0026 decision 6). Keeps a self-asserted identity; refused by ADR-0044.
- **Move agents without vault access.** Loses priorities, findings and proposals: not parity.
