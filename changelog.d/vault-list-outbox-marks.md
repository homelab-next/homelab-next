---
group: Fixed
---
Vault MCP: `list_vault_files("proposed/")` and `list_proposals_waiting()` showed proposals as open that were settled or withdrawn, because the outbox keeps its copy. The entries of `proposed/` are now the snapshot's alone; a proposal that is only in the outbox is named in `outbox_only` with a mark: `on-its-way`, `not-waiting` (a sync has run since it was written) or `unknown`. `list_proposals_waiting()` leaves out what is not waiting and counts it. **The marks rest on the modification time of `snapshot/`: the sync must set it at the end of each run that emptied the outbox, and at no other time** ([docs/mcp-vault.md](docs/mcp-vault.md)); otherwise they can be wrong.
