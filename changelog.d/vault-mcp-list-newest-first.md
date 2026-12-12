---
group: Fixed
---
`hnx vault mcp`: `list_vault_files` listed in ascending name order and stopped at `list_max`, so in a large directory (an agent's findings, a completed-items folder) the newest notes were the ones cut and could not be reached. It now lists newest first (name descending; `dir/` entries first) by default and takes `order` (`newest` or `name`), `offset` and `limit` (1 to `list_max`); the answer adds `offset`, `next_offset` (null when done) and `truncated` next to `entries` and `total`. Scope and pending outbox notes are unchanged. Documented in `docs/mcp-vault.md`.
