---
group: Added
---
hnx vault mcp: `read_vault_file` reads by lines (`unit: lines`, with `total_lines`), new `md_section` and `md_find` tools, and `write_state_file(path, body, expected_revision)`, a compare-and-swap replacement of a whole state file inside the lane's writable paths, written as a new record under `outbox/.state/` (lanes opt in with `state_files: true`; the sync's side is in docs/mcp-vault.md). hnx lake mcp --http: a `callers` setting gives each OS user its own schemas and tables (`list_tables`, `describe_table` and `query` all keep to them; `query` checks every table the statement reads), see docs/mcp-lake.md; the socket-owner lookup is now the shared `homelabnext._mcp_serve.socket_owner_user`.
