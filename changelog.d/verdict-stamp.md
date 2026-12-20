---
group: Added
---
`hnx vault mcp` `write_verdict` stamps each verdict, on the server and not from the model, with `proposal_sha256` (the sha256 of the proposal text it read for that call) and `written_at` (UTC), so a reader can tell which text a verdict judged and that an edited proposal has an outdated verdict. It also takes optional `duplicate_of`, `superseded_by` and `new_items` lists. A `DUPLICATE` verdict without a non-empty `duplicate_of` whose files exist in `proposed/` or `human/*` is refused with a clear error, and a `SUPERSEDED` verdict needs `superseded_by` (a file, or `event: <text>`). Older verdict files stay valid: every new field is optional for readers. Documented in `docs/mcp-vault.md`.
