---
group: Changed
---
`hnx vault mcp` `list_proposals_waiting` gives a `VALIDATED` (or `VALIDATED-WITH-CAVEATS`) label only when the verdict's `proposal_sha256` is the sha256 of the proposal as it is now. A verdict on an earlier version of the text, or a verdict file without that line, gives `""` (not yet validated). Other labels are unchanged. Documented in `docs/mcp-vault.md`.
