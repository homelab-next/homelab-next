---
group: Changed
---
`hnx vault mcp` `write_verdict`: the verdict is bound to the text that was read. The caller first reads the whole proposal with `read_vault_file`; the server remembers the sha256 of that text and refuses the verdict (`judged another text`, with what to do next) when the proposal is another text by the time the verdict is written, or was not read or only in part. A lane with `verdicts: true` needs `proposed/` in its `readable` list. Documented in `docs/mcp-vault.md`.
