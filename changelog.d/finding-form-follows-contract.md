---
group: Fixed
---
- `hnx vault mcp`: the form of `write_finding` asks for a row field, such as `measured_at`, whenever the caller's contract has a rule that wants a value there; before, a model left it out and was refused ([mcp-vault.md](../docs/mcp-vault.md)).
