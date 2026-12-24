---
group: Added
---
`hnx vault mcp` holds a finding to the caller's acceptance contract before it writes it (environment variable `HNX_VAULT_CONTRACTS`, a file `{agent: contract file}`): a finding whose rows or front matter the controller would reject is not written, and the answer names the row, the field and what is expected, so the agent can correct it in the same run. A finding is never lost over this: the third refusal of one agent, each within 30 minutes of the last, writes it as sent, with the reasons in its header (`contract_misfit`). The tool's description and schema name what that agent must send. Without the variable nothing changes, and an older release ignores it.
