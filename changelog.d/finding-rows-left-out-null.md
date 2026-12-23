---
group: Changed
---
Vault MCP `write_finding`: a row that leaves out `measured_at`, `last_ok`, `age_h` or `not_measured_reason` is written with null there, and the answer's `note` names the keys. Some agent runtimes cannot send the null that an acceptance contract allows, so a finding was rejected for a missing key. `name`, `state` and `verdict` are never filled in, and a rule that asks for a value still rejects the row.
