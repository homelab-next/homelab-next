---
group: Added
---
dfir-iris module, read-only accounts: `dfir_iris_readers` (a list of `{name, key_ref}`, default empty) gives a consumer that only reads (an agent's `hnx cases mcp`) a key that is not the administrator's. Each is a key-only account whose only group, `hnx-readers`, holds the single permission bit `alerts_read` and read-only access to every case (new cases followed, re-applied each run); its API key is set from its secret with the administrator's `UPDATE` pattern. Health asserts the key answers and that a write with it is refused (403). `--check` reports and writes nothing. Refuses a login that is a person's account.
