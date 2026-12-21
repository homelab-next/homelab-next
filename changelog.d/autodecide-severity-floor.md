---
group: Added
---
Auto-decide question set v4 (operator rule 2026-12-21): `homelabnext/autodecide/floor.py` holds three floor questions (`modifies_access`, `deletes_existing`, `affects_other_systems`) that the filer (`write_proposal`), the validator (`write_verdict`) and Clef-2 each answer. In the evaluator, in code and not in the policy file: a `yes` or `unsure` from any source on any question sets the severity floor to HIGH, HIGH is never decided automatically (`floor-high`, to a person), and a missing answer counts as `unsure`, so an old verdict without the fields is HIGH. `hnx vault auto-decide eval` takes `--clef FILE` and `--waive-floor`; the backtest waives the floor and never acts. The policy stays in shadow. Documented in `docs/vault-auto-decide.md` and `docs/mcp-vault.md`.
