---
group: Added
---
The build-versus-buy ledger (ADR-0048 decisions 1 and 5): `docs/in-house.yml` names each security-relevant component this repository maintains itself, with its owner, alternative, tests and revisit date; `docs/in-house.md` is generated from it. `tools/in_house_check.py` and `tools/fuzz_coverage.py` hold it to the tree, the allowlist counts show a new waiver or a weakened row, and a nightly job opens an issue for a passed date.
