<!-- SPDX-License-Identifier: Apache-2.0 -->
# schemas/conform

The conformance harness's input files (docs/conformance.md).

| File | `$id` | What |
|---|---|---|
| `target.schema.json` | `.../conform/target/1.1` | a target file: `name` and, per capability, one binding (`adapter` with `config`, `features`, `waive`, `versions`; or `builtin: fake \| broken[:mutant]`; or `fake: true`) |
| `capabilities.schema.json` | `.../conform/capabilities/1.0` | `capabilities.yml`: the non-empty list of distinct capability names a tree declares |
| `contract_versions.schema.json` | `.../conform/contract_versions/1.0` (draft, ADR-0041) | `conformance/versions/<capability>.json`, the lock: per contract version its surface, status and patch records |

`homelabnext.conform.target.load_target` and `homelabnext.conform.registry.declared_capabilities`
validate every file they read against these, so a misspelt key is refused (`ConformError`, exit 2)
instead of being ignored.
