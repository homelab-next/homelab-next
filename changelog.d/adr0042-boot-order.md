---
group: Added
---
`hnx recovery order` derives the order the lab starts in after it was off (ADR-0042 step 7) from the registry, the guests, the site and the module selection: tiers by longest path, the unseal as a step by hand, `boot-order.json` (`--json`, `--out`, `--check`). A cycle is refused and named until a row declares `start_without`. Nothing starts by the order yet. A row with `start_without` now changes the registry digest. The `technitium` module's row says that DNS starts without the secret store; a site that uses the module carries the same line in its registry.
