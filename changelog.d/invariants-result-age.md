---
group: Fixed
---
A per-module criterion result that stopped being written no longer stays green on the status hub: `hnx invariants run --cadence` records `generated_at` and `valid_until` in its results document, and the `invariants-results` mapping reports every criterion of an expired document as unknown ("not measured") and shows the run time beside each.
