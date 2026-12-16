---
group: Added
---
modules/risk-score and `hnx risk run | top | explain | coverage | backfill`: a risk scorer that reads the lake's detection findings into a local ledger every ten minutes, proves which expected hosts it can see, and scores each visible host over 24 hours and 7 days (a repeat never adds; different tactics multiply). A host it cannot see has no score, never a zero. It stores nothing when its intake failed, and notifies nobody. See [docs/risk.md](../docs/risk.md) and ADR-0060.
