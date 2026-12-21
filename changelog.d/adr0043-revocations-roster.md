---
group: Added
---
ADR-0043 plan steps 6 and 7: `hnx cutover revocations check` (a credential name with no record, a value-shaped name, a verification that is not the issuer's own) and `hnx cutover roster check` (an agent name in any source that the roster of record neither lists nor drops with a reason), with the draft schemas `cutover_revocation` and `agent_roster`. `hnx cutover gate --archive-gate` takes `--revocations`, `--old-names` and `--rows`.
