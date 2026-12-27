---
group: Added
---
honeytokens: `hnx honeytokens lake`, one read-only pass that looks for planted values in declared lake columns other than the one they were planted in and files `agent.honeytoken.seen` (1.1, component `svc:lake-query`) once for each token and table. The values are digested in the job, so no statement carries the key or a digest. Off unless its settings say `enabled: true`; `digests --verifier lake` makes its set and the drill has its row.
