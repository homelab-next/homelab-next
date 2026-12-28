---
group: Added
---
`compose/lab-in-a-box/smoke.sh --server-secrets` runs the lab's secret store in server mode, sealed after every start, and unseals it with throw-away shares that are never written; the nightly cold-start and power-cut runs use it. The default lab keeps dev mode (ADR-0042 decision 6).
