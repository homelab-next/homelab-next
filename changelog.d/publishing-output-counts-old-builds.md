---
group: Changed
---
`hnx publishing` prints the number of older site builds (`superseded`) instead of an entry for each. An hourly run over a thousand of them wrote five thousand log lines at once, enough to fill a log agent's queue ([publishing](modules/publishing/README.md)).
