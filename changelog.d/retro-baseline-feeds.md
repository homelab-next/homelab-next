---
group: Added
---
`hnx retro baseline`: two derived feeds from the lake's history, written to the `retro` namespace and alerting nobody. Inbound pairs: which (inside address, port, protocol) are reached from outside the site's own networks, with first seen, last seen and days seen, and the pairs first seen on a day after a learning phase. Rare domains: registrable domains asked for by few sources for the first time, joined to `cti.nrd`, with a per-day row limit. `hnx retro baseline sql` prints two statements that count per day what the feeds would list, to judge the bounds first. Module `retro-hunt` runs it after the daily run when `retro_hunt_baseline_enabled` is set (default off; the login then also needs `SELECT` on `cti.nrd`).
