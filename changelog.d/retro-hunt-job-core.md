---
group: Added
---
`hnx retro run`, `self-test`, `check` and `status`: the retro job core (ADR-0063 slice R2). It reads new indicators above a per-type watermark from the threat-intel platform, stores them in `retro.indicator`, sweeps them as batches joined against the lake's history inside fixed, ceilinged bounds, and writes hits to `retro.sighting` (versioned tables, golden DDL); work over a bound waits and is counted. Before every run a negative control plants an indicator in a test table and must find it, else the run stops (exit 3) before the platform is read. The job writes only its own `retro` namespace and sends and opens nothing. The platform's warning lists are not read yet.
