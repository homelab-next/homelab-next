---
group: Added
---
The `retro-hunt` feature module (ADR-0063 slice R2, PR B): places the retro job's settings, the lake login's password, a platform key of its own, the platform's CA, one service and one daily timer on a host, and reports each run to the shared last-run record. The settings are checked by `hnx retro check` before they replace the live file, the unit runs exactly `hnx retro run` (no way to skip the self-test), and a failed run fails the unit without paging. The README states the lake grants the site applies. Nothing is installed by this change.
