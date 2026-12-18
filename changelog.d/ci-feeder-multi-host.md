---
group: Added
---
ci-runner feeder: one feeder process can serve several pool hosts (`--pool TAG=USER@ADDRESS`, repeatable, instead of `--host`/`--tag`). Each host has its own buffer and `hnx-ci-<tag>-` registrations, orphans and idle runners are scoped to that prefix, `--also` works per host, and the selection variable stays on while any host answers and goes off only when none has for `--down-after`. The single `--host`/`--tag` form is unchanged.
