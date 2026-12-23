---
group: Changed
---
Broker action `checks.run`: `docker-state` no longer takes `logs`, `tail` or `grep`. A log line can hold a password and nothing on this path redacts it; the check answers container state only.
