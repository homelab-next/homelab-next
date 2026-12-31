---
group: Fixed
---
- A module installed by hand no longer leaves `/var/lib/hnx-modules` closed to other modules' service users (`docker_engine` makes it), and the ntfy export fails on a database folder it cannot enter ([apply](docs/modules/apply.md)).
