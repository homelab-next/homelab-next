---
group: Added
---
`restore_drill`: `restore_drill_namespaces` (guest id to namespace) lets the drill read a guest's snapshots from its own backup namespace, for a guest backed up from another node (the pm204 guest), while every other guest still uses `restore_drill_namespace`. The token needs read on each namespace named.
