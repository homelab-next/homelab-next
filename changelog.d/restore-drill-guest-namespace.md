---
group: Added
---
`restore_drill`: `restore_drill_namespaces` (guest id to namespace) lets the drill read a guest's snapshots from its own backup namespace, for a guest backed up from another node (a guest of a second node), while every other guest still uses `restore_drill_namespace`. The token needs read on each namespace named.
