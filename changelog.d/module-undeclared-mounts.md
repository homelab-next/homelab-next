---
group: Added
---
`hnx modules check` reads each module's roles, without running them, and refuses a persistent mount or directory that no dataset names and no `not_state` entry classifies (ADR-0040 decision 1): writable binds, named volumes, volume flags in command lines, argument lists and unit `Exec*=` lines, unit `ReadWritePaths=`, `StateDirectory=` and `BindPaths=`, and folders made or filled under a data area. A mount it cannot resolve from the role's own files is refused too. A dataset takes `paths`; a manifest takes `not_state` (id, path, reason). What in-tree modules miss today is listed in `tools/module_state.allow.yml`. An overlay module is never excused.
