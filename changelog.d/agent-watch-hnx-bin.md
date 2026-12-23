---
group: Fixed
---
Module `agent-watch`: the unit's `ExecStart` now uses `agent_watch_hnx_bin`; it named `/opt/hnx/bin/hnx` whatever the variable said. The default is the same path, so a default install's unit does not change.
