---
group: Fixed
---
trino: a changed access-rules file (`lake-access.json`) alone no longer restarts the engine, which rereads it every `security.refresh-period` (30s); a change to `access-control.properties` or the removal of the rules still does. One added read grant used to fail every running query (LL-750).
