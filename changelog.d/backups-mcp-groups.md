---
group: Fixed
---
`hnx backups mcp`: `backup_outcomes` reads each backup namespace's groups instead of all its snapshots, so it answers while a backup is writing to a slow datastore; a snapshot still being written no longer counts as a recovery point.
