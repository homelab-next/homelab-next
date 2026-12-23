---
group: Changed
---
backups MCP: a backup server's `reader` tasks are listed per user in `reader_tasks` (counts, and the newest one's start and target) instead of one `reader` entry in `task_outcomes`, so a client that always hangs up after reading, such as a restore drill, can be told from any other failed reader.
