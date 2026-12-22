---
group: Fixed
---
Role `siem_agent_watch`: file-integrity monitoring no longer skips files it should report. The ignore patterns were written as regular expressions with a group, but the agent's `sregex` splits at every `|` and matches each piece as plain text, so every path that contains `old`, `dist` or `tmp` was silently left out on every host, while the package manager's own temporary files were reported. The patterns are now plain endings, and a pattern with a group, an escape or an unanchored piece is refused. User crontabs (`/var/spool/cron/crontabs`) are watched in real time, and `siem_agent_watch_fim_realtime_extra_paths` adds a folder for one host without repeating the defaults.
